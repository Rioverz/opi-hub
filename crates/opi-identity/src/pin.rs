//! Pinned key check of an opi-hub TLS listener

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, verify_tls13_signature};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::server::ParsedCertificate;
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, PeerIncompatible, SignatureScheme,
};

use crate::Fingerprint;

/// Key of the one PEM certificate in a text
///
/// None for no certificate, more than one, or one that does not parse
pub fn pin_of_pem(pem: &[u8]) -> Option<Fingerprint> {
    let mut certs = CertificateDer::pem_slice_iter(pem);
    match (certs.next(), certs.next()) {
        (Some(Ok(cert)), None) => key_of(&cert).ok(),
        _ => None,
    }
}

// Fingerprint of the key a certificate holds
pub(crate) fn key_of(cert: &CertificateDer<'_>) -> Result<Fingerprint, rustls::Error> {
    let parsed = ParsedCertificate::try_from(cert)?;
    Ok(Fingerprint::of_spki(
        parsed.subject_public_key_info().as_ref(),
    ))
}

/// Server check that takes only the pinned key, then its signature
#[derive(Debug)]
pub struct PinnedKey {
    pin: Fingerprint,
    provider: Arc<CryptoProvider>,
    // opi-hub check failures seen in this handshake
    other_key: AtomicBool,
    bad_signature: AtomicBool,
    // Key the listener showed when it read and differed
    presented: OnceLock<Fingerprint>,
}

impl PinnedKey {
    /// Check that takes only the key of this fingerprint
    pub fn new(pin: Fingerprint) -> PinnedKey {
        PinnedKey {
            pin,
            provider: Arc::new(rustls::crypto::ring::default_provider()),
            other_key: AtomicBool::new(false),
            bad_signature: AtomicBool::new(false),
            presented: OnceLock::new(),
        }
    }

    /// Key the listener showed in place of the pin, if it read
    pub fn presented(&self) -> Option<Fingerprint> {
        self.presented.get().copied()
    }

    /// Whether this handshake refused the key or its signature
    pub fn hub_check_failed(&self) -> bool {
        self.other_key.load(Ordering::Relaxed) || self.bad_signature.load(Ordering::Relaxed)
    }
}

impl ServerCertVerifier for PinnedKey {
    // Pinned key only, no name, date or chain
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        match key_of(end_entity) {
            Ok(found) if found == self.pin => Ok(ServerCertVerified::assertion()),
            found => {
                if let Ok(found) = found {
                    self.presented.get_or_init(|| found);
                }
                self.other_key.store(true, Ordering::Relaxed);
                Err(rustls::Error::InvalidCertificate(
                    CertificateError::UnknownIssuer,
                ))
            }
        }
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(PeerIncompatible::Tls12NotOffered.into())
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        let checked = verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        );
        if checked.is_err() {
            self.bad_signature.store(true, Ordering::Relaxed);
        }
        checked
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// TLS 1.3 client setup that trusts only the pinned key
pub fn pinned_config(verifier: Arc<PinnedKey>) -> Result<ClientConfig, rustls::Error> {
    let mut config = ClientConfig::builder_with_provider(Arc::clone(&verifier.provider))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    // Early data can be replayed
    config.enable_early_data = false;
    Ok(config)
}
