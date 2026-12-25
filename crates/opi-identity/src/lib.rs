//! opi-hub identity key, its certificate, fingerprint and rotation
//!
//! Also the state lock each running hub holds (rotation waits on it)
//! Run and state folder rule, pinned key check of a hub TLS listener
//! Used by opi-hub, never depends on opi-hub or tokio
//! Never opens a probe or reads the environment

use std::fmt;
use std::io;
use std::str::FromStr;

use opi_crash::private::{FolderRefusal, PrivateFolder};
use opi_crash::{Durability, Temporary};
use rcgen::{CertificateParams, KeyPair, PKCS_ECDSA_P256_SHA256, PublicKeyData};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use sha2::{Digest, Sha256};
use thiserror::Error;
use time::OffsetDateTime;
use time::macros::datetime;

mod folders;
mod lock;
mod pin;

pub use folders::HubFolders;
pub use lock::{STATE_LOCK_FILE, STATE_PID_FILE, lock_kept, lock_state};
pub use pin::{PinnedKey, pin_of_pem, pinned_config};

// Identity key in the state folder (PKCS#8 PEM)
const IDENTITY_KEY_FILE: &str = "hub-identity.key";
// Certificate of the identity key in the run folder (PEM)
const HUB_CERT_FILE: &str = "hub.crt";
// X.509 date for a certificate with no end
const NO_EXPIRY: OffsetDateTime = datetime!(9999-12-31 23:59:59 UTC);

/// opi-hub identity key and its self-signed certificate
pub struct HubIdentity {
    key: KeyPair,
    cert_pem: String,
    cert_der: CertificateDer<'static>,
}

/// SHA-256 of the public key info (SPKI) of the key in DER
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Fingerprint([u8; 32]);

impl Fingerprint {
    /// Fingerprint of a public key info (SPKI) in DER
    pub fn of_spki(spki: &[u8]) -> Fingerprint {
        Fingerprint(Sha256::digest(spki).into())
    }
}

/// Text that is not a hub key fingerprint
#[derive(Debug, Error)]
#[error(
    "an opi-hub key fingerprint is 64 hexadecimal digits, or 32 two-digit hexadecimal pairs joined by colons"
)]
pub struct FingerprintText;

// Fingerprint text as 64 digits, or as 32 pairs and 31 colons
const HEX_LEN: usize = 64;
const PAIRED_LEN: usize = 95;

#[derive(Debug, Error)]
pub enum IdentityError {
    #[error("{0}")]
    Refused(FolderRefusal),
    #[error("hub-identity.key in the state folder is not a key OPI can read")]
    Unreadable(#[source] rcgen::Error),
    #[error(transparent)]
    Io(#[from] io::Error),
    #[error("could not make the opi-hub identity: {0}")]
    Make(rcgen::Error),
}

#[derive(Debug, Error)]
pub enum RotateError {
    #[error("stop opi-hub before rotating its identity")]
    HubRunning,
    #[error(transparent)]
    Identity(#[from] IdentityError),
    #[error(transparent)]
    Io(#[from] io::Error),
}

impl HubIdentity {
    /// Read the identity key of the state folder, made when missing
    pub fn load_or_make(state: &PrivateFolder) -> Result<HubIdentity, IdentityError> {
        let key = match state
            .read_entry(IDENTITY_KEY_FILE)
            .map_err(IdentityError::Refused)?
        {
            Some(pem) => {
                let pem = String::from_utf8_lossy(&pem);
                KeyPair::from_pem(&pem).map_err(IdentityError::Unreadable)?
            }
            None => make_key(state)?,
        };
        Self::for_key(key)
    }

    /// Certificate PEM, as written to hub.crt
    pub fn cert_pem(&self) -> &str {
        &self.cert_pem
    }

    pub fn cert_der(&self) -> CertificateDer<'static> {
        self.cert_der.clone()
    }

    /// Key as PKCS#8 DER, for the TLS server
    pub fn key_der(&self) -> PrivateKeyDer<'static> {
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.key.serialize_der()))
    }

    pub fn fingerprint(&self) -> Fingerprint {
        Fingerprint::of_spki(&self.key.subject_public_key_info())
    }

    /// Write hub.crt to the run folder
    pub fn write_cert(&self, run: &PrivateFolder) -> io::Result<()> {
        run.write_entry(
            HUB_CERT_FILE,
            self.cert_pem.as_bytes(),
            Temporary::Fixed,
            Durability::Plain,
        )
    }

    // Self-signed certificate with no host name and no end
    fn for_key(key: KeyPair) -> Result<HubIdentity, IdentityError> {
        let mut params =
            CertificateParams::new(Vec::<String>::new()).map_err(IdentityError::Make)?;
        params.not_after = NO_EXPIRY;
        let cert = params.self_signed(&key).map_err(IdentityError::Make)?;
        Ok(HubIdentity {
            cert_pem: cert.pem(),
            cert_der: cert.der().clone(),
            key,
        })
    }
}

impl fmt::Debug for HubIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "HubIdentity({})", self.fingerprint())
    }
}

impl fmt::Display for Fingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (index, byte) in self.0.iter().enumerate() {
            if index > 0 {
                f.write_str(":")?;
            }
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

impl FromStr for Fingerprint {
    type Err = FingerprintText;

    /// Read 64 hex digits or 32 colon-joined pairs, either case
    fn from_str(text: &str) -> Result<Fingerprint, FingerprintText> {
        let bytes = text.as_bytes();
        let pairs: Vec<&[u8]> = match bytes.len() {
            HEX_LEN => bytes.chunks_exact(2).collect(),
            PAIRED_LEN => bytes.split(|byte| *byte == b':').collect(),
            _ => return Err(FingerprintText),
        };
        let mut fingerprint = [0u8; 32];
        if pairs.len() != fingerprint.len() {
            return Err(FingerprintText);
        }
        for (byte, pair) in fingerprint.iter_mut().zip(pairs) {
            *byte = hex_pair(pair).ok_or(FingerprintText)?;
        }
        Ok(Fingerprint(fingerprint))
    }
}

// Two ASCII hex digits as one byte
fn hex_pair(pair: &[u8]) -> Option<u8> {
    let [high, low] = pair else {
        return None;
    };
    let digit = |byte: u8| char::from(byte).to_digit(16);
    let value = digit(*high)? * 16 + digit(*low)?;
    u8::try_from(value).ok()
}

/// New identity key and hub.crt, refused while a hub holds the state lock
///
///   return: fingerprint of the new key
pub fn rotate(state: &PrivateFolder, run: &PrivateFolder) -> Result<Fingerprint, RotateError> {
    let Some(_lock) = lock_state(state)? else {
        return Err(RotateError::HubRunning);
    };
    let identity = HubIdentity::for_key(make_key(state)?)?;
    identity.write_cert(run)?;
    Ok(identity.fingerprint())
}

// New P-256 key written synced to the state folder
fn make_key(state: &PrivateFolder) -> Result<KeyPair, IdentityError> {
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).map_err(IdentityError::Make)?;
    state.write_entry(
        IDENTITY_KEY_FILE,
        key.serialize_pem().as_bytes(),
        Temporary::Fixed,
        Durability::Synced,
    )?;
    Ok(key)
}

#[cfg(test)]
mod tests;
