//! Session fuzz entry (fresh in-process opi-hub per input)

use std::error::Error;
use std::sync::Arc;

use futures_util::FutureExt as _;
use opi_protocol::{RttChannelMode, RttUpChannel};

use super::rtt::RttWait;
use super::session::run_inline;
use super::{HubWorkers, Negotiation, RpcResponse, RpcState, dispatch, test_hub};
use crate::resolve::{Aborter, DetectionChannel, ObservationError};
use crate::sessions::TapeWorkerFactory;
use crate::{
    ConnectionCredential, DiscoverySource, ProbeRecord, ScriptedDiscoverySource,
    ScriptedWorkerFactory, SequentialSessionIds, TargetCatalogService, TargetDetector, Transport,
};

// First id a real hub gives a connection
const FUZZ_CONNECTION: u64 = 1;
// Connections a tape picks with @n (n from 1)
const TAPE_CONNECTIONS: [u64; 3] = [FUZZ_CONNECTION, FUZZ_CONNECTION + 1, FUZZ_CONNECTION + 2];
// Up channel ring the default fuzz RTT attach reports
const FUZZ_RTT_SIZE: u32 = 1024;
// Bytes waiting on the default fuzz RTT up channel
const FUZZ_RTT_BYTES: &[u8] = b"fuzz rtt\n";

/// Target the fuzz opi-hub's detector finds behind every probe
pub(crate) const FUZZ_DETECTED: &str = "STM32F072RB";

/// In-process hub giving one reply per request line
#[doc(hidden)]
#[derive(Debug)]
pub struct FuzzHub {
    catalog: Arc<dyn TargetCatalogService>,
}

impl FuzzHub {
    /// Requests run per fuzz input (later lines ignored)
    pub const MAX_REQUESTS: usize = 16;

    /// Load the shipped catalog once (read-only across inputs)
    pub fn new() -> Result<Self, Box<dyn Error + Send + Sync>> {
        Ok(Self {
            catalog: Arc::new(test_hub::load_shipped_catalog_alone()?),
        })
    }

    /// Run one input, one request per line
    ///
    ///   return: reply text of each request run, in order
    pub fn run(&self, input: &str) -> Vec<String> {
        let mut replies = Vec::new();
        if input.is_empty() {
            return replies;
        }
        let workers = ScriptedWorkerFactory::default();
        // An unnamed attach finds the same target as target.resolve
        workers.script().set_detection(Some(FUZZ_DETECTED));
        {
            let mut rtt = workers.script().rtt();
            rtt.attach = Some(Ok(vec![RttUpChannel {
                number: 0,
                name: None,
                size: FUZZ_RTT_SIZE,
                mode: RttChannelMode::Trim.into(),
            }]));
            rtt.pending
                .insert(0, FUZZ_RTT_BYTES.iter().copied().collect());
        }
        let state = self.fuzz_state(|catalog, discovery, identity| {
            RpcState::with_scripted_workers(workers, catalog, discovery, identity)
        });
        let credential = ConnectionCredential::fixed(FUZZ_CONNECTION);
        let mut negotiation = Negotiation::None;
        for line in input.split('\n').take(Self::MAX_REQUESTS) {
            replies.extend(answer(&state, &credential, &mut negotiation, line));
        }
        end_connection(&state, &credential);
        replies
    }

    /// Run one tape input (requests and the worker lines they read)
    ///
    ///   input:  `>` request (`@n >` on connection n), `<` worker reply,
    ///           `<c` cancel reply, `<!abort` hub abort, `<-` exchange end
    ///   return: reply text of each request run, then each envelope written
    pub fn run_tape(&self, input: &str) -> (Vec<String>, Vec<String>) {
        let workers = TapeWorkerFactory::default();
        let state = self.fuzz_state(|catalog, discovery, identity| {
            let workers = HubWorkers::Tape(workers.clone());
            RpcState::with_test_workers(workers, catalog, discovery, identity)
        });
        let mut blocks: Vec<(usize, &str, Vec<&str>)> = Vec::new();
        for line in input.split('\n') {
            if line.starts_with('<') {
                if let Some((_, _, tape)) = blocks.last_mut() {
                    tape.push(line);
                }
            } else if line.starts_with(['>', '@']) {
                if blocks.len() == Self::MAX_REQUESTS {
                    break;
                }
                let (connection, request) = request_line(line);
                blocks.push((connection, request, Vec::new()));
            }
        }
        let mut connections: [Option<(ConnectionCredential, Negotiation)>; TAPE_CONNECTIONS.len()] =
            Default::default();
        let mut replies = Vec::new();
        for (connection, request, tape) in blocks {
            workers.load(&tape);
            let (credential, negotiation) = connections[connection].get_or_insert_with(|| {
                (
                    ConnectionCredential::fixed(TAPE_CONNECTIONS[connection]),
                    Negotiation::None,
                )
            });
            replies.extend(answer(&state, credential, negotiation, request));
        }
        for (credential, _) in connections.iter().flatten() {
            end_connection(&state, credential);
        }
        (replies, workers.written())
    }

    // Fuzz state from build on probe p (no job leaves this thread)
    fn fuzz_state(
        &self,
        build: impl FnOnce(
            Arc<dyn TargetCatalogService>,
            Box<dyn DiscoverySource>,
            Arc<dyn TargetDetector>,
        ) -> std::io::Result<RpcState>,
    ) -> RpcState {
        let mut state = build(
            Arc::clone(&self.catalog),
            Box::new(ScriptedDiscoverySource::probes(vec![probe_record(
                "p", "SER-P",
            )])),
            Arc::new(FixedDetector),
        )
        .expect("current exe path must be known");
        state.runtime = None;
        state
            .lock()
            .hub
            .set_session_ids(Box::new(SequentialSessionIds::default()));
        state
    }
}

// Connection index and request of a block first line
// Bad @n prefix sends whole line on connection 1
fn request_line(line: &str) -> (usize, &str) {
    if let Some(request) = line.strip_prefix('>') {
        return (0, request);
    }
    let picked = line.strip_prefix('@').and_then(|rest| {
        let (number, request) = rest.split_once('>')?;
        let connection = number.trim().parse::<usize>().ok()?.checked_sub(1)?;
        (connection < TAPE_CONNECTIONS.len()).then_some((connection, request))
    });
    picked.unwrap_or((0, line))
}

// Reply text of one request run inline (None for an RTT read wait)
fn answer(
    state: &RpcState,
    credential: &ConnectionCredential,
    negotiation: &mut Negotiation,
    request: &str,
) -> Option<String> {
    let dispatched = dispatch(state, credential, negotiation, request);
    run_inline(dispatched)
        .map_or_else(run_wait, Some)
        .map(|response| reply_text(&response))
}

// RTT read wait run inline only when it answers at once
fn run_wait(wait: Box<RttWait>) -> Option<RpcResponse> {
    if !wait.answers_at_once() {
        return None;
    }
    wait.run().now_or_never()
}

/// Reply as sent on the wire
pub(super) fn reply_text(response: &RpcResponse) -> String {
    serde_json::to_string(response).expect("response must serialize")
}

/// Disconnect as connection loop end does (no leftovers, failure ignored)
pub(super) fn end_connection(state: &RpcState, credential: &ConnectionCredential) {
    state.uploads.close(credential.connection_id());
    let mut state = state.lock();
    let _ = state.hub.disconnect(credential.connection_id());
    state.hub.connection_done(credential.connection_id());
}

/// Available probe record with this selector and serial
pub(crate) fn probe_record(selector: &str, serial: &str) -> ProbeRecord {
    ProbeRecord {
        selector: selector.into(),
        serial: Some(serial.into()),
        firmware: None,
        capabilities: Vec::new(),
        connection_state: crate::ConnectionState::Available,
    }
}

// Detector finding the one fixed target behind every probe
#[derive(Debug)]
struct FixedDetector;

#[derive(Debug)]
struct FixedChannel;

impl TargetDetector for FixedDetector {
    fn open(&self, _probe: &str) -> Result<Box<dyn DetectionChannel>, ObservationError> {
        Ok(Box::new(FixedChannel))
    }
}

impl DetectionChannel for FixedChannel {
    fn detect(
        &mut self,
        transport: Option<Transport>,
    ) -> Result<(String, Transport), ObservationError> {
        Ok((
            FUZZ_DETECTED.to_owned(),
            transport.unwrap_or(Transport::Swd),
        ))
    }

    // Detection ends at once so nothing waits to abort
    fn aborter(&self) -> Aborter {
        Box::new(|| {})
    }
}
