//! Test opi-hub driver (as rpc.rs, no hub borrow during worker I/O)

// No impl on SessionHub here (no hub method reaches a worker)

use std::ops::{Deref, DerefMut};
use std::sync::Mutex;

use opi_protocol::{
    Method, RttScan, RttSubscribed, UserFileAcceptance, WorkerCommand, WorkerReply,
};

use super::rtt::{RTT_RING_BYTES, RttWindow, subscribe_rtt};
use super::{
    AttachFailure, Attachment, CommandTiming, DiscoveryFailure, DiscoverySource, EraseToken,
    FlashRestart, FlashedBlock, HubAccess, HubLoss, MutationGrant, ProbeRecord, SessionError,
    SessionFacts, SessionHub, SessionLoss, SessionWorker, SessionWorkerFactory, WaitDeadlines,
    attach_claimed, begin_waiting, claim_probe, end_command, exchange_poll, exchange_status,
    execution_effect, execution_of, recover, status_of,
};
use crate::{
    ConnectionCredential, CoordinationError, ProbeReservation, ScriptedWorkerFactory, SessionId,
    WorkerError,
};

/// opi-hub with test discovery source and worker factory beside it
///
/// opi-hub itself holds neither (as RPC keeps its own beside the hub)
#[derive(Debug)]
pub(crate) struct TestHub<D, F: SessionWorkerFactory> {
    hub: SessionHub<F::Worker>,
    pub(super) discovery: D,
    pub(super) workers: F,
    // Slot wait before refusal (zero refuses at once)
    pub(super) wait_deadlines: WaitDeadlines,
    rtt: RttGuard,
}

// RTT commands seen and whether one may be sent now
#[derive(Debug, Default)]
struct RttGuard {
    sent: usize,
    // Some session has a subscriber (as of last opi-hub access)
    subscribed: bool,
    // Driver subscribes sending a first attach (no subscriber counted yet)
    attaching: usize,
}

/// Factory whose workers log every command (RTT guard reads it)
pub(crate) trait RttCommandLog {
    /// RTT commands every worker of this factory received so far
    fn rtt_sent(&self) -> usize;
}

impl RttCommandLog for ScriptedWorkerFactory {
    fn rtt_sent(&self) -> usize {
        self.script()
            .commands()
            .iter()
            .filter(|command| {
                matches!(
                    command,
                    WorkerCommand::RttAttach { .. }
                        | WorkerCommand::RttPoll { .. }
                        | WorkerCommand::RttWrite { .. }
                )
            })
            .count()
    }
}

impl<D, F: SessionWorkerFactory + RttCommandLog> TestHub<D, F> {
    // Fail row on an RTT command sent while no client subscribed
    fn check_rtt(&mut self) {
        let sent = self.workers.rtt_sent();
        assert!(
            sent == self.rtt.sent || self.rtt.subscribed || self.rtt.attaching > 0,
            "{} RTT command(s) sent while no client subscribed",
            sent - self.rtt.sent
        );
        self.rtt.sent = sent;
    }

    fn note_rtt(&mut self) {
        self.rtt.subscribed = self
            .hub
            .snapshots()
            .iter()
            .any(|snapshot| self.hub.rtt_subscribed(snapshot.session_id));
    }

    // opi-hub access between two RTT checks
    fn guarded<R>(&mut self, f: impl FnOnce(&mut SessionHub<F::Worker>) -> R) -> R {
        self.check_rtt();
        let result = f(&mut self.hub);
        self.note_rtt();
        result
    }
}

impl<D, F: SessionWorkerFactory> TestHub<D, F> {
    pub(crate) fn new(discovery: D, workers: F) -> Self {
        Self {
            hub: SessionHub::new(),
            discovery,
            workers,
            wait_deadlines: WaitDeadlines::default(),
            rtt: RttGuard::default(),
        }
    }

    /// Replace session id source (before any session exists)
    #[must_use]
    pub(crate) fn with_session_ids(mut self, ids: Box<dyn crate::SessionIdSource>) -> Self {
        self.hub = self.hub.with_session_ids(ids);
        self
    }
}

impl<D, F: SessionWorkerFactory> Deref for TestHub<D, F> {
    type Target = SessionHub<F::Worker>;

    fn deref(&self) -> &Self::Target {
        &self.hub
    }
}

impl<D, F: SessionWorkerFactory> DerefMut for TestHub<D, F> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.hub
    }
}

// Unlocked access (use discovery and factory in place, keep start count)
impl<D, F> HubAccess<F::Worker> for &mut TestHub<D, F>
where
    D: DiscoverySource,
    F: SessionWorkerFactory + RttCommandLog,
{
    type Door = super::NoDoor;

    fn with<R>(&mut self, f: impl FnOnce(&mut SessionHub<F::Worker>) -> R) -> R {
        self.guarded(f)
    }

    fn discover(&mut self) -> Result<Vec<ProbeRecord>, DiscoveryFailure> {
        self.discovery.discover()
    }

    fn start(&mut self, probe: &ProbeRecord) -> Result<F::Worker, WorkerError> {
        self.workers.start(probe)
    }

    fn wait_deadlines(&self) -> WaitDeadlines {
        self.wait_deadlines
    }
}

// Run on holder under lock (released on return)
fn locked<D, F: SessionWorkerFactory, R>(
    holder: &Mutex<TestHub<D, F>>,
    f: impl FnOnce(&mut TestHub<D, F>) -> R,
) -> R {
    f(&mut holder.lock().unwrap())
}

// Locked access as RPC (copy discovery and factory, use after unlock)
impl<D, F> HubAccess<F::Worker> for &Mutex<TestHub<D, F>>
where
    D: DiscoverySource + Clone,
    F: SessionWorkerFactory + RttCommandLog + Clone,
{
    type Door = super::NoDoor;

    fn with<R>(&mut self, f: impl FnOnce(&mut SessionHub<F::Worker>) -> R) -> R {
        locked(self, |holder| holder.guarded(f))
    }

    fn discover(&mut self) -> Result<Vec<ProbeRecord>, DiscoveryFailure> {
        let discovery = locked(self, |holder| holder.discovery.clone());
        discovery.discover()
    }

    fn start(&mut self, probe: &ProbeRecord) -> Result<F::Worker, WorkerError> {
        let mut workers = locked(self, |holder| holder.workers.clone());
        workers.start(probe)
    }

    fn wait_deadlines(&self) -> WaitDeadlines {
        locked(self, |holder| holder.wait_deadlines)
    }
}

pub(crate) fn discover<W: SessionWorker>(
    mut hub: impl HubAccess<W>,
) -> Result<Vec<ProbeRecord>, DiscoveryFailure> {
    hub.discover()
}

pub(crate) fn attach<W: SessionWorker>(
    hub: impl HubAccess<W>,
    selector: &str,
    credential: &ConnectionCredential,
) -> Result<SessionId, SessionError> {
    attach_inner(hub, selector, credential, None)
}

pub(crate) fn attach_target<W: SessionWorker>(
    hub: impl HubAccess<W>,
    selector: &str,
    credential: &ConnectionCredential,
    command: WorkerCommand,
) -> Result<SessionId, SessionError> {
    attach_inner(hub, selector, credential, Some(command))
}

// Claim and attach through RPC attach flow
// Command then status as RPC, None for no attach to repeat
fn attach_inner<W: SessionWorker>(
    mut hub: impl HubAccess<W>,
    selector: &str,
    credential: &ConnectionCredential,
    command: Option<WorkerCommand>,
) -> Result<SessionId, SessionError> {
    let (probe, reservation, _) = claim_probe(&mut hub, selector)?;
    let exchange = |worker: &W| {
        let mut facts = None;
        let mut reported = None;
        if let Some(command) = &command {
            let reply = worker.execute(command.clone())?;
            facts = SessionFacts::from_attached(command, &reply);
            reported = status_of(worker.execute(WorkerCommand::Status))?;
        }
        Ok(Attachment {
            target: None,
            command,
            facts,
            reported,
        })
    };
    let attached = attach_claimed(
        &mut hub,
        &mut Some(reservation),
        probe,
        credential,
        exchange,
        || false,
        |_, _| (),
        true,
    );
    match attached {
        Ok((session, ())) => Ok(session),
        Err(AttachFailure::Worker(error)) => Err(error.into()),
        // Driver never cancels
        Err(AttachFailure::Cancelled) => Err(WorkerError::Aborted.into()),
        Err(AttachFailure::Install(error)) => Err(error),
    }
}

/// Discover, select and reserve named probe
pub(crate) fn reserve_probe<W: SessionWorker>(
    mut hub: impl HubAccess<W>,
    name: &str,
) -> Result<ProbeReservation, SessionError> {
    Ok(claim_probe(&mut hub, name)?.1)
}

/// Start session worker for a reserved probe
///
/// Reservation stays held (caller installs worker)
pub(crate) fn start_reserved_worker<W: SessionWorker>(
    mut hub: impl HubAccess<W>,
    reservation: &ProbeReservation,
    probe: &ProbeRecord,
) -> Result<W, SessionError> {
    let held = hub.with(|h| h.coordinator.holds(reservation));
    if !held || probe.selector != reservation.selector() {
        return Err(CoordinationError::StaleReservation.into());
    }
    Ok(hub.start(probe)?)
}

pub(crate) fn execute_command<W: SessionWorker>(
    hub: impl HubAccess<W>,
    session: SessionId,
    credential: &ConnectionCredential,
    kind: Method,
    command: WorkerCommand,
) -> Result<(u64, WorkerReply), SessionError> {
    execute_authorized(hub, session, credential, kind, command, None)
}

/// Execute command with flash.erase token for opi-hub erase gate
pub(crate) fn execute_authorized<W: SessionWorker>(
    hub: impl HubAccess<W>,
    session: SessionId,
    credential: &ConnectionCredential,
    kind: Method,
    command: WorkerCommand,
    erase_token: Option<&EraseToken>,
) -> Result<(u64, WorkerReply), SessionError> {
    execute_accepted(hub, session, credential, kind, command, erase_token, None)
}

/// Run command with erase token and user file acceptance (opi-hub gate)
pub(crate) fn execute_accepted<W: SessionWorker>(
    hub: impl HubAccess<W>,
    session: SessionId,
    credential: &ConnectionCredential,
    kind: Method,
    command: WorkerCommand,
    erase_token: Option<&EraseToken>,
    acceptance: Option<&UserFileAcceptance>,
) -> Result<(u64, WorkerReply), SessionError> {
    let grant = MutationGrant {
        erase_token: erase_token.cloned(),
        acceptance: acceptance.cloned(),
    };
    execute_staged(hub, session, credential, kind, command, Some(&grant), None)
}

/// Execute flash program of a staged image `image_bytes` long (as rpc.rs)
pub(crate) fn execute_image<W: SessionWorker>(
    hub: impl HubAccess<W>,
    session: SessionId,
    credential: &ConnectionCredential,
    command: WorkerCommand,
    image_bytes: u64,
) -> Result<(u64, WorkerReply), SessionError> {
    execute_staged(
        hub,
        session,
        credential,
        Method::FlashProgram,
        command,
        None,
        Some(image_bytes),
    )
}

// Command with mutation grant and image length beside it
fn execute_staged<W: SessionWorker>(
    mut hub: impl HubAccess<W>,
    session: SessionId,
    credential: &ConnectionCredential,
    kind: Method,
    command: WorkerCommand,
    grant: Option<&MutationGrant>,
    image_bytes: Option<u64>,
) -> Result<(u64, WorkerReply), SessionError> {
    let mut timing = CommandTiming::default();
    let pending = begin_waiting(
        &mut hub,
        session,
        credential,
        kind,
        &command,
        grant,
        image_bytes,
        &mut timing,
    )?;
    let effect = execution_effect(&command);
    let operation_id = pending.operation_id;
    let run_reset = super::asks_run(&command);
    let replied = super::long_op::run_command(&mut hub, session, &pending, command);
    let result = replied.as_ref().map(|reply| execution_of(effect, reply));
    let restart = FlashRestart::of(kind, run_reset, &replied);
    let flashed = FlashedBlock::of(&replied);
    end_command(&mut hub, session, pending, result, None, restart, flashed)?;
    Ok((operation_id, replied?))
}

pub(crate) fn refresh_status<W: SessionWorker>(
    mut hub: impl HubAccess<W>,
    session: SessionId,
    credential: &ConnectionCredential,
) -> Result<(), SessionError> {
    exchange_status(&mut hub, session, credential)
}

pub(crate) fn handle_loss<W: SessionWorker>(
    mut hub: impl HubAccess<W>,
    session: SessionId,
    cause: HubLoss,
) -> Result<(), SessionError> {
    // Test loss at current session generation
    let generation = hub.with(|h| h.generation(session))?;
    recover(
        &mut hub,
        session,
        SessionLoss {
            generation,
            cause,
            after_flash: false,
        },
    )
}

/// Start a loss at current session generation (no rebuild runs)
///
/// Session is left recovering, or detached when the crash budget is spent
pub(crate) fn begin_loss<W: SessionWorker>(
    hub: &mut SessionHub<W>,
    session: SessionId,
    cause: HubLoss,
) -> Result<(), SessionError> {
    let generation = hub.generation(session)?;
    let loss = SessionLoss {
        generation,
        cause,
        after_flash: false,
    };
    hub.begin_loss(session, loss).map(drop)
}

/// One status poll tick (drain after status, as the poll thread)
pub(crate) fn poll_tick<W: SessionWorker>(
    mut hub: impl HubAccess<W>,
    session: SessionId,
) -> Result<(), SessionError> {
    exchange_poll(&mut hub, session)
}

/// Subscribe as RPC does (first attach through the command path)
pub(crate) fn rtt_subscribe<D, F>(
    hub: &mut TestHub<D, F>,
    session: SessionId,
    credential: &ConnectionCredential,
    channel: u32,
    scan: RttScan,
) -> Result<RttSubscribed, SessionError>
where
    D: DiscoverySource,
    F: SessionWorkerFactory + RttCommandLog,
{
    hub.rtt.attaching += 1;
    let subscribed = subscribe_rtt(&mut *hub, session, credential, channel, scan);
    hub.rtt.attaching -= 1;
    subscribed
}

/// Subscribe as RPC does on a shared hub (other threads may overlap)
pub(crate) fn rtt_subscribe_shared<D, F>(
    holder: &Mutex<TestHub<D, F>>,
    session: SessionId,
    credential: &ConnectionCredential,
    channel: u32,
    scan: RttScan,
) -> Result<RttSubscribed, SessionError>
where
    D: DiscoverySource + Clone,
    F: SessionWorkerFactory + RttCommandLog + Clone,
{
    locked(holder, |hub| hub.rtt.attaching += 1);
    let subscribed = subscribe_rtt(holder, session, credential, channel, scan);
    locked(holder, |hub| hub.rtt.attaching -= 1);
    subscribed
}

/// Window a subscriber reads now, with session epoch and attached
pub(crate) fn rtt_window<W: SessionWorker>(
    mut hub: impl HubAccess<W>,
    session: SessionId,
    credential: &ConnectionCredential,
    channel: u32,
    from: u64,
) -> Result<(RttWindow, u64, bool), SessionError> {
    let (feed, epoch, attached) =
        hub.with(|h| h.rtt_feed(session, credential.connection_id(), channel))?;
    let window = feed.with_ring(|ring| ring.window(from, RTT_RING_BYTES));
    Ok((window, epoch, attached))
}
