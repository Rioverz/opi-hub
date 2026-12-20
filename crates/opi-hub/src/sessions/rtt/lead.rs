//! RTT subscribe run and its first attach

use std::marker::PhantomData;

use super::*;

/// Subscribe and its first attach (one run per session)
///
/// Each try or scan step its own command, waits lock free
/// Exact misses retry each interval until exact wait, scan within budget
/// A joiner whose leader stops with no answer leads the same run
pub(crate) fn subscribe_rtt<W: SessionWorker>(
    mut hub: impl HubAccess<W>,
    session: SessionId,
    credential: &ConnectionCredential,
    channel: u32,
    scan: RttScan,
) -> Result<opi_protocol::RttSubscribed, SessionError> {
    let connection = credential.connection_id();
    let mut first = None;
    loop {
        let started = hub.with(|h| h.rtt_subscribe(session, connection, channel, scan));
        log_if_closed(&started, connection, Method::RttSubscribe);
        let started = started?;
        match started {
            RttSubscribe::Ready(subscribed) => return Ok(subscribed),
            RttSubscribe::Join { generation, answer } => {
                if let Ok(result) = answer.recv() {
                    return hub.with(|h| {
                        h.rtt_attached(session, connection, channel, generation, result)
                    });
                }
                // Leader stopped with no answer: lead on from its generation
                first = Some(generation);
            }
            RttSubscribe::Attach => {
                let lead = RttLead {
                    hub,
                    session,
                    connection,
                    channel,
                    answered: false,
                    worker: PhantomData,
                };
                return lead.run(credential, first);
            }
        }
    }
}

/// Leader of a subscribe attach run (drop without answer abandons)
struct RttLead<W: SessionWorker, H: HubAccess<W>> {
    hub: H,
    session: SessionId,
    connection: ConnectionId,
    channel: u32,
    answered: bool,
    worker: PhantomData<W>,
}

impl<W: SessionWorker, H: HubAccess<W>> RttLead<W, H> {
    // Tries until an answer (exact misses wait, steps go on)
    fn run(
        mut self,
        credential: &ConnectionCredential,
        mut first: Option<u64>,
    ) -> Result<opi_protocol::RttSubscribed, SessionError> {
        let (session, connection, channel) = (self.session, self.connection, self.channel);
        loop {
            let now = Instant::now();
            let RttTry {
                next,
                pass,
                generation,
                before_edge,
            } = self
                .hub
                .with(|h| h.rtt_next_attach(session, first, connection, channel, now))?;
            let scan = match next {
                RttNextAttach::Send(scan) => scan,
                RttNextAttach::Wait(at) => {
                    std::thread::sleep(at.saturating_duration_since(now));
                    continue;
                }
                RttNextAttach::Answer(answer) => {
                    self.answered = true;
                    return self.hub.with(|h| {
                        h.rtt_attached(session, connection, channel, generation, answer)
                    });
                }
            };
            let command = WorkerCommand::RttAttach { scan };
            let mut timing = CommandTiming::default();
            let begun = begin_waiting(
                &mut self.hub,
                session,
                credential,
                Method::RttSubscribe,
                &command,
                None,
                None,
                &mut timing,
            );
            let pending = match begun {
                // A command took the slot between steps: it goes first
                Err(SessionError::OperationInFlight) if first.is_some() && before_edge => {
                    self.hub.with(|h| h.rtt_step_unsent(session, scan, pass));
                    std::thread::sleep(STATUS_WAIT_POLL);
                    continue;
                }
                begun => begun?,
            };
            let generation = pending.generation();
            let first_generation = *first.get_or_insert(generation);
            let attached = rtt_attach_reply(pending.worker.execute(command));
            let result = attached.as_ref().map(|_| None);
            let ended = end_command(
                &mut self.hub,
                session,
                pending,
                result,
                None,
                FlashRestart::NotRestarted,
                FlashedBlock::default(),
            );
            // A rebuild after the first try ends the run
            if generation != first_generation {
                return ended.and(Err(SessionError::StaleGeneration));
            }
            if ended.is_err() {
                self.answered = true;
                let attached = attached.map(|(channels, _)| channels);
                let subscribed = self
                    .hub
                    .with(|h| h.rtt_attached(session, connection, channel, generation, attached));
                return ended.and(subscribed);
            }
            let after = self
                .hub
                .with(|h| h.rtt_attach_answered(session, scan, pass, attached, Instant::now()));
            if let RttAnswered::Answer(answer) = after {
                self.answered = true;
                return self
                    .hub
                    .with(|h| h.rtt_attached(session, connection, channel, generation, answer));
            }
        }
    }
}

impl<W: SessionWorker, H: HubAccess<W>> Drop for RttLead<W, H> {
    fn drop(&mut self) {
        if !self.answered {
            let (session, connection, channel) = (self.session, self.connection, self.channel);
            self.hub
                .with(|h| h.rtt_abandon(session, connection, channel));
        }
    }
}
