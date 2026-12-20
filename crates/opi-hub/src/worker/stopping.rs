//! Stop before kill (only past release bound), one cancel, bounded wait
//!
//! Missed deadline or abort cancels a command with stop points
//! Stopped on no ack in core class, will not stop, or no stop in wait
//! Lost pipe during an abort stop answers as the abort

use std::time::{Duration, Instant};

use opi_protocol::{
    CommandDeadlines, HubBounds, ReplyEnvelope, TransferClock, WorkerCommand, WorkerReply,
};

use super::WorkerError;

/// Waits of a stop before kill
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct CancelWaits {
    /// Cancel ack
    pub(crate) ack: Duration,
    /// Cancel sent to command stopped (ack, then one chunk)
    pub(crate) stop: Duration,
}

impl CancelWaits {
    pub(crate) fn of(deadlines: CommandDeadlines, speed_khz: Option<u32>) -> Self {
        let clock = TransferClock {
            speed_khz,
            ..TransferClock::NONE
        };
        Self {
            ack: deadlines.core,
            stop: HubBounds {
                deadlines,
                clock,
                ..HubBounds::FROZEN
            }
            .cancel_wait(),
        }
    }
}

/// Why opi-hub asks a running command to stop
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum StopWhy {
    Deadline,
    Abort,
}

/// Who asked for the one cancel line of an exchange
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Asker {
    /// The watch (a client cancel)
    Watch,
    /// The hub itself (deadline or abort)
    Hub,
}

// The one cancel line of an exchange
#[derive(Debug, Clone, Copy)]
struct SentCancel {
    request_id: u64,
    sent: Instant,
    by: Asker,
    will_stop: Option<bool>,
}

/// Cancel and stop state of one exchange (one cancel per operation)
#[derive(Debug)]
pub(super) struct Stopper {
    stops_on_cancel: bool,
    waits: CancelWaits,
    cancel: Option<SentCancel>,
    why: Option<StopWhy>,
}

impl Stopper {
    pub(super) fn new(command: &WorkerCommand, waits: CancelWaits) -> Self {
        Self {
            stops_on_cancel: command.stops_on_cancel(),
            waits,
            cancel: None,
            why: None,
        }
    }

    /// Use `waits` for this stop instead of the exchange waits
    pub(super) fn wait(&mut self, waits: CancelWaits) {
        self.waits = waits;
    }

    /// No cancel line sent yet (the watch may still ask for one)
    pub(super) fn may_cancel(&self) -> bool {
        self.cancel.is_none()
    }

    /// Record the cancel line `request_id` sent at `sent`
    pub(super) fn sent(&mut self, request_id: u64, sent: Instant, by: Asker) {
        self.cancel = Some(SentCancel {
            request_id,
            sent,
            by,
            will_stop: None,
        });
    }

    /// Who sent cancel line `request_id` (None when not ours)
    pub(super) fn asker(&self, request_id: u64) -> Option<Asker> {
        self.cancel
            .filter(|cancel| cancel.request_id == request_id)
            .map(|cancel| cancel.by)
    }

    /// Wait end (stop wait while stopping, else `normal`)
    pub(super) fn deadline(&self, normal: Instant) -> Instant {
        match (self.why, self.cancel) {
            (Some(_), Some(cancel)) => match cancel.will_stop {
                Some(true) => cancel.sent + self.waits.stop,
                Some(false) | None => cancel.sent + self.waits.ack,
            },
            (None, _) | (Some(_), None) => normal,
        }
    }

    /// Stop asked (a wait is running)
    pub(super) fn stopping(&self) -> bool {
        self.why.is_some()
    }

    /// Ask the command to stop for `why`
    ///
    /// Ok(true) sends hub cancel line now, Err when no stop to wait for
    pub(super) fn begin(&mut self, why: StopWhy, now: Instant) -> Result<bool, WorkerError> {
        if !self.stops_on_cancel {
            return Err(failure(why));
        }
        self.why = Some(why);
        let Some(cancel) = self.cancel else {
            return Ok(true);
        };
        match cancel.will_stop {
            Some(false) => Err(failure(why)),
            None if cancel.sent + self.waits.ack <= now => Err(failure(why)),
            Some(true) | None => Ok(false),
        }
    }

    /// Cancel answered (Err when a stop runs and it will not stop)
    pub(super) fn answered(&mut self, will_stop: bool) -> Result<(), WorkerError> {
        if let Some(cancel) = self.cancel.as_mut() {
            cancel.will_stop = Some(will_stop);
        }
        match self.why {
            Some(why) if !will_stop => Err(failure(why)),
            _ => Ok(()),
        }
    }

    /// Stop wait over with no final reply
    pub(super) fn expired(&self) -> WorkerError {
        self.why.map_or(WorkerError::Timeout, failure)
    }

    /// Lost pipe as the caller gets it (an abort stop closed it)
    pub(super) fn lost(&self, error: WorkerError) -> WorkerError {
        match self.why {
            Some(StopWhy::Abort) => WorkerError::Aborted,
            Some(StopWhy::Deadline) | None => error,
        }
    }

    /// Final reply as the caller gets it
    ///
    /// Abort gives aborted, deadline turns a cancelled reply into a stop
    pub(super) fn finish(&self, reply: ReplyEnvelope) -> Result<ReplyEnvelope, WorkerError> {
        match (self.why, &reply.body) {
            (Some(StopWhy::Abort), _) => Err(WorkerError::Aborted),
            (
                Some(StopWhy::Deadline),
                &WorkerReply::Cancelled {
                    completed_bytes, ..
                },
            ) => Err(WorkerError::DeadlineStopped { completed_bytes }),
            (Some(StopWhy::Deadline) | None, _) => Ok(reply),
        }
    }
}

// Failure when no stop can be waited for
fn failure(why: StopWhy) -> WorkerError {
    match why {
        StopWhy::Deadline => WorkerError::Timeout,
        StopWhy::Abort => WorkerError::Aborted,
    }
}
