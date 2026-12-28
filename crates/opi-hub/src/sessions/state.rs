//! Session wire and fact types, core execution state and status

use opi_protocol::{
    EraseRegion, FlashSteps, GdbDoorWithheld, HubBounds, MethodBudgets, ProbeKind, RamRegion,
    TransferClock,
};

use super::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionState {
    Connected,
    Recovering,
    // Rebuild could not repeat and verify attach (only session.detach taken)
    Detached,
}

/// Max client display label (UTF-8 bytes)
///
/// Longer client id is cut at a character boundary, never refused
pub const MAX_CLIENT_LABEL_BYTES: usize = 64;

/// Max `session.force_control` reason (UTF-8 bytes after trim)
///
/// Longer reason is refused, never cut
pub(crate) const MAX_FORCE_REASON_BYTES: usize = 200;

/// Known core execution (own command outcomes and status replies)
///
/// Lockup executes nothing (halt or reset takes core out)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "core", rename_all = "snake_case")]
pub enum CoreExecution {
    Running,
    Halted { stop_reason: StopReason },
    LockedUp,
    // Nothing read since attach (gates as running)
    Unknown,
}

impl CoreExecution {
    /// Core state once an attach ended, from the status read after it
    ///
    /// The attach only names the reason of a halt the status reported
    /// No status read: unknown, no attach at all: halted, reason unknown
    pub(super) fn attached(
        attach: Option<&WorkerCommand>,
        reported: Option<CoreExecution>,
    ) -> Self {
        let implied = Self::after_attach(attach);
        match reported {
            Some(reported) => implied.after_status(reported),
            None if attach.is_some() => Self::Unknown,
            None => implied,
        }
    }

    /// Core state after attach
    ///
    /// Under reset: halted at reset vector, hot attach: unknown until read
    /// No target attached: halted, reason unknown
    pub(super) fn after_attach(attach: Option<&WorkerCommand>) -> Self {
        match attach {
            Some(WorkerCommand::Attach {
                under_reset: true, ..
            }) => Self::Halted {
                stop_reason: StopReason::Reset,
            },
            Some(_) => Self::Unknown,
            None => Self::Halted {
                stop_reason: StopReason::Unknown,
            },
        }
    }

    /// Execution after status reply (report wins)
    ///
    /// Still halted keeps first reason (reading it clears it on target)
    pub(crate) fn after_status(self, reported: CoreExecution) -> Self {
        match (self, reported) {
            (Self::Halted { .. }, Self::Halted { .. }) => self,
            (Self::Halted { .. }, Self::Running | Self::LockedUp | Self::Unknown)
            | (Self::Running | Self::LockedUp | Self::Unknown, _) => reported,
        }
    }

    /// Execution after a halt answer (answer wins, it has any new stop)
    ///
    /// Held reason stays when the answer cannot name the stop:
    ///   answer unknown
    ///   held unknown, unless `user_halt` (lost flash leaves the flash routine BKPT)
    ///   held reset, answer fault (reset catch) or breakpoint (flash routine BKPT)
    pub(crate) fn after_halt(self, answered: Self) -> Self {
        let (Self::Halted { stop_reason: held }, Self::Halted { stop_reason: new }) =
            (self, answered)
        else {
            return answered;
        };
        let keeps = match new {
            StopReason::Unknown => true,
            StopReason::UserHalt => false,
            StopReason::Fault | StopReason::Breakpoint => {
                matches!(held, StopReason::Unknown | StopReason::Reset)
            }
            StopReason::Watchpoint
            | StopReason::SemihostingExit
            | StopReason::Reset
            | StopReason::Step => held == StopReason::Unknown,
        };
        if keeps { self } else { answered }
    }

    /// Replace halt reason
    ///
    /// After non-restart flash the halt is the flash routine BKPT
    pub(super) fn halted_for(self, stop_reason: StopReason) -> Self {
        match self {
            Self::Halted { .. } => Self::Halted { stop_reason },
            Self::Running | Self::LockedUp | Self::Unknown => self,
        }
    }
}

/// Execution set by a successful reply (None when command leaves it)
///
/// Halt reply without reason means reason unknown
/// Only an Ack sets execution
pub(crate) fn execution_of(effect: ExecutionEffect, reply: &WorkerReply) -> Option<CoreExecution> {
    match (effect, reply) {
        (ExecutionEffect::Resumes, WorkerReply::Ack { .. }) => Some(CoreExecution::Running),
        (ExecutionEffect::Halts, WorkerReply::Ack { stop_reason, .. }) => {
            Some(CoreExecution::Halted {
                stop_reason: stop_reason.unwrap_or(StopReason::Unknown),
            })
        }
        (
            ExecutionEffect::None
            | ExecutionEffect::Resumes
            | ExecutionEffect::Halts
            | ExecutionEffect::Read,
            _,
        ) => None,
    }
}

/// Status exchange result
///
///   return: Some on status reply, None on typed refusal (no change)
///   return: Err on loss or non-status reply (malformed)
pub(crate) fn status_of(
    reply: Result<WorkerReply, WorkerError>,
) -> Result<Option<CoreExecution>, WorkerError> {
    status_report(reply).map(|report| report.map(|report| report.execution))
}

/// Status exchange result that also takes the matched watchpoints
///
///   return: as [`status_of`], matched set on a status reply
pub(crate) fn status_noting_matched(
    reply: Result<WorkerReply, WorkerError>,
    matched: &mut Option<Vec<u64>>,
) -> Result<Option<CoreExecution>, WorkerError> {
    status_report(reply).map(|report| {
        report.map(|report| {
            *matched = Some(report.watchpoints);
            report.execution
        })
    })
}

/// Console report a status reply carries (taken out of the reply)
pub(crate) fn take_semihosting(
    reply: &mut Result<WorkerReply, WorkerError>,
) -> Option<SemihostingReport> {
    match reply {
        Ok(WorkerReply::Status { semihosting, .. }) => semihosting.take(),
        Ok(_) | Err(_) => None,
    }
}

/// Status reply as opi-hub reads it
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct StatusReport {
    pub(crate) execution: CoreExecution,
    /// Target reset since last status, not by the hub
    pub(crate) reset_seen: bool,
    /// Watchpoints that matched at this halt, in the order they were set
    pub(crate) watchpoints: Vec<u64>,
}

/// Status exchange result with reset report of the worker
///
///   return: as [`status_of`]
pub(crate) fn status_report(
    reply: Result<WorkerReply, WorkerError>,
) -> Result<Option<StatusReport>, WorkerError> {
    let (execution, reset_seen, watchpoints) = match reply {
        Ok(WorkerReply::Status {
            run_state: WorkerRunState::Running,
            reset_seen,
            watchpoints,
            ..
        }) => (CoreExecution::Running, reset_seen, watchpoints),
        Ok(WorkerReply::Status {
            run_state: WorkerRunState::Halted,
            stop_reason,
            reset_seen,
            watchpoints,
            ..
        }) => (
            CoreExecution::Halted {
                stop_reason: stop_reason.unwrap_or(StopReason::Unknown),
            },
            reset_seen,
            watchpoints,
        ),
        Ok(WorkerReply::Status {
            run_state: WorkerRunState::LockedUp,
            reset_seen,
            watchpoints,
            ..
        }) => (CoreExecution::LockedUp, reset_seen, watchpoints),
        Ok(other) => {
            return Err(WorkerError::Malformed(format!(
                "status: unexpected reply {other:?}"
            )));
        }
        Err(error) if command_loss(&error).is_none() => return Ok(None),
        Err(error) => return Err(error),
    };
    Ok(Some(StatusReport {
        execution,
        reset_seen,
        watchpoints,
    }))
}

pub use opi_protocol::SessionDetachedReason;

/// Attaching worker report (frozen at attach)
///
/// Identity, comparator counts, memory limit, capabilities
/// Source of executable capabilities and rebuild check
/// Transient values (VTREF, run state) are not facts
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionFacts {
    pub target: String,
    pub transport: TargetTransport,
    /// Core 0 is Cortex-M, so breakpoints drop the Thumb bit
    pub cortex_m: bool,
    pub under_reset: bool,
    pub probe_serial: Option<String>,
    pub capabilities: Option<WorkerCapabilities>,
    pub hardware_breakpoint_count: Option<u32>,
    pub watchpoint_count: Option<u32>,
    pub max_memory_block_bytes: Option<u32>,
    /// Longest non-alias NVM flash step in ms (flash idle adds a margin)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flash_step_ms: Option<u32>,
    /// Longest silent time of a chip erase in ms
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chip_erase_step_ms: Option<u32>,
    /// Regions of a full erase, as the worker listed them
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub erase_all_regions: Vec<EraseRegion>,
    /// The target has a debug erase sequence (probe-rs `erase_all` runs it)
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub erase_sequence: bool,
    /// Non-alias RAM of core 0 a no-block RTT subscribe steps through
    #[serde(default)]
    pub ram_regions: Vec<RamRegion>,
    /// Probe clock in kHz the driver reported with the session open
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub speed_khz: Option<u32>,
}

impl SessionFacts {
    /// Facts from an attached reply to an attach (None otherwise)
    pub fn from_attached(attach: &WorkerCommand, reply: &WorkerReply) -> Option<Self> {
        let WorkerCommand::Attach { under_reset, .. } = attach else {
            return None;
        };
        // Transport attach used (reply), not one asked
        let WorkerReply::Attached {
            target,
            transport,
            cortex_m,
            probe_serial,
            capabilities,
            hardware_breakpoint_count,
            watchpoint_count,
            max_memory_block_bytes,
            flash_step_ms,
            chip_erase_step_ms,
            erase_all_regions,
            erase_sequence,
            ram_regions,
            speed_khz,
            // Not a fact: a failed CPUID read must not fail a rebuild
            core_mismatch: _,
            // Not a fact: a failed clear must not fail a rebuild
            watchpoints_may_stay: _,
        } = reply
        else {
            return None;
        };
        Some(Self {
            target: target.clone(),
            transport: *transport,
            cortex_m: *cortex_m,
            under_reset: *under_reset,
            probe_serial: probe_serial.clone(),
            capabilities: *capabilities,
            hardware_breakpoint_count: *hardware_breakpoint_count,
            watchpoint_count: *watchpoint_count,
            max_memory_block_bytes: *max_memory_block_bytes,
            flash_step_ms: *flash_step_ms,
            chip_erase_step_ms: *chip_erase_step_ms,
            erase_all_regions: erase_all_regions.clone(),
            erase_sequence: *erase_sequence,
            ram_regions: ram_regions.clone(),
            speed_khz: *speed_khz,
        })
    }

    /// These facts, each count one side did not read taken from `other`
    ///
    /// The worker flag of a count follows it
    pub(super) fn with_unread_counts_of(mut self, other: &Self) -> Self {
        let mut flags = self.capabilities.zip(other.capabilities);
        if self.hardware_breakpoint_count.is_none() || other.hardware_breakpoint_count.is_none() {
            self.hardware_breakpoint_count = other.hardware_breakpoint_count;
            if let Some((own, other)) = &mut flags {
                own.hardware_breakpoints = other.hardware_breakpoints;
            }
        }
        if self.watchpoint_count.is_none() || other.watchpoint_count.is_none() {
            self.watchpoint_count = other.watchpoint_count;
            if let Some((own, other)) = &mut flags {
                own.watchpoints = other.watchpoints;
            }
        }
        self.capabilities = flags.map(|(own, _)| own).or(self.capabilities);
        self
    }

    /// Steps that time a flash of this session
    pub(crate) fn flash_steps(&self) -> FlashSteps {
        FlashSteps::new(self.flash_step_ms, self.chip_erase_step_ms)
    }

    /// Probe clock and scan RAM of these facts (session transfer waits)
    pub(crate) fn transfer_clock(&self) -> TransferClock {
        TransferClock {
            speed_khz: self.speed_khz,
            scan_bytes: self.ram_regions.iter().map(|region| region.bytes()).sum(),
        }
    }
}

/// Session attachment (selected target, attach command, reply facts)
///
/// Target is None when attached without target selection
#[derive(Debug, Clone, Default)]
pub struct Attachment {
    pub target: Option<TargetIdentity>,
    pub command: Option<WorkerCommand>,
    pub facts: Option<SessionFacts>,
    /// Status reported right after attach
    pub reported: Option<CoreExecution>,
}

/// Session status reported by `session.state_changed`
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionStatus {
    pub session_id: SessionId,
    pub state: SessionState,
    pub execution: CoreExecution,
    pub controller: Option<ClientRef>,
    pub observer_count: usize,
    pub target: Option<TargetIdentity>,
    pub probe_selector: String,
    pub probe_kind: ProbeKind,
    pub probe_serial: Option<String>,
    pub worker_generation: u64,
    /// Rebuilds plus resets the hub did not command (never goes down)
    pub target_epoch: u64,
    pub detached_reason: Option<SessionDetachedReason>,
    /// First watchpoint that matched at this halt, one still set
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub watchpoint_address: Option<u64>,
    /// GDB endpoint address, while open
    pub gdb_address: Option<SocketAddr>,
    /// GDB port chosen by system, not probe fixed port (false when closed)
    pub gdb_port_fallback: bool,
    /// GDB door withheld for a fixed port another account holds
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gdb_door_withheld: Option<GdbDoorWithheld>,
    /// opi-hub time uncertain flash marked session in Unix ms
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flash_uncertain_since_ms: Option<u64>,
    /// Longest non-alias NVM flash step in ms reported at attach
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flash_step_ms: Option<u32>,
    /// Longest silent time of a chip erase in ms reported at attach
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chip_erase_step_ms: Option<u32>,
    /// Regions of a full erase reported at attach
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub erase_all_regions: Vec<EraseRegion>,
    /// The target has a debug erase sequence (probe-rs `erase_all` runs it)
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub erase_sequence: bool,
    /// Probe clock in kHz the driver reported at attach
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub speed_khz: Option<u32>,
    /// Call budgets of this session at its probe clock (none before one)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub call_budgets: Option<MethodBudgets>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionSnapshot {
    pub session_id: SessionId,
    /// Operation id of the attach itself
    pub attach_operation_id: u64,
    /// Detach reason, while detached
    pub detached_reason: Option<SessionDetachedReason>,
    /// Attaching worker report (None when attached without target)
    pub facts: Option<SessionFacts>,
    pub probe_selector: String,
    pub probe_kind: ProbeKind,
    /// Target selected at attach (None without target selection)
    pub target: Option<TargetIdentity>,
    pub controller: Option<ClientRef>,
    pub observers: Vec<u64>,
    pub state: SessionState,
    /// Core execution while connected
    pub execution: CoreExecution,
    /// Owned hardware breakpoints (ascending)
    pub breakpoints: Vec<u64>,
    /// First watchpoint that matched at this halt, one still set
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub watchpoint_address: Option<u64>,
    pub worker_generation: u64,
    /// Rebuilds plus resets the hub did not command (never goes down)
    pub target_epoch: u64,
    pub event_seq: u64,
    /// GDB endpoint address, while open
    pub gdb_address: Option<SocketAddr>,
    /// GDB port chosen by system, not probe fixed port (false when closed)
    pub gdb_port_fallback: bool,
    /// GDB door withheld for a fixed port another account holds
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gdb_door_withheld: Option<GdbDoorWithheld>,
    /// opi-hub time uncertain flash marked session in Unix ms
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flash_uncertain_since_ms: Option<u64>,
}

impl SessionSnapshot {
    /// Status part of this snapshot
    pub fn status(&self) -> SessionStatus {
        SessionStatus {
            session_id: self.session_id,
            state: self.state,
            execution: self.execution,
            controller: self.controller.clone(),
            observer_count: self.observers.len(),
            target: self.target.clone(),
            probe_selector: self.probe_selector.clone(),
            probe_kind: self.probe_kind.clone(),
            probe_serial: self
                .facts
                .as_ref()
                .and_then(|facts| facts.probe_serial.clone()),
            worker_generation: self.worker_generation,
            target_epoch: self.target_epoch,
            detached_reason: self.detached_reason,
            watchpoint_address: self.watchpoint_address,
            gdb_address: self.gdb_address,
            gdb_port_fallback: self.gdb_port_fallback,
            gdb_door_withheld: self.gdb_door_withheld.clone(),
            flash_uncertain_since_ms: self.flash_uncertain_since_ms,
            flash_step_ms: self.facts.as_ref().and_then(|facts| facts.flash_step_ms),
            chip_erase_step_ms: self
                .facts
                .as_ref()
                .and_then(|facts| facts.chip_erase_step_ms),
            erase_all_regions: self
                .facts
                .as_ref()
                .map(|facts| facts.erase_all_regions.clone())
                .unwrap_or_default(),
            erase_sequence: self
                .facts
                .as_ref()
                .is_some_and(|facts| facts.erase_sequence),
            speed_khz: self.facts.as_ref().and_then(|facts| facts.speed_khz),
            call_budgets: self
                .facts
                .as_ref()
                .filter(|facts| facts.speed_khz.is_some())
                .map(|facts| HubBounds::FROZEN.at_clock(facts.transfer_clock()).budgets()),
        }
    }
}
