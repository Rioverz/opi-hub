//! Worker command session policy (one table)

use super::*;

/// Core execution change on success
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ExecutionEffect {
    None,
    Resumes,
    /// Runs or stays halted, the reply says which (plain reset)
    Resets,
    Halts,
    /// Core state known only from a status after it (flash)
    ///
    /// Finished program resets core (unless reset fails)
    /// Erase keeps it as it was (reset only when the target refuses)
    Read,
}

impl ExecutionEffect {
    /// Status follows command (only flash, reply does not tell state)
    pub(crate) fn reads_status(self) -> bool {
        match self {
            Self::Read => true,
            Self::None | Self::Resumes | Self::Resets | Self::Halts => false,
        }
    }
}

/// Session decision on a worker command before send
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct CommandPolicy {
    /// Changes flash (needs exact target, erase needs erase token)
    pub(crate) destructive: bool,
    /// Read allowed without lease
    pub(crate) lease_free_read: bool,
    /// Session-owned comparator change (needs lease, records address)
    pub(crate) owned_change: bool,
    pub(crate) effect: ExecutionEffect,
    pub(crate) rtt_after: RttAfter,
}

/// RTT step on held slot after a command
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RttAfter {
    Nothing,
    /// One poll after a success before slot frees
    CatchUp,
    /// Refusal saying block is gone drops handle
    DropOnRefusal,
}

const PLAIN: CommandPolicy = CommandPolicy {
    destructive: false,
    lease_free_read: false,
    owned_change: false,
    effect: ExecutionEffect::None,
    rtt_after: RttAfter::Nothing,
};

/// Command policy (every command named, new one needs a policy)
pub(crate) fn command_policy(command: &WorkerCommand) -> CommandPolicy {
    match command {
        // Verify runs the target's flash algorithm, so it is checked as program
        WorkerCommand::FlashProgram { .. }
        | WorkerCommand::FlashVerify { .. }
        | WorkerCommand::FlashErase { .. }
        | WorkerCommand::FlashEraseRange { .. } => CommandPolicy {
            destructive: true,
            effect: ExecutionEffect::Read,
            ..PLAIN
        },
        WorkerCommand::ReadMemory { .. }
        | WorkerCommand::ReadRegister { .. }
        | WorkerCommand::ListRegisters
        | WorkerCommand::DescribeTarget
        | WorkerCommand::StackTrace { .. }
        // RTT drain is opi-hub own read (its read pointer write too)
        | WorkerCommand::RttAttach { .. }
        | WorkerCommand::RttPoll { .. } => CommandPolicy {
            lease_free_read: true,
            ..PLAIN
        },
        WorkerCommand::BreakpointSet { .. }
        | WorkerCommand::BreakpointClear { .. }
        | WorkerCommand::WatchpointSet { .. }
        | WorkerCommand::WatchpointClear { .. } => CommandPolicy {
            owned_change: true,
            ..PLAIN
        },
        WorkerCommand::Run => CommandPolicy {
            effect: ExecutionEffect::Resumes,
            ..PLAIN
        },
        WorkerCommand::Reset => CommandPolicy {
            effect: ExecutionEffect::Resets,
            ..PLAIN
        },
        // Catch-up on halt only: step saves latency, reset halt drops handle
        WorkerCommand::Halt { .. } => CommandPolicy {
            effect: ExecutionEffect::Halts,
            rtt_after: RttAfter::CatchUp,
            ..PLAIN
        },
        WorkerCommand::Step | WorkerCommand::ResetHalt { .. } => CommandPolicy {
            effect: ExecutionEffect::Halts,
            ..PLAIN
        },
        WorkerCommand::Hello { .. }
        | WorkerCommand::Attach { .. }
        | WorkerCommand::Detach
        | WorkerCommand::Detect { .. }
        | WorkerCommand::WriteMemory { .. }
        | WorkerCommand::WriteRegister { .. }
        | WorkerCommand::Cancel { .. }
        | WorkerCommand::Status
        | WorkerCommand::Shutdown
        | WorkerCommand::LoadDebugInfo { .. } => PLAIN,
        // Write refusal ends handle as a poll refusal does
        WorkerCommand::RttWrite { .. } => CommandPolicy {
            rtt_after: RttAfter::DropOnRefusal,
            ..PLAIN
        },
    }
}

/// Plain reset or reset halt (a program resets too, not named here)
pub(crate) fn resets_core(command: &WorkerCommand) -> bool {
    matches!(
        command,
        WorkerCommand::Reset | WorkerCommand::ResetHalt { .. }
    )
}

pub(crate) fn execution_effect(command: &WorkerCommand) -> ExecutionEffect {
    command_policy(command).effect
}

/// Failed call may have changed the target (picks next step of a crash)
///
/// Keyed on wire method: attach and detach send no single worker command
/// A test holds it together with `command_policy`
pub(crate) fn changes_target(method: Method) -> bool {
    match method {
        Method::FlashProgram
        | Method::FlashVerify
        | Method::FlashErase
        | Method::DebugWriteMemory
        | Method::DebugWriteRegister
        | Method::DebugReset
        | Method::DebugResetHalt
        | Method::DebugRun
        | Method::DebugHalt
        | Method::DebugStep
        | Method::DebugSetBreakpoint
        | Method::DebugClearBreakpoint
        | Method::DebugSetWatchpoint
        | Method::DebugClearWatchpoint
        | Method::RttWrite
        // Detach resumes the core
        | Method::SessionDetach => true,
        // Attach makes no session yet
        Method::SessionAttach
        | Method::HubStatus
        | Method::HubNegotiate
        | Method::HubStop
        | Method::HubDoctor
        | Method::ProbeList
        | Method::ProbeVtref
        | Method::ProbeTemperature
        | Method::TargetList
        | Method::TargetSearch
        | Method::TargetResolve
        | Method::SessionList
        | Method::SessionStatus
        | Method::SessionCapabilities
        | Method::SessionSubscribe
        | Method::SessionAcquireControl
        | Method::SessionReleaseControl
        | Method::SessionForceControl
        | Method::GdbInfo
        | Method::DebugListRegisters
        | Method::DebugReadMemory
        | Method::DebugReadRegister
        | Method::RttSubscribe
        | Method::RttUnsubscribe
        | Method::RttRead
        | Method::SemihostingRead
        | Method::DebugLoadDebugInfo
        | Method::DebugStackTrace
        | Method::UploadCreate
        | Method::UploadAppend
        | Method::UploadDiscard => false,
    }
}

#[cfg(test)]
mod tests;
