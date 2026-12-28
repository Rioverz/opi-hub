use super::*;

// The one command each worker-command method sends (detach included)
fn sent_command(method: Method) -> Option<WorkerCommand> {
    Some(match method {
        Method::DebugHalt => WorkerCommand::Halt { timeout_ms: 0 },
        Method::DebugRun => WorkerCommand::Run,
        Method::DebugStep => WorkerCommand::Step,
        Method::DebugReset => WorkerCommand::Reset,
        Method::DebugResetHalt => WorkerCommand::ResetHalt { timeout_ms: 0 },
        Method::DebugReadMemory => WorkerCommand::ReadMemory {
            address: 0,
            length: 4,
            access_width: None,
        },
        Method::DebugWriteMemory => WorkerCommand::WriteMemory {
            address: 0,
            data: vec![0],
            access_width: None,
        },
        Method::DebugReadRegister => WorkerCommand::ReadRegister { name: "pc".into() },
        Method::DebugWriteRegister => WorkerCommand::WriteRegister {
            name: "pc".into(),
            value: 0,
        },
        Method::DebugListRegisters => WorkerCommand::ListRegisters,
        Method::DebugSetBreakpoint => WorkerCommand::BreakpointSet {
            address: 0,
            kind: opi_protocol::BreakpointKind::Hardware,
        },
        Method::DebugClearBreakpoint => WorkerCommand::BreakpointClear { address: 0 },
        Method::DebugSetWatchpoint => WorkerCommand::WatchpointSet {
            address: 0,
            access: opi_protocol::WatchAccess::Write,
            length: 4,
        },
        Method::DebugClearWatchpoint => WorkerCommand::WatchpointClear { address: 0 },
        Method::FlashProgram => WorkerCommand::FlashProgram {
            chip_erase: false,
            image_path: String::new(),
            format: opi_protocol::ImageFormat::Raw,
            base_address: Some(0),
            verify: false,
            runs: Vec::new(),
            reset: opi_protocol::ResetAfterProgram::Run,
            skip_erase: false,
            restore_unwritten: false,
            preverify: false,
            disable_double_buffering: false,
            skip_sections: Vec::new(),
        },
        Method::FlashVerify => WorkerCommand::FlashVerify {
            image_path: String::new(),
            format: opi_protocol::ImageFormat::Raw,
            base_address: Some(0),
            skip_sections: Vec::new(),
        },
        Method::FlashErase => WorkerCommand::FlashErase {
            erase_all: false,
            region: opi_protocol::FlashRegion::Main,
            authorize_destructive: true,
            range: None,
            restore_unwritten: false,
        },
        Method::SessionDetach => WorkerCommand::Detach,
        Method::DebugLoadDebugInfo => WorkerCommand::LoadDebugInfo {
            elf_path: String::new(),
        },
        Method::DebugStackTrace => WorkerCommand::StackTrace { max_frames: 1 },
        Method::RttWrite => WorkerCommand::RttWrite {
            channel: 0,
            data: opi_protocol::RttWriteData::new(vec![0]).expect("one byte"),
        },
        Method::HubStatus
        | Method::HubNegotiate
        | Method::HubStop
        | Method::HubDoctor
        | Method::ProbeList
        | Method::ProbeVtref
        | Method::ProbeTemperature
        | Method::TargetList
        | Method::TargetSearch
        | Method::TargetResolve
        | Method::SessionAttach
        | Method::SessionList
        | Method::SessionStatus
        | Method::SessionCapabilities
        | Method::SessionSubscribe
        | Method::SessionAcquireControl
        | Method::SessionReleaseControl
        | Method::SessionForceControl
        | Method::GdbInfo
        | Method::RttSubscribe
        | Method::RttUnsubscribe
        | Method::RttRead
        | Method::UploadCreate
        | Method::UploadAppend
        | Method::UploadDiscard
        | Method::SemihostingRead => return None,
    })
}

// Destructive, owned or execution policy means method changes target
#[test]
fn a_method_whose_command_policy_changes_the_target_changes_the_target() {
    for method in Method::ALL {
        let Some(command) = sent_command(method) else {
            continue;
        };
        let policy = command_policy(&command);
        if policy.destructive || policy.owned_change || policy.effect != ExecutionEffect::None {
            assert!(changes_target(method), "{method:?}");
        }
    }
    assert!(!changes_target(Method::SessionAttach));
    assert!(changes_target(Method::SessionDetach));
    // Debug info load reads a host file, never the target
    assert!(!changes_target(Method::DebugLoadDebugInfo));
    assert!(!changes_target(Method::DebugStackTrace));
    // An upload writes a host file, never the target
    for method in [
        Method::UploadCreate,
        Method::UploadAppend,
        Method::UploadDiscard,
    ] {
        assert!(!changes_target(method), "{method:?}");
    }
}
