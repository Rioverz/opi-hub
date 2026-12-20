type ProcessCommand = std::process::Command;
pub fn alternate() { let _ = ProcessCommand::new("probe-rs"); }
