use std::process::Command as C;
use C as ProcessCommand;
pub fn alternate() { let _ = ProcessCommand::new("probe-rs"); }
