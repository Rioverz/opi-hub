use std::process as proc;
use proc::Command as ProcessCommand;
pub fn alternate() { let _ = ProcessCommand::new("probe-rs"); }
