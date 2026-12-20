use std::{process::{Command as ProcessCommand}};
pub fn alternate() { let _ = ProcessCommand::new("probe-rs"); }
