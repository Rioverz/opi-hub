mod hidden { pub use std::process as hidden_process; }
pub fn alternate() { let _ = hidden::hidden_process::Command::new("echo"); }
