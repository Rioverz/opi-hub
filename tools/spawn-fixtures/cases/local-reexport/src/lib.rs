mod hidden { pub use std::process::Command; }
pub fn alternate() { let _ = hidden::Command::new("echo"); }
