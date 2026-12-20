mod bridge;
pub fn alternate() { let _ = bridge::process::Command::new("echo"); }
