mod bridge;
pub fn alternate() { let _ = bridge::hidden_process::Command::new("echo"); }
