mod bridge;
pub fn alternate() { let _ = bridge::hidden_std::process::Command::new("echo"); }
