#[cfg(windows)]
pub fn alternate() { let _ = std::process::Command::new("echo"); }
