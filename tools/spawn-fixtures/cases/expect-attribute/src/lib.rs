#[expect(clippy::disallowed_methods)]
pub fn alternate() { let _ = std::process::Command::new("echo"); }
