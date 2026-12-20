type C<const N: usize = { usize::MAX }> = std::process::Command;
pub fn alternate() { let _ = C::new("echo"); }
