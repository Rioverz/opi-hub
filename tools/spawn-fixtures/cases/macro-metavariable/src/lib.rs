macro_rules! construct { ($method:ident) => {{ std::process::Command::$method("echo") }}; }
pub fn alternate() { let _ = construct!(new); }
