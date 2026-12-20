pub trait Source { type Launcher; }
impl Source for () { type Launcher = std::process::Command; }
pub fn alternate() { let _ = <<() as Source>::Launcher>::new("echo"); }
