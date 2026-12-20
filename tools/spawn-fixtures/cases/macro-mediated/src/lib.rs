macro_rules! construct { ($type:path) => {{ let _ = <$type>::new("echo"); }}; }
use std::process::Command as C;
pub fn alternate() {
    construct!(std::process::Command);
    construct!(C);
}
