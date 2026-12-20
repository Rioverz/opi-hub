use std::process::Command;
pub fn alternate() {
    let constructor = Command::new;
    let _ = constructor("echo");
}
