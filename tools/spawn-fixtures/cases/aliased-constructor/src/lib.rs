use std::process::Command as ProcessCommand;
pub fn alternate() {
    let tool = "probe".to_owned() + "-rs";
    let _ = ProcessCommand::new(tool);
}
