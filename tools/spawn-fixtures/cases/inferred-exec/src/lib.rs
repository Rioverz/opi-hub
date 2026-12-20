#[cfg(unix)]
pub fn alternate() {
    use std::os::unix::process::CommandExt;
    let _ = process_source::command().exec();
}
