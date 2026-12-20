//! Stand-in for a third-party crate that hands out a process Command

pub fn command() -> std::process::Command {
    std::process::Command::new("echo")
}

#[macro_export]
macro_rules! launch {
    () => {
        ::std::process::Command::new("echo")
    };
}
