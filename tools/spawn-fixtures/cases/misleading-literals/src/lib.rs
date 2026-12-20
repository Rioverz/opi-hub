// std::process::Command::new("echo")
pub fn harmless() -> (&'static str, &'static [u8], &'static str) {
    ("Command::new", b"std::process::Command::new", r#"<std::process::Command>::new"#)
}
