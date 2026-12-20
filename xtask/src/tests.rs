use super::*;

fn write(path: &Path) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, "").unwrap();
}

#[test]
fn the_probe_rs_revision_is_read_from_the_workspace_manifest() {
    let manifest = |text: &str| text.parse::<Table>().unwrap();
    let rev = "0123456789abcdef0123456789abcdef01234567";
    assert_eq!(
        probe_rs_revision(&manifest(&format!(
            "[workspace.dependencies]\nprobe-rs = {{ git = \"x\", rev = \"{rev}\" }}\n"
        ))),
        Ok(rev.to_owned())
    );
    for text in [
        "",
        "[workspace.dependencies]\nserde = \"1\"\n",
        "[workspace.dependencies]\nprobe-rs = { git = \"x\" }\n",
    ] {
        assert!(probe_rs_revision(&manifest(text)).is_err(), "{text:?}");
    }
}

#[test]
fn clippy_configs_skip_the_build_directory_even_without_cargos_marker() {
    let root = std::env::temp_dir().join(format!("xtask-clippy-configs-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    write(&root.join("clippy.toml"));
    write(&root.join("crates/opi-spawn/clippy.toml"));
    // Tool-made dir without CACHEDIR.TAG (CARGO_TARGET_DIR nested inside)
    write(&root.join("target/spawn-boundary/vendor/x/crates/dep-1.0/clippy.toml"));
    write(&root.join("target/spawn-boundary/fixtures/workspace/clippy.toml"));
    write(&root.join("target/spawn-boundary/target/CACHEDIR.TAG"));
    // Marked by Cargo
    write(&root.join("elsewhere/CACHEDIR.TAG"));
    write(&root.join("elsewhere/crates/dep-1.0/clippy.toml"));
    // Source directory named target
    write(&root.join("crates/tool/target/.clippy.toml"));
    write(&root.join(".git/clippy.toml"));

    let nested = root.join("target/spawn-boundary/target");
    let found = clippy_configs(&root, &[root.join("target"), nested.clone()]);
    let expected: BTreeSet<String> = [
        "clippy.toml",
        "crates/opi-spawn/clippy.toml",
        "crates/tool/target/.clippy.toml",
    ]
    .map(String::from)
    .into();
    assert_eq!(found, expected);

    // Nested dir alone leaves its siblings searched
    let found = clippy_configs(&root, &[nested]);
    assert!(found.contains("target/spawn-boundary/vendor/x/crates/dep-1.0/clippy.toml"));
    assert!(found.contains("target/spawn-boundary/fixtures/workspace/clippy.toml"));
    assert!(!found.contains("elsewhere/crates/dep-1.0/clippy.toml"));
    fs::remove_dir_all(&root).unwrap();
}
