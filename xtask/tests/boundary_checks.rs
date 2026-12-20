//! Boundary checks as caller sees them (real workspace, planted faults)

use std::fs;
use std::path::{Path, PathBuf};

use serde_json::Value;

// Product message a default feature that reaches the dial starts with
const DEFAULT_REACH: &str = "BOUNDARY ERROR: opi-hub's default features must not reach";

fn xtask(args: &[&str]) -> (Vec<String>, u8) {
    let args: Vec<String> = args.iter().map(|arg| (*arg).to_owned()).collect();
    let output = xtask::run(&args);
    (output.stdout, output.code)
}

fn workspace() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .to_path_buf()
}

fn copy_tree(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    for entry in fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let path = entry.path();
        if entry.file_type().unwrap().is_dir() {
            if entry.file_name() != "target" {
                copy_tree(&path, &to.join(entry.file_name()));
            }
        } else {
            fs::copy(&path, to.join(entry.file_name())).unwrap();
        }
    }
}

// Copy workspace parts the boundary check reads (no build output)
fn copy_workspace(name: &str) -> PathBuf {
    let copy = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("boundary-{name}"));
    let _ = fs::remove_dir_all(&copy);
    fs::create_dir_all(&copy).unwrap();
    let workspace = workspace();
    for file in ["Cargo.toml", "Cargo.lock", "clippy.toml"] {
        fs::copy(workspace.join(file), copy.join(file)).unwrap();
    }
    for dir in ["crates", "xtask"] {
        copy_tree(&workspace.join(dir), &copy.join(dir));
    }
    copy
}

fn replace_once(path: &Path, old: &str, new: &str) {
    let text = fs::read_to_string(path).unwrap();
    assert_eq!(
        text.matches(old).count(),
        1,
        "{old:?} in {}",
        path.display()
    );
    fs::write(path, text.replace(old, new)).unwrap();
}

fn base_metadata() -> Value {
    serde_json::to_value(xtask::workspace_metadata(&workspace()).unwrap()).unwrap()
}

fn write_metadata(name: &str, metadata: &Value) -> PathBuf {
    let path = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("boundary-{name}.json"));
    fs::write(&path, metadata.to_string()).unwrap();
    path
}

// Dependency list of workspace package
fn dependencies<'a>(metadata: &'a mut Value, package: &str) -> &'a mut Vec<Value> {
    metadata["packages"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|candidate| candidate["name"] == package)
        .unwrap()["dependencies"]
        .as_array_mut()
        .unwrap()
}

// Index of package dependency by name and kind (normal as serialized)
fn edge(metadata: &mut Value, package: &str, name: &str, kind: &Value) -> usize {
    dependencies(metadata, package)
        .iter()
        .position(|edge| edge["name"] == name && &edge["kind"] == kind)
        .unwrap()
}

fn assert_reported(lines: &[String], code: u8, prefix: &str) {
    assert!(
        lines.iter().any(|line| line.starts_with(prefix)),
        "no line starts with {prefix:?}: {lines:?}"
    );
    assert_eq!(code, 1, "{lines:?}");
}

#[test]
fn the_real_workspace_passes_every_boundary_check() {
    let (lines, code) = xtask(&["check-boundaries"]);
    assert_eq!(code, 0, "{lines:?}");
    assert!(
        !lines.iter().any(|line| line.starts_with("BOUNDARY ERROR")),
        "{lines:?}"
    );
    let checks: usize = lines
        .iter()
        .find_map(|line| line.strip_prefix("BOUNDARY OK: "))
        .and_then(|rest| rest.strip_suffix(" checks"))
        .unwrap_or_else(|| panic!("no BOUNDARY OK line: {lines:?}"))
        .parse()
        .unwrap();
    assert!(checks > 0, "{lines:?}");
}

#[test]
fn a_forbidden_lint_that_does_not_outrank_the_others_is_reported() {
    let copy = copy_workspace("lints");
    replace_once(
        &copy.join("Cargo.toml"),
        "disallowed_methods = { level = \"forbid\", priority = 1 }",
        "disallowed_methods = { level = \"forbid\", priority = 0 }",
    );
    let (lines, code) = xtask(&["check-boundaries", "--root", copy.to_str().unwrap()]);
    assert_reported(
        &lines,
        code,
        "BOUNDARY ERROR: workspace.lints.clippy.disallowed_methods must be forbid with a priority above 0",
    );
}

// Unsafe crate lint table differing by a third lint fails
#[test]
fn a_third_lint_difference_in_the_unsafe_crate_is_reported() {
    let copy = copy_workspace("unsafe-third-lint");
    replace_once(
        &copy.join("crates/opi-os-security/Cargo.toml"),
        "missing_debug_implementations = \"warn\"",
        "missing_debug_implementations = \"allow\"",
    );
    let (lines, code) = xtask(&["check-boundaries", "--root", copy.to_str().unwrap()]);
    assert_reported(
        &lines,
        code,
        "BOUNDARY ERROR: opi-os-security must declare the workspace lints",
    );
}

// A workspace lint the unsafe crate does not copy fails
#[test]
fn a_workspace_lint_missing_from_the_unsafe_crate_is_reported() {
    let copy = copy_workspace("unsafe-missing-lint");
    replace_once(
        &copy.join("Cargo.toml"),
        "module_name_repetitions = \"allow\"",
        "module_name_repetitions = \"allow\"\nsimilar_names = \"allow\"",
    );
    let (lines, code) = xtask(&["check-boundaries", "--root", copy.to_str().unwrap()]);
    assert_reported(
        &lines,
        code,
        "BOUNDARY ERROR: opi-os-security must declare the workspace lints",
    );
}

#[test]
fn a_spawn_clippy_config_that_disallows_something_is_reported() {
    let copy = copy_workspace("clippy");
    replace_once(
        &copy.join("crates/opi-spawn/clippy.toml"),
        "disallowed-types = []",
        "disallowed-types = [\"std::process::Command\"]",
    );
    let (lines, code) = xtask(&["check-boundaries", "--root", copy.to_str().unwrap()]);
    assert_reported(
        &lines,
        code,
        "BOUNDARY ERROR: crates/opi-spawn/clippy.toml must set disallowed-types to an empty list",
    );
}

#[test]
fn a_test_support_edge_that_is_added_missing_or_of_the_wrong_kind_is_reported() {
    let base = base_metadata();
    // Unedited base passes (so no case passes on a base error)
    let (lines, code) = xtask(&[
        "check-metadata",
        write_metadata("base", &base).to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "{lines:?}");
    assert!(
        lines.iter().any(|line| line.starts_with("BOUNDARY OK")),
        "{lines:?}"
    );
    let normal = Value::from("normal");
    let dev = Value::from("dev");
    let spawn_edges = "BOUNDARY ERROR: edges onto opi-spawn must be exactly";
    let hub_edges = "BOUNDARY ERROR: edges onto opi-hub must be exactly";

    let mut feature_added = base.clone();
    let index = edge(&mut feature_added, "opi-hub", "opi-spawn", &normal);
    dependencies(&mut feature_added, "opi-hub")[index]["features"]
        .as_array_mut()
        .unwrap()
        .push(Value::from("test-support"));

    let mut normal_added = base.clone();
    let index = edge(&mut normal_added, "opi-client-test", "opi-hub", &dev);
    let mut copied = dependencies(&mut normal_added, "opi-client-test")[index].clone();
    copied["kind"] = normal.clone();
    dependencies(&mut normal_added, "opi-client-test").push(copied);

    let mut dev_removed = base.clone();
    let index = edge(&mut dev_removed, "opi-client-test", "opi-spawn", &dev);
    dependencies(&mut dev_removed, "opi-client-test").remove(index);

    let mut wrong_kind = base.clone();
    let index = edge(&mut wrong_kind, "opi-client-test", "opi-hub", &dev);
    dependencies(&mut wrong_kind, "opi-client-test")[index]["kind"] = Value::from("build");

    for (name, metadata, prefix) in [
        ("feature-added", feature_added, spawn_edges),
        ("normal-added", normal_added, hub_edges),
        ("dev-removed", dev_removed, spawn_edges),
        ("wrong-kind", wrong_kind, hub_edges),
    ] {
        let (lines, code) = xtask(&[
            "check-metadata",
            write_metadata(name, &metadata).to_str().unwrap(),
        ]);
        assert!(
            lines.iter().any(|line| line.starts_with(prefix)),
            "{name}: no line starts with {prefix:?}: {lines:?}"
        );
        assert_eq!(code, 1, "{name}: {lines:?}");
    }
}

// Edge or feature that could ship the test dial fails
// Optional flag on a spawn or hub edge fails too
#[test]
fn a_test_dial_edge_or_feature_that_could_ship_the_dial_is_reported() {
    let base = base_metadata();
    // Unedited base passes (so no case passes on a base error)
    let (lines, code) = xtask(&[
        "check-metadata",
        write_metadata("dial-base", &base).to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "{lines:?}");
    let normal = Value::from("normal");
    let dev = Value::from("dev");
    let dial_edges = "BOUNDARY ERROR: edges onto opi-test-dial must be exactly";
    let default_reach = DEFAULT_REACH;
    let holders = "BOUNDARY ERROR: only opi-hub's test-support may hold";

    let mut not_optional = base.clone();
    let index = edge(&mut not_optional, "opi-hub", "opi-test-dial", &normal);
    dependencies(&mut not_optional, "opi-hub")[index]["optional"] = Value::from(false);

    let mut other_dependent = base.clone();
    let index = edge(&mut other_dependent, "opi-hub", "opi-test-dial", &normal);
    let copied = dependencies(&mut other_dependent, "opi-hub")[index].clone();
    dependencies(&mut other_dependent, "opi-client").push(copied);

    let mut dev_removed = base.clone();
    let index = edge(&mut dev_removed, "opi-hub", "opi-test-dial", &dev);
    dependencies(&mut dev_removed, "opi-hub").remove(index);

    let mut default_on = base.clone();
    package(&mut default_on, "opi-hub")["features"]["default"] =
        serde_json::json!(["test-support"]);

    let mut second_holder = base.clone();
    package(&mut second_holder, "opi-hub")["features"]["dial"] =
        serde_json::json!(["dep:opi-test-dial"]);

    let mut optional_spawn = base.clone();
    let index = edge(&mut optional_spawn, "opi-hub", "opi-spawn", &normal);
    dependencies(&mut optional_spawn, "opi-hub")[index]["optional"] = Value::from(true);

    let mut optional_hub = base.clone();
    let index = edge(&mut optional_hub, "opi-client-test", "opi-hub", &dev);
    dependencies(&mut optional_hub, "opi-client-test")[index]["optional"] = Value::from(true);

    let mut default_through = base.clone();
    let features = &mut package(&mut default_through, "opi-hub")["features"];
    features["default"] = serde_json::json!(["extra"]);
    features["extra"] = serde_json::json!(["test-support"]);

    for (name, metadata, prefix) in [
        ("dial-not-optional", not_optional, dial_edges),
        ("dial-other-dependent", other_dependent, dial_edges),
        ("dial-dev-removed", dev_removed, dial_edges),
        ("dial-default-on", default_on, default_reach),
        ("dial-second-holder", second_holder, holders),
        (
            "dial-optional-spawn",
            optional_spawn,
            "BOUNDARY ERROR: edges onto opi-spawn must be exactly",
        ),
        (
            "dial-optional-hub",
            optional_hub,
            "BOUNDARY ERROR: edges onto opi-hub must be exactly",
        ),
        ("dial-default-through", default_through, default_reach),
    ] {
        let (lines, code) = xtask(&[
            "check-metadata",
            write_metadata(name, &metadata).to_str().unwrap(),
        ]);
        assert_reported(&lines, code, prefix);
    }
}

#[test]
fn a_default_feature_that_reaches_no_dial_is_not_reported() {
    let mut metadata = base_metadata();
    let features = &mut package(&mut metadata, "opi-hub")["features"];
    features["default"] = serde_json::json!(["extra"]);
    features["extra"] = serde_json::json!([]);
    let (lines, code) = xtask(&[
        "check-metadata",
        write_metadata("dial-default-plain", &metadata)
            .to_str()
            .unwrap(),
    ]);
    assert_eq!(code, 0, "{lines:?}");
    assert!(
        !lines.iter().any(|line| line.starts_with(DEFAULT_REACH)),
        "{lines:?}"
    );
}

#[test]
fn a_member_edge_added_or_removed_is_reported_by_the_internal_edge_table() {
    let base = base_metadata();
    // Unedited base passes (so no case passes on a base error)
    let (lines, code) = xtask(&[
        "check-metadata",
        write_metadata("internal-base", &base).to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "{lines:?}");
    let normal = Value::from("normal");

    // opi-target-catalog to opi-protocol, seen only by internal edge table
    let mut added = base.clone();
    let index = edge(&mut added, "opi-hub", "opi-protocol", &normal);
    let copied = dependencies(&mut added, "opi-hub")[index].clone();
    dependencies(&mut added, "opi-target-catalog").push(copied);

    let mut removed = base.clone();
    let index = edge(&mut removed, "opi-worker-runtime", "opi-protocol", &normal);
    dependencies(&mut removed, "opi-worker-runtime").remove(index);

    for (name, metadata, expected) in [
        (
            "internal-added",
            added,
            "BOUNDARY ERROR: internal edge not in the table: opi-target-catalog -> opi-protocol (Normal, [])",
        ),
        (
            "internal-removed",
            removed,
            "BOUNDARY ERROR: internal edge in the table but not in the workspace: opi-worker-runtime -> opi-protocol (Normal, [])",
        ),
    ] {
        let (lines, code) = xtask(&[
            "check-metadata",
            write_metadata(name, &metadata).to_str().unwrap(),
        ]);
        // Only error is the new check line (so no older check fails)
        assert_eq!(lines, [expected], "{name}");
        assert_eq!(code, 1, "{name}: {lines:?}");
    }
}

// opi-spawn may depend only on opi-protocol (normal, no features)
// Outside crate seen only by this rule (not internal edge table)
#[test]
fn a_second_opi_spawn_dependency_or_a_featured_protocol_edge_is_reported() {
    let base = base_metadata();
    // Unedited base passes (so no case passes on a base error)
    let (lines, code) = xtask(&[
        "check-metadata",
        write_metadata("spawn-dependencies-base", &base)
            .to_str()
            .unwrap(),
    ]);
    assert_eq!(code, 0, "{lines:?}");
    let rule = "BOUNDARY ERROR: opi-spawn must depend only on opi-protocol (normal, no features)";
    let normal = Value::from("normal");

    let mut second = base.clone();
    let index = edge(&mut second, "opi-spawn", "opi-protocol", &normal);
    let mut copied = dependencies(&mut second, "opi-spawn")[index].clone();
    copied["name"] = Value::from("serde_json");
    dependencies(&mut second, "opi-spawn").push(copied);
    let (lines, code) = xtask(&[
        "check-metadata",
        write_metadata("spawn-second-dependency", &second)
            .to_str()
            .unwrap(),
    ]);
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(
        lines[0].starts_with(rule) && lines[0].contains("serde_json"),
        "{lines:?}"
    );
    assert_eq!(code, 1, "{lines:?}");

    // Internal edge table also reports it (rule line must be among them)
    let mut featured = base.clone();
    let index = edge(&mut featured, "opi-spawn", "opi-protocol", &normal);
    dependencies(&mut featured, "opi-spawn")[index]["features"]
        .as_array_mut()
        .unwrap()
        .push(Value::from("std"));
    let (lines, code) = xtask(&[
        "check-metadata",
        write_metadata("spawn-featured-protocol", &featured)
            .to_str()
            .unwrap(),
    ]);
    assert!(lines.iter().any(|line| line.starts_with(rule)), "{lines:?}");
    assert_eq!(code, 1, "{lines:?}");
}

// Package by name in metadata
fn package<'a>(metadata: &'a mut Value, name: &str) -> &'a mut Value {
    metadata["packages"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|candidate| candidate["name"] == name)
        .unwrap()
}

// Resolved features of package
fn resolved_features<'a>(metadata: &'a mut Value, name: &str) -> &'a mut Vec<Value> {
    let id = package(metadata, name)["id"].clone();
    metadata["resolve"]["nodes"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|node| node["id"] == id)
        .unwrap()["features"]
        .as_array_mut()
        .unwrap()
}

// check-metadata line for probe-rs worker edge with an override
const WORKER_EDGE: &str = concat!(
    "BOUNDARY ERROR: opi-probe-rs-worker must use probe-rs as a plain normal ",
    "dependency without feature or rename overrides"
);

// Index of probe-rs worker normal edge onto probe-rs
fn worker_edge(metadata: &mut Value) -> usize {
    edge(
        metadata,
        "opi-probe-rs-worker",
        "probe-rs",
        &Value::from("normal"),
    )
}

// One planted case (edit, and line that must report it)
type Plant = fn(&mut Value);
type Reported = fn(&str) -> bool;

#[test]
fn each_planted_metadata_violation_is_reported_and_fails() {
    let base = base_metadata();
    let cases: [(&str, Plant, Reported); 8] = [
        (
            "build script",
            |metadata| {
                let targets = package(metadata, "opi-protocol")["targets"]
                    .as_array_mut()
                    .unwrap();
                let mut script = targets[0].clone();
                script["kind"] = serde_json::json!(["custom-build"]);
                script["crate_types"] = serde_json::json!(["bin"]);
                script["name"] = Value::from("build-script-build");
                targets.push(script);
            },
            |line| {
                line == "BOUNDARY ERROR: opi-protocol must not have a build script or proc-macro target"
            },
        ),
        (
            "probe-rs feature",
            |metadata| resolved_features(metadata, "probe-rs").push(Value::from("ftdi")),
            |line| line.starts_with("BOUNDARY ERROR: probe-rs features must be exactly "),
        ),
        (
            "tokio process",
            |metadata| resolved_features(metadata, "tokio").push(Value::from("process")),
            |line| line == "BOUNDARY ERROR: tokio's process feature must stay disabled",
        ),
        (
            "path source",
            |metadata| package(metadata, "probe-rs")["source"] = Value::Null,
            |line| {
                line.starts_with(
                    "BOUNDARY ERROR: probe-rs must resolve from git+https://github.com/Rioverz/opi-engine?rev=",
                ) && line.ends_with(", found a path source")
            },
        ),
        (
            "edge features",
            |metadata| {
                let index = worker_edge(metadata);
                dependencies(metadata, "opi-probe-rs-worker")[index]["features"] =
                    serde_json::json!(["ftdi"]);
            },
            |line| line == WORKER_EDGE,
        ),
        (
            "no default features",
            |metadata| {
                let index = worker_edge(metadata);
                dependencies(metadata, "opi-probe-rs-worker")[index]["uses_default_features"] =
                    Value::from(false);
            },
            |line| line == WORKER_EDGE,
        ),
        (
            "publish missing",
            |metadata| package(metadata, "opi-protocol")["publish"] = Value::Null,
            |line| line == "BOUNDARY ERROR: opi-protocol must declare publish = false",
        ),
        (
            "publish to a registry",
            |metadata| {
                package(metadata, "opi-protocol")["publish"] = serde_json::json!(["crates-io"]);
            },
            |line| line == "BOUNDARY ERROR: opi-protocol must declare publish = false",
        ),
    ];
    for (name, plant, reported) in &cases {
        let mut metadata = base.clone();
        plant(&mut metadata);
        let file = write_metadata(&format!("metadata-{}", name.replace(' ', "-")), &metadata);
        let (lines, code) = xtask(&["check-metadata", file.to_str().unwrap()]);
        assert!(
            lines.iter().any(|line| reported(line)),
            "{name}: no matching line: {lines:?}"
        );
        assert_eq!(code, 1, "{name}: {lines:?}");
    }
}

// Index of probe-rs worker dev edge onto probe-rs (fake probe for tests)
fn worker_test_edge(metadata: &mut Value) -> usize {
    edge(
        metadata,
        "opi-probe-rs-worker",
        "probe-rs",
        &Value::from("dev"),
    )
}

// Beside plain edges, only worker dev edge with exactly test feature
// Resolve holds test feature only while that edge is there
#[test]
fn a_probe_rs_test_feature_outside_the_worker_dev_edge_is_reported() {
    let mut base = base_metadata();
    // Base holds allowed edge and feature (each case removes one condition)
    worker_test_edge(&mut base);
    assert!(
        resolved_features(&mut base, "probe-rs").contains(&Value::from("test")),
        "the base resolve has no probe-rs test feature"
    );
    let catalog_edge = concat!(
        "BOUNDARY ERROR: opi-target-catalog must use probe-rs as a plain normal ",
        "dependency without feature or rename overrides"
    );
    let cases: [(&str, Plant, &str); 7] = [
        (
            "test on the normal edge",
            |metadata| {
                let index = worker_edge(metadata);
                dependencies(metadata, "opi-probe-rs-worker")[index]["features"] =
                    serde_json::json!(["test"]);
            },
            WORKER_EDGE,
        ),
        (
            "dev edge on opi-target-catalog",
            |metadata| {
                let index = worker_test_edge(metadata);
                let copied = dependencies(metadata, "opi-probe-rs-worker")[index].clone();
                dependencies(metadata, "opi-target-catalog").push(copied);
            },
            catalog_edge,
        ),
        (
            "dev edge with another feature",
            |metadata| {
                let index = worker_test_edge(metadata);
                dependencies(metadata, "opi-probe-rs-worker")[index]["features"] =
                    serde_json::json!(["ftdi"]);
            },
            WORKER_EDGE,
        ),
        (
            "dev edge with test and another feature",
            |metadata| {
                let index = worker_test_edge(metadata);
                dependencies(metadata, "opi-probe-rs-worker")[index]["features"] =
                    serde_json::json!(["test", "ftdi"]);
            },
            WORKER_EDGE,
        ),
        (
            "dev edge without default features",
            |metadata| {
                let index = worker_test_edge(metadata);
                dependencies(metadata, "opi-probe-rs-worker")[index]["uses_default_features"] =
                    Value::from(false);
            },
            WORKER_EDGE,
        ),
        (
            "renamed dev edge",
            |metadata| {
                let index = worker_test_edge(metadata);
                dependencies(metadata, "opi-probe-rs-worker")[index]["rename"] =
                    Value::from("fake_probe_rs");
            },
            WORKER_EDGE,
        ),
        (
            "test resolved without the dev edge",
            |metadata| {
                let index = worker_test_edge(metadata);
                dependencies(metadata, "opi-probe-rs-worker").remove(index);
            },
            "BOUNDARY ERROR: probe-rs features must be exactly ",
        ),
    ];
    for (name, plant, prefix) in &cases {
        let mut metadata = base.clone();
        plant(&mut metadata);
        let file = write_metadata(
            &format!("probe-rs-test-{}", name.replace(' ', "-")),
            &metadata,
        );
        let (lines, code) = xtask(&["check-metadata", file.to_str().unwrap()]);
        assert!(
            lines.iter().any(|line| line.starts_with(prefix)),
            "{name}: no line starts with {prefix:?}: {lines:?}"
        );
        assert_eq!(code, 1, "{name}: {lines:?}");
    }
}

// Probe-rs worker reaches opi-spawn only as dev-dependency
// Normal edge alone or beside dev one refused (base checked elsewhere)
#[test]
fn a_normal_opi_spawn_edge_from_the_probe_rs_worker_is_refused() {
    let base = base_metadata();
    let dev = Value::from("dev");
    let mut turned = base.clone();
    let index = edge(&mut turned, "opi-probe-rs-worker", "opi-spawn", &dev);
    dependencies(&mut turned, "opi-probe-rs-worker")[index]["kind"] = Value::from("normal");
    let mut beside = base.clone();
    let index = edge(&mut beside, "opi-probe-rs-worker", "opi-spawn", &dev);
    let mut plain = dependencies(&mut beside, "opi-probe-rs-worker")[index].clone();
    plain["kind"] = Value::from("normal");
    plain["features"] = serde_json::json!([]);
    dependencies(&mut beside, "opi-probe-rs-worker").push(plain);
    for (name, metadata) in [
        ("worker-edge-normal", turned),
        ("worker-edge-beside", beside),
    ] {
        let file = write_metadata(name, &metadata);
        let (lines, code) = xtask(&["check-metadata", file.to_str().unwrap()]);
        assert_reported(
            &lines,
            code,
            "BOUNDARY ERROR: edges onto opi-spawn must be exactly",
        );
    }
}

// Wrong command, flag or argument count runs no check
// (exit code 2, empty stdout, usage line on stderr)
#[test]
fn a_wrong_command_or_argument_count_is_refused_with_the_usage_line() {
    let copy = copy_workspace("usage-refusal");
    let copy_arg = copy.to_str().unwrap();
    for args in [
        vec!["nope"],
        vec!["check-boundaries", "x"],
        vec!["check-boundaries", "--rooot", copy_arg],
        vec!["check-metadata", "a", "b"],
        vec![],
    ] {
        let args: Vec<String> = args.iter().map(|arg| (*arg).to_owned()).collect();
        let output = xtask::run(&args);
        assert_eq!(output.code, 2, "{args:?}: {output:?}");
        assert!(output.stdout.is_empty(), "{args:?}: {output:?}");
        assert_eq!(
            output.stderr,
            [
                "usage: cargo run -p xtask -- check-boundaries [--root <dir>] | check-metadata <file>"
            ],
            "{args:?}"
        );
    }
    fs::remove_dir_all(copy).unwrap();
}

// clippy.toml under unmarked root target is build output (skipped)
// Same file outside target is counted
#[test]
fn a_clippy_config_under_an_unmarked_build_folder_is_not_counted() {
    let copy = copy_workspace("unmarked-build-folder");
    let planted = copy.join("target/vendor/x");
    fs::create_dir_all(&planted).unwrap();
    fs::write(planted.join("clippy.toml"), "").unwrap();
    let (lines, code) = xtask(&["check-boundaries", "--root", copy.to_str().unwrap()]);
    assert_eq!(code, 0, "{lines:?}");
    assert!(
        lines.iter().any(|line| line.starts_with("BOUNDARY OK")),
        "{lines:?}"
    );
    assert!(
        !lines.iter().any(|line| line.starts_with("BOUNDARY ERROR")),
        "{lines:?}"
    );
    fs::rename(copy.join("target/vendor"), copy.join("vendor")).unwrap();
    let (lines, code) = xtask(&["check-boundaries", "--root", copy.to_str().unwrap()]);
    assert_reported(
        &lines,
        code,
        "BOUNDARY ERROR: Clippy configuration files must be exactly",
    );
    fs::remove_dir_all(copy).unwrap();
}
