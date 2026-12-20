//! Workspace boundary checks without a compiler
//!
//! check-boundaries checks the clippy spawn boundary config, not the API
//! Lints, both clippy config files, cargo metadata crate edges
//! check-metadata runs edge checks on saved metadata (same checker)

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use cargo_metadata::{CargoOpt, Dependency, DependencyKind, Metadata, MetadataCommand, Package};
use toml::{Table, Value};

const MEMBERS: &[&str] = &[
    "opi-client",
    "opi-client-test",
    "opi-crash",
    "opi-crash-resolve",
    "opi-hub",
    "opi-identity",
    "opi-os-security",
    "opi-probe-rs-worker",
    "opi-protocol",
    "opi-scripted-worker",
    "opi-spawn",
    "opi-symbols",
    "opi-target-catalog",
    "opi-test-dial",
    "opi-worker-runtime",
    "xtask",
];
const SPAWN_CRATE: &str = "opi-spawn";
const PROTOCOL_CRATE: &str = "opi-protocol";
const TEST_SUPPORT: &str = "test-support";
// The one member that allows unsafe code (in its Windows module)
const UNSAFE_CRATE: &str = "opi-os-security";
// Edge row flag of an optional dependency
const OPTIONAL: bool = true;
const NOT_OPTIONAL: bool = false;
// Edges onto opi-spawn (dependent, kind, features, optional)
// Only a dev-dependency may enable the scripted-worker test seam
const SPAWN_EDGES: &[(&str, DependencyKind, &[&str], bool)] = &[
    (
        "opi-client",
        DependencyKind::Development,
        &[TEST_SUPPORT],
        NOT_OPTIONAL,
    ),
    (
        "opi-client-test",
        DependencyKind::Development,
        &[TEST_SUPPORT],
        NOT_OPTIONAL,
    ),
    (
        "opi-crash",
        DependencyKind::Development,
        &[TEST_SUPPORT],
        NOT_OPTIONAL,
    ),
    ("opi-hub", DependencyKind::Normal, &[], NOT_OPTIONAL),
    (
        "opi-hub",
        DependencyKind::Development,
        &[TEST_SUPPORT],
        NOT_OPTIONAL,
    ),
    (
        "opi-probe-rs-worker",
        DependencyKind::Development,
        &[TEST_SUPPORT],
        NOT_OPTIONAL,
    ),
    (
        "opi-scripted-worker",
        DependencyKind::Normal,
        &[],
        NOT_OPTIONAL,
    ),
    (
        "opi-worker-runtime",
        DependencyKind::Development,
        &[TEST_SUPPORT],
        NOT_OPTIONAL,
    ),
];
const HUB_CRATE: &str = "opi-hub";
// Edges onto opi-hub (test doubles and hooks reach tests only)
const HUB_EDGES: &[(&str, DependencyKind, &[&str], bool)] = &[
    (
        "opi-client",
        DependencyKind::Development,
        &[TEST_SUPPORT],
        NOT_OPTIONAL,
    ),
    (
        "opi-client-test",
        DependencyKind::Development,
        &[TEST_SUPPORT],
        NOT_OPTIONAL,
    ),
];
const TEST_DIAL_CRATE: &str = "opi-test-dial";
// Edges onto opi-test-dial (opi-hub tests, and its test-support only)
const TEST_DIAL_EDGES: &[(&str, DependencyKind, &[&str], bool)] = &[
    ("opi-hub", DependencyKind::Normal, &[], OPTIONAL),
    ("opi-hub", DependencyKind::Development, &[], NOT_OPTIONAL),
];
// Feature list a plain build of a crate turns on
const DEFAULT_FEATURE: &str = "default";
// Rule each edge check names in its error
const DEV_ONLY_RULE: &str = "test-support only through a dev-dependency";
const TEST_DIAL_RULE: &str = "optional normal edge only behind test-support, and the dev edge";
// Approved crate map (every edge between two members)
// New internal edge changes this table and the map together
const INTERNAL_EDGES: &[(&str, &str, DependencyKind, &[&str])] = &[
    ("opi-client", "opi-crash", DependencyKind::Normal, &[]),
    (
        "opi-client",
        "opi-crash",
        DependencyKind::Development,
        &[TEST_SUPPORT],
    ),
    (
        "opi-client",
        "opi-hub",
        DependencyKind::Development,
        &[TEST_SUPPORT],
    ),
    ("opi-client", "opi-identity", DependencyKind::Normal, &[]),
    ("opi-client", "opi-protocol", DependencyKind::Normal, &[]),
    (
        "opi-client",
        "opi-spawn",
        DependencyKind::Development,
        &[TEST_SUPPORT],
    ),
    (
        "opi-client-test",
        "opi-crash",
        DependencyKind::Development,
        &[],
    ),
    (
        "opi-client-test",
        "opi-hub",
        DependencyKind::Development,
        &[TEST_SUPPORT],
    ),
    (
        "opi-client-test",
        "opi-protocol",
        DependencyKind::Normal,
        &[],
    ),
    (
        "opi-client-test",
        "opi-spawn",
        DependencyKind::Development,
        &[TEST_SUPPORT],
    ),
    ("opi-crash", "opi-os-security", DependencyKind::Normal, &[]),
    (
        "opi-crash",
        "opi-os-security",
        DependencyKind::Development,
        &[TEST_SUPPORT],
    ),
    (
        "opi-crash",
        "opi-spawn",
        DependencyKind::Development,
        &[TEST_SUPPORT],
    ),
    (
        "opi-crash-resolve",
        "opi-crash",
        DependencyKind::Normal,
        &[],
    ),
    ("opi-hub", "opi-crash", DependencyKind::Normal, &[]),
    (
        "opi-hub",
        "opi-crash",
        DependencyKind::Development,
        &[TEST_SUPPORT],
    ),
    ("opi-hub", "opi-identity", DependencyKind::Normal, &[]),
    ("opi-hub", "opi-os-security", DependencyKind::Normal, &[]),
    (
        "opi-hub",
        "opi-os-security",
        DependencyKind::Development,
        &[TEST_SUPPORT],
    ),
    ("opi-hub", "opi-protocol", DependencyKind::Normal, &[]),
    ("opi-hub", "opi-spawn", DependencyKind::Normal, &[]),
    (
        "opi-hub",
        "opi-spawn",
        DependencyKind::Development,
        &[TEST_SUPPORT],
    ),
    ("opi-hub", "opi-target-catalog", DependencyKind::Normal, &[]),
    ("opi-hub", "opi-test-dial", DependencyKind::Normal, &[]),
    ("opi-hub", "opi-test-dial", DependencyKind::Development, &[]),
    ("opi-identity", "opi-crash", DependencyKind::Normal, &[]),
    (
        "opi-probe-rs-worker",
        "opi-crash",
        DependencyKind::Normal,
        &[],
    ),
    (
        "opi-probe-rs-worker",
        "opi-protocol",
        DependencyKind::Normal,
        &[],
    ),
    (
        "opi-probe-rs-worker",
        "opi-spawn",
        DependencyKind::Development,
        &[TEST_SUPPORT],
    ),
    (
        "opi-probe-rs-worker",
        "opi-target-catalog",
        DependencyKind::Normal,
        &[],
    ),
    (
        "opi-probe-rs-worker",
        "opi-worker-runtime",
        DependencyKind::Normal,
        &[],
    ),
    (
        "opi-probe-rs-worker",
        "opi-worker-runtime",
        DependencyKind::Development,
        &[TEST_SUPPORT],
    ),
    (
        "opi-scripted-worker",
        "opi-crash",
        DependencyKind::Normal,
        &[],
    ),
    (
        "opi-scripted-worker",
        "opi-protocol",
        DependencyKind::Normal,
        &[],
    ),
    (
        "opi-scripted-worker",
        "opi-spawn",
        DependencyKind::Normal,
        &[],
    ),
    (
        "opi-scripted-worker",
        "opi-worker-runtime",
        DependencyKind::Normal,
        &[TEST_SUPPORT],
    ),
    ("opi-spawn", "opi-protocol", DependencyKind::Normal, &[]),
    ("opi-test-dial", "opi-identity", DependencyKind::Normal, &[]),
    ("opi-test-dial", "opi-protocol", DependencyKind::Normal, &[]),
    (
        "opi-worker-runtime",
        "opi-crash",
        DependencyKind::Normal,
        &[],
    ),
    (
        "opi-worker-runtime",
        "opi-protocol",
        DependencyKind::Normal,
        &[],
    ),
    (
        "opi-worker-runtime",
        "opi-spawn",
        DependencyKind::Development,
        &[TEST_SUPPORT],
    ),
];
const PROBE_RS: &str = "probe-rs";
const PROBE_RS_DEPENDENTS: &[&str] = &["opi-probe-rs-worker", "opi-target-catalog"];
const PROBE_RS_REPOSITORY: &str = "https://github.com/Rioverz/opi-engine";
// Resolved packages from probe-rs repository
const PROBE_RS_PACKAGES: &[&str] = &["probe-rs", "probe-rs-target"];
// Exact probe-rs feature set the resolve must have
const PROBE_RS_FEATURES: &[&str] = &[
    "builtin-formats",
    "builtin-targets",
    "cmsisdap_v1",
    "coredump",
    "default",
    "flate2",
    "hidapi-basic-udev",
    "object",
];
// Only extra probe-rs edge: worker dev edge for the fake probe
// Resolver 2 keeps dev features out of a normal build
const PROBE_RS_TEST_DEPENDENT: &str = "opi-probe-rs-worker";
const PROBE_RS_TEST_FEATURE: &str = "test";
const ROOT_CLIPPY: &str = "clippy.toml";
const SPAWN_CLIPPY: &str = "crates/opi-spawn/clippy.toml";
const PROCESS_KEYS: &[&str] = &["disallowed-methods", "disallowed-types"];
const DISALLOWED_METHODS: &[&str] = &[
    "std::process::Command::new",
    "std::process::Command::spawn",
    "std::process::Command::output",
    "std::process::Command::status",
    "std::os::unix::process::CommandExt::exec",
];
const DISALLOWED_TYPES: &[&str] = &["std::process::Command"];
const FORBIDDEN_LINTS: &[&str] = &["disallowed_methods", "disallowed_types"];
// Cargo build dir marker (own build dirs skipped by path, some unmarked)
// Source dirs named target still searched
const BUILD_DIRECTORY_MARKER: &str = "CACHEDIR.TAG";
const BUILD_DIRECTORY_ENV: &str = "CARGO_TARGET_DIR";
const DEFAULT_BUILD_DIRECTORY: &str = "target";

/// Output and exit code of one xtask command
#[derive(Debug)]
pub struct Output {
    pub stdout: Vec<String>,
    pub stderr: Vec<String>,
    /// Exit code (0 pass, 1 boundary error, 2 usage error)
    pub code: u8,
}

/// Run one xtask command
///
///   args: arguments without program name
///   check-boundaries checks this workspace, or --root dir
pub fn run(args: &[String]) -> Output {
    let mut checker = Checker::default();
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("xtask lives inside the workspace")
        .to_path_buf();
    match args {
        [command] if command == "check-boundaries" => checker.run(&root),
        [command, flag, dir] if command == "check-boundaries" && flag == "--root" => {
            checker.run(Path::new(dir));
        }
        [command, file] if command == "check-metadata" => {
            match read_toml(&root.join("Cargo.toml"))
                .and_then(|manifest| {
                    probe_rs_revision(&manifest)
                        .map(|revision| (revision, workspace_lints(&manifest)))
                })
                .and_then(|(revision, lints)| {
                    fs::read_to_string(file)
                        .map_err(|error| error.to_string())
                        .and_then(|json| {
                            MetadataCommand::parse(json).map_err(|error| error.to_string())
                        })
                        .map(|metadata| (metadata, revision, lints))
                }) {
                Ok((metadata, revision, lints)) => {
                    checker.check_metadata(&metadata, &revision, lints.as_ref());
                }
                Err(error) => checker
                    .errors
                    .push(format!("cannot read cargo metadata {file}: {error}")),
            }
        }
        _ => {
            return Output {
                stdout: Vec::new(),
                stderr: vec![
                    "usage: cargo run -p xtask -- check-boundaries [--root <dir>] | check-metadata <file>"
                        .to_owned(),
                ],
                code: 2,
            };
        }
    }
    let mut stdout: Vec<String> = checker
        .errors
        .iter()
        .map(|error| format!("BOUNDARY ERROR: {error}"))
        .collect();
    let code = if checker.errors.is_empty() {
        stdout.push(format!("BOUNDARY OK: {} checks", checker.checks));
        0
    } else {
        1
    };
    Output {
        stdout,
        stderr: Vec::new(),
        code,
    }
}

/// Load cargo metadata as the boundary check does
///
/// All features, offline against the lockfile
pub fn workspace_metadata(root: &Path) -> Result<Metadata, cargo_metadata::Error> {
    MetadataCommand::new()
        .manifest_path(root.join("Cargo.toml"))
        .features(CargoOpt::AllFeatures)
        .other_options(vec!["--frozen".to_owned()])
        .exec()
}

#[derive(Default)]
struct Checker {
    checks: usize,
    errors: Vec<String>,
}

// Lints table of the workspace manifest
fn workspace_lints(manifest: &Table) -> Option<Value> {
    manifest.get("workspace")?.get("lints").cloned()
}

// What a member lint table must say
fn lint_rule(member: &str) -> &'static str {
    if member == UNSAFE_CRATE {
        "the workspace lints with unsafe_code and undocumented_unsafe_blocks denied"
    } else {
        "exactly [lints] workspace = true"
    }
}

// Lint table a member must declare (one crate may use unsafe)
fn expected_lints(member: &str, workspace: Option<&Value>) -> Value {
    if member != UNSAFE_CRATE {
        let mut inherited = Table::new();
        inherited.insert("workspace".into(), Value::Boolean(true));
        return Value::Table(inherited);
    }
    let mut lints = workspace.cloned().unwrap_or(Value::Table(Table::new()));
    if let Value::Table(groups) = &mut lints {
        for (group, lint) in [
            ("rust", "unsafe_code"),
            ("clippy", "undocumented_unsafe_blocks"),
        ] {
            if let Value::Table(table) = groups
                .entry(group)
                .or_insert_with(|| Value::Table(Table::new()))
            {
                table.insert(lint.into(), Value::from("deny"));
            }
        }
    }
    lints
}

impl Checker {
    fn expect(&mut self, passed: bool, message: impl FnOnce() -> String) {
        self.checks += 1;
        if !passed {
            self.errors.push(message());
        }
    }

    fn run(&mut self, root: &Path) {
        let root_manifest = match read_toml(&root.join("Cargo.toml")) {
            Ok(table) => table,
            Err(error) => return self.errors.push(error),
        };
        let revision = match probe_rs_revision(&root_manifest) {
            Ok(revision) => revision,
            Err(error) => return self.errors.push(error),
        };
        self.check_workspace_lints(&root_manifest);
        for table in ["patch", "replace"] {
            self.expect(!root_manifest.contains_key(table), || {
                format!("the workspace manifest must not have a [{table}] table")
            });
        }
        self.check_clippy_configs(root);
        match workspace_metadata(root) {
            Ok(metadata) => {
                self.check_metadata(
                    &metadata,
                    &revision,
                    workspace_lints(&root_manifest).as_ref(),
                );
            }
            Err(error) => self.errors.push(format!("cargo metadata failed: {error}")),
        }
    }

    fn check_workspace_lints(&mut self, manifest: &Table) {
        let lints = manifest
            .get("workspace")
            .and_then(|workspace| workspace.get("lints"));
        let level = |group: &str, lint: &str| {
            lints
                .and_then(|lints| lints.get(group))
                .and_then(|group| group.get(lint))
                .cloned()
        };
        self.expect(
            level("rust", "unsafe_code") == Some(Value::from("forbid")),
            || "workspace.lints.rust.unsafe_code must be \"forbid\"".into(),
        );
        let clippy = lints
            .and_then(|lints| lints.get("clippy"))
            .and_then(Value::as_table)
            .cloned()
            .unwrap_or_default();
        let other_priority = clippy
            .iter()
            .filter(|(name, _)| !FORBIDDEN_LINTS.contains(&name.as_str()))
            .map(|(_, value)| priority(value))
            .max()
            .unwrap_or(0);
        for lint in FORBIDDEN_LINTS {
            let value = clippy.get(*lint);
            let forbidden =
                value.and_then(|value| value.get("level")) == Some(&Value::from("forbid"));
            let outranks = value.is_some_and(|value| priority(value) > other_priority);
            self.expect(forbidden && outranks, || {
                format!(
                    "workspace.lints.clippy.{lint} must be forbid with a priority above {other_priority}"
                )
            });
        }
    }

    fn check_clippy_configs(&mut self, root: &Path) {
        let found = clippy_configs(root, &build_directories(root));
        let expected: BTreeSet<String> = [ROOT_CLIPPY, SPAWN_CLIPPY].map(String::from).into();
        self.expect(found == expected, || {
            format!("Clippy configuration files must be exactly {expected:?}, found {found:?}")
        });
        let (Ok(root_config), Ok(spawn_config)) = (
            read_toml(&root.join(ROOT_CLIPPY)),
            read_toml(&root.join(SPAWN_CLIPPY)),
        ) else {
            return self
                .errors
                .push("cannot read both Clippy configuration files".into());
        };
        let methods = disallowed_paths(&root_config, "disallowed-methods");
        for path in DISALLOWED_METHODS {
            self.expect(methods.contains(*path), || {
                format!("{ROOT_CLIPPY} does not disallow method {path}")
            });
        }
        let types = disallowed_paths(&root_config, "disallowed-types");
        for path in DISALLOWED_TYPES {
            self.expect(types.contains(*path), || {
                format!("{ROOT_CLIPPY} does not disallow type {path}")
            });
        }
        for key in PROCESS_KEYS {
            self.expect(
                spawn_config.get(*key) == Some(&Value::Array(Vec::new())),
                || format!("{SPAWN_CLIPPY} must set {key} to an empty list"),
            );
        }
        let without_process = |config: &Table| -> Table {
            config
                .iter()
                .filter(|(key, _)| !PROCESS_KEYS.contains(&key.as_str()))
                .map(|(key, value)| (key.clone(), value.clone()))
                .collect()
        };
        self.expect(
            without_process(&root_config) == without_process(&spawn_config),
            || format!("{SPAWN_CLIPPY} must repeat every non-process setting of {ROOT_CLIPPY}"),
        );
    }

    fn check_metadata(&mut self, metadata: &Metadata, revision: &str, lints: Option<&Value>) {
        let members: Vec<_> = metadata
            .packages
            .iter()
            .filter(|package| metadata.workspace_members.contains(&package.id))
            .collect();
        let names: BTreeSet<String> = members
            .iter()
            .map(|package| package.name.to_string())
            .collect();
        let expected: BTreeSet<String> = MEMBERS.iter().map(|name| (*name).to_owned()).collect();
        self.expect(names == expected, || {
            format!("workspace members must be exactly {expected:?}, found {names:?}")
        });

        for package in &members {
            let declared = read_toml(package.manifest_path.as_std_path())
                .ok()
                .and_then(|manifest| manifest.get("lints").cloned());
            let expected = expected_lints(package.name.as_str(), lints);
            self.expect(declared == Some(expected), || {
                format!("{} must declare {}", package.name, lint_rule(&package.name))
            });
            let script_or_macro = package
                .targets
                .iter()
                .any(|target| target.is_custom_build() || target.is_proc_macro());
            self.expect(!script_or_macro, || {
                format!(
                    "{} must not have a build script or proc-macro target",
                    package.name
                )
            });
            self.expect(package.publish.as_ref().is_some_and(Vec::is_empty), || {
                format!("{} must declare publish = false", package.name)
            });
        }

        let dependents = |dependency: &str| -> BTreeSet<String> {
            members
                .iter()
                .filter(|package| {
                    package
                        .dependencies
                        .iter()
                        .any(|edge| edge.name == dependency)
                })
                .map(|package| package.name.to_string())
                .collect()
        };
        self.check_test_support_edges(&members, SPAWN_CRATE, SPAWN_EDGES, DEV_ONLY_RULE);
        self.check_test_support_edges(&members, HUB_CRATE, HUB_EDGES, DEV_ONLY_RULE);
        self.check_test_support_edges(&members, TEST_DIAL_CRATE, TEST_DIAL_EDGES, TEST_DIAL_RULE);
        self.check_test_dial_features(&members);
        self.check_internal_edges(&members);
        let probe_rs_dependents = dependents(PROBE_RS);
        self.expect(
            probe_rs_dependents == PROBE_RS_DEPENDENTS.iter().map(|name| (*name).to_owned()).collect(),
            || format!("probe-rs dependents must stay {PROBE_RS_DEPENDENTS:?}, found {probe_rs_dependents:?}"),
        );
        self.check_spawn_dependencies(&members);

        self.check_probe_rs_source(metadata, &members, revision);

        let Some(resolve) = &metadata.resolve else {
            return self
                .errors
                .push("cargo metadata returned no dependency resolution".into());
        };
        for node in &resolve.nodes {
            let Some(package) = metadata
                .packages
                .iter()
                .find(|package| package.id == node.id)
            else {
                continue;
            };
            if package.name.as_str() == PROBE_RS {
                let features: BTreeSet<&str> = node
                    .features
                    .iter()
                    .map(|feature| feature.as_str())
                    .collect();
                let mut expected: BTreeSet<&str> = PROBE_RS_FEATURES.iter().copied().collect();
                // cargo metadata unifies dev features into the resolve
                if has_probe_rs_test_edge(&members) {
                    expected.insert(PROBE_RS_TEST_FEATURE);
                }
                self.expect(features == expected, || {
                    format!("probe-rs features must be exactly {expected:?}, found {features:?}")
                });
            }
            if package.name.as_str() == "tokio" {
                let process = node
                    .features
                    .iter()
                    .any(|feature| feature.as_str() == "process");
                self.expect(!process, || {
                    "tokio's process feature must stay disabled".into()
                });
            }
        }
    }
}

impl Checker {
    fn check_test_support_edges(
        &mut self,
        members: &[&Package],
        dependency: &str,
        expected: &[(&str, DependencyKind, &[&str], bool)],
        rule: &str,
    ) {
        let edges: BTreeSet<(String, String, Vec<String>, bool)> = members
            .iter()
            .flat_map(|package| {
                package
                    .dependencies
                    .iter()
                    .filter(|edge| edge.name == dependency)
                    .map(|edge| {
                        let mut features = edge.features.clone();
                        features.sort();
                        (
                            package.name.to_string(),
                            format!("{:?}", edge.kind),
                            features,
                            edge.optional,
                        )
                    })
            })
            .collect();
        let expected_edges: BTreeSet<(String, String, Vec<String>, bool)> = expected
            .iter()
            .map(|(name, kind, features, optional)| {
                (
                    (*name).to_owned(),
                    format!("{kind:?}"),
                    features
                        .iter()
                        .map(|feature| (*feature).to_owned())
                        .collect(),
                    *optional,
                )
            })
            .collect();
        self.expect(edges == expected_edges, || {
            format!(
                "edges onto {dependency} must be exactly {expected_edges:?} ({rule}), found {edges:?}"
            )
        });
    }

    // Only opi-hub test-support holds the dial, default never reaches it
    // (so a plain opi-hub build never compiles the test dial)
    fn check_test_dial_features(&mut self, members: &[&Package]) {
        let Some(hub) = members
            .iter()
            .find(|package| package.name.as_str() == HUB_CRATE)
        else {
            return;
        };
        let dial = format!("dep:{TEST_DIAL_CRATE}");
        let holders: BTreeSet<&str> = hub
            .features
            .iter()
            .filter(|(_, entries)| entries.contains(&dial))
            .map(|(name, _)| name.as_str())
            .collect();
        self.expect(holders == BTreeSet::from([TEST_SUPPORT]), || {
            format!("only {HUB_CRATE}'s {TEST_SUPPORT} may hold {dial}, found {holders:?}")
        });
        // Each entry default reaches, through every named feature it lists
        let mut reached: BTreeSet<&str> = BTreeSet::new();
        let mut next: Vec<&str> = hub
            .features
            .get(DEFAULT_FEATURE)
            .into_iter()
            .flatten()
            .map(String::as_str)
            .collect();
        while let Some(entry) = next.pop() {
            if reached.insert(entry)
                && let Some(entries) = hub.features.get(entry)
            {
                next.extend(entries.iter().map(String::as_str));
            }
        }
        let shipped: BTreeSet<&str> = reached
            .into_iter()
            .filter(|entry| *entry == TEST_SUPPORT || *entry == dial)
            .collect();
        self.expect(shipped.is_empty(), || {
            format!(
                "{HUB_CRATE}'s default features must not reach {TEST_SUPPORT} or {dial}, found {shipped:?}"
            )
        });
    }

    // opi-spawn deps: opi-protocol only (normal, no features)
    // (so no other library reaches the process boundary)
    fn check_spawn_dependencies(&mut self, members: &[&Package]) {
        let found: Vec<_> = members
            .iter()
            .filter(|package| package.name.as_str() == SPAWN_CRATE)
            .flat_map(|package| &package.dependencies)
            .map(|dependency| {
                (
                    dependency.name.as_str(),
                    dependency.kind,
                    dependency.features.is_empty(),
                )
            })
            .collect();
        self.expect(found == [(PROTOCOL_CRATE, DependencyKind::Normal, true)], || {
            format!("{SPAWN_CRATE} must depend only on {PROTOCOL_CRATE} (normal, no features), found {found:?}")
        });
    }

    // Match member edges and INTERNAL_EDGES both ways (error per edge)
    // Wrong kind or features shows as one missing and one extra
    fn check_internal_edges(&mut self, members: &[&Package]) {
        let names: BTreeSet<String> = members
            .iter()
            .map(|package| package.name.to_string())
            .collect();
        let found: BTreeSet<(String, String, String, Vec<String>)> = members
            .iter()
            .flat_map(|package| {
                package
                    .dependencies
                    .iter()
                    .filter(|edge| names.contains(edge.name.as_str()))
                    .map(|edge| {
                        let mut features = edge.features.clone();
                        features.sort();
                        (
                            package.name.to_string(),
                            edge.name.clone(),
                            format!("{:?}", edge.kind),
                            features,
                        )
                    })
            })
            .collect();
        let table: BTreeSet<(String, String, String, Vec<String>)> = INTERNAL_EDGES
            .iter()
            .map(|(dependent, dependency, kind, features)| {
                (
                    (*dependent).to_owned(),
                    (*dependency).to_owned(),
                    format!("{kind:?}"),
                    features
                        .iter()
                        .map(|feature| (*feature).to_owned())
                        .collect(),
                )
            })
            .collect();
        self.checks += 1;
        for (dependent, dependency, kind, features) in found.difference(&table) {
            self.errors.push(format!(
                "internal edge not in the table: {dependent} -> {dependency} ({kind}, {features:?})"
            ));
        }
        for (dependent, dependency, kind, features) in table.difference(&found) {
            self.errors.push(format!(
                "internal edge in the table but not in the workspace: {dependent} -> {dependency} ({kind}, {features:?})"
            ));
        }
    }

    // Authorized fork must be the source Cargo resolved
    // (path, other repo, branch or patch changes the source string)
    fn check_probe_rs_source(&mut self, metadata: &Metadata, members: &[&Package], revision: &str) {
        let requested = format!("git+{PROBE_RS_REPOSITORY}?rev={revision}");
        let resolved = format!("{requested}#{revision}");
        let probe_rs_count = metadata
            .packages
            .iter()
            .filter(|package| package.name.as_str() == PROBE_RS)
            .count();
        self.expect(probe_rs_count == 1, || {
            format!("exactly one {PROBE_RS} package must be resolved, found {probe_rs_count}")
        });
        for package in &metadata.packages {
            let source = package.source.as_ref().map(ToString::to_string);
            let from_repository = source
                .as_deref()
                .is_some_and(|source| source.contains("github.com/Rioverz/opi-engine"));
            if PROBE_RS_PACKAGES.contains(&package.name.as_str()) || from_repository {
                self.expect(source.as_deref() == Some(resolved.as_str()), || {
                    format!(
                        "{} must resolve from {resolved}, found {}",
                        package.name,
                        source.as_deref().unwrap_or("a path source")
                    )
                });
            }
        }
        for package in members {
            for edge in package
                .dependencies
                .iter()
                .filter(|edge| edge.name == PROBE_RS)
            {
                let source = edge.source.as_ref().map(ToString::to_string);
                self.expect(source.as_deref() == Some(requested.as_str()), || {
                    format!(
                        "{} must request {PROBE_RS} from {requested}, found {}",
                        package.name,
                        source.as_deref().unwrap_or("a path source")
                    )
                });
                let plain = edge.features.is_empty()
                    && edge.uses_default_features
                    && edge.rename.is_none()
                    && edge.kind == DependencyKind::Normal;
                self.expect(
                    plain || is_probe_rs_test_edge(package, edge),
                    || {
                        format!(
                            "{} must use {PROBE_RS} as a plain normal dependency without feature or rename overrides",
                            package.name
                        )
                    },
                );
            }
        }
    }
}

// Worker dev edge onto probe-rs with exactly the test feature
// Default features on, no rename (source checked with every edge)
fn is_probe_rs_test_edge(package: &Package, edge: &Dependency) -> bool {
    package.name.as_str() == PROBE_RS_TEST_DEPENDENT
        && edge.name == PROBE_RS
        && edge.kind == DependencyKind::Development
        && edge.features == [PROBE_RS_TEST_FEATURE]
        && edge.uses_default_features
        && edge.rename.is_none()
}

fn has_probe_rs_test_edge(members: &[&Package]) -> bool {
    members.iter().any(|package| {
        package
            .dependencies
            .iter()
            .any(|edge| is_probe_rs_test_edge(package, edge))
    })
}

fn priority(value: &Value) -> i64 {
    value
        .get("priority")
        .and_then(Value::as_integer)
        .unwrap_or(0)
}

fn disallowed_paths(config: &Table, key: &str) -> BTreeSet<String> {
    config
        .get(key)
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|entry| match entry {
            Value::String(path) => Some(path.clone()),
            entry => entry.get("path").and_then(Value::as_str).map(String::from),
        })
        .collect()
}

// Pinned fork revision (rev of workspace probe-rs dependency)
fn probe_rs_revision(manifest: &Table) -> Result<String, String> {
    manifest
        .get("workspace")
        .and_then(|workspace| workspace.get("dependencies"))
        .and_then(|dependencies| dependencies.get(PROBE_RS))
        .and_then(|probe_rs| probe_rs.get("rev"))
        .and_then(Value::as_str)
        .map(String::from)
        .ok_or_else(|| format!("the workspace manifest pins no {PROBE_RS} rev"))
}

fn read_toml(path: &Path) -> Result<Table, String> {
    let text = fs::read_to_string(path).map_err(|error| format!("{}: {error}", path.display()))?;
    toml::from_str(&text).map_err(|error| format!("{}: {error}", path.display()))
}

// Build dirs (target under root, plus CARGO_TARGET_DIR when set)
fn build_directories(root: &Path) -> Vec<PathBuf> {
    let mut directories = vec![root.join(DEFAULT_BUILD_DIRECTORY)];
    if let Some(directory) = std::env::var_os(BUILD_DIRECTORY_ENV) {
        directories.push(root.join(directory));
    }
    directories
}

fn clippy_configs(root: &Path, build: &[PathBuf]) -> BTreeSet<String> {
    let mut found = BTreeSet::new();
    collect_clippy_configs(root, build, root, &mut found);
    found
}

fn collect_clippy_configs(
    root: &Path,
    build: &[PathBuf],
    directory: &Path,
    found: &mut BTreeSet<String>,
) {
    let Ok(entries) = fs::read_dir(directory) else {
        return;
    };
    for entry in entries.flatten() {
        let path: PathBuf = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        if path.is_dir() {
            let skipped = name == ".git"
                || build.contains(&path)
                || path.join(BUILD_DIRECTORY_MARKER).is_file();
            if !skipped {
                collect_clippy_configs(root, build, &path, found);
            }
        } else if name == "clippy.toml" || name == ".clippy.toml" {
            let relative = path.strip_prefix(root).unwrap_or(&path);
            found.insert(relative.to_string_lossy().replace('\\', "/"));
        }
    }
}

#[cfg(test)]
mod tests;
