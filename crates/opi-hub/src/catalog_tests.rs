use super::*;
use std::fs;
use std::time::{SystemTime, UNIX_EPOCH};

const USER_DEBUG: &str =
    include_str!("../../opi-target-catalog/tests/fixtures/catalog/user-debug-only.yaml");
const CORRECTED: &str =
    include_str!("../../opi-target-catalog/tests/fixtures/catalog/corrected-family.yaml");
const MALFORMED: &str =
    include_str!("../../opi-target-catalog/tests/fixtures/catalog/malformed.yaml");
const CONFLICTING: &str =
    include_str!("../../opi-target-catalog/tests/fixtures/catalog/conflicting.yaml");
const USER_FLASH: &str =
    include_str!("../../opi-target-catalog/tests/fixtures/catalog/user-flash-capable.yaml");

fn scratch(label: &str) -> PathBuf {
    let unique = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!("opi-hub-catalog-{label}-{unique}"))
}

fn config(user_target_dir: PathBuf) -> CatalogConfig {
    CatalogConfig { user_target_dir }
}

fn user_directory(label: &str, files: &[(&str, &str)]) -> PathBuf {
    let directory = scratch(label);
    fs::create_dir_all(&directory).unwrap();
    for (name, contents) in files {
        fs::write(directory.join(name), contents).unwrap();
    }
    directory
}

fn env(pairs: &[(&str, &str)]) -> BTreeMap<String, OsString> {
    pairs
        .iter()
        .map(|(name, value)| ((*name).to_owned(), OsString::from(value)))
        .collect()
}

fn absolute_path(name: &str) -> PathBuf {
    std::env::temp_dir().join(name)
}

#[test]
fn settings_take_cli_then_environment_then_default() {
    let cli_user = absolute_path("cli-user");
    let env_user = absolute_path("env-user");
    let local = absolute_path("local");
    let xdg = absolute_path("xdg");
    let environment = env(&[
        (USER_TARGET_DIR_ENV, env_user.to_str().unwrap()),
        ("LOCALAPPDATA", local.to_str().unwrap()),
    ]);
    let flag = CatalogSettings {
        user_target_dir: Some(cli_user.clone()),
    };
    assert_eq!(
        CatalogConfig::resolve(flag, &environment, HostPlatform::Windows).unwrap(),
        CatalogConfig {
            user_target_dir: cli_user,
        }
    );
    assert_eq!(
        CatalogConfig::resolve(
            CatalogSettings::default(),
            &environment,
            HostPlatform::Windows
        )
        .unwrap(),
        CatalogConfig {
            user_target_dir: env_user,
        }
    );
    let defaults = env(&[
        ("LOCALAPPDATA", local.to_str().unwrap()),
        ("XDG_DATA_HOME", xdg.to_str().unwrap()),
        ("HOME", local.to_str().unwrap()),
    ]);
    assert_eq!(
        CatalogConfig::resolve(CatalogSettings::default(), &defaults, HostPlatform::Windows)
            .unwrap()
            .user_target_dir,
        local.join("OPI").join("targets")
    );
    assert_eq!(
        CatalogConfig::resolve(CatalogSettings::default(), &defaults, HostPlatform::Linux)
            .unwrap()
            .user_target_dir,
        xdg.join("opi").join("targets")
    );
}

#[test]
fn missing_or_relative_settings_fail_with_the_flag_to_use() {
    let no_home = CatalogConfig::resolve(
        CatalogSettings::default(),
        &BTreeMap::new(),
        HostPlatform::Linux,
    )
    .unwrap_err();
    assert!(matches!(no_home, CatalogStartupError::UserDirectory(_)));
    assert!(no_home.to_string().contains("--user-target-dir"));
    for user in [PathBuf::from("relative/user"), PathBuf::new()] {
        let settings = CatalogSettings {
            user_target_dir: Some(user),
        };
        assert!(matches!(
            CatalogConfig::resolve(settings, &BTreeMap::new(), HostPlatform::Linux),
            Err(CatalogStartupError::NotAbsolute { .. })
        ));
    }
}

#[test]
fn missing_user_directory_lists_built_ins_without_creating_it() {
    let directory = scratch("missing");
    let catalog = HubTargetCatalog::load(&config(directory.clone())).unwrap();
    let entries = catalog.list_targets().unwrap();
    assert!(!directory.exists());
    assert_eq!(catalog.warnings(), Vec::<String>::new());
    assert!(!entries.is_empty());
    assert!(
        entries
            .iter()
            .all(|entry| entry.provenance == TargetProvenance::Builtin)
    );
    assert_eq!(catalog.list_targets().unwrap(), entries);
}

#[test]
fn user_and_correction_provenance_reach_the_public_entries() {
    let directory = user_directory("sources", &[("a.yaml", USER_DEBUG), ("b.yaml", CORRECTED)]);
    let before: Vec<(PathBuf, Vec<u8>)> = ["a.yaml", "b.yaml"]
        .iter()
        .map(|name| {
            (
                directory.join(name),
                fs::read(directory.join(name)).unwrap(),
            )
        })
        .collect();
    let entries = HubTargetCatalog::load(&config(directory.clone()))
        .unwrap()
        .list_targets()
        .unwrap();
    let find = |target: &str| entries.iter().find(|entry| entry.target == target).unwrap();
    assert_eq!(find("OPI-USER-DEBUG").provenance, TargetProvenance::User);
    assert_eq!(
        find("STM32F072RB").provenance,
        TargetProvenance::OpiCorrection
    );
    assert_eq!(find("STM32F030C8").provenance, TargetProvenance::Builtin);
    for (path, bytes) in before {
        assert_eq!(fs::read(path).unwrap(), bytes);
    }
    fs::remove_dir_all(directory).unwrap();
}

// Load error names the user directory and the catalog error
#[test]
fn the_load_error_names_the_user_directory() {
    let user = absolute_path("user-targets");
    let error = CatalogStartupError::Load {
        user_target_dir: user.clone(),
        source: Box::new(TargetError::NoBuiltinTargets),
    };
    assert_eq!(
        error.to_string(),
        format!(
            "target catalog did not load (user targets {}): \
             pinned probe-rs was built without built-in targets; reinstall OPI",
            user.display()
        )
    );
}

#[test]
fn bad_user_family_files_are_skipped_with_a_warning_and_the_rest_load() {
    let renamed = |family: &str, target: &str| {
        USER_DEBUG
            .replace("OPI User Debug Family", family)
            .replace("OPI-USER-DEBUG", target)
    };
    let incomplete = format!(
        "{}    flash_algorithms:\n      - opi-missing-algorithm\n",
        renamed("OPI Incomplete Family", "OPI-INCOMPLETE")
    );
    let directory = user_directory(
        "bad-families",
        &[
            ("good.yaml", USER_DEBUG),
            ("incomplete.yaml", &incomplete),
            ("malformed.yaml", MALFORMED),
            ("conflicting.yaml", CONFLICTING),
            ("clash.yaml", &renamed("OPI Clash Family", "stm32f072rb")),
        ],
    );
    let catalog = HubTargetCatalog::load(&config(directory.clone())).unwrap();
    let targets: Vec<String> = catalog
        .list_targets()
        .unwrap()
        .into_iter()
        .map(|entry| entry.target)
        .collect();
    assert!(targets.iter().any(|target| target == "OPI-USER-DEBUG"));
    assert!(
        !targets
            .iter()
            .any(|target| target == "OPI-INCOMPLETE" || target == "OPI-CONFLICT")
    );
    assert_eq!(
        targets
            .iter()
            .filter(|target| target.eq_ignore_ascii_case("stm32f072rb"))
            .count(),
        1
    );
    for (file, problem) in [
        ("incomplete.yaml", "opi-missing-algorithm"),
        ("malformed.yaml", "is not valid YAML: "),
        ("conflicting.yaml", "OPI-CONFLICT"),
        (
            "clash.yaml",
            "target stm32f072rb belongs to family STM32F0 Series",
        ),
    ] {
        let lines = warnings_naming(&catalog, file);
        assert!(
            lines.len() == 1
                && lines[0].contains(problem)
                && lines[0].ends_with("; correct the field or remove the file"),
            "{file}: {lines:?}"
        );
    }
    assert!(warnings_naming(&catalog, "good.yaml").is_empty());
    fs::remove_dir_all(directory).unwrap();
}

// Skip warnings naming file
fn warnings_naming(catalog: &HubTargetCatalog, file: &str) -> Vec<String> {
    catalog
        .warnings()
        .into_iter()
        .filter(|line| line.starts_with("skipped ") && line.contains(file))
        .collect()
}

// Startup warnings list skips, then notes
#[test]
fn notes_come_after_the_skips() {
    let corrected = CORRECTED.replacen(
        "name: STM32F0 Series\n",
        "name: STM32F0 Series\nmanufacturer:\n  id: 0x20\n  cc: 0x0\n",
        1,
    );
    // Name note file to sort first, so path order alone fails
    let directory = user_directory(
        "noted",
        &[
            ("a-corrected.yaml", &corrected),
            ("z-malformed.yaml", MALFORMED),
        ],
    );
    let catalog = HubTargetCatalog::load(&config(directory.clone())).unwrap();
    let warnings = catalog.warnings();
    assert!(
        warnings.len() == 2
            && warnings[0].starts_with("skipped ")
            && warnings[0].contains("z-malformed.yaml")
            && warnings[1]
                == format!(
                    "note {}: manufacturer is ignored in a correction; \
                         the built-in family's is kept",
                    directory.join("a-corrected.yaml").display()
                ),
        "{warnings:?}"
    );
    fs::remove_dir_all(directory).unwrap();
}

#[test]
fn public_entries_carry_no_executable_catalog_data() {
    let entries = HubTargetCatalog::load(&config(scratch("keys")))
        .unwrap()
        .list_targets()
        .unwrap();
    for entry in &entries {
        let encoded = serde_json::to_value(entry).unwrap();
        let mut keys: Vec<&str> = encoded
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        keys.sort_unstable();
        assert_eq!(keys, ["family", "provenance", "target"]);
    }
}

// Catalog with no lookup of its own matches its list in any case
#[test]
fn the_default_lookup_takes_a_listed_name_in_any_case() {
    let entry = |target: &str| TargetCatalogEntry {
        target: target.to_owned(),
        family: "OPI Family".to_owned(),
        provenance: TargetProvenance::Builtin,
    };
    let catalog = StaticTargetCatalog::new(vec![entry("OPI-ONE"), entry("OPI-Two")]);
    assert_eq!(
        catalog.find_target("opi-tWO").unwrap(),
        Some((entry("OPI-Two"), "OPI-Two".to_owned()))
    );
    assert_eq!(catalog.find_target("OPI-THREE").unwrap(), None);
}

// Output-only enums whose Unknown only a reader makes
const READ_ONLY_UNKNOWN: [&str; 6] = [
    "TargetProvenance",
    "IdentityConfidence",
    "IdentityWarning",
    "LogSink",
    "SinkStopReason",
    "LogHealth",
];

// Test code no cfg(test) mod declares (hub part of the guard list)
const TEST_SUPPORT_FILES: [&str; 4] = [
    "catalog_tests.rs",
    "main_tests.rs",
    "sessions/scripted.rs",
    "sessions/test_driver.rs",
];

fn rust_files(dir: &Path, files: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            rust_files(&path, files);
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            files.push(path);
        }
    }
}

// Files a cfg(test) mod in path declares (missed form stays checked)
// Beside lib.rs, main.rs or mod.rs, else in folder named after file
fn declared_test_files(path: &Path, code: &str) -> Vec<PathBuf> {
    let stem = path.file_stem().unwrap().to_str().unwrap();
    let parent = if ["lib", "main", "mod"].contains(&stem) {
        path.parent().unwrap().to_path_buf()
    } else {
        path.parent().unwrap().join(stem)
    };
    code.split("#[cfg(test)]")
        .skip(1)
        .filter_map(|after| {
            let after = after.trim_start();
            let after = after
                .strip_prefix("pub(crate) ")
                .or_else(|| after.strip_prefix("pub(super) "))
                .or_else(|| after.strip_prefix("pub "))
                .unwrap_or(after);
            let (name, _) = after.strip_prefix("mod ")?.split_once(';')?;
            name.chars()
                .all(|c| c.is_alphanumeric() || c == '_')
                .then(|| parent.join(format!("{name}.rs")))
        })
        .collect()
}

// No non-test opi-hub source builds or imports Unknown of read-only enum
// Import check keeps a bare Unknown from hiding one
#[test]
fn the_hub_never_writes_an_unknown_value() {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    rust_files(&src, &mut files);
    let mut tests: Vec<PathBuf> = TEST_SUPPORT_FILES
        .iter()
        .map(|file| src.join(file))
        .collect();
    for path in &files {
        tests.extend(declared_test_files(
            path,
            &fs::read_to_string(path).unwrap(),
        ));
    }
    let checked: Vec<&PathBuf> = files.iter().filter(|path| !tests.contains(path)).collect();
    for needed in [
        "resolve.rs",
        "sessions/operation.rs",
        "rpc/hub.rs",
        "lifecycle.rs",
    ] {
        assert!(
            checked.contains(&&src.join(needed)),
            "{needed} is not checked"
        );
    }
    for skipped in [
        "catalog_tests.rs",
        "lifecycle/tests.rs",
        "rpc/tests.rs",
        "sessions/tests.rs",
    ] {
        assert!(
            !checked.contains(&&src.join(skipped)),
            "{skipped} is checked"
        );
    }
    for path in checked {
        let code = fs::read_to_string(path).unwrap();
        for name in READ_ONLY_UNKNOWN {
            let built = format!("{name}::Unknown(");
            assert!(!code.contains(&built), "{} builds {built}", path.display());
            assert!(
                !code.contains(&format!("{name}::*")),
                "{} imports every variant of {name}",
                path.display()
            );
            let braced = format!("{name}::{{");
            for (at, _) in code.match_indices(&braced) {
                let list = &code[at + braced.len()..];
                let list = &list[..list.find('}').unwrap_or(list.len())];
                assert!(
                    !list.contains("Unknown"),
                    "{} imports {name}::Unknown",
                    path.display()
                );
            }
        }
    }
}

// Service hands hub the failing catalog user files (default none)
#[test]
fn the_service_reads_failing_user_files_by_lower_cased_target() {
    let failing = USER_FLASH
        .replace("OPI-USER-FLASH", "OPI-USER-BAD")
        .replace("OPI User Flash Family", "OPI User Bad Family")
        .replacen(
            "    default: true\n",
            "    default: true\n    load_address: 0x30000000\n",
            1,
        )
        .replacen("      page_size: 0x100\n", "      page_size: 0x0\n", 1);
    let directory = user_directory(
        "user-file-checks",
        &[("bad.yaml", failing.as_str()), ("good.yaml", USER_FLASH)],
    );
    let catalog: Box<dyn TargetCatalogService> =
        Box::new(HubTargetCatalog::load(&config(directory.clone())).unwrap());
    let reports = catalog.user_file_reports();
    fs::remove_dir_all(directory).unwrap();
    assert_eq!(reports.keys().collect::<Vec<_>>(), ["opi-user-bad"]);
    let report = &reports["opi-user-bad"];
    assert_eq!(report.variant, "OPI-USER-BAD");
    assert!(report.path.ends_with("bad.yaml"), "{report:?}");
    let checks: Vec<UserFileCheck> = report
        .failures
        .iter()
        .map(|failure| failure.check)
        .collect();
    assert_eq!(
        checks,
        [
            UserFileCheck::AlgorithmOutsideRam,
            UserFileCheck::SectorsDoNotTile
        ]
    );
    let checks: Vec<_> = checks.into_iter().map(wire_check).collect();
    assert_eq!(
        checks,
        [
            opi_protocol::UserFileCheck::AlgorithmOutsideRam,
            opi_protocol::UserFileCheck::SectorsDoNotTile
        ]
    );
    assert_eq!(
        wire_check(UserFileCheck::RegionsOverlap),
        opi_protocol::UserFileCheck::RegionsOverlap
    );
    assert!(
        StaticTargetCatalog::default()
            .user_file_reports()
            .is_empty()
    );
}
