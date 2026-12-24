use super::*;
use probe_rs::config::{ChipFamily, Registry};
use std::fmt::Write as _;
use std::time::{SystemTime, UNIX_EPOCH};

const CORRECTED: &str = include_str!("../tests/fixtures/catalog/corrected-family.yaml");
const USER_DEBUG: &str = include_str!("../tests/fixtures/catalog/user-debug-only.yaml");
const USER_FLASH: &str = include_str!("../tests/fixtures/catalog/user-flash-capable.yaml");
const MALFORMED: &str = include_str!("../tests/fixtures/catalog/malformed.yaml");
const CONFLICTING: &str = include_str!("../tests/fixtures/catalog/conflicting.yaml");

fn temporary_directory(label: &str) -> PathBuf {
    let unique = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let directory = std::env::temp_dir().join(format!("opi-catalog-{label}-{unique}"));
    fs::create_dir_all(&directory).expect("create temporary fixture directory");
    directory
}
fn write_fixture(directory: &Path, name: &str, contents: &str) {
    fs::write(directory.join(name), contents).expect("write fixture");
}

#[test]
fn platform_user_directories_are_exact() {
    let windows = BTreeMap::from([("LOCALAPPDATA".into(), r"C:\Users\u\AppData\Local".into())]);
    assert_eq!(
        user_target_directory(HostPlatform::Windows, &windows).unwrap(),
        PathBuf::from(r"C:\Users\u\AppData\Local").join("OPI/targets")
    );
    let xdg = BTreeMap::from([("XDG_DATA_HOME".into(), "/data".into())]);
    assert_eq!(
        user_target_directory(HostPlatform::Linux, &xdg).unwrap(),
        PathBuf::from("/data/opi/targets")
    );
    let home = BTreeMap::from([("HOME".into(), "/home/u".into())]);
    assert_eq!(
        user_target_directory(HostPlatform::Linux, &home).unwrap(),
        PathBuf::from("/home/u/.local/share/opi/targets")
    );
}

#[test]
fn the_fork_revision_is_the_root_manifests_probe_rs_rev() {
    let rev = "0123456789abcdef0123456789abcdef01234567";
    let pinned = |rev: &str| {
        format!(
            "[workspace.dependencies]\nprobe-rs = {{ git = \"https://github.com/Rioverz/opi-engine\", rev = \"{rev}\" }}\n"
        )
    };
    assert_eq!(pinned_revision(&pinned(rev)).as_deref(), Ok(rev));
    for manifest in [
        "",
        "[workspace.dependencies]\nserde = \"1\"\n",
        "[workspace.dependencies]\nprobe-rs = { git = \"https://github.com/Rioverz/opi-engine\" }\n",
        // Table form (Python reader accepts it, this reader refuses it)
        "[workspace.dependencies.probe-rs]\ngit = \"https://github.com/Rioverz/opi-engine\"\nrev = \"0123456789abcdef0123456789abcdef01234567\"\n",
    ] {
        assert!(pinned_revision(manifest).is_err(), "{manifest:?}");
    }
    for bad in [
        &rev[..12],
        &rev.to_uppercase(),
        &"g".repeat(40),
        &format!("{rev}0"),
    ] {
        assert!(pinned_revision(&pinned(bad)).is_err(), "{bad}");
    }
    assert_eq!(
        pinned_revision(WORKSPACE_MANIFEST).as_deref(),
        Ok(opi_fork_revision())
    );
}

#[test]
fn the_probe_rs_version_and_upstream_are_the_root_manifests() {
    let rev = "0123456789abcdef0123456789abcdef01234567";
    let line = |fields: &str| format!("[workspace.dependencies]\nprobe-rs = {{ {fields} }}\n");
    // Version before or after rev (splits never cross field quotes)
    for fields in [
        format!(
            "git = \"https://github.com/Rioverz/opi-engine\", rev = \"{rev}\", version = \"=1.22.333\""
        ),
        format!(
            "version = \"=1.22.333\", git = \"https://github.com/Rioverz/opi-engine\", rev = \"{rev}\""
        ),
    ] {
        assert_eq!(pinned_version(&line(&fields)).as_deref(), Ok("1.22.333"));
        assert_eq!(pinned_revision(&line(&fields)).as_deref(), Ok(rev));
    }
    for bad in [
        "",
        ", version = 32",
        ", version = \"1.22.333\"",
        ", version = \"^1.22\"",
        ", version = \"=1.22\"",
        ", version = \">=1.22, <1.23\"",
        ", version = \"=1.22.333-rc1\"",
        ", version = \"=1..22\"",
    ] {
        let manifest = line(&format!("rev = \"{rev}\"{bad}"));
        assert!(pinned_version(&manifest).is_err(), "{bad}");
    }
    assert_eq!(
        pinned_version(WORKSPACE_MANIFEST).as_deref(),
        Ok(probe_rs_version())
    );
    // Read value from table only (up to next table)
    let table = |body: &str| {
        format!(
            "[workspace.metadata.probe-rs-fork]\n{body}\n[other]\nupstream-revision = \"{rev}\"\n"
        )
    };
    assert_eq!(
        pinned_upstream(&table(&format!("upstream-revision = \"{rev}\""))).as_deref(),
        Ok(rev)
    );
    for bad in [
        String::new(),
        "upstream-revision = 1".into(),
        format!("upstream-revision = \"{}\"", &rev[..39]),
        format!("upstream-revision = \"{}\"", rev.to_uppercase()),
    ] {
        assert!(pinned_upstream(&table(&bad)).is_err(), "{bad}");
    }
    assert!(pinned_upstream(&format!("upstream-revision = \"{rev}\"\n")).is_err());
    assert_eq!(
        pinned_upstream(WORKSPACE_MANIFEST).as_deref(),
        Ok(upstream_revision())
    );
}

#[test]
fn shipped_catalog_resolves_offline() {
    let catalog = OfflineCatalog::load(None).unwrap();
    assert!(catalog.family_count() > 100);
    assert_eq!(
        catalog.source_for("STM32F072RB"),
        Some(CatalogSource::BuiltIn)
    );
}

// Flash algorithms and memory map of each family variant
fn family_data(
    catalog: &OfflineCatalog,
    family: &str,
) -> Vec<(String, Vec<String>, Vec<probe_rs::config::MemoryRegion>)> {
    catalog
        .registry
        .families()
        .iter()
        .find(|candidate| candidate.name == family)
        .unwrap()
        .variants
        .iter()
        .map(|variant| {
            (
                variant.name.clone(),
                variant.flash_algorithms.clone(),
                variant.memory_map.clone(),
            )
        })
        .collect()
}

// Correction data replaces built-in variant (not only its source)
#[test]
fn a_correction_replaces_the_built_in_variant_data() {
    let directory = temporary_directory("correction-data");
    write_fixture(&directory, "correction.yaml", CORRECTED);
    let base = OfflineCatalog::load(None).unwrap();
    let corrected = OfflineCatalog::load(Some(&directory)).unwrap();
    fs::remove_dir_all(directory).unwrap();
    let before = family_data(&base, "STM32F0 Series");
    let after = family_data(&corrected, "STM32F0 Series");
    assert_eq!(before.len(), after.len());
    for ((name, algorithms, memory), corrected) in before.iter().zip(&after) {
        assert_eq!(name, &corrected.0);
        if name == "STM32F072RB" {
            assert_eq!(algorithms.len(), 2, "built-in {name}");
            assert_eq!(memory.len(), 2, "built-in {name}");
            assert!(
                corrected.1.is_empty(),
                "corrected {name}: {:?}",
                corrected.1
            );
            assert_eq!(corrected.2.len(), 1, "corrected {name}");
        } else {
            assert_eq!((algorithms, memory), (&corrected.1, &corrected.2), "{name}");
        }
    }
}

#[test]
fn corrected_variant_preserves_upstream_siblings() {
    let directory = temporary_directory("correction");
    write_fixture(&directory, "correction.yaml", CORRECTED);
    let base = OfflineCatalog::load(None).unwrap();
    let before = base.targets_in_family("STM32F0 Series").unwrap();
    let corrected = OfflineCatalog::load(Some(&directory)).unwrap();
    let after = corrected.targets_in_family("STM32F0 Series").unwrap();
    assert_eq!(before.len(), after.len());
    assert!(after.iter().any(|target| target == "STM32F072RB"));
    assert!(after.iter().any(|target| target != "STM32F072RB"));
    assert!(matches!(
        base.targets_in_family("No Such Series"),
        Err(TargetError::TargetUnavailable(_))
    ));
    assert_eq!(
        corrected.source_for("STM32F072RB"),
        Some(CatalogSource::Correction)
    );
    fs::remove_dir_all(directory).unwrap();
}

#[test]
fn user_debug_and_flash_families_load_as_user_targets() {
    let directory = temporary_directory("user-families");
    write_fixture(&directory, "a-debug.yaml", USER_DEBUG);
    write_fixture(&directory, "b-flash.yaml", USER_FLASH);
    let catalog = OfflineCatalog::load(Some(&directory)).unwrap();
    for target in ["OPI-USER-DEBUG", "OPI-USER-FLASH"] {
        assert_eq!(catalog.source_for(target), Some(CatalogSource::User));
    }
    fs::remove_dir_all(directory).unwrap();
}

#[test]
fn generated_from_pack_does_not_change_source() {
    assert!(USER_FLASH.contains("generated_from_pack: true"));
    let pack_correction = CORRECTED.replacen(
        "name: STM32F0 Series\n",
        "name: STM32F0 Series\ngenerated_from_pack: true\npack_file_release: 1.0.0\n",
        1,
    );
    assert_ne!(pack_correction, CORRECTED);
    let catalog = load_family_files(
        "pack-labelled",
        &[("a.yaml", USER_FLASH), ("b.yaml", &pack_correction)],
    )
    .unwrap();
    assert_eq!(
        catalog.source_for("OPI-USER-FLASH"),
        Some(CatalogSource::User)
    );
    assert_eq!(
        catalog.source_for("STM32F072RB"),
        Some(CatalogSource::Correction)
    );
}

#[test]
fn adversarial_fixture_matrix_fails_closed() {
    let malformed = temporary_directory("malformed");
    write_fixture(&malformed, "malformed.yaml", MALFORMED);
    let catalog = OfflineCatalog::load(Some(&malformed)).unwrap();
    assert_family_skip(
        catalog.skipped(),
        &["malformed.yaml"],
        "is not valid YAML: ",
        "correct the field or remove the file",
    );
    assert!(catalog.targets_in_family("OPI Malformed Family").is_err());
    fs::remove_dir_all(malformed).unwrap();
    let conflicting = temporary_directory("conflicting");
    write_fixture(&conflicting, "conflicting.yaml", CONFLICTING);
    let catalog = OfflineCatalog::load(Some(&conflicting)).unwrap();
    assert_family_skip(
        catalog.skipped(),
        &["conflicting.yaml"],
        "OPI-CONFLICT",
        "correct the field or remove the file",
    );
    assert_eq!(catalog.source_for("OPI-CONFLICT"), None);
    fs::remove_dir_all(conflicting).unwrap();
}

fn load_family_files(label: &str, files: &[(&str, &str)]) -> Result<OfflineCatalog, TargetError> {
    let directory = temporary_directory(label);
    for (name, contents) in files {
        write_fixture(&directory, name, contents);
    }
    let catalog = OfflineCatalog::load(Some(&directory));
    fs::remove_dir_all(directory).unwrap();
    catalog
}

fn renamed_debug_target(target: &str) -> String {
    USER_DEBUG.replace("OPI-USER-DEBUG", target)
}

// Exactly one skip with files in order, problem text and fix
fn assert_family_skip(skipped: &[SkippedTargetData], files: &[&str], problem: &str, fix: &str) {
    assert!(
        skipped.len() == 1
            && skipped[0]
                .paths
                .iter()
                .map(|path| path.file_name().unwrap().to_str().unwrap())
                .eq(files.iter().copied())
            && skipped[0].problem.contains(problem)
            && skipped[0].fix == fix,
        "{files:?} {problem:?}: {skipped:?}"
    );
}

#[test]
fn built_in_catalog_has_one_family_per_target_name() {
    let catalog = OfflineCatalog::load(None).unwrap();
    let built_in_names: usize = catalog
        .registry
        .families()
        .iter()
        .map(|family| {
            family
                .variants
                .iter()
                .flat_map(|variant| std::iter::once(&variant.name).chain(&variant.package_variants))
                .map(|name| name.to_ascii_lowercase())
                .collect::<BTreeSet<_>>()
                .len()
        })
        .sum();
    assert_eq!(catalog.layers.target_families.len(), built_in_names);
    assert_eq!(
        catalog
            .layers
            .target_families
            .get("stm32f072rbtx")
            .map(String::as_str),
        Some("STM32F0 Series")
    );
}

#[test]
fn a_user_file_claiming_a_built_in_target_is_skipped() {
    for target in ["STM32F072RB", "stm32f072rb", "STM32F072RBTX"] {
        let catalog = load_family_files(
            "built-in-conflict",
            &[("user.yaml", &renamed_debug_target(target))],
        )
        .unwrap();
        assert_family_skip(
            catalog.skipped(),
            &["user.yaml"],
            &format!(
                "target {} belongs to family STM32F0 Series",
                target.to_ascii_lowercase()
            ),
            "correct the field or remove the file",
        );
        assert!(catalog.targets_in_family("OPI User Debug Family").is_err());
        assert_eq!(
            catalog.source_for("STM32F072RB"),
            Some(CatalogSource::BuiltIn)
        );
    }
}

#[test]
fn user_files_claiming_one_target_are_all_skipped_in_any_order() {
    let other_family = USER_DEBUG.replace("OPI User Debug Family", "OPI Other Family");
    let lower_case = other_family.replace("OPI-USER-DEBUG", "opi-user-debug");
    for duplicate in [&other_family, &lower_case] {
        for (first, second) in [("a.yaml", "b.yaml"), ("b.yaml", "a.yaml")] {
            let catalog =
                load_family_files("user-conflict", &[(first, USER_DEBUG), (second, duplicate)])
                    .unwrap();
            // Names as first file of group writes them
            let written = if first == "b.yaml" && duplicate == &lower_case {
                "opi-user-debug"
            } else {
                "OPI-USER-DEBUG"
            };
            assert_family_skip(
                catalog.skipped(),
                &["a.yaml", "b.yaml"],
                &format!("these files share target {written}"),
                "keep one of these files or make them agree",
            );
            assert_eq!(catalog.source_for("OPI-USER-DEBUG"), None);
        }
    }
}

#[test]
fn user_files_defining_one_family_are_all_skipped_in_any_order() {
    let second_target = renamed_debug_target("OPI-USER-SECOND");
    for (first, second) in [("a.yaml", "b.yaml"), ("b.yaml", "a.yaml")] {
        let catalog = load_family_files(
            "family-conflict",
            &[(first, USER_DEBUG), (second, &second_target)],
        )
        .unwrap();
        assert_family_skip(
            catalog.skipped(),
            &["a.yaml", "b.yaml"],
            "these files share family OPI User Debug Family",
            "keep one of these files or make them agree",
        );
        assert!(catalog.targets_in_family("OPI User Debug Family").is_err());
    }
    // Two corrections to one family share only declared targets
    let catalog = load_family_files(
        "correction-pair",
        &[("a.yaml", CORRECTED), ("b.yaml", CORRECTED)],
    )
    .unwrap();
    assert_family_skip(
        catalog.skipped(),
        &["a.yaml", "b.yaml"],
        "",
        "keep one of these files or make them agree",
    );
    assert_eq!(
        catalog.skipped()[0].problem,
        "these files share family STM32F0 Series, target STM32F072RB, target STM32F072RBTx"
    );
    assert_eq!(
        catalog.source_for("STM32F072RB"),
        Some(CatalogSource::BuiltIn)
    );
    // Group links files by shared names (unrelated file still loads)
    let other_family = USER_DEBUG.replace("OPI User Debug Family", "OPI Other Family");
    let linked = [
        USER_DEBUG.to_owned(),
        other_family.clone(),
        other_family.replace("OPI-USER-DEBUG", "OPI-OTHER"),
    ];
    for names in [
        ["a.yaml", "b.yaml", "c.yaml"],
        ["c.yaml", "b.yaml", "a.yaml"],
    ] {
        let mut files: Vec<(&str, &str)> = names
            .iter()
            .zip(&linked)
            .map(|(name, contents)| (*name, contents.as_str()))
            .collect();
        files.push(("d.yaml", USER_FLASH));
        let catalog = load_family_files("linked-conflict", &files).unwrap();
        assert_family_skip(
            catalog.skipped(),
            &["a.yaml", "b.yaml", "c.yaml"],
            "these files share family OPI Other Family, target OPI-USER-DEBUG",
            "keep one of these files or make them agree",
        );
        assert_eq!(
            catalog.source_for("OPI-USER-FLASH"),
            Some(CatalogSource::User)
        );
    }
}

#[test]
fn a_correction_adding_a_target_owned_by_another_family_is_skipped() {
    let added = format!(
        "{CORRECTED}{}",
        &CORRECTED[CORRECTED.find("  - name: STM32F072RB").unwrap()..]
            .replace("STM32F072RBTx", "STM32F103C8Tx")
            .replace("STM32F072RB", "STM32F103C8")
    );
    let user_new_family = renamed_debug_target("OPI-CORRECTION-ADDED");
    let unique = added
        .replace("STM32F103C8Tx", "OPI-CORRECTION-ADDEDTx")
        .replace("STM32F103C8", "OPI-CORRECTION-ADDED");
    let catalog = load_family_files("correction-conflict", &[("fix.yaml", &added)]).unwrap();
    assert_family_skip(
        catalog.skipped(),
        &["fix.yaml"],
        "target stm32f103c8 belongs to family STM32F1 Series",
        "correct the field or remove the file",
    );
    assert_eq!(
        catalog.source_for("STM32F072RB"),
        Some(CatalogSource::BuiltIn)
    );
    for (first, second) in [("a.yaml", "b.yaml"), ("b.yaml", "a.yaml")] {
        let catalog = load_family_files(
            "correction-new-conflict",
            &[(first, &unique), (second, &user_new_family)],
        )
        .unwrap();
        assert_family_skip(
            catalog.skipped(),
            &["a.yaml", "b.yaml"],
            "these files share target OPI-CORRECTION-ADDED",
            "keep one of these files or make them agree",
        );
        assert_eq!(catalog.source_for("OPI-CORRECTION-ADDED"), None);
        assert_eq!(
            catalog.source_for("STM32F072RB"),
            Some(CatalogSource::BuiltIn)
        );
    }
    let catalog = load_family_files("correction-unique", &[("a.yaml", &unique)]).unwrap();
    assert_eq!(
        catalog.source_for("OPI-CORRECTION-ADDED"),
        Some(CatalogSource::Correction)
    );
}

#[test]
fn same_family_correction_redefines_its_own_target() {
    let base = OfflineCatalog::load(None).unwrap();
    let siblings = base.targets_in_family("STM32F0 Series").unwrap();
    let lower_case = CORRECTED.replace("STM32F072RB", "stm32f072rb");
    for correction in [CORRECTED, &lower_case] {
        let catalog = load_family_files("same-family", &[("fix.yaml", correction)]).unwrap();
        assert_eq!(
            catalog.targets_in_family("STM32F0 Series").unwrap().len(),
            siblings.len()
        );
        assert_eq!(
            catalog.source_for("STM32F072RB"),
            Some(CatalogSource::Correction)
        );
        assert_eq!(
            catalog.source_for("STM32F030C8Tx"),
            Some(CatalogSource::BuiltIn)
        );
    }
}

#[test]
fn a_bad_family_file_is_skipped_and_a_corrected_retry_loads() {
    let other_family = USER_DEBUG
        .replace("OPI User Debug Family", "OPI Other Family")
        .replace("OPI-USER-DEBUG", "OPI-OTHER");
    let missing_algorithm =
        format!("{CORRECTED}    flash_algorithms:\n      - opi-missing-algorithm\n");
    let late_registry_failure =
        format!("{other_family}    default_binary_format: opi-unknown-format\n");
    let flash_collision = USER_DEBUG
        .replace("OPI User Debug Family", "OPI Other Family")
        .replace("OPI-USER-DEBUG", "OPI-USER-FLASH");
    // Bad file skipped alone, conflicting files both skipped
    let (both, alone) = (&["a.yaml", "b.yaml"][..], &["b.yaml"][..]);
    let cases = [
        (
            "duplicate-family",
            USER_DEBUG.to_owned(),
            both,
            "these files share family OPI User Debug Family, target OPI-USER-DEBUG",
        ),
        (
            "target-collision",
            other_family.replace("OPI-OTHER", "OPI-USER-DEBUG"),
            both,
            "these files share target OPI-USER-DEBUG",
        ),
        (
            "case-collision",
            other_family.replace("OPI-OTHER", "opi-user-debug"),
            both,
            "these files share target OPI-USER-DEBUG",
        ),
        (
            "committed-collision",
            flash_collision,
            alone,
            "target opi-user-flash belongs to family OPI User Flash Family",
        ),
        (
            "malformed",
            MALFORMED.to_owned(),
            alone,
            "is not valid YAML: ",
        ),
        (
            "incomplete-correction",
            missing_algorithm,
            alone,
            "opi-missing-algorithm",
        ),
        (
            "late-registry-failure",
            late_registry_failure,
            alone,
            "opi-unknown-format",
        ),
    ];
    let committed = temporary_directory("atomic-committed");
    write_fixture(&committed, "flash.yaml", USER_FLASH);
    for (label, failing, skipped, problem) in cases {
        let mut catalog = OfflineCatalog::load(Some(&committed)).unwrap();
        let directory = temporary_directory(label);
        write_fixture(&directory, "a.yaml", USER_DEBUG);
        write_fixture(&directory, "b.yaml", &failing);
        let loaded = catalog.load_user_directory(&directory).unwrap();
        let first_loads = skipped == alone;
        let fix = if first_loads {
            "correct the field or remove the file"
        } else {
            "keep one of these files or make them agree"
        };
        assert_family_skip(catalog.skipped(), skipped, problem, fix);
        assert_eq!(loaded, usize::from(first_loads), "{label}");
        assert_eq!(
            catalog.source_for("OPI-USER-DEBUG"),
            first_loads.then_some(CatalogSource::User),
            "{label}"
        );
        assert_eq!(
            catalog.source_for("OPI-USER-FLASH"),
            Some(CatalogSource::User),
            "{label}"
        );

        fs::remove_file(directory.join("b.yaml")).unwrap();
        let retried = catalog.load_user_directory(&directory).unwrap();
        assert_eq!(retried, usize::from(!first_loads), "{label}");
        if first_loads {
            // Family taken by a.yaml on first load
            assert_eq!(
                catalog.skipped().last().unwrap().problem,
                "family OPI User Debug Family is already loaded from another user file",
                "{label}"
            );
        }
        assert_eq!(
            catalog.source_for("OPI-USER-DEBUG"),
            Some(CatalogSource::User),
            "{label}"
        );
        fs::remove_dir_all(directory).unwrap();
    }
    fs::remove_dir_all(committed).unwrap();
}

// Unlistable folder, .yaml folder or unreadable file is one skip
#[test]
fn an_unlistable_folder_a_yaml_folder_or_an_unreadable_family_file_is_one_skip() {
    let mut catalog = OfflineCatalog::load(None).unwrap();
    let base = temporary_directory("unreadable");
    write_fixture(&base, "file", USER_DEBUG);
    let not_a_directory = base.join("file");
    assert_eq!(catalog.load_user_directory(&not_a_directory).unwrap(), 0);
    let directory = base.join("user");
    fs::create_dir_all(directory.join("folder.yaml")).unwrap();
    write_fixture(&directory, "good.yaml", USER_DEBUG);
    #[cfg(unix)]
    std::os::unix::fs::symlink(base.join("missing"), directory.join("gone.yaml")).unwrap();
    assert_eq!(catalog.load_user_directory(&directory).unwrap(), 1);
    let skipped = catalog.skipped();
    #[cfg(unix)]
    assert!(
        skipped.len() == 3
            && skipped[2].paths == [directory.join("gone.yaml")]
            && skipped[2].problem.starts_with("cannot be read: ")
            && skipped[2].fix == "correct the field or remove the file",
        "{skipped:?}"
    );
    assert!(
        skipped.len() >= 2
            && skipped[0].paths == [not_a_directory]
            && skipped[1].paths == [directory.join("folder.yaml")]
            && skipped[0].fix == "make the folder readable or pass another --user-target-dir"
            && skipped[0].problem.starts_with("cannot be read: ")
            && skipped[1].problem == "not read: only *.yaml at the top level"
            && skipped[1].fix == "rename or move it if it should be read",
        "{skipped:?}"
    );
    assert_eq!(
        catalog.source_for("OPI-USER-DEBUG"),
        Some(CatalogSource::User)
    );
    fs::remove_dir_all(base).unwrap();
}

// Family inspection alone refuses variant naming missing algorithm
#[test]
fn inspect_family_file_refuses_an_incomplete_family() {
    let directory = temporary_directory("inspect");
    write_fixture(&directory, "complete.yaml", USER_DEBUG);
    write_fixture(
        &directory,
        "incomplete.yaml",
        &format!("{USER_DEBUG}    flash_algorithms:\n      - opi-missing-algorithm\n"),
    );
    assert!(inspect_family_file(&directory.join("complete.yaml")).is_ok());
    assert!(inspect_family_file(&directory.join("incomplete.yaml")).is_err());
    fs::remove_dir_all(directory).unwrap();
}

// Inspection and a user directory refuse a family with one problem
#[test]
fn inspect_and_a_user_directory_refuse_a_bad_family_with_the_same_problem() {
    let rows = [
        (
            "unknown-format",
            format!("{USER_DEBUG}    default_binary_format: opi-unknown-format\n"),
            "opi-unknown-format",
        ),
        (
            "missing-algorithm",
            format!("{USER_DEBUG}    flash_algorithms:\n      - opi-missing-algorithm\n"),
            "opi-missing-algorithm",
        ),
    ];
    for (label, yaml, named) in rows {
        let directory = temporary_directory(label);
        write_fixture(&directory, "bad.yaml", &yaml);
        let path = directory.join("bad.yaml");
        let error = inspect_family_file(&path).unwrap_err();
        let TargetError::FamilyRegistry { message, .. } = &error else {
            panic!("{label}: not a registry refusal: {error:?}");
        };
        let family: ChipFamily = yaml_serde::from_str(&yaml).unwrap();
        assert_eq!(
            *message,
            Registry::default()
                .add_target_family(family)
                .unwrap_err()
                .to_string(),
            "{label}"
        );
        let problem = SkippedTargetData::from_error(&path, &error).problem;
        assert!(
            problem.contains(named) && error.to_string().contains(message.as_str()),
            "{label}: {problem:?} / {error}"
        );
        assert_eq!(problem, *message, "{label}");
        assert_eq!(
            error.to_string(),
            format!("target family {} is invalid: {message}", path.display()),
            "{label}"
        );

        let mut catalog = OfflineCatalog::load(None).unwrap();
        assert_eq!(
            catalog.load_user_directory(&directory).unwrap(),
            0,
            "{label}"
        );
        let skipped = catalog.skipped();
        assert!(
            skipped.len() == 1
                && skipped[0].paths == [path.clone()]
                && skipped[0].problem == problem,
            "{label}: {skipped:?}"
        );
        fs::remove_dir_all(directory).unwrap();
    }
}

// Family file parse matches the probe-rs YAML crate
#[test]
fn a_family_file_parses_as_probe_rs_parses_it() {
    let path = Path::new("family.yaml");
    let merge = USER_DEBUG.replace("        range:\n", "        range: &r\n")
        + "      - !Ram\n        range:\n          <<: *r\n        cores: [main]\n";
    let cases = [
        (format!("{USER_DEBUG}name: Other\n"), Some("name")),
        (merge, Some("<<")),
        (USER_DEBUG.replace("type: armv6m", "type: !armv6m"), None),
        (
            format!("{USER_DEBUG}generated_from_pack: yes\n"),
            Some("generated_from_pack"),
        ),
    ];
    for (yaml, field) in cases {
        let got = inspect_family(path, yaml.as_bytes())
            .map_err(|error| SkippedTargetData::from_error(path, &error).problem);
        match field {
            None => assert_eq!(
                got,
                Ok(FamilySummary {
                    name: "OPI User Debug Family".to_owned(),
                    targets: vec!["OPI-USER-DEBUG".to_owned()],
                })
            ),
            Some(field) => {
                let problem = got.unwrap_err();
                assert!(problem.starts_with("is not valid YAML: "), "{problem}");
                assert!(problem.contains(field), "{field}: {problem}");
            }
        }
    }
}

// Registry rebuild failure is marked internal and keeps its cause
#[test]
fn a_family_the_rebuild_refuses_is_an_internal_error() {
    let mut catalog = OfflineCatalog::load(None).unwrap();
    let path = PathBuf::from("planted.yaml");
    let family: ChipFamily = yaml_serde::from_str(&format!(
        "{USER_DEBUG}    default_binary_format: opi-unknown-format\n"
    ))
    .unwrap();
    catalog.layers.add_unchecked(path.clone(), family);
    let error = catalog.load_user_documents(&[]).unwrap_err();
    let prefix = format!("target family {} is invalid: internal: ", path.display());
    let TargetError::FamilyRegistryInternal { message, .. } = &error else {
        panic!("not an internal registry refusal: {error:?}");
    };
    assert_eq!(error.to_string(), format!("{prefix}{message}"));
    assert!(message.contains("opi-unknown-format"), "{message}");
}

#[test]
fn a_correction_repeating_a_variant_name_in_another_case_is_skipped() {
    let variant = &CORRECTED[CORRECTED.find("  - name: STM32F072RB").unwrap()..];
    let repeated = format!(
        "{CORRECTED}{}",
        variant.replacen("  - name: STM32F072RB", "  - name: stm32f072rb", 1)
    );
    let catalog = load_family_files("repeated-variant", &[("fix.yaml", &repeated)]).unwrap();
    assert_family_skip(
        catalog.skipped(),
        &["fix.yaml"],
        "duplicate variant stm32f072rb",
        "correct the field or remove the file",
    );
    assert_eq!(
        catalog.source_for("STM32F072RB"),
        Some(CatalogSource::BuiltIn)
    );
}

fn sort_key(entry: &CatalogEntry) -> (String, String, String, String) {
    (
        entry.target.to_ascii_lowercase(),
        entry.target.clone(),
        entry.family.to_ascii_lowercase(),
        entry.family.clone(),
    )
}

fn entry<'a>(entries: &'a [CatalogEntry], target: &str) -> &'a CatalogEntry {
    entries
        .iter()
        .find(|entry| entry.target == target)
        .unwrap_or_else(|| panic!("{target} is not listed"))
}

#[test]
fn built_in_entries_are_complete_ordered_and_repeatable() {
    let catalog = OfflineCatalog::load(None).unwrap();
    let entries = catalog.entries().unwrap();
    let variants: usize = catalog
        .registry
        .families()
        .iter()
        .map(|family| family.variants.len())
        .sum();
    assert!(!entries.is_empty());
    assert_eq!(entries.len(), variants);
    assert_eq!(catalog.entries().unwrap(), entries);
    assert!(
        entries
            .windows(2)
            .all(|pair| sort_key(&pair[0]) < sort_key(&pair[1]))
    );
    assert!(
        entries
            .iter()
            .all(|entry| entry.source == CatalogSource::BuiltIn)
    );
    let shipped = entry(&entries, "STM32F072RB");
    assert_eq!(shipped.family, "STM32F0 Series");
}

#[test]
fn user_and_correction_entries_keep_their_sources_and_siblings() {
    let base = OfflineCatalog::load(None).unwrap().entries().unwrap();
    let catalog =
        load_family_files("entries", &[("a.yaml", USER_DEBUG), ("b.yaml", CORRECTED)]).unwrap();
    let entries = catalog.entries().unwrap();
    assert_eq!(entries.len(), base.len() + 1);
    let user = entry(&entries, "OPI-USER-DEBUG");
    assert_eq!(user.family, "OPI User Debug Family");
    assert_eq!(user.source, CatalogSource::User);
    let corrected = entry(&entries, "STM32F072RB");
    assert_eq!(corrected.source, CatalogSource::Correction);
    let siblings = |entries: &[CatalogEntry]| -> Vec<String> {
        entries
            .iter()
            .filter(|entry| entry.family == "STM32F0 Series" && entry.target != "STM32F072RB")
            .map(|entry| entry.target.clone())
            .collect()
    };
    assert!(!siblings(&base).is_empty());
    assert_eq!(siblings(&entries), siblings(&base));
    assert!(
        entries
            .iter()
            .filter(|entry| entry.family == "STM32F0 Series" && entry.target != "STM32F072RB")
            .all(|entry| entry.source == CatalogSource::BuiltIn)
    );
}

#[test]
fn entries_order_names_ascii_case_insensitively() {
    let variant = &USER_DEBUG[USER_DEBUG.find("  - name: OPI-USER-DEBUG").unwrap()..];
    let mixed = format!(
        "name: OPI Mixed Case Family\nvariants:\n{}{}{}",
        variant.replace("OPI-USER-DEBUG", "opi-mixed-b"),
        variant.replace("OPI-USER-DEBUG", "OPI-MIXED-A"),
        variant.replace("OPI-USER-DEBUG", "Opi-Mixed-C"),
    );
    let catalog = load_family_files("mixed-case", &[("mixed.yaml", &mixed)]).unwrap();
    let listed: Vec<String> = catalog
        .entries()
        .unwrap()
        .into_iter()
        .filter(|entry| entry.family == "OPI Mixed Case Family")
        .map(|entry| entry.target)
        .collect();
    assert_eq!(listed, ["OPI-MIXED-A", "opi-mixed-b", "Opi-Mixed-C"]);
    // Case-only name clash across families skips both files
    let clash = USER_DEBUG.replace("OPI-USER-DEBUG", "opi-mixed-a");
    let catalog = load_family_files(
        "mixed-case-clash",
        &[("a.yaml", &mixed), ("b.yaml", &clash)],
    )
    .unwrap();
    assert_family_skip(
        catalog.skipped(),
        &["a.yaml", "b.yaml"],
        "these files share target OPI-MIXED-A",
        "keep one of these files or make them agree",
    );
    assert!(
        !catalog
            .entries()
            .unwrap()
            .iter()
            .any(|entry| entry.target.eq_ignore_ascii_case("opi-mixed-a"))
    );
}

#[test]
fn generated_from_pack_does_not_change_entries() {
    let unlabelled = USER_FLASH
        .replace("generated_from_pack: true\n", "")
        .replace("pack_file_release: 1.0.0\n", "");
    assert_ne!(unlabelled, USER_FLASH);
    let pack_correction = CORRECTED.replacen(
        "name: STM32F0 Series\n",
        "name: STM32F0 Series\ngenerated_from_pack: true\npack_file_release: 1.0.0\n",
        1,
    );
    let labelled = load_family_files(
        "pack-entries",
        &[("a.yaml", USER_FLASH), ("b.yaml", &pack_correction)],
    )
    .unwrap();
    let plain = load_family_files(
        "plain-entries",
        &[("a.yaml", &unlabelled), ("b.yaml", CORRECTED)],
    )
    .unwrap();
    assert_eq!(labelled.entries().unwrap(), plain.entries().unwrap());
}

fn targets(entries: &[CatalogEntry]) -> Vec<&str> {
    entries.iter().map(|entry| entry.target.as_str()).collect()
}

// User debug fixture variant, renamed with aliases
fn variant(name: &str, aliases: &[&str]) -> String {
    let template = &USER_DEBUG[USER_DEBUG.find("  - name: OPI-USER-DEBUG").unwrap()..];
    let packages: String = aliases
        .iter()
        .flat_map(|alias| ["      - ", alias, "\n"])
        .collect();
    let header = if packages.is_empty() {
        format!("  - name: {name}\n")
    } else {
        format!("  - name: {name}\n    package_variants:\n{packages}")
    };
    template.replacen("  - name: OPI-USER-DEBUG\n", &header, 1)
}

fn family(name: &str, variants: &[String]) -> String {
    format!("name: {name}\nvariants:\n{}", variants.concat())
}

#[test]
fn search_matches_exact_target_in_any_case() {
    let catalog = OfflineCatalog::load(None).unwrap();
    for query in [
        "STM32F072RB",
        "stm32f072rb",
        "Stm32F072Rb",
        "  STM32F072RB\t",
    ] {
        let found = catalog.search(query).unwrap();
        assert_eq!(found[0].target, "STM32F072RB", "{query:?}");
        assert_eq!(found[0].family, "STM32F0 Series");
    }
    assert!(catalog.search("OPI-NO-SUCH-PART").unwrap().is_empty());
}

#[test]
fn search_alias_returns_its_canonical_target_once() {
    let catalog = OfflineCatalog::load(None).unwrap();
    for query in ["STM32F072RBTx", "stm32f072rbtx"] {
        let found = catalog.search(query).unwrap();
        assert_eq!(found[0].target, "STM32F072RB", "{query:?}");
        assert_eq!(
            found
                .iter()
                .filter(|entry| entry.target == "STM32F072RB")
                .count(),
            1
        );
        assert!(
            found
                .iter()
                .all(|entry| !entry.target.eq_ignore_ascii_case("STM32F072RBTx"))
        );
    }
}

#[test]
fn search_ranks_every_match_kind_then_ties_in_entries_order() {
    let ranked = family(
        "OPI Ranked Family",
        &[
            variant("X-OPIRANK", &[]),
            variant("OPI-SUBSTRING-ALIAS", &["Y-OPIRANK-Y"]),
            variant("OPIRANK-B", &[]),
            variant("opirank-a", &[]),
            variant("OPI-PREFIX-ALIAS", &["OPIRANKTX"]),
            variant("OPI-EXACT-ALIAS", &["opirank"]),
            variant("OPIRANK", &[]),
        ],
    );
    let named = family(
        "OPIRANK Named Family",
        &[variant("OPI-FAMILY-B", &[]), variant("OPI-FAMILY-A", &[])],
    );
    let catalog = load_family_files(
        "search-ranking",
        &[("ranked.yaml", &ranked), ("named.yaml", &named)],
    )
    .unwrap();
    let found = catalog.search("OpiRank").unwrap();
    assert_eq!(
        targets(&found),
        [
            "OPIRANK",
            "OPI-EXACT-ALIAS",
            "opirank-a",
            "OPIRANK-B",
            "OPI-PREFIX-ALIAS",
            "X-OPIRANK",
            "OPI-SUBSTRING-ALIAS",
            "OPI-FAMILY-A",
            "OPI-FAMILY-B",
        ]
    );
    assert_eq!(catalog.search("OpiRank").unwrap(), found);
}

#[test]
fn search_matches_target_prefixes_substrings_and_family_names() {
    let catalog = OfflineCatalog::load(None).unwrap();
    let entries = catalog.entries().unwrap();
    let prefix = catalog.search("stm32f072").unwrap();
    assert!(prefix.len() > 1);
    assert!(
        prefix
            .iter()
            .all(|entry| entry.target.to_ascii_lowercase().starts_with("stm32f072"))
    );
    let substring = catalog.search("f072rb").unwrap();
    assert_eq!(substring[0].target, "STM32F072RB");
    assert!(substring.iter().all(|entry| {
        entry.target.to_ascii_lowercase().contains("f072rb")
            || entry.family.to_ascii_lowercase().contains("f072rb")
    }));
    let by_family = catalog.search("stm32F0 series").unwrap();
    let in_family: Vec<&CatalogEntry> = entries
        .iter()
        .filter(|entry| entry.family == "STM32F0 Series")
        .collect();
    assert!(!in_family.is_empty());
    assert_eq!(by_family.iter().collect::<Vec<_>>(), in_family);
}

#[test]
fn search_lists_a_target_once_however_many_terms_match() {
    let duplicated = family(
        "OPI Duplicate Terms Family",
        &[variant("OPI-DUP", &["opi-dup", "OPI-DUPTX", "OPI-DUP-QFN"])],
    );
    let catalog = load_family_files("search-duplicates", &[("dup.yaml", &duplicated)]).unwrap();
    for query in ["opi-dup", "OPI-DUPTX", "opi-du", "duplicate terms"] {
        assert_eq!(
            targets(&catalog.search(query).unwrap()),
            ["OPI-DUP"],
            "{query:?}"
        );
    }
}

#[test]
fn empty_or_blank_search_returns_every_entry() {
    let catalog = OfflineCatalog::load(None).unwrap();
    let entries = catalog.entries().unwrap();
    for query in ["", " ", "\t \n"] {
        assert_eq!(catalog.search(query).unwrap(), entries, "{query:?}");
    }
}

#[test]
fn search_reports_entries_exactly_as_listed_for_every_layer() {
    let users = temporary_directory("search-layer-families");
    write_fixture(&users, "a-debug.yaml", USER_DEBUG);
    write_fixture(&users, "b-correction.yaml", CORRECTED);
    let catalog = OfflineCatalog::load(Some(&users)).unwrap();
    // Search works on loaded catalog alone
    fs::remove_dir_all(users).unwrap();
    let entries = catalog.entries().unwrap();
    for (query, target, source) in [
        ("opi-user-debug", "OPI-USER-DEBUG", CatalogSource::User),
        ("stm32f072rb", "STM32F072RB", CatalogSource::Correction),
        ("STM32F072RBTX", "STM32F072RB", CatalogSource::Correction),
        ("stm32f030c8", "STM32F030C8", CatalogSource::BuiltIn),
    ] {
        let found = catalog.search(query).unwrap();
        assert_eq!(found[0].target, target, "{query:?}");
        assert_eq!(found[0].source, source, "{query:?}");
        for result in &found {
            assert_eq!(result, entry(&entries, &result.target), "{query:?}");
        }
    }
}

#[test]
fn search_results_carry_only_opi_fields() {
    let catalog = OfflineCatalog::load(None).unwrap();
    for entry in catalog.search("stm32f0").unwrap() {
        // Exhaustive (new public entry field fails here)
        let CatalogEntry {
            target,
            family,
            source,
        } = entry;
        let _: (String, String, CatalogSource) = (target, family, source);
    }
}

// Each non-yaml entry in the user folder is one skip (files beside load)
#[test]
fn entries_without_a_yaml_name_are_each_one_skip() {
    let base = temporary_directory("not-read");
    let user = base.join("user");
    fs::create_dir_all(user.join("old")).unwrap();
    write_fixture(&user, "good.yaml", USER_DEBUG);
    write_fixture(&user, "family.yml", USER_DEBUG);
    let catalog = OfflineCatalog::load(Some(&user)).unwrap();
    fs::remove_dir_all(base).unwrap();
    let mut unread: Vec<PathBuf> = catalog
        .skipped()
        .iter()
        .flat_map(|skip| skip.paths.clone())
        .collect();
    unread.sort();
    let mut expected = vec![user.join("old"), user.join("family.yml")];
    expected.sort();
    assert_eq!(unread, expected);
    for skip in catalog.skipped() {
        assert_eq!(
            skip.to_string(),
            format!(
                "skipped {}: not read: only *.yaml at the top level; \
                     rename or move it if it should be read",
                skip.paths[0].display()
            )
        );
    }
    assert_eq!(
        catalog.source_for("OPI-USER-DEBUG"),
        Some(CatalogSource::User)
    );
}

// Correction detection or manufacturer is noted (user family not)
#[test]
fn a_correction_setting_detection_or_manufacturer_is_noted_and_loads() {
    let manufacturer = "manufacturer:\n  id: 0x20\n  cc: 0x0\n";
    let detection = "chip_detection:\n  - !NordicConfigId\n    configid_address: 0x10000130\n    \
                         hwid:\n      0x1: STM32F072RB\n";
    let with_fields = |family: &str, header: &str| {
        assert!(family.starts_with(header));
        family.replacen(header, &format!("{header}{manufacturer}{detection}"), 1)
    };
    let mut catalog = OfflineCatalog::load(None).unwrap();
    let directory = temporary_directory("ignored-fields");
    write_fixture(
        &directory,
        "corrected.yaml",
        &with_fields(CORRECTED, "name: STM32F0 Series\n"),
    );
    write_fixture(
        &directory,
        "user.yaml",
        &with_fields(USER_DEBUG, "name: OPI User Debug Family\n"),
    );
    assert_eq!(catalog.load_user_directory(&directory).unwrap(), 2);
    assert_eq!(catalog.skipped(), &[]);
    assert_eq!(
        catalog.source_for("STM32F072RB"),
        Some(CatalogSource::Correction)
    );
    let corrected = directory.join("corrected.yaml");
    assert_eq!(
        catalog.notes(),
        ["chip_detection", "manufacturer"].map(|field| format!(
            "note {}: {field} is ignored in a correction; the built-in family's is kept",
            corrected.display()
        ))
    );
    fs::remove_dir_all(directory).unwrap();
}

#[test]
fn the_public_pin_is_the_three_readers_values() {
    let pin = probe_rs_pin();
    assert_eq!(
        pin,
        ProbeRsPin {
            version: probe_rs_version(),
            fork_revision: opi_fork_revision(),
            upstream_revision: upstream_revision(),
        }
    );
    assert_eq!(
        pinned_version(WORKSPACE_MANIFEST).as_deref(),
        Ok(pin.version)
    );
    assert_eq!(
        pinned_revision(WORKSPACE_MANIFEST).as_deref(),
        Ok(pin.fork_revision)
    );
    assert_eq!(
        pinned_upstream(WORKSPACE_MANIFEST).as_deref(),
        Ok(pin.upstream_revision)
    );
    for revision in [pin.fork_revision, pin.upstream_revision] {
        assert_eq!(revision.len(), 40, "{revision}");
        assert!(
            revision
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)),
            "{revision}"
        );
    }
    assert_ne!(pin.fork_revision, pin.upstream_revision);
}

// Encoded families decode to a built-in registry with catalog targets
#[test]
fn encoded_user_families_round_trip_into_a_built_in_registry() {
    let catalog = load_family_files(
        "families-round-trip",
        &[
            ("a-debug.yaml", USER_DEBUG),
            ("b-correction.yaml", CORRECTED),
        ],
    )
    .unwrap();
    let bytes = catalog
        .target_families_bytes()
        .unwrap()
        .expect("two accepted families");
    let (families, consumed) = bincode::serde::decode_from_slice::<Vec<ChipFamily>, _>(
        &bytes,
        bincode::config::standard(),
    )
    .unwrap();
    assert_eq!(consumed, bytes.len());
    let names: Vec<&str> = families.iter().map(|family| family.name.as_str()).collect();
    assert_eq!(names, ["OPI User Debug Family", "STM32F0 Series"]);
    let mut decoded = Registry::from_builtin_families();
    for family in families {
        decoded.add_target_family(family).unwrap();
    }
    for target in ["OPI-USER-DEBUG", "STM32F072RB"] {
        let expected = catalog.registry.get_target_by_name(target).unwrap();
        let got = decoded.get_target_by_name(target).unwrap();
        assert_eq!(got.name, expected.name, "{target}");
        assert_eq!(got.memory_map, expected.memory_map, "{target}");
        assert_eq!(got.flash_algorithms, expected.flash_algorithms, "{target}");
    }
}

#[test]
fn no_user_family_gives_no_families_bytes() {
    let catalog = OfflineCatalog::load(None).unwrap();
    assert_eq!(catalog.target_families_bytes().unwrap(), None);
}

// Encoder output is the checked-in file the worker tests read
#[test]
fn encoded_families_equal_the_checked_in_fixture() {
    let catalog = load_family_files(
        "families-fixture",
        &[
            ("a-debug.yaml", USER_DEBUG),
            ("b-correction.yaml", CORRECTED),
        ],
    )
    .unwrap();
    let fixture: &[u8] = include_bytes!("../tests/fixtures/catalog/target-families.bin");
    assert!(
        catalog.target_families_bytes().unwrap().as_deref() == Some(fixture),
        "regenerate tests/fixtures/catalog/target-families.bin from target_families_bytes"
    );
}

// Static check fixtures: one family per case, cores main and aux
// Checked on the target probe-rs builds from the family
const CHECKED: &str = "CHECK-CHIP";
const FLASH_START: u64 = 0x0800_0000;
const FLASH_END: u64 = 0x0800_1000;
const RAM_START: u64 = 0x2000_0000;
const RAM_END: u64 = 0x2000_1000;
const NO_RAM: u64 = 0x3000_0000;

#[derive(Clone)]
struct Algorithm {
    name: &'static str,
    default: bool,
    code: bool,
    load_address: Option<u64>,
    data_load_address: Option<u64>,
    range: (u64, u64),
    page_size: u64,
    // (offset, size) per sector group
    sectors: Vec<(u64, u64)>,
    cores: &'static [&'static str],
}

fn algorithm(name: &'static str) -> Algorithm {
    Algorithm {
        name,
        default: true,
        code: true,
        load_address: None,
        data_load_address: None,
        range: (FLASH_START, FLASH_END),
        page_size: 0x100,
        sectors: vec![(0, 0x400)],
        cores: &[],
    }
}

impl Algorithm {
    fn yaml(&self) -> String {
        let instructions = if self.code { "AAAAAAAAAAA=" } else { "\"\"" };
        let mut text = format!(
            "  - name: {}\n    description: check\n    default: {}\n    instructions: {instructions}\n",
            self.name, self.default
        );
        if let Some(address) = self.load_address {
            writeln!(text, "    load_address: {address:#x}").unwrap();
        }
        if let Some(address) = self.data_load_address {
            writeln!(text, "    data_load_address: {address:#x}").unwrap();
        }
        text.push_str(
            "    pc_init: 0x1\n    pc_uninit: 0x3\n    pc_program_page: 0x5\n    pc_erase_sector: 0x7\n    data_section_offset: 0x20\n",
        );
        writeln!(
            text,
            "    flash_properties:\n      address_range: {{start: {:#x}, end: {:#x}}}\n      page_size: {:#x}\n      erased_byte_value: 0xff\n      program_page_timeout: 100\n      erase_sector_timeout: 3000",
            self.range.0, self.range.1, self.page_size
        )
        .unwrap();
        if self.sectors.is_empty() {
            text.push_str("      sectors: []\n");
        } else {
            text.push_str("      sectors:\n");
            for (address, size) in &self.sectors {
                writeln!(text, "        - {{size: {size:#x}, address: {address:#x}}}").unwrap();
            }
        }
        writeln!(text, "    cores: [{}]", self.cores.join(", ")).unwrap();
        text
    }
}

// One memory region line (kind Ram, Nvm or Generic, extra after cores)
fn region(kind: &str, name: &str, range: (u64, u64), cores: &str, extra: &str) -> String {
    format!(
        "      - !{kind} {{name: {name}, range: {{start: {:#x}, end: {:#x}}}, cores: [{cores}]{extra}}}\n",
        range.0, range.1
    )
}

fn flash() -> String {
    region("Nvm", "FLASH", (FLASH_START, FLASH_END), "main", "")
}

fn sram() -> String {
    region("Ram", "SRAM", (RAM_START, RAM_END), "main", "")
}

fn check_family(name: &str, variants: &[(&str, &[String])], algorithms: &[Algorithm]) -> String {
    let names: Vec<&str> = algorithms.iter().map(|algorithm| algorithm.name).collect();
    let mut text = format!("name: {name}\nvariants:\n");
    for (variant, regions) in variants {
        write!(
            text,
            "  - name: {variant}\n    cores:\n      - name: main\n        type: armv6m\n        core_access_options: !Arm\n          ap: !v1 0\n      - name: aux\n        type: armv6m\n        core_access_options: !Arm\n          ap: !v1 1\n    memory_map:\n{}    flash_algorithms: [{}]\n",
            regions.concat(),
            names.join(", ")
        )
        .unwrap();
    }
    text.push_str("flash_algorithms:\n");
    for algorithm in algorithms {
        text.push_str(&algorithm.yaml());
    }
    text
}

// Failing checks of CHECK-CHIP as probe-rs loads it (file check.yaml)
fn checked(regions: &[String], algorithms: &[Algorithm]) -> Vec<user_file_checks::UserFileFailure> {
    let mut registry = Registry::default();
    registry
        .add_target_family_from_yaml(&check_family(
            "Check Family",
            &[(CHECKED, regions)],
            algorithms,
        ))
        .unwrap();
    let target = registry.get_target_by_name(CHECKED).unwrap();
    user_file_checks::check_target(&target, Path::new("check.yaml"))
}

// Label, regions, algorithms, expected check and detail (None: passes)
type CheckCase<'a> = (
    &'a str,
    Vec<String>,
    Vec<Algorithm>,
    Option<(UserFileCheck, &'a str)>,
);

// Assert one failure of the named check, naming variant, file and cause
// Passing case has none
fn assert_check_cases(cases: Vec<CheckCase<'_>>) {
    for (label, regions, algorithms, expected) in cases {
        let failures = checked(&regions, &algorithms);
        match expected {
            None => assert!(failures.is_empty(), "{label}: {failures:?}"),
            Some((check, what)) => {
                assert_eq!(failures.len(), 1, "{label}: {failures:?}");
                assert_eq!(failures[0].check, check, "{label}");
                let detail = &failures[0].detail;
                assert!(
                    detail.starts_with(&format!("target {CHECKED} in check.yaml: ")),
                    "{label}: {detail}"
                );
                assert!(detail.contains(what), "{label}: {detail}");
            }
        }
    }
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one case table, one family per case, read top to bottom"
)]
fn an_algorithm_without_ram_its_core_can_run_it_from_fails_algorithm_outside_ram() {
    let outside = UserFileCheck::AlgorithmOutsideRam;
    let base = || vec![flash(), sram()];
    let plain = algorithm("algo");
    let no_exec = region(
        "Ram",
        "SRAM",
        (RAM_START, RAM_END),
        "main",
        ", access: {execute: false}",
    );
    let cases = vec![
        (
            "load address outside every RAM region",
            base(),
            vec![Algorithm {
                load_address: Some(NO_RAM),
                ..plain.clone()
            }],
            Some((
                outside,
                "flash algorithm algo has no executable RAM for core main holding its load address 0x30000000",
            )),
        ),
        (
            "load address in RAM that is not executable",
            vec![flash(), no_exec.clone()],
            vec![Algorithm {
                load_address: Some(RAM_START),
                ..plain.clone()
            }],
            Some((outside, "holding its load address 0x20000000")),
        ),
        (
            "no executable RAM and no load address",
            vec![flash(), no_exec.clone()],
            vec![plain.clone()],
            Some((
                outside,
                "flash algorithm algo has no executable RAM for core main",
            )),
        ),
        (
            "data load address outside RAM",
            base(),
            vec![Algorithm {
                data_load_address: Some(NO_RAM),
                ..plain.clone()
            }],
            Some((
                outside,
                "flash algorithm algo data load address 0x30000000 is in no RAM of core main",
            )),
        ),
        (
            "RAM the flashing core cannot reach",
            vec![
                flash(),
                region("Ram", "SRAM", (RAM_START, RAM_END), "aux", ""),
            ],
            vec![plain.clone()],
            Some((outside, "no executable RAM for core main")),
        ),
        (
            "an algorithm with no instructions and no RAM",
            vec![flash()],
            vec![Algorithm {
                code: false,
                ..plain.clone()
            }],
            None,
        ),
        (
            "data load address in RAM that is not executable",
            vec![
                flash(),
                sram(),
                region(
                    "Ram",
                    "DATA",
                    (RAM_END, RAM_END + 0x1000),
                    "main",
                    ", access: {execute: false}",
                ),
            ],
            vec![Algorithm {
                data_load_address: Some(RAM_END),
                ..plain.clone()
            }],
            None,
        ),
        (
            "load address in the second of two touching executable RAM regions",
            vec![
                flash(),
                region("Ram", "SRAM1", (RAM_START, RAM_START + 0x800), "main", ""),
                region("Ram", "SRAM2", (RAM_START + 0x800, RAM_END), "main", ""),
            ],
            vec![Algorithm {
                load_address: Some(RAM_START + 0x800),
                data_load_address: Some(RAM_END - 0x10),
                ..plain.clone()
            }],
            None,
        ),
    ];
    assert_check_cases(cases);
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one case table, one family per case, read top to bottom"
)]
fn regions_of_different_kinds_or_default_algorithms_for_one_core_overlapping_fail_regions_overlap()
{
    let overlap = UserFileCheck::RegionsOverlap;
    let base = || vec![flash(), sram()];
    let main_only: &'static [&'static str] = &["main"];
    let shared: &'static [&'static str] = &["main", "aux"];
    let aux_only: &'static [&'static str] = &["aux"];
    let algorithms = |first: Algorithm, second: Algorithm| vec![first, second];
    let cases = vec![
        (
            "a RAM region over an NVM region",
            vec![
                flash(),
                sram(),
                region("Ram", "SHADOW", (FLASH_START, FLASH_END), "main", ""),
            ],
            vec![algorithm("algo")],
            Some((overlap, "memory regions FLASH and SHADOW overlap")),
        ),
        (
            "a generic region over a RAM region",
            vec![
                flash(),
                sram(),
                region(
                    "Generic",
                    "PERIPH",
                    (RAM_START, RAM_START + 0x100),
                    "main",
                    "",
                ),
            ],
            vec![algorithm("algo")],
            Some((overlap, "memory regions SRAM and PERIPH overlap")),
        ),
        (
            "two default algorithms with no core list over one range",
            base(),
            algorithms(algorithm("first"), algorithm("second")),
            Some((overlap, "default flash algorithms first and second overlap")),
        ),
        (
            "two default algorithms sharing a core over one range",
            base(),
            algorithms(
                Algorithm {
                    cores: main_only,
                    ..algorithm("first")
                },
                Algorithm {
                    cores: shared,
                    ..algorithm("second")
                },
            ),
            Some((overlap, "default flash algorithms first and second overlap")),
        ),
        (
            "an alias region over flash",
            vec![
                flash(),
                sram(),
                region(
                    "Ram",
                    "ALIAS",
                    (FLASH_START, FLASH_END),
                    "main",
                    ", is_alias: true",
                ),
            ],
            vec![algorithm("algo")],
            None,
        ),
        (
            "two overlapping RAM regions",
            vec![
                flash(),
                sram(),
                region("Ram", "TCM", (RAM_START, RAM_START + 0x800), "main", ""),
            ],
            vec![algorithm("algo")],
            None,
        ),
        (
            "two overlapping NVM regions",
            vec![
                flash(),
                sram(),
                region(
                    "Nvm",
                    "BANK",
                    (FLASH_START, FLASH_START + 0x800),
                    "main",
                    "",
                ),
            ],
            vec![algorithm("algo")],
            None,
        ),
        (
            "a default and a non-default algorithm over one range",
            base(),
            algorithms(
                algorithm("first"),
                Algorithm {
                    default: false,
                    ..algorithm("second")
                },
            ),
            None,
        ),
        (
            "two default algorithms for different cores over one range",
            base(),
            algorithms(
                Algorithm {
                    cores: main_only,
                    ..algorithm("first")
                },
                Algorithm {
                    cores: aux_only,
                    ..algorithm("second")
                },
            ),
            None,
        ),
        (
            "an algorithm range over a RAM region",
            base(),
            vec![Algorithm {
                range: (FLASH_START, RAM_END),
                ..algorithm("algo")
            }],
            None,
        ),
        (
            "an algorithm range past its NVM end",
            base(),
            vec![Algorithm {
                range: (FLASH_START, FLASH_END + 0x1000),
                ..algorithm("algo")
            }],
            None,
        ),
        (
            "an algorithm range touching no region",
            base(),
            algorithms(
                algorithm("algo"),
                Algorithm {
                    range: (0x1fff_f800, 0x1fff_fc00),
                    ..algorithm("option")
                },
            ),
            None,
        ),
    ];
    assert_check_cases(cases);
}

// Range touching no region gets a probe-rs synthesized alias region
// Overlap check skips it (the case above runs on that target)
#[test]
fn an_algorithm_range_touching_no_region_is_checked_beside_its_synthesized_alias() {
    let mut registry = Registry::default();
    let option = Algorithm {
        range: (0x1fff_f800, 0x1fff_fc00),
        ..algorithm("option")
    };
    registry
        .add_target_family_from_yaml(&check_family(
            "Check Family",
            &[(CHECKED, &[flash(), sram()])],
            &[algorithm("algo"), option],
        ))
        .unwrap();
    let target = registry.get_target_by_name(CHECKED).unwrap();
    assert!(
        target.memory_map.iter().any(|region| matches!(
            region,
            probe_rs::config::MemoryRegion::Nvm(nvm) if nvm.is_alias && nvm.range == (0x1fff_f800..0x1fff_fc00)
        )),
        "{:?}",
        target.memory_map
    );
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one case table, one family per case, read top to bottom"
)]
fn a_sector_list_that_does_not_tile_its_range_fails_sectors_do_not_tile() {
    let tile = UserFileCheck::SectorsDoNotTile;
    let base = || vec![flash(), sram()];
    let sectors = |sectors: Vec<(u64, u64)>| {
        vec![Algorithm {
            sectors,
            ..algorithm("algo")
        }]
    };
    let cases = vec![
        (
            "an empty sector list",
            base(),
            sectors(vec![]),
            Some((
                tile,
                "flash algorithm algo sectors: the sector list is empty",
            )),
        ),
        (
            "a first sector not at 0",
            base(),
            sectors(vec![(0x400, 0x400)]),
            Some((tile, "the first sector starts at 0x400, not 0")),
        ),
        (
            "sectors not ascending",
            base(),
            sectors(vec![(0, 0x400), (0x800, 0x400), (0x400, 0x400)]),
            Some((tile, "sector group addresses are not ascending at 0x400")),
        ),
        (
            "a sector size 0",
            base(),
            sectors(vec![(0, 0)]),
            Some((tile, "the sector group at 0x0 has size 0")),
        ),
        (
            "an inner group that does not divide its span",
            base(),
            sectors(vec![(0, 0x300), (0x800, 0x400)]),
            Some((
                tile,
                "the sector group at 0x0 (size 0x300) does not end on a sector boundary",
            )),
        ),
        (
            "a last group starting at the range end",
            base(),
            sectors(vec![(0, 0x400), (0x1000, 0x400)]),
            Some((
                tile,
                "the last sector group starts at 0x1000, past the range",
            )),
        ),
        (
            "a last group starting past the range end",
            base(),
            sectors(vec![(0, 0x400), (0x1400, 0x400)]),
            Some((
                tile,
                "the last sector group starts at 0x1400, past the range",
            )),
        ),
        (
            "page size 0",
            base(),
            vec![Algorithm {
                page_size: 0,
                ..algorithm("algo")
            }],
            Some((tile, "flash algorithm algo sectors: the page size is 0")),
        ),
        (
            "an algorithm range that ends before it starts",
            base(),
            vec![Algorithm {
                range: (FLASH_END, FLASH_START),
                ..algorithm("algo")
            }],
            Some((tile, "the range 0x8001000..0x8000000 ends before it starts")),
        ),
        (
            "a short last group",
            base(),
            sectors(vec![(0, 0x400), (0x800, 0x300)]),
            None,
        ),
        (
            "a page size that does not divide a sector size",
            base(),
            vec![Algorithm {
                page_size: 0x300,
                ..algorithm("algo")
            }],
            None,
        ),
    ];
    assert_check_cases(cases);
}

// No built-in target at the pin fails a check
// Check refusing a probe-rs built-in is wrong for user files too
#[test]
fn no_built_in_target_fails_a_static_check() {
    let registry = Registry::from_builtin_families();
    let mut names = Vec::new();
    let mut failing = Vec::new();
    for family in registry.families() {
        for variant in &family.variants {
            let target = registry.get_target_by_name(&variant.name).unwrap();
            let failures = user_file_checks::check_target(&target, Path::new("built-in"));
            if !failures.is_empty() {
                failing.push((variant.name.clone(), failures));
            }
            names.push(variant.name.clone());
        }
    }
    assert!(names.iter().any(|name| name == "STM32F072RB"));
    assert!(names.len() > 4000, "{} targets", names.len());
    assert!(
        failing.is_empty(),
        "{} failing: {:?}",
        failing.len(),
        &failing[..failing.len().min(5)]
    );
}

// Failures per lower-cased variant and package name, in check order
// Correction checks declared variant only, failing file still loads
#[test]
fn user_file_failures_are_kept_per_failing_variant_and_package_name() {
    let failing = [
        flash(),
        region(
            "Ram",
            "SRAM",
            (RAM_START, RAM_END),
            "main",
            ", access: {execute: false}",
        ),
        region("Generic", "SHADOW", (FLASH_START, FLASH_END), "main", ""),
    ];
    let passing = [flash(), sram()];
    let user = check_family(
        "Check Family",
        &[("CHECK-BAD", &failing), ("CHECK-GOOD", &passing)],
        &[algorithm("algo")],
    )
    .replacen(
        "  - name: CHECK-BAD\n",
        "  - name: CHECK-BAD\n    package_variants:\n      - Check-Bad-Pkg\n",
        1,
    );
    let correction = CORRECTED.replacen(
        "        cores: [main]\n",
        "        cores: [main]\n      - !Nvm\n        range:\n          start: 0x20000000\n          end: 0x20001000\n        cores: [main]\n",
        1,
    );
    let catalog = load_family_files(
        "user-file-checks",
        &[("checks.yaml", &user), ("correction.yaml", &correction)],
    )
    .unwrap();
    assert!(catalog.skipped().is_empty(), "{:?}", catalog.skipped());
    let reports = catalog.user_file_reports();
    let keys: Vec<&str> = reports.keys().map(String::as_str).collect();
    assert_eq!(
        keys,
        ["check-bad", "check-bad-pkg", "stm32f072rb", "stm32f072rbtx"]
    );
    for key in ["check-bad", "check-bad-pkg"] {
        let report = &reports[key];
        assert_eq!(report.variant, "CHECK-BAD", "{key}");
        assert!(report.path.ends_with("checks.yaml"), "{key}: {report:?}");
        let checks: Vec<UserFileCheck> = report
            .failures
            .iter()
            .map(|failure| failure.check)
            .collect();
        assert_eq!(
            checks,
            [
                UserFileCheck::AlgorithmOutsideRam,
                UserFileCheck::RegionsOverlap
            ],
            "{key}"
        );
        assert!(
            report.failures[0]
                .detail
                .starts_with("target CHECK-BAD in "),
            "{report:?}"
        );
    }
    let corrected = &reports["stm32f072rbtx"];
    assert_eq!(corrected.variant, "STM32F072RB");
    assert!(corrected.path.ends_with("correction.yaml"), "{corrected:?}");
    assert_eq!(corrected.failures.len(), 1, "{corrected:?}");
    assert_eq!(corrected.failures[0].check, UserFileCheck::RegionsOverlap);
    for target in ["CHECK-BAD", "CHECK-GOOD"] {
        assert_eq!(
            catalog.source_for(target),
            Some(CatalogSource::User),
            "{target}"
        );
    }
    assert!(
        OfflineCatalog::load(None)
            .unwrap()
            .user_file_reports()
            .is_empty()
    );
}

// Reversed algorithm range loads and fails sectors_do_not_tile
// Check must not panic in a debug build
#[test]
fn a_user_file_with_a_reversed_algorithm_range_loads_and_fails_sectors_do_not_tile() {
    let reversed = Algorithm {
        range: (FLASH_END, FLASH_START),
        ..algorithm("algo")
    };
    let user = check_family(
        "Check Family",
        &[(CHECKED, &[flash(), sram()])],
        &[reversed],
    );
    let catalog = load_family_files("user-file-reversed", &[("reversed.yaml", &user)]).unwrap();
    assert!(catalog.skipped().is_empty(), "{:?}", catalog.skipped());
    assert_eq!(catalog.source_for(CHECKED), Some(CatalogSource::User));
    let report = &catalog.user_file_reports()["check-chip"];
    assert_eq!(report.failures.len(), 1, "{report:?}");
    assert_eq!(report.failures[0].check, UserFileCheck::SectorsDoNotTile);
    assert!(
        report.failures[0].detail.contains("ends before it starts"),
        "{report:?}"
    );
}

// Built-in family correction holding only one family algorithm
const STM32F0_ALGORITHM_START: u64 = 0x0800_0000;
const STM32F0_ALGORITHM_END: u64 = 0x0804_0000;

fn algorithm_correction(algorithm: &Algorithm) -> String {
    format!(
        "name: STM32F0 Series\nvariants: []\nflash_algorithms:\n{}",
        algorithm.yaml()
    )
}

// Correction algorithm with untiled sectors checks each variant using it
// Entry per name and package, source Correction, others unchecked
#[test]
fn a_correction_redefining_a_flash_algorithm_checks_each_variant_naming_it() {
    let redefined = Algorithm {
        range: (STM32F0_ALGORITHM_START, STM32F0_ALGORITHM_END),
        sectors: vec![(0x400, 0x800)],
        ..algorithm("stm32f0xx_256_2k")
    };
    let catalog = load_family_files(
        "user-file-algorithm-correction",
        &[("algorithm.yaml", &algorithm_correction(&redefined))],
    )
    .unwrap();
    assert!(catalog.skipped().is_empty(), "{:?}", catalog.skipped());
    let reports = catalog.user_file_reports();
    for key in [
        "stm32f072rb",
        "stm32f072rbtx",
        "stm32f072rbhx",
        "stm32f072rbix",
    ] {
        let report = reports
            .get(key)
            .unwrap_or_else(|| panic!("{key}: {:?}", reports.keys()));
        assert_eq!(report.variant, "STM32F072RB", "{key}");
        assert!(report.path.ends_with("algorithm.yaml"), "{key}: {report:?}");
        let checks: Vec<UserFileCheck> = report
            .failures
            .iter()
            .map(|failure| failure.check)
            .collect();
        assert_eq!(checks, [UserFileCheck::SectorsDoNotTile], "{key}");
        assert!(
            report.failures[0]
                .detail
                .starts_with("target STM32F072RB in "),
            "{report:?}"
        );
    }
    assert_eq!(
        catalog.source_for("STM32F072RB"),
        Some(CatalogSource::Correction)
    );
    assert!(!reports.contains_key("stm32f030c8"), "{:?}", reports.keys());
    assert_eq!(
        catalog.source_for("STM32F030C8"),
        Some(CatalogSource::BuiltIn)
    );
}

// A correction adding an algorithm no variant names checks no variant
#[test]
fn a_correction_with_an_algorithm_no_variant_names_gives_no_entry() {
    let unnamed = Algorithm {
        range: (STM32F0_ALGORITHM_START, STM32F0_ALGORITHM_END),
        sectors: vec![(0x400, 0x800)],
        default: false,
        ..algorithm("opi_unnamed")
    };
    let catalog = load_family_files(
        "user-file-unnamed-algorithm",
        &[("unnamed.yaml", &algorithm_correction(&unnamed))],
    )
    .unwrap();
    assert!(catalog.skipped().is_empty(), "{:?}", catalog.skipped());
    assert!(
        catalog.user_file_reports().is_empty(),
        "{:?}",
        catalog.user_file_reports()
    );
    assert_eq!(
        catalog.source_for("STM32F072RB"),
        Some(CatalogSource::BuiltIn)
    );
}

// Each ASCII letter in the other case
fn flipped(name: &str) -> String {
    name.chars()
        .map(|letter| {
            if letter.is_ascii_uppercase() {
                letter.to_ascii_lowercase()
            } else {
                letter.to_ascii_uppercase()
            }
        })
        .collect()
}

// Package names that are no variant name, with the variant holding each
fn package_names(catalog: &OfflineCatalog) -> Vec<(String, String)> {
    let variants = crate::families::variant_names(&catalog.registry);
    let mut packages = Vec::new();
    for family in catalog.registry.families() {
        for variant in &family.variants {
            for package in &variant.package_variants {
                if !variants.contains(&package.to_ascii_lowercase()) {
                    packages.push((package.clone(), variant.name.clone()));
                }
            }
        }
    }
    packages
}

// Both names give targets with the same cores, map and algorithms
fn same_chip(registry: &Registry, a: &str, b: &str) {
    let first = registry.get_target_by_name(a).unwrap();
    let second = registry.get_target_by_name(b).unwrap();
    let cores = |target: &probe_rs::config::Target| -> Vec<(String, probe_rs::config::CoreType)> {
        target
            .cores
            .iter()
            .map(|core| (core.name.clone(), core.core_type))
            .collect()
    };
    let algorithms = |target: &probe_rs::config::Target| -> Vec<String> {
        target
            .flash_algorithms
            .iter()
            .map(|algorithm| algorithm.name.clone())
            .collect()
    };
    assert_eq!(cores(&first), cores(&second), "{a} {b}");
    assert_eq!(first.memory_map, second.memory_map, "{a} {b}");
    assert_eq!(algorithms(&first), algorithms(&second), "{a} {b}");
}

// Entry and stored name a target name selects
fn found(catalog: &OfflineCatalog, name: &str) -> Option<(CatalogEntry, String)> {
    catalog.find_target(name).unwrap()
}

#[test]
fn every_listed_name_and_package_variant_finds_its_entry_in_any_case() {
    let catalog = OfflineCatalog::load(None).unwrap();
    for entry in catalog.entries().unwrap() {
        for name in [entry.target.clone(), flipped(&entry.target)] {
            assert_eq!(
                found(&catalog, &name),
                Some((entry.clone(), entry.target.clone())),
                "{name}"
            );
        }
    }
    let packages = package_names(&catalog);
    assert!(!packages.is_empty());
    for (package, holder) in &packages {
        for name in [package.clone(), flipped(package)] {
            let (entry, _) = found(&catalog, &name).unwrap_or_else(|| panic!("{name}"));
            assert_eq!(entry.target, *holder, "{name}");
        }
        let target = catalog.registry.get_target_by_name(package).unwrap();
        assert_eq!(target.name, *package);
    }
}

#[test]
fn a_prefix_or_x_name_finds_the_chip_probe_rs_selects() {
    let catalog = OfflineCatalog::load(None).unwrap();
    let registry = &catalog.registry;
    let mut stored: Vec<String> = Vec::new();
    for family in registry.families() {
        for variant in &family.variants {
            stored.push(variant.name.clone());
            stored.extend(variant.package_variants.iter().cloned());
        }
    }
    let extending = |prefix: &str| {
        let prefix = prefix.to_ascii_lowercase();
        stored
            .iter()
            .filter(|name| name.to_ascii_lowercase().starts_with(&prefix))
            .count()
    };
    let entries = catalog.entries().unwrap();
    let prefix = entries
        .iter()
        .map(|entry| &entry.target[..entry.target.len() - 1])
        .find(|prefix| extending(prefix) == 1)
        .unwrap()
        .to_owned();
    let x_name = stored
        .iter()
        .filter(|name| name.contains('x'))
        .map(|name| name.replacen('x', "7", 1))
        .find(|name| !stored.contains(name) && registry.get_target_by_name(name).is_ok())
        .unwrap();
    for name in [&prefix, &x_name] {
        let (entry, _) = found(&catalog, name).unwrap_or_else(|| panic!("{name}"));
        same_chip(registry, name, &entry.target);
    }
    // Shared prefix with no exact name, and a family name probe-rs refuses
    assert!(extending("STM32F072") > 1);
    assert_eq!(found(&catalog, "STM32F072"), None);
    let family = registry
        .families()
        .iter()
        .map(|family| family.name.clone())
        .find(|name| registry.get_target_by_name(name).is_err())
        .unwrap();
    assert_eq!(found(&catalog, &family), None, "{family}");
    // x match on a variant name another variant lists as its package
    let packages: BTreeSet<&String> = registry
        .families()
        .iter()
        .flat_map(|family| &family.variants)
        .flat_map(|variant| &variant.package_variants)
        .collect();
    let both = entries
        .iter()
        .map(|entry| &entry.target)
        .find(|name| name.contains('x') && packages.contains(name))
        .unwrap();
    let (entry, stored_name) = found(&catalog, &both.replacen('x', "7", 1)).unwrap();
    assert_eq!((&entry.target, &stored_name), (both, both));
}

#[test]
fn a_user_package_variant_finds_its_user_entry() {
    let catalog = load_family_files(
        "user-package",
        &[
            (
                "a.yaml",
                &family(
                    "OPI Pkg Family",
                    &[variant("OPI-USER-PKG", &["OPI-USER-PKGTx"])],
                ),
            ),
            (
                "b.yaml",
                &family(
                    "OPI Shared Family",
                    &[
                        variant("OPI-USER-SH1", &["OPI-USER-SHP"]),
                        variant("OPI-USER-SH2", &["OPI-USER-SHP"]),
                    ],
                ),
            ),
            (
                "c.yaml",
                &family(
                    "OPI Ab Family",
                    &[variant("OPI-USER-AB1", &[]), variant("OPI-USER-ABx", &[])],
                ),
            ),
            (
                "d.yaml",
                &family(
                    "OPI Cd Family",
                    &[variant("opi-user-cd", &[]), variant("OPI-USER-CD", &[])],
                ),
            ),
        ],
    )
    .unwrap();
    assert_eq!(catalog.skipped(), &[]);
    for name in ["OPI-USER-PKGTx", "opi-user-pkgtX"] {
        let (entry, _) = found(&catalog, name).unwrap();
        assert_eq!(
            (entry.target.as_str(), entry.source),
            ("OPI-USER-PKG", CatalogSource::User),
            "{name}"
        );
    }
    // One package name held by two variants selects none
    assert_eq!(found(&catalog, "OPI-USER-SHP"), None);
    // probe-rs alone would take the later x name
    let taken = catalog.registry.get_target_by_name("OPI-USER-AB1").unwrap();
    assert_eq!(taken.name, "OPI-USER-ABx");
    for name in ["OPI-USER-AB1", "opi-user-ab1"] {
        let (entry, stored) = found(&catalog, name).unwrap();
        assert_eq!(
            (entry.target.as_str(), stored.as_str()),
            ("OPI-USER-AB1", "OPI-USER-AB1")
        );
    }
    // Names equal in any case give the byte-smallest
    for name in ["Opi-User-Cd", "opi-user-cd", "OPI-USER-CD"] {
        let (entry, _) = found(&catalog, name).unwrap();
        assert_eq!(entry.target, "OPI-USER-CD", "{name}");
    }
}

// Search lists first the target an attach with the same name picks
fn assert_search_leads_with_attach_pick(catalog: &OfflineCatalog, query: &str, target: &str) {
    let (picked, _) = catalog.find_target(query.trim()).unwrap().expect(query);
    assert_eq!(picked.target, target, "{query:?}");
    let found = catalog.search(query).unwrap();
    assert_eq!(found.first(), Some(&picked), "{query:?}");
    assert_eq!(
        targets(&found).iter().filter(|t| **t == target).count(),
        1,
        "{query:?}"
    );
}

#[test]
fn search_finds_order_codes_that_attach_accepts() {
    let catalog = OfflineCatalog::load(None).unwrap();
    // Full order code, any case, padded; partial name one alias starts with
    for query in [
        "STM32H743VIT6",
        "stm32h743vit6",
        " STM32H743VIT6\t",
        "STM32H743VIT",
    ] {
        assert_search_leads_with_attach_pick(&catalog, query, "STM32H743VI");
    }
    // Exact target and exact alias lead as before
    for query in ["STM32H743VI", "STM32H743VITx"] {
        assert_search_leads_with_attach_pick(&catalog, query, "STM32H743VI");
    }
}

#[test]
fn search_adds_nothing_when_attach_picks_nothing() {
    let catalog = OfflineCatalog::load(None).unwrap();
    // Fits many: no pick, list is the plain text matches
    assert!(catalog.find_target("STM32H743").unwrap().is_none());
    let found = catalog.search("STM32H743").unwrap();
    assert!(found.len() > 1);
    assert!(
        found
            .iter()
            .all(|entry| entry.target.starts_with("STM32H743"))
    );
    // Longer than any stored name, or no match: empty for both
    for query in ["STM32H743VIT6TR", "NO-SUCH-PART"] {
        assert!(catalog.find_target(query).unwrap().is_none(), "{query:?}");
        assert!(catalog.search(query).unwrap().is_empty(), "{query:?}");
    }
}

#[test]
fn search_finds_order_codes_from_a_user_target_file() {
    let user = family(
        "OPI Order Family",
        &[
            variant("OPIUSRQ6T6-EVAL", &[]),
            variant("USER-ORDER", &["OPIUSRQ6Tx"]),
        ],
    );
    let catalog = load_family_files("search-order-code", &[("order.yaml", &user)]).unwrap();
    assert_search_leads_with_attach_pick(&catalog, "OPIUSRQ6T6", "USER-ORDER");
    // The other variant's prefix match ranks after the attach pick
    assert_eq!(
        targets(&catalog.search("OPIUSRQ6T6").unwrap()),
        ["USER-ORDER", "OPIUSRQ6T6-EVAL"]
    );
}
