use super::*;
use opi_spawn::not_text;

fn args(items: &[&str]) -> impl Iterator<Item = OsString> {
    items
        .iter()
        .map(OsString::from)
        .collect::<Vec<_>>()
        .into_iter()
}

fn with(before: &[&str], last: OsString) -> impl Iterator<Item = OsString> {
    let mut items: Vec<OsString> = before.iter().map(OsString::from).collect();
    items.push(last);
    items.into_iter()
}

// Non-text flag or flag value is usage error naming it (never panic)
#[test]
fn a_flag_or_value_that_is_not_text_is_a_usage_error() {
    let error = parse_args(with(&[], not_text())).unwrap_err();
    assert!(error.starts_with("unknown argument: "), "{error}");
    assert!(error.contains('\u{FFFD}'), "{error}");
    for flag in ["--port", "--listen", "--allow-origin"] {
        assert_eq!(
            parse_args(with(&[flag], not_text())).unwrap_err(),
            format!("{flag} value \u{FFFD} is not valid text"),
        );
    }
}

// Non-text path still kept as that path
#[test]
fn a_path_that_is_not_text_is_kept_as_the_path() {
    let path = PathBuf::from(not_text());
    let cli = parse_args(with(&["--data-dir"], not_text())).unwrap();
    assert_eq!(cli.data_dir, Some(path.clone()));
    let cli = parse_args(with(&["--user-target-dir"], not_text())).unwrap();
    assert_eq!(cli.catalog.user_target_dir, Some(path));
}

// Each flag parses and keeps its usage messages
#[test]
fn todays_flags_and_messages_are_kept() {
    let cli = parse_args(args(&[
        "--port",
        "8391",
        "--data-dir",
        "d",
        "--user-target-dir",
        "u",
        "--allow-origin",
        "a",
        "--allow-origin",
        "b",
    ]))
    .unwrap();
    assert_eq!(cli.port, Some(8391));
    assert_eq!(cli.data_dir, Some(PathBuf::from("d")));
    assert_eq!(cli.catalog.user_target_dir, Some(PathBuf::from("u")));
    assert_eq!(cli.origins, ["a", "b"]);
    let cli = parse_args(args(&["--listen", "127.0.0.1:8391"])).unwrap();
    assert_eq!(cli.endpoint, Some("127.0.0.1:8391".parse().unwrap()));
    assert_eq!(parse_args(args(&["x"])).unwrap_err(), "unknown argument: x");
    assert_eq!(
        parse_args(args(&["--port"])).unwrap_err(),
        "--port needs a value"
    );
    assert_eq!(
        parse_args(args(&["--data-dir"])).unwrap_err(),
        "--data-dir needs a value"
    );
    assert_eq!(
        parse_args(args(&["--port", "x"])).unwrap_err(),
        "x".parse::<u16>().unwrap_err().to_string()
    );
    assert_eq!(
        parse_args(args(&["--port", "1", "--listen", "127.0.0.1:2"])).unwrap_err(),
        "--port and --listen conflict"
    );
    let none = parse_args(args(&[])).unwrap();
    assert_eq!(
        (none.port, none.endpoint, none.data_dir, none.origins.len()),
        (None, None, None, 0)
    );
}

// Root flag refused like any unknown flag
#[test]
fn the_root_flag_is_now_an_unknown_argument() {
    assert_eq!(
        parse_args(args(&["--target-data", "t"])).unwrap_err(),
        "unknown argument: --target-data"
    );
}

// Protocol worker kill bound equals opi-spawn reap and drain bound
#[test]
fn worker_kill_bound_is_opi_spawns_reap_plus_drain() {
    assert_eq!(opi_spawn::KILL_BOUND, opi_protocol::WORKER_KILL_BOUND);
}

// --log-values takes no value and is off without it
// Start line says which (warning when on)
#[test]
fn log_values_is_a_bare_flag_and_the_start_line_says_which() {
    assert!(!parse_args(args(&[])).unwrap().log_values);
    assert!(parse_args(args(&["--log-values"])).unwrap().log_values);
    let cli = parse_args(args(&["--log-values", "--port", "4100"])).unwrap();
    assert!(cli.log_values);
    assert_eq!(
        log_values_line(false),
        "opi-hub: session files leave out memory and register values; start with --log-values to save them"
    );
    assert_eq!(
        log_values_line(true),
        "opi-hub: warning: --log-values: session files save memory and register values, so they hold target memory"
    );
}

// --allow-unattended-takeover takes no value and is off without it
// Start line says which (warning when on)
#[test]
fn allow_unattended_takeover_is_a_bare_flag_and_the_start_line_says_which() {
    assert!(!parse_args(args(&[])).unwrap().allow_unattended_takeover);
    let cli = parse_args(args(&["--allow-unattended-takeover"])).unwrap();
    assert!(cli.allow_unattended_takeover);
    assert!(!cli.log_values);
    let cli = parse_args(args(&["--allow-unattended-takeover", "--port", "4100"])).unwrap();
    assert!(cli.allow_unattended_takeover);
    assert_eq!(cli.port, Some(4100));
    assert_eq!(
        unattended_takeover_line(false),
        "opi-hub: unattended takeover refused; start with --allow-unattended-takeover to allow it"
    );
    assert_eq!(
        unattended_takeover_line(true),
        "opi-hub: warning: --allow-unattended-takeover: unattended takeover allowed: \
         any client may take a session with no person asking"
    );
}

fn environment(pairs: &[(&str, &str)]) -> BTreeMap<String, OsString> {
    pairs
        .iter()
        .map(|(name, value)| (name.to_string(), OsString::from(value)))
        .collect()
}

fn resolved(pairs: &[(&str, &str)]) -> Result<opi_hub::EndpointConfig, String> {
    endpoint_sources(None, None, &environment(pairs))
        .map_err(|error| error.to_string())?
        .resolve()
        .map_err(|error| error.to_string())
}

// Refused start prints error message after opi-hub prefix (not debug)
// Usage error has no quotes
#[test]
fn a_start_error_prints_its_message_after_the_program_name() {
    let running = opi_hub::LifecycleError::AlreadyRunning("ws://127.0.0.1:8391".into());
    assert_eq!(
        start_error_line(&running),
        "opi-hub: another opi-hub instance is responsive at ws://127.0.0.1:8391"
    );
    let usage: Box<dyn std::error::Error> = parse_args(args(&["-x"])).unwrap_err().into();
    assert_eq!(start_error_line(&*usage), "opi-hub: unknown argument: -x");
}

// Flag wins over variable (empty variable counts as unset)
// Non-text value still kept as path
#[test]
fn an_empty_data_dir_variable_counts_as_unset() {
    let set = environment(&[("OPI_HUB_DATA_DIR", "e")]);
    let empty = environment(&[("OPI_HUB_DATA_DIR", "")]);
    assert_eq!(
        data_root(Some(PathBuf::from("d")), &set),
        Some(PathBuf::from("d"))
    );
    assert_eq!(data_root(None, &set), Some(PathBuf::from("e")));
    assert_eq!(data_root(None, &empty), None);
    assert_eq!(data_root(None, &environment(&[])), None);
    let mut odd = BTreeMap::new();
    odd.insert("OPI_HUB_DATA_DIR".to_string(), not_text());
    assert_eq!(data_root(None, &odd), Some(PathBuf::from(not_text())));
}

// Empty port or endpoint variable counts as unset
// Empty port never conflicts with set endpoint, bad port still fails
#[test]
fn an_empty_port_or_endpoint_variable_counts_as_unset() {
    let nine = "127.0.0.1:9000".parse().unwrap();
    assert_eq!(
        resolved(&[("OPI_HUB_PORT", ""), ("OPI_HUB_LISTEN", "")]),
        Ok(opi_hub::EndpointConfig::default())
    );
    assert_eq!(resolved(&[]), Ok(opi_hub::EndpointConfig::default()));
    assert_eq!(
        resolved(&[("OPI_HUB_LISTEN", "127.0.0.1:9000"), ("OPI_HUB_PORT", "")]),
        Ok(opi_hub::EndpointConfig::exact(nine).unwrap())
    );
    assert_eq!(
        resolved(&[("OPI_HUB_PORT", "9000"), ("OPI_HUB_LISTEN", "")]),
        Ok(opi_hub::EndpointConfig::exact(nine).unwrap())
    );
    assert_eq!(
        resolved(&[
            ("OPI_HUB_LISTEN", "127.0.0.1:9000"),
            ("OPI_HUB_PORT", "9001")
        ]),
        Err(opi_hub::LifecycleError::EndpointConflict("environment").to_string())
    );
    assert_eq!(
        resolved(&[("OPI_HUB_PORT", "x")]),
        Err("x".parse::<u16>().unwrap_err().to_string())
    );
    let mut odd = BTreeMap::new();
    odd.insert("OPI_HUB_PORT".to_string(), not_text());
    let sources = endpoint_sources(None, None, &odd).unwrap();
    assert_eq!(
        sources.resolve().unwrap(),
        opi_hub::EndpointConfig::default()
    );
}

// Set old listen variable refuses start and names the new one
// Empty old variable counts as unset, old flag is unknown
#[test]
fn a_set_old_endpoint_variable_refuses_the_start_and_names_listen() {
    let refused = resolved(&[("OPI_HUB_ENDPOINT", "127.0.0.1:9000")]).unwrap_err();
    assert!(refused.contains("OPI_HUB_LISTEN"), "{refused}");
    assert_eq!(
        resolved(&[("OPI_HUB_ENDPOINT", "")]),
        Ok(opi_hub::EndpointConfig::default())
    );
    let nine = "127.0.0.1:9000".parse().unwrap();
    assert_eq!(
        resolved(&[("OPI_HUB_LISTEN", "127.0.0.1:9000")]),
        Ok(opi_hub::EndpointConfig::exact(nine).unwrap())
    );
    assert_eq!(
        parse_args(args(&["--endpoint", "127.0.0.1:8391"])).unwrap_err(),
        "unknown argument: --endpoint"
    );
}

// Start variable names ignore case on Windows (exact name wins if both)
#[cfg(windows)]
#[test]
fn a_start_variable_in_another_case_counts_on_windows() {
    let nine = "127.0.0.1:9000".parse().unwrap();
    assert_eq!(
        resolved(&[("opi_hub_port", "9000")]),
        Ok(opi_hub::EndpointConfig::exact(nine).unwrap())
    );
    assert_eq!(
        resolved(&[("OPI_HUB_PORT", "9001"), ("opi_hub_port", "9000")]),
        Ok(opi_hub::EndpointConfig::exact("127.0.0.1:9001".parse().unwrap()).unwrap())
    );
    assert_eq!(
        data_root(None, &environment(&[("Opi_Hub_Data_Dir", "e")])),
        Some(PathBuf::from("e"))
    );
}

// --version takes no value, alone or with other flags
#[test]
fn version_is_a_bare_flag_alone_or_with_other_flags() {
    assert!(!parse_args(args(&[])).unwrap().version);
    assert!(parse_args(args(&["--version"])).unwrap().version);
    let cli = parse_args(args(&[
        "--port",
        "4100",
        "--version",
        "--data-dir",
        "d",
        "--log-values",
    ]))
    .unwrap();
    assert!(cli.version);
    assert_eq!(cli.port, Some(4100));
    assert_eq!(cli.data_dir, Some(PathBuf::from("d")));
    assert!(cli.log_values);
    assert_eq!(
        parse_args(args(&["--version", "x"])).unwrap_err(),
        "unknown argument: x"
    );
}

// Four keyed lines in fixed order, each value from its owner
#[test]
fn the_version_text_is_four_keyed_lines_in_order() {
    let fork = "0123456789abcdef0123456789abcdef01234567";
    let upstream = "fedcba9876543210fedcba9876543210fedcba98";
    let pin = ProbeRsPin {
        version: "8.9.10",
        fork_revision: fork,
        upstream_revision: upstream,
    };
    assert_eq!(
        version_text("1.2.3", "4.5.6", 7, pin),
        "opi-hub 1.2.3\n\
         hub-api 4.5.6\n\
         worker-ipc 7\n\
         probe-rs 8.9.10 fork 0123456789abcdef0123456789abcdef01234567 \
         upstream fedcba9876543210fedcba9876543210fedcba98\n"
    );
    assert_eq!(
        version(),
        version_text(
            HUB_VERSION,
            RPC_API_VERSION,
            WORKER_IPC_VERSION,
            probe_rs_pin()
        )
    );
}

const USER_DEBUG: &str =
    include_str!("../../opi-target-catalog/tests/fixtures/catalog/user-debug-only.yaml");
const CORRECTED: &str =
    include_str!("../../opi-target-catalog/tests/fixtures/catalog/corrected-family.yaml");
const FAMILIES: &[u8] =
    include_bytes!("../../opi-target-catalog/tests/fixtures/catalog/target-families.bin");

// A families file name the test bytes do not hash to
fn other_families_file() -> String {
    opi_protocol::families_file_name(&[0; 32])
}

// New folder under the temp dir, unique per call
fn scratch(kind: &str, label: &str) -> PathBuf {
    let unique = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let directory = env::temp_dir().join(format!("opi-hub-{kind}-{label}-{unique}"));
    std::fs::create_dir_all(&directory).unwrap();
    directory
}

fn families_scratch(label: &str) -> PathBuf {
    let directory = scratch("families", label);
    std::fs::create_dir_all(directory.join("user")).unwrap();
    std::fs::create_dir_all(directory.join("run")).unwrap();
    directory
}

fn families_catalog(user: &Path) -> HubTargetCatalog {
    HubTargetCatalog::load(&CatalogConfig {
        user_target_dir: user.to_path_buf(),
    })
    .unwrap()
}

#[test]
fn the_worker_is_named_a_hash_named_families_file_and_older_ones_go() {
    let directory = families_scratch("named");
    let (user, run) = (directory.join("user"), directory.join("run"));
    std::fs::write(user.join("a-debug.yaml"), USER_DEBUG).unwrap();
    std::fs::write(user.join("b-correction.yaml"), CORRECTED).unwrap();
    std::fs::write(run.join(other_families_file()), b"older").unwrap();
    std::fs::write(run.join("hub.lock"), b"unrelated").unwrap();
    let program = worker_program(&families_catalog(&user), &run, Some(&directory)).unwrap();
    let named = program
        .environment_change(opi_protocol::TARGET_FAMILIES_ENV)
        .expect("families variable set")
        .expect("families variable has a value")
        .to_owned();
    let file = PathBuf::from(named);
    let bytes = std::fs::read(&file);
    let mut left: Vec<String> = std::fs::read_dir(&run)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    left.sort();
    std::fs::remove_dir_all(&directory).unwrap();
    assert_eq!(file.parent(), Some(run.as_path()));
    assert_eq!(bytes.unwrap(), FAMILIES);
    let own = families_file_name(FAMILIES);
    assert_eq!(file.file_name().and_then(OsStr::to_str), Some(own.as_str()));
    assert_eq!(left, ["hub.lock".to_owned(), own]);
}

#[test]
fn without_user_families_the_worker_name_is_removed_and_no_file_is_left() {
    let directory = families_scratch("none");
    let (user, run) = (directory.join("user"), directory.join("run"));
    std::fs::write(run.join(other_families_file()), b"older").unwrap();
    let program = worker_program(&families_catalog(&user), &run, Some(&directory)).unwrap();
    let left = std::fs::read_dir(&run).unwrap().count();
    std::fs::remove_dir_all(&directory).unwrap();
    assert_eq!(
        program.environment_change(opi_protocol::TARGET_FAMILIES_ENV),
        Some(None)
    );
    assert_eq!(left, 0);
}

#[test]
fn a_families_file_that_cannot_be_written_is_a_start_error_naming_it() {
    let directory = families_scratch("unwritable");
    let user = directory.join("user");
    std::fs::write(user.join("a-debug.yaml"), USER_DEBUG).unwrap();
    // A file where the run folder should be
    let run = directory.join("run-is-a-file");
    std::fs::write(&run, b"").unwrap();
    let error = worker_program(&families_catalog(&user), &run, Some(&directory))
        .map(drop)
        .unwrap_err()
        .to_string();
    std::fs::remove_dir_all(&directory).unwrap();
    let path = run.join(families_file_name(&families_catalog_bytes(USER_DEBUG)));
    assert!(
        error.starts_with(&format!("target families file {}: ", path.display())),
        "{error}"
    );
}

// Encoder output for one user family file (as the catalog writes it)
fn families_catalog_bytes(family: &str) -> Vec<u8> {
    let directory = families_scratch("bytes");
    std::fs::write(directory.join("user").join("a-debug.yaml"), family).unwrap();
    let bytes = families_catalog(&directory.join("user"))
        .target_families_bytes()
        .unwrap()
        .unwrap();
    std::fs::remove_dir_all(&directory).unwrap();
    bytes
}

#[test]
fn the_hub_names_a_families_file_by_the_sha256_of_its_bytes() {
    // Name shape tested in opi-protocol, only the hash here
    let name = families_file_name(b"");
    assert_eq!(
        opi_protocol::families_file_digest(&name),
        Some("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
    );
    assert!(is_families_file_name(&name));
    assert!(is_families_file_name(&other_families_file()));
    assert!(!is_families_file_name("hub.lock"));
}

// Production worker names the crash folder on every start
#[test]
fn the_worker_is_given_the_crash_folder() {
    let directory = families_scratch("crash");
    let (user, run) = (directory.join("user"), directory.join("run"));
    let crash_dir = opi_crash::diagnostics_dir(&directory.join("logs"));
    let program = worker_program(&families_catalog(&user), &run, Some(&crash_dir)).unwrap();
    std::fs::remove_dir_all(&directory).unwrap();
    assert_eq!(
        program.environment_change(opi_crash::CRASH_DIR_ENV),
        Some(Some(directory.join("logs").join("diagnostics").as_os_str()))
    );
}

// Refused crash folder removed from worker environment
#[test]
fn the_worker_is_not_given_a_refused_crash_folder() {
    let directory = families_scratch("no-crash");
    let (user, run) = (directory.join("user"), directory.join("run"));
    let program = worker_program(&families_catalog(&user), &run, None).unwrap();
    std::fs::remove_dir_all(&directory).unwrap();
    assert_eq!(
        program.environment_change(opi_crash::CRASH_DIR_ENV),
        Some(None)
    );
}

// State folder holding hub-config.json with text (none when None)
fn config_folder(label: &str, text: Option<&str>) -> PathBuf {
    let directory = scratch("config", label);
    if let Some(text) = text {
        std::fs::write(directory.join(hub_config::HUB_CONFIG_FILE), text).unwrap();
    }
    directory
}

fn budget_file(bytes: &str) -> String {
    format!(r#"{{"logging": {{"session_files": {{"max_total_bytes": {bytes}}}}}}}"#)
}

#[test]
fn no_config_file_gives_the_default_budget() {
    let folder = config_folder("absent", None);
    assert_eq!(
        hub_config::read(&folder).unwrap(),
        hub_config::HubConfig {
            session_budget: opi_hub::SESSION_LOG_BUDGET_BYTES,
            source: None,
        }
    );
    std::fs::remove_dir_all(&folder).unwrap();
    assert_eq!(hub_config::read(&folder).unwrap().source, None);
}

#[test]
fn a_config_file_without_the_key_gives_the_default_budget() {
    for (label, text) in [
        ("empty", "{}"),
        ("logging", r#"{"logging": {}}"#),
        ("session-files", r#"{"logging": {"session_files": {}}}"#),
    ] {
        let folder = config_folder(label, Some(text));
        // No key read, so default budget and no source file
        assert_eq!(
            hub_config::read(&folder).unwrap(),
            hub_config::HubConfig {
                session_budget: opi_hub::SESSION_LOG_BUDGET_BYTES,
                source: None,
            },
            "{text}"
        );
        std::fs::remove_dir_all(folder).unwrap();
    }
}

#[test]
fn the_config_file_key_sets_the_budget_from_one_segment_up() {
    let soak = 10 * 1024 * 1024 * 1024_u64;
    let one_segment = opi_hub::SESSION_LOG_SEGMENT_BYTES;
    assert_eq!(one_segment, 8_388_608);
    for bytes in [soak, one_segment] {
        let folder = config_folder("key", Some(&budget_file(&bytes.to_string())));
        assert_eq!(
            hub_config::read(&folder).unwrap(),
            hub_config::HubConfig {
                session_budget: bytes,
                source: Some(folder.join("hub-config.json")),
            }
        );
        std::fs::remove_dir_all(folder).unwrap();
    }
}

#[test]
fn a_config_file_with_an_unknown_key_or_bad_value_refuses_naming_the_file_and_key() {
    let at_least =
        "logging.session_files.max_total_bytes must be an integer of at least 8388608 bytes";
    for (label, text, says) in [
        (
            "misspelt",
            r#"{"logging": {"session_files": {"max_totall_bytes": 10737418240}}}"#.to_owned(),
            "unknown key logging.session_files.max_totall_bytes",
        ),
        (
            "extra",
            r#"{"logging": {"session_files": {}, "extra": 1}}"#.to_owned(),
            "unknown key logging.extra",
        ),
        ("top", r#"{"log": {}}"#.to_owned(), "unknown key log"),
        ("under", budget_file("8388607"), at_least),
        ("negative", budget_file("-1"), at_least),
        ("fraction", budget_file("1.5"), at_least),
        ("text", budget_file(r#""10""#), at_least),
        (
            "not-object",
            r#"{"logging": []}"#.to_owned(),
            "logging must be a JSON object",
        ),
        ("root", "[]".to_owned(), "the file must be a JSON object"),
    ] {
        let folder = config_folder(label, Some(&text));
        let path = folder.join("hub-config.json");
        assert_eq!(
            hub_config::read(&folder).unwrap_err(),
            format!("{}: {says}", path.display()),
            "{text}"
        );
        std::fs::remove_dir_all(folder).unwrap();
    }
}

#[test]
fn a_config_file_that_is_not_json_refuses_naming_the_file() {
    let folder = config_folder("bad-json", Some(r#"{"logging": "#));
    let error = hub_config::read(&folder).unwrap_err();
    let path = folder.join("hub-config.json");
    assert!(
        error.starts_with(&format!("{}: not valid JSON (", path.display())),
        "{error}"
    );
    assert!(error.contains("line 1"), "{error}");
    std::fs::remove_dir_all(folder).unwrap();
}

// Folder at config path fails the read, unlike a missing file
#[test]
fn a_config_path_that_cannot_be_read_refuses_naming_the_file() {
    let folder = config_folder("unreadable", None);
    let path = folder.join(hub_config::HUB_CONFIG_FILE);
    std::fs::create_dir(&path).unwrap();
    let error = hub_config::read(&folder).unwrap_err();
    assert!(
        error.starts_with(&format!("cannot read {} (", path.display())),
        "{error}"
    );
    std::fs::remove_dir_all(folder).unwrap();
}

#[test]
fn the_budget_line_names_the_value_and_where_it_came_from() {
    let default = hub_config::HubConfig {
        session_budget: opi_hub::SESSION_LOG_BUDGET_BYTES,
        source: None,
    };
    assert_eq!(
        hub_config::budget_line(&default),
        "opi-hub: session files kept under 2147483648 bytes in total (default)"
    );
    let path = PathBuf::from("state").join("hub-config.json");
    let from_file = hub_config::HubConfig {
        session_budget: 10_737_418_240,
        source: Some(path.clone()),
    };
    assert_eq!(
        hub_config::budget_line(&from_file),
        format!(
            "opi-hub: session files kept under 10737418240 bytes in total (from {})",
            path.display()
        )
    );
}

fn tries_file(tries: &str) -> String {
    format!(r#"{{"recovery": {{"reattach_tries": {tries}}}}}"#)
}

// Absent file, absent section or absent key: one try, today's rebuild
#[test]
fn an_absent_reattach_tries_key_gives_one_try() {
    for (label, text) in [
        ("tries-no-file", None),
        ("tries-empty", Some("{}")),
        ("tries-section", Some(r#"{"recovery": {}}"#)),
        ("tries-logging", Some(r#"{"logging": {}}"#)),
    ] {
        let folder = config_folder(label, text);
        assert_eq!(hub_config::reattach_tries(&folder), Ok(1), "{text:?}");
        std::fs::remove_dir_all(folder).unwrap();
    }
}

// Every value from 1 to the maximum is taken, beside the logging key
#[test]
fn the_reattach_tries_key_takes_one_to_the_maximum_beside_logging() {
    assert_eq!(opi_hub::MAX_REATTACH_TRIES, 5);
    for tries in 1..=opi_hub::MAX_REATTACH_TRIES {
        let folder = config_folder("tries-set", Some(&tries_file(&tries.to_string())));
        assert_eq!(hub_config::reattach_tries(&folder), Ok(tries));
        std::fs::remove_dir_all(folder).unwrap();
    }
    let both = r#"{"logging": {"session_files": {"max_total_bytes": 8388608}},
        "recovery": {"reattach_tries": 3}}"#;
    let folder = config_folder("tries-both", Some(both));
    assert_eq!(hub_config::reattach_tries(&folder), Ok(3));
    assert_eq!(hub_config::read(&folder).unwrap().session_budget, 8_388_608);
    std::fs::remove_dir_all(folder).unwrap();
}

// A bad value or key refuses start naming the file and the key
#[test]
fn a_bad_reattach_tries_value_or_key_refuses_naming_the_file_and_key() {
    let range = "recovery.reattach_tries must be an integer from 1 to 5";
    for (label, text, says) in [
        ("tries-zero", tries_file("0"), range),
        ("tries-over", tries_file("6"), range),
        ("tries-negative", tries_file("-1"), range),
        ("tries-fraction", tries_file("2.5"), range),
        ("tries-bool", tries_file("true"), range),
        ("tries-text", tries_file(r#""3""#), range),
        (
            "tries-misspelt",
            r#"{"recovery": {"reattach_try": 3}}"#.to_owned(),
            "unknown key recovery.reattach_try",
        ),
        (
            "tries-not-object",
            r#"{"recovery": 3}"#.to_owned(),
            "recovery must be a JSON object",
        ),
        (
            "tries-top",
            r#"{"recover": {}}"#.to_owned(),
            "unknown key recover",
        ),
    ] {
        let folder = config_folder(label, Some(&text));
        let path = folder.join("hub-config.json");
        let expected = format!("{}: {says}", path.display());
        assert_eq!(
            hub_config::reattach_tries(&folder),
            Err(expected.clone()),
            "{text}"
        );
        // Both readers see the same file, so the start refuses either way
        assert_eq!(hub_config::read(&folder), Err(expected), "{text}");
        std::fs::remove_dir_all(folder).unwrap();
    }
}
