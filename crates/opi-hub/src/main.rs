//! opi-hub binary (args, environment, server, never opens a probe)
use std::collections::BTreeMap;
use std::env;
use std::ffi::{OsStr, OsString};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use opi_crash::{Durability, Temporary};
use opi_hub::{
    COLD_START_BUDGET, CatalogConfig, CatalogSettings, CommandDeadlines, DiscoveryRecord,
    EndpointSources, HUB_VERSION, HostPlatform, HubAccess, HubDirectories, HubLog, HubServer,
    HubTargetCatalog, InstanceGuard, OriginPolicy, RpcState, STATUS_POLL_INTERVAL, StateGuard,
    SupervisorConfig, WorkerProgram, catalog_platform, install_hub_log, log_to_file, unix_time_ms,
};
use opi_protocol::{HostOs, RPC_API_VERSION, WORKER_IPC_VERSION, WORKER_START_BOUND};
use opi_target_catalog::{ProbeRsPin, probe_rs_pin};
use sha2::{Digest, Sha256};

#[tokio::main]
async fn main() -> ExitCode {
    // Print error after run dropped lock and log
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{}", start_error_line(&*error));
            ExitCode::FAILURE
        }
    }
}

async fn run() -> Result<(), Box<dyn std::error::Error>> {
    let started_at = unix_time_ms();
    let cli = parse_args(env::args_os().skip(1))?;
    // Version only (no environment, catalog, lock, log or worker)
    if cli.version {
        print!("{}", version());
        return Ok(());
    }
    let (os, environment) = host();
    // Stop before any folder is read or written
    let Some(platform) = catalog_platform(os) else {
        return Err(unsupported_os(env::consts::OS).into());
    };
    let data_dir = data_root(cli.data_dir, &environment);
    let config = endpoint_sources(cli.port, cli.endpoint, &environment)?.resolve()?;
    let directories = HubDirectories::resolve(data_dir.as_deref(), &environment, platform)?;
    // Load catalog before lock, bind, publish or log (no trace on failure)
    // Skipped user family file warns now and again in opi-hub log
    let catalog = load_catalog(cli.catalog, &environment, platform);
    let warnings = catalog.warnings();
    for line in &warnings {
        eprintln!("opi-hub: warning: {line}");
    }
    let folders = opi_identity::HubFolders::check(&directories.run_dir, &directories.state_dir)?;
    // Config read once folders pass checks, before lock, bind or log
    let (hub_config, reattach_tries) = hub_config::read_all(&directories.state_dir)?;
    let state_found = folders.state.found();
    let (state_folder, run_folder) = (folders.state.try_clone()?, folders.run.try_clone()?);
    let mut guard = InstanceGuard::acquire_in(folders.run)?;
    let _state = StateGuard::acquire_in(folders.state)?;
    let hub_log = install_hub_log(HubLog::open(&directories.log_dir)?);
    guard.log_record_check();
    let crash_dir = opi_crash::diagnostics_dir(&directories.log_dir);
    // Crash folder failure warns, never refuses start (hook gets none)
    let hook_dir = match opi_crash::prepare(&crash_dir) {
        Ok(()) => Some(crash_dir.clone()),
        Err(error) => {
            log_to_file(&format!(
                "opi-hub: warning: crash folder {}: {error}",
                crash_dir.display()
            ));
            None
        }
    };
    opi_crash::install("opi-hub", HUB_VERSION, hook_dir.clone());
    for line in &warnings {
        log_to_file(&format!("opi-hub: warning: {line}"));
    }
    let program = worker_program(&catalog, &directories.run_dir, hook_dir.as_deref())?;
    let token = guard.write_operator_token()?;
    let access = HubAccess::write(&state_folder, &run_folder)?;
    let state = RpcState::with_cold_start(
        SupervisorConfig {
            program,
            queue_capacity: SupervisorConfig::QUEUE_CAPACITY,
            startup_timeout: WORKER_START_BOUND,
            deadlines: CommandDeadlines::FROZEN,
            max_restarts: SupervisorConfig::MAX_RESTARTS,
            discovery_deadline: SupervisorConfig::DISCOVERY_DEADLINE,
        },
        Arc::new(catalog),
        COLD_START_BUDGET,
    )
    .with_directories(directories.discovery_path(), directories.log_dir.clone())
    .with_session_budget(hub_config.session_budget)
    .with_reattach_tries(reattach_tries)
    .with_hub_log(hub_log)
    .with_log_values(cli.log_values)
    .with_unattended_takeover(cli.allow_unattended_takeover)
    .with_state_found(state_found)
    .with_gdb_ports(&directories.state_dir)
    .with_image_dir(&directories.state_dir)
    .with_flash_records(&directories.state_dir)
    .with_operator_token(token)
    .with_action_log(state_folder)
    .exit_on_internal_failure();
    let task = HubServer::new(config, OriginPolicy::new(cli.origins), state, access)
        .poll_status(STATUS_POLL_INTERVAL)
        .spawn()
        .await?;
    let endpoint = format!("wss://{}", task.local_addr());
    guard.publish(&DiscoveryRecord {
        pid: std::process::id(),
        endpoint: endpoint.clone(),
        api_version: RPC_API_VERSION.into(),
        started_at_ms: started_at,
    })?;
    log_to_file(&format!(
        "opi-hub: started {HUB_VERSION} pid {} {endpoint}",
        std::process::id()
    ));
    log_to_file(log_values_line(cli.log_values));
    log_to_file(&hub_config::budget_line(&hub_config));
    log_to_file(unattended_takeover_line(cli.allow_unattended_takeover));
    // Listen before READY so a signal after it stops in order
    let signals = interrupts();
    println!("READY {endpoint}");
    if env::var_os("OPI_HUB_EXIT_AFTER_READY").is_none() {
        // Stop signal or client hub.stop (both stop the same way)
        task.run_until_stopped(signals).await;
    } else {
        task.shutdown().await;
    }
    log_to_file("opi-hub: stopped");
    Ok(())
}

/// Production worker with user families and crash folder
///
/// Refused crash folder (`None`) not named to the worker
/// Families go to a sha256-named run folder file, older files removed
/// No families, no file added
fn worker_program(
    catalog: &HubTargetCatalog,
    run_dir: &Path,
    crash_dir: Option<&Path>,
) -> Result<WorkerProgram, Box<dyn std::error::Error>> {
    let mut program = WorkerProgram::production()?;
    program = match crash_dir {
        Some(crash_dir) => program.with_every_start_entry(opi_crash::CRASH_DIR_ENV, crash_dir),
        None => program.without_every_start_entry(opi_crash::CRASH_DIR_ENV),
    };
    let Some(bytes) = catalog.target_families_bytes()? else {
        remove_old_families_files(run_dir, None);
        return Ok(program.with_target_families(None));
    };
    let name = families_file_name(&bytes);
    remove_old_families_files(run_dir, Some(&name));
    let path = run_dir.join(name);
    opi_crash::write_private_atomic(&path, &bytes, Temporary::Fixed, Durability::Plain)
        .map_err(|error| format!("target families file {}: {error}", path.display()))?;
    Ok(program.with_target_families(Some(&path)))
}

fn families_file_name(bytes: &[u8]) -> String {
    opi_protocol::families_file_name(&Sha256::digest(bytes).into())
}

fn is_families_file_name(name: &str) -> bool {
    opi_protocol::families_file_digest(name).is_some()
}

// Remove stale families files, failure only warns (file not named)
fn remove_old_families_files(run_dir: &Path, keep: Option<&str>) {
    let entries = match std::fs::read_dir(run_dir) {
        Ok(entries) => entries,
        Err(error) => {
            log_to_file(&format!(
                "opi-hub: warning: old target families files not removed from {}: {error}",
                run_dir.display()
            ));
            return;
        }
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        if !is_families_file_name(name) || Some(name) == keep {
            continue;
        }
        if let Err(error) = std::fs::remove_file(entry.path()) {
            log_to_file(&format!(
                "opi-hub: warning: old target families file {} not removed: {error}",
                entry.path().display()
            ));
        }
    }
}

// One stop signal kind tokio can wait on
trait StopSignal: Send + 'static {
    fn received(&mut self) -> impl Future<Output = Option<()>> + Send;
}

#[cfg(unix)]
impl StopSignal for tokio::signal::unix::Signal {
    fn received(&mut self) -> impl Future<Output = Option<()>> + Send {
        self.recv()
    }
}

#[cfg(windows)]
impl StopSignal for tokio::signal::windows::CtrlC {
    fn received(&mut self) -> impl Future<Output = Option<()>> + Send {
        self.recv()
    }
}

#[cfg(windows)]
impl StopSignal for tokio::signal::windows::CtrlBreak {
    fn received(&mut self) -> impl Future<Output = Option<()>> + Send {
        self.recv()
    }
}

#[cfg(windows)]
impl StopSignal for tokio::signal::windows::CtrlClose {
    fn received(&mut self) -> impl Future<Output = Option<()>> + Send {
        self.recv()
    }
}

// Register one listener and log then forward each signal it gets
fn listen<S: StopSignal>(
    name: &'static str,
    listener: std::io::Result<S>,
    sender: tokio::sync::mpsc::Sender<()>,
) {
    tokio::spawn(async move {
        let mut listener = match listener {
            Ok(listener) => listener,
            Err(error) => {
                log_to_file(&format!("opi-hub: {name} not handled: {error}"));
                return;
            }
        };
        while listener.received().await.is_some() {
            log_to_file(&format!("opi-hub: stop signal: {name}"));
            // A full channel already holds a signal (the stop reads it)
            if let Err(tokio::sync::mpsc::error::TrySendError::Closed(())) = sender.try_send(()) {
                return;
            }
        }
    });
}

// SIGINT, SIGTERM and SIGHUP or Ctrl-C and Ctrl-Break and console close
// Kept registered so Windows never ends the process
fn interrupts() -> tokio::sync::mpsc::Receiver<()> {
    let (sender, signals) = tokio::sync::mpsc::channel(1);
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        listen("SIGINT", signal(SignalKind::interrupt()), sender.clone());
        listen("SIGTERM", signal(SignalKind::terminate()), sender.clone());
        // Listening would end the ignore a hub started with nohup asked for
        if !ignored(SignalKind::hangup()) {
            listen("SIGHUP", signal(SignalKind::hangup()), sender);
        }
    }
    #[cfg(windows)]
    {
        use tokio::signal::windows::{ctrl_break, ctrl_c, ctrl_close};
        listen("Ctrl-C", ctrl_c(), sender.clone());
        listen("Ctrl-Break", ctrl_break(), sender.clone());
        listen("console close", ctrl_close(), sender);
    }
    signals
}

// Whether this process ignores a signal (true when /proc does not tell)
#[cfg(unix)]
fn ignored(signal: tokio::signal::unix::SignalKind) -> bool {
    let bit = 1_u64 << (signal.as_raw_value() - 1);
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|status| {
            let mask = status
                .lines()
                .find_map(|line| line.strip_prefix("SigIgn:"))?;
            u64::from_str_radix(mask.trim(), 16).ok()
        })
        .is_none_or(|mask| mask & bit != 0)
}

// Failed start line (error text, as load_catalog prints)
fn start_error_line(error: &dyn std::error::Error) -> String {
    format!("opi-hub: {error}")
}

/// Start env var (`OPI_HUB_DATA_DIR`, `OPI_HUB_PORT`, `OPI_HUB_LISTEN`)
///
/// Name case ignored on Windows
/// Empty value counts as unset (as in opi-cli)
fn start_variable<'a>(
    environment: &'a BTreeMap<String, OsString>,
    name: &str,
) -> Option<&'a OsStr> {
    environment
        .get(name)
        .or_else(|| {
            cfg!(windows)
                .then(|| {
                    environment
                        .iter()
                        .find(|(key, _)| key.eq_ignore_ascii_case(name))
                })
                .flatten()
                .map(|(_, value)| value)
        })
        .map(OsString::as_os_str)
        .filter(|value| !value.is_empty())
}

// --data-dir, else OPI_HUB_DATA_DIR (path need not be text)
fn data_root(cli: Option<PathBuf>, environment: &BTreeMap<String, OsString>) -> Option<PathBuf> {
    cli.or_else(|| start_variable(environment, "OPI_HUB_DATA_DIR").map(PathBuf::from))
}

// Old listen variable, refused when set so a start never ignores it
const OLD_LISTEN_VARIABLE: &str = "OPI_HUB_ENDPOINT";

// Endpoint settings from flags and environment (non-text value ignored)
fn endpoint_sources(
    cli_port: Option<u16>,
    cli_endpoint: Option<SocketAddr>,
    environment: &BTreeMap<String, OsString>,
) -> Result<EndpointSources, Box<dyn std::error::Error>> {
    if start_variable(environment, OLD_LISTEN_VARIABLE).is_some() {
        return Err(format!("{OLD_LISTEN_VARIABLE} is not read, use OPI_HUB_LISTEN").into());
    }
    let env_endpoint = start_variable(environment, "OPI_HUB_LISTEN")
        .and_then(OsStr::to_str)
        .map(str::parse)
        .transpose()?;
    let env_port = start_variable(environment, "OPI_HUB_PORT")
        .and_then(OsStr::to_str)
        .map(str::parse)
        .transpose()?;
    Ok(EndpointSources {
        cli_endpoint,
        cli_port,
        env_endpoint,
        env_port,
        discovery_endpoint: None,
    })
}

/// Command line settings
///
/// `data_dir` is `--data-dir` only (command line wins)
/// Main falls back to `OPI_HUB_DATA_DIR` when absent or empty
#[derive(Debug, Default)]
struct CliArgs {
    port: Option<u16>,
    endpoint: Option<SocketAddr>,
    data_dir: Option<PathBuf>,
    origins: Vec<String>,
    catalog: CatalogSettings,
    log_values: bool,
    allow_unattended_takeover: bool,
    version: bool,
}

/// Parse arguments after program name
///
///   return: error is usage message main prints
fn parse_args(mut args: impl Iterator<Item = OsString>) -> Result<CliArgs, String> {
    let mut cli = CliArgs::default();
    while let Some(argument) = args.next() {
        // Non-text name is never a known flag
        let Some(flag) = argument.to_str() else {
            return Err(format!("unknown argument: {}", argument.to_string_lossy()));
        };
        match flag {
            "--port" => {
                let value = text_value(&mut args, flag)?;
                cli.port = Some(value.parse::<u16>().map_err(|error| error.to_string())?);
            }
            "--listen" => {
                let value = text_value(&mut args, flag)?;
                cli.endpoint = Some(
                    value
                        .parse::<SocketAddr>()
                        .map_err(|error| error.to_string())?,
                );
            }
            "--data-dir" => cli.data_dir = Some(path_value(&mut args, flag)?),
            "--allow-origin" => cli.origins.push(text_value(&mut args, flag)?),
            "--log-values" => cli.log_values = true,
            "--allow-unattended-takeover" => cli.allow_unattended_takeover = true,
            "--version" => cli.version = true,
            "--user-target-dir" => {
                cli.catalog.user_target_dir = Some(path_value(&mut args, flag)?);
            }
            _ => return Err(format!("unknown argument: {flag}")),
        }
    }
    if cli.port.is_some() && cli.endpoint.is_some() {
        return Err("--port and --listen conflict".into());
    }
    Ok(cli)
}

// Text value after flag
fn text_value(args: &mut impl Iterator<Item = OsString>, flag: &str) -> Result<String, String> {
    let value = args.next().ok_or_else(|| format!("{flag} needs a value"))?;
    value
        .into_string()
        .map_err(|value| format!("{flag} value {} is not valid text", value.to_string_lossy()))
}

// Path after flag as OS gave it (need not be text)
fn path_value(args: &mut impl Iterator<Item = OsString>, flag: &str) -> Result<PathBuf, String> {
    args.next()
        .map(PathBuf::from)
        .ok_or_else(|| format!("{flag} needs a value"))
}

// opi-hub log start line on session file values
fn log_values_line(on: bool) -> &'static str {
    if on {
        "opi-hub: warning: --log-values: session files save memory and register values, \
         so they hold target memory"
    } else {
        "opi-hub: session files leave out memory and register values; \
         start with --log-values to save them"
    }
}

// opi-hub log start line on unattended force_control
fn unattended_takeover_line(on: bool) -> &'static str {
    if on {
        "opi-hub: warning: --allow-unattended-takeover: unattended takeover allowed: \
         any client may take a session with no person asking"
    } else {
        "opi-hub: unattended takeover refused; \
         start with --allow-unattended-takeover to allow it"
    }
}

// Four lines of --version (keys and order are contract)
fn version_text(product: &str, api: &str, ipc: u16, probe_rs: ProbeRsPin) -> String {
    format!(
        "opi-hub {product}\nhub-api {api}\nworker-ipc {ipc}\n\
         probe-rs {} fork {} upstream {}\n",
        probe_rs.version, probe_rs.fork_revision, probe_rs.upstream_revision
    )
}

// --version text of this build, each value from its owner
fn version() -> String {
    version_text(
        HUB_VERSION,
        RPC_API_VERSION,
        WORKER_IPC_VERSION,
        probe_rs_pin(),
    )
}

// Test switch that can only make the hub refuse to start
const TEST_UNSUPPORTED_OS: &str = "OPI_HUB_TEST_UNSUPPORTED_OS";

fn host() -> (HostOs, BTreeMap<String, OsString>) {
    let environment = env::vars_os()
        .filter_map(|(name, value)| Some((name.into_string().ok()?, value)))
        .collect();
    let os = if start_variable(&environment, TEST_UNSUPPORTED_OS).is_some() {
        HostOs::Unsupported
    } else {
        HostOs::current()
    };
    (os, environment)
}

// Start refusal on an OS whose key files OPI cannot check
fn unsupported_os(os: &str) -> String {
    format!(
        "OPI cannot yet check on {os} that its key files are private \
         (it checks the mode, not access lists), so opi-hub will not start here."
    )
}

fn load_catalog(
    cli: CatalogSettings,
    environment: &BTreeMap<String, OsString>,
    platform: HostPlatform,
) -> HubTargetCatalog {
    match CatalogConfig::resolve(cli, environment, platform)
        .and_then(|config| HubTargetCatalog::load(&config))
    {
        Ok(catalog) => catalog,
        Err(error) => {
            eprintln!("opi-hub: {error}");
            std::process::exit(1);
        }
    }
}

// opi-hub config file in the state folder
mod hub_config {
    use std::fmt::Display;
    use std::fs;
    use std::io;
    use std::path::{Path, PathBuf};

    use opi_hub::{MAX_REATTACH_TRIES, SESSION_LOG_BUDGET_BYTES, SESSION_LOG_SEGMENT_BYTES};
    use serde_json::Value;

    /// opi-hub config file name in the state folder
    pub(crate) const HUB_CONFIG_FILE: &str = "hub-config.json";

    /// Settings from hub-config.json (defaults when the file is absent)
    #[derive(Debug, PartialEq, Eq)]
    pub(crate) struct HubConfig {
        pub(crate) session_budget: u64,
        // File the budget came from (none for default)
        pub(crate) source: Option<PathBuf>,
    }

    // Re-attach tries when the key is absent (the one try, no retry)
    const DEFAULT_REATTACH_TRIES: u32 = 1;

    /// Read state_dir/hub-config.json (strict, every key known)
    ///
    ///   return: error names the file and the dotted key
    #[cfg(test)]
    pub(crate) fn read(state_dir: &Path) -> Result<HubConfig, String> {
        read_all(state_dir).map(|(config, _)| config)
    }

    /// Re-attach tries after a link loss in state_dir/hub-config.json
    ///
    ///   return: 1 when absent, errors as `read`
    #[cfg(test)]
    pub(crate) fn reattach_tries(state_dir: &Path) -> Result<u32, String> {
        read_all(state_dir).map(|(_, tries)| tries)
    }

    /// Whole file in one read: settings and re-attach tries
    ///
    ///   return: errors as `read`
    pub(crate) fn read_all(state_dir: &Path) -> Result<(HubConfig, u32), String> {
        let path = state_dir.join(HUB_CONFIG_FILE);
        let text = match fs::read_to_string(&path) {
            Ok(text) => text,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return Ok((
                    HubConfig {
                        session_budget: SESSION_LOG_BUDGET_BYTES,
                        source: None,
                    },
                    DEFAULT_REATTACH_TRIES,
                ));
            }
            Err(error) => return Err(format!("cannot read {} ({error})", path.display())),
        };
        let shown = path.display();
        let root: Value = serde_json::from_str(&text)
            .map_err(|error| format!("{shown}: not valid JSON ({error})"))?;
        let mut config = HubConfig {
            session_budget: SESSION_LOG_BUDGET_BYTES,
            source: None,
        };
        let sections = only_keys(&root, "", &["logging", "recovery"], &shown)?;
        let mut tries = DEFAULT_REATTACH_TRIES;
        if let Some(recovery) = sections.get("recovery")
            && let Some(value) = only_key(recovery, "recovery", "reattach_tries", &shown)?
        {
            tries = value
                .as_u64()
                .filter(|tries| (1..=u64::from(MAX_REATTACH_TRIES)).contains(tries))
                .and_then(|tries| u32::try_from(tries).ok())
                .ok_or_else(|| {
                    format!(
                        "{shown}: recovery.reattach_tries must be an integer \
                         from 1 to {MAX_REATTACH_TRIES}"
                    )
                })?;
        }
        if let Some(logging) = sections.get("logging")
            && let Some(files) = only_key(logging, "logging", "session_files", &shown)?
            && let Some(value) =
                only_key(files, "logging.session_files", "max_total_bytes", &shown)?
        {
            config.session_budget = value
                .as_u64()
                .filter(|bytes| *bytes >= SESSION_LOG_SEGMENT_BYTES)
                .ok_or_else(|| {
                    format!(
                        "{shown}: logging.session_files.max_total_bytes must be an integer \
                         of at least {SESSION_LOG_SEGMENT_BYTES} bytes"
                    )
                })?;
            config.source = Some(path);
        }
        Ok((config, tries))
    }

    // Object at dotted path with only the one known key (empty for root)
    //   return: value of the key, None when absent
    fn only_key<'a>(
        value: &'a Value,
        dotted: &str,
        key: &str,
        shown: &impl Display,
    ) -> Result<Option<&'a Value>, String> {
        only_keys(value, dotted, &[key], shown).map(|map| map.get(key))
    }

    // Object at dotted path with only known keys (empty for root)
    fn only_keys<'a>(
        value: &'a Value,
        dotted: &str,
        keys: &[&str],
        shown: &impl Display,
    ) -> Result<&'a serde_json::Map<String, Value>, String> {
        let Some(map) = value.as_object() else {
            let what = if dotted.is_empty() {
                "the file"
            } else {
                dotted
            };
            return Err(format!("{shown}: {what} must be a JSON object"));
        };
        if let Some(unknown) = map.keys().find(|name| !keys.contains(&name.as_str())) {
            return Err(if dotted.is_empty() {
                format!("{shown}: unknown key {unknown}")
            } else {
                format!("{shown}: unknown key {dotted}.{unknown}")
            });
        }
        Ok(map)
    }

    /// opi-hub log start line on session file budget and its source
    pub(crate) fn budget_line(config: &HubConfig) -> String {
        let from = match &config.source {
            Some(path) => format!("from {}", path.display()),
            None => "default".to_owned(),
        };
        format!(
            "opi-hub: session files kept under {} bytes in total ({from})",
            config.session_budget
        )
    }
}

#[cfg(test)]
#[path = "main_tests.rs"]
mod tests;
