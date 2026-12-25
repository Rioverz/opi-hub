//! Settings a test opi-hub needs to start (shared by the hub tests)
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::time::Duration;

#[cfg(unix)]
use opi_protocol::HubBounds;
use opi_protocol::{ACCESS_KEY_FILE, DISCOVERY_FILE, DiscoveryRecord};
use opi_spawn::{LaunchedHub, RunningHub, launch_hub, run_hub_with, start_hub};
use opi_test_dial::{TestSocket, dial_key_file};
use tempfile::TempDir;

/// Built opi-hub binary
pub const HUB: &str = env!("CARGO_BIN_EXE_opi-hub");

/// Endpoint args of a test hub (any free port)
pub const ENDPOINT_ARGS: [&str; 2] = ["--listen", "127.0.0.1:0"];

// Debug opi-hub without a session has no worker to stop (STOP_TIMEOUT_S)
#[cfg(unix)]
const STOP_MARGIN: Duration = Duration::from_secs(10);

/// Stop signal, then exit 0 within the stop bound
#[cfg(unix)]
#[allow(dead_code, reason = "not every opi-hub test file stops a hub")]
pub fn stop_hub(mut hub: RunningHub) {
    hub.terminate().unwrap();
    let code = hub
        .wait_by(HubBounds::FROZEN.stop_bound() + STOP_MARGIN)
        .unwrap();
    assert_eq!(code, Some(0));
}

/// Test hub scratch home with HOME and XDG folders in one temp folder
#[allow(
    dead_code,
    reason = "not every opi-hub test file starts a scratch opi-hub"
)]
pub struct TestHome {
    pub scratch: TempDir,
    pub home: PathBuf,
    pub state: PathBuf,
    pub runtime: PathBuf,
    pub targets: HubTargets,
}

#[allow(
    dead_code,
    reason = "not every opi-hub test file starts a scratch opi-hub"
)]
impl TestHome {
    /// Made with an empty home and XDG folders left to the hub
    pub fn create() -> Self {
        let scratch = tempfile::tempdir().unwrap();
        let home = scratch.path().join("home");
        std::fs::create_dir(&home).unwrap();
        Self {
            home,
            state: scratch.path().join("state"),
            runtime: scratch.path().join("runtime"),
            targets: HubTargets::under(scratch.path()),
            scratch,
        }
    }

    /// Path `name` in the scratch folder
    pub fn path(&self, name: &str) -> PathBuf {
        self.scratch.path().join(name)
    }

    /// Stderr of a hub start that must fail with exit 1
    pub fn refused(&self, args: &[&OsStr], changes: &[(&str, &OsStr)]) -> String {
        let args = hub_args(args);
        let run = run_hub_with(PathBuf::from(HUB), &args, &self.environment(changes))
            .expect("opi-hub did not exit within its run bound");
        let stderr = String::from_utf8_lossy(&run.stderr).into_owned();
        assert_eq!(run.status_code, Some(1), "{stderr}");
        stderr
    }

    /// opi-hub started with `args` and `changes`, ready
    pub fn started(&self, args: &[&OsStr], changes: &[(&str, &OsStr)]) -> RunningHub {
        let args = hub_args(args);
        start_hub(PathBuf::from(HUB), &args, &self.environment(changes)).unwrap()
    }

    /// Two opi-hub launched at once with `args`, no READY wait
    pub fn spawn_two(&self, args: &[&OsStr]) -> [LaunchedHub; 2] {
        let args = hub_args(args);
        let environment = self.environment(&[]);
        let start = std::sync::Barrier::new(2);
        std::thread::scope(|scope| {
            let launch = || {
                start.wait();
                launch_hub(PathBuf::from(HUB), &args, &environment).unwrap()
            };
            let first = scope.spawn(launch);
            let second = scope.spawn(launch);
            [first.join().unwrap(), second.join().unwrap()]
        })
    }

    /// Environment of a test hub, then `changes` over it
    pub fn environment<'a>(
        &'a self,
        changes: &[(&'a str, &'a OsStr)],
    ) -> Vec<(&'a str, &'a OsStr)> {
        let mut environment = vec![
            ("HOME", self.home.as_os_str()),
            ("XDG_STATE_HOME", self.state.as_os_str()),
            ("XDG_RUNTIME_DIR", self.runtime.as_os_str()),
            ("OPI_HUB_DATA_DIR", OsStr::new("")),
            self.targets.environment(),
        ];
        environment.extend_from_slice(changes);
        environment
    }
}

/// User target folder of a test hub (under a scratch folder)
pub struct HubTargets {
    pub user_targets: PathBuf,
}

impl HubTargets {
    pub fn under(scratch: &Path) -> Self {
        Self {
            user_targets: scratch.join("user-targets"),
        }
    }

    /// Environment that names the user folder to the hub
    pub fn environment(&self) -> (&'static str, &OsStr) {
        ("OPI_HUB_USER_TARGET_DIR", self.user_targets.as_os_str())
    }
}

/// Endpoint args, then `args`
#[allow(dead_code, reason = "not every opi-hub test file starts a hub")]
pub fn hub_args<'a>(args: &[&'a OsStr]) -> Vec<&'a OsStr> {
    let mut all = ENDPOINT_ARGS.map(OsStr::new).to_vec();
    all.extend_from_slice(args);
    all
}

/// Data folder args of a test hub
#[allow(dead_code, reason = "not every opi-hub test file names a data folder")]
pub fn data_args(data_dir: &Path) -> [&OsStr; 2] {
    [OsStr::new("--data-dir"), data_dir.as_os_str()]
}

/// Settings a refusal line names
const FOLDER_SETTING: &str = "--data-dir or OPI_HUB_DATA_DIR";

/// Entry refusal line as the hub prints it
#[allow(dead_code, reason = "not every opi-hub test file reads a refusal")]
pub fn entry_refusal(path: &Path, kind: Option<&str>, reason: &str) -> String {
    let rights = if cfg!(windows) {
        "Make it owner-only (`icacls <path> /reset`)"
    } else {
        "Make it owner-only (`chmod go-rwx`)"
    };
    let (advice, or_setting, label) = match reason {
        "is a link" => ("Put the file or folder itself there", true, "Link"),
        "is not a plain file" => ("Move it out of the folder", true, "Path"),
        "has another hard link" => (
            "Make it a file of its own: copy it, then move the copy over it",
            false,
            "File",
        ),
        _ => (rights, false, "File"),
    };
    let name = path.file_name().unwrap().display();
    let path = path.display();
    let Some(kind) = kind else {
        return format!("opi-hub: {name} {reason}. {advice}. {label}: {path}\n");
    };
    let setting = if or_setting {
        format!(", or use {FOLDER_SETTING}")
    } else {
        String::new()
    };
    format!(
        "opi-hub: opi-hub will not use {name} in the {kind} folder: it {reason}. \
         {advice}{setting}. {label}: {path}\n"
    )
}

/// Refusal line of a run or state folder that is a link
#[allow(dead_code, reason = "not every opi-hub test file reads a refusal")]
pub fn linked_folder_refusal(path: &Path, kind: &str) -> String {
    format!(
        "opi-hub: opi-hub will not use the {kind} folder: it is a link. \
         Put the file or folder itself there, or use {FOLDER_SETTING}. Link: {}\n",
        path.display()
    )
}

/// Refusal line of a link or folder above the run folder
#[allow(dead_code, reason = "not every opi-hub test file reads a refusal")]
pub fn parent_refusal(path: &Path, reason: &str) -> String {
    let close = if cfg!(windows) {
        "icacls <path> /reset"
    } else {
        "chmod go-w"
    };
    // A link has no rights to fix
    let step = match reason {
        "is a link" => {
            format!(" opi-hub will not follow. Use {FOLDER_SETTING} with a path without it. Link")
        }
        _ => format!(
            ". Its owner can take that away (`{close}`), or use {FOLDER_SETTING}. Folder above"
        ),
    };
    format!(
        "opi-hub: opi-hub will not use the run folder: a folder above it {reason}{step}: {}\n",
        path.display()
    )
}

/// Wait for a dial to the built opi-hub to end
#[allow(dead_code, reason = "not every opi-hub test file dials the hub")]
pub const DIAL_WAIT: Duration = Duration::from_secs(5);

/// Record a hub start wrote in its data folder
#[allow(dead_code, reason = "not every opi-hub test file reads the record")]
pub fn recorded(data: &Path) -> DiscoveryRecord {
    serde_json::from_slice(&std::fs::read(data.join(DISCOVERY_FILE)).unwrap()).unwrap()
}

/// Endpoint a hub start recorded in its data folder
#[allow(dead_code, reason = "not every opi-hub test file reads the record")]
pub fn recorded_endpoint(data: &Path) -> String {
    recorded(data).endpoint
}

/// opi-hub log of a hub started with this data folder
#[allow(dead_code, reason = "not every opi-hub test file reads the hub log")]
pub fn hub_log(data: &Path) -> String {
    std::fs::read_to_string(data.join("logs").join("hub.log")).unwrap()
}

/// Pinned dial to the hub at endpoint with the key of its data folder
#[allow(dead_code, reason = "not every opi-hub test file dials the hub")]
pub async fn dial_hub(data: &Path, endpoint: &str) -> TestSocket {
    tokio::time::timeout(
        DIAL_WAIT,
        dial_key_file(endpoint, &data.join(ACCESS_KEY_FILE)),
    )
    .await
    .expect("the pinned dial never ended")
    .unwrap()
}

/// Entry refusal in the hub log, no program name and no line end
#[allow(dead_code, reason = "not every opi-hub test file reads the hub log")]
pub fn logged(refusal: &str) -> &str {
    refusal["opi-hub: ".len()..].trim_end()
}
