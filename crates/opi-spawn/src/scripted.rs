//! Scripted worker the tests spawn (test support only)

use std::ffi::OsString;
use std::path::PathBuf;

const SCRIPTED_WORKER: &str = if cfg!(windows) {
    "opi-scripted-worker.exe"
} else {
    "opi-scripted-worker"
};

/// Variable naming the scripted worker in place of the built one
#[cfg(feature = "test-support")]
const SCRIPTED_WORKER_ENV: &str = "OPI_SCRIPTED_WORKER";

#[cfg(any(test, feature = "test-support"))]
pub(super) const IPC_FORWARDER: &str = if cfg!(windows) {
    "opi-ipc-forwarder.exe"
} else {
    "opi-ipc-forwarder"
};

/// Variable naming the IPC forwarder in place of the built one
#[cfg(feature = "test-support")]
const IPC_FORWARDER_ENV: &str = "OPI_IPC_FORWARDER";

/// Scripted worker path (variable first, else beside the test profile)
#[cfg(feature = "test-support")]
pub fn scripted_worker() -> PathBuf {
    test_binary(SCRIPTED_WORKER_ENV, SCRIPTED_WORKER)
}

/// IPC forwarder path (variable first, else beside the test profile)
#[cfg(feature = "test-support")]
pub fn ipc_forwarder() -> PathBuf {
    test_binary(IPC_FORWARDER_ENV, IPC_FORWARDER)
}

// Test binary of the scripted worker crate or panic naming the fix
#[cfg(feature = "test-support")]
fn test_binary(env: &str, name: &str) -> PathBuf {
    let variable = std::env::var_os(env);
    let hint = if variable.is_some() {
        format!("fix {env}")
    } else {
        format!("run cargo build -p opi-scripted-worker or set {env}")
    };
    let path = test_binary_path(name, variable, std::env::current_exe().ok());
    match path {
        Some(path) if path.is_file() => path,
        missing => {
            let tried =
                missing.map_or_else(|| "no path".to_owned(), |path| path.display().to_string());
            panic!("{name} not found ({tried}): {hint}")
        }
    }
}

/// Scripted worker path from the variable or the test executable path
#[cfg(test)]
pub(super) fn scripted_worker_path(
    variable: Option<OsString>,
    test_executable: Option<PathBuf>,
) -> Option<PathBuf> {
    test_binary_path(SCRIPTED_WORKER, variable, test_executable)
}

// Variable first, else beside the test profile (deps parent)
pub(super) fn test_binary_path(
    name: &str,
    variable: Option<OsString>,
    test_executable: Option<PathBuf>,
) -> Option<PathBuf> {
    match variable {
        Some(variable) => Some(PathBuf::from(variable)),
        None => Some(test_executable?.parent()?.parent()?.join(name)),
    }
}
