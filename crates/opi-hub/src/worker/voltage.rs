//! Target voltage child of one unheld probe (one caller in opi-hub)

use std::io;
use std::sync::Arc;
use std::time::Duration;

use opi_spawn::WorkerProgram;
use thiserror::Error;

/// Target voltage failure of one voltage child
///
/// No variant holds the child text (it may name a host path)
#[derive(Debug, Clone, Error)]
pub enum VoltageFailure {
    #[error("no time left of the discovery deadline")]
    NoTimeLeft,
    #[error("voltage read did not finish within {ms} ms")]
    TimedOut { ms: u128 },
    #[error("voltage read exited with code {code:?}")]
    Exited { code: Option<i32> },
    #[error("voltage read could not start")]
    Launch(#[source] Arc<io::Error>),
    #[error("voltage read printed no JSON number or null")]
    BadOutput(#[source] Arc<serde_json::Error>),
}

/// Run one voltage child for `selector`, volts or none
pub fn voltage_via_worker(
    program: &WorkerProgram,
    selector: &str,
    deadline: Duration,
) -> Result<Option<f64>, VoltageFailure> {
    let output = opi_spawn::read_target_voltage(program, selector, deadline).map_err(|error| {
        if error.kind() == io::ErrorKind::TimedOut {
            VoltageFailure::TimedOut {
                ms: deadline.as_millis(),
            }
        } else {
            VoltageFailure::Launch(Arc::new(error))
        }
    })?;
    if !output.success {
        return Err(VoltageFailure::Exited {
            code: output.status_code,
        });
    }
    serde_json::from_slice(&output.stdout)
        .map_err(|error| VoltageFailure::BadOutput(Arc::new(error)))
}
