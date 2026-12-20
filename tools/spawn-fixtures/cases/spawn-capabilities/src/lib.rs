use std::time::Duration;

use opi_spawn::WorkerProgram;

pub fn discover() -> bool {
    WorkerProgram::production()
        .is_ok_and(|worker| opi_spawn::discover_probes(&worker, &[], Duration::from_secs(5)).is_ok())
}

pub fn start() {
    let Ok(worker) = WorkerProgram::production() else {
        return;
    };
    if let Ok((mut process, _output)) = opi_spawn::WorkerProcess::start(&worker.with_probe_selector("DAP")) {
        let _ = process.send(b"\n");
        let _ = process.terminate();
    }
}
