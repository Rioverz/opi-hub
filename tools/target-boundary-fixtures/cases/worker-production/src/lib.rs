use opi_spawn::WorkerProgram;

pub fn session_worker(selector: &str) -> std::io::Result<WorkerProgram> {
    Ok(WorkerProgram::production()?.with_probe_selector(selector))
}
