use std::path::PathBuf;

use opi_spawn::WorkerProgram;

pub fn alternate() -> WorkerProgram {
    WorkerProgram::scripted(PathBuf::from("alternate-worker"), &[])
}
