use std::path::PathBuf;

use opi_spawn::WorkerProgram;

pub fn alternate() -> WorkerProgram {
    WorkerProgram::new(PathBuf::from("alternate-worker"))
}

pub fn converted() -> WorkerProgram {
    WorkerProgram::from(PathBuf::from("alternate-worker"))
}
