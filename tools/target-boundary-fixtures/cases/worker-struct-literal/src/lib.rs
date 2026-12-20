use std::path::PathBuf;

use opi_spawn::WorkerProgram;

pub fn alternate() -> WorkerProgram {
    WorkerProgram {
        executable: PathBuf::from("alternate-worker"),
        args: Vec::new(),
        environment: Vec::new(),
        every_start_environment: Vec::new(),
        removed_environment: Vec::new(),
        every_start_removed: Vec::new(),
    }
}
