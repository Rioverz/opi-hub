pub fn alternate(
    child: std::process::Child,
    stdin: std::process::ChildStdin,
    drained: std::sync::mpsc::Receiver<()>,
) -> opi_spawn::WorkerProcess {
    opi_spawn::WorkerProcess { child, stdin, drained }
}
