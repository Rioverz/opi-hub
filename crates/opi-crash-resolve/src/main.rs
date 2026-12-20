//! Resolve crash record frames to file and line, offline
//! Reads release symbol files
//! Maintainer tool: nothing depends on it and it is never shipped
//! Never opens a probe or uses the network

mod resolve;
#[cfg(test)]
mod tests;

use std::path::Path;
use std::process::ExitCode;

use opi_crash::CrashRecord;

const USAGE: &str = "usage: opi-crash-resolve <record.json> <release folder>";
const FAILED: u8 = 2;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [record, dir] = args.as_slice() else {
        return fail(USAGE);
    };
    let record: CrashRecord = match std::fs::read(record) {
        Ok(bytes) => match serde_json::from_slice(&bytes) {
            Ok(record) => record,
            Err(error) => return fail(&format!("record not read: {error}")),
        },
        Err(error) => return fail(&format!("record not read: {error}")),
    };
    for line in resolve::resolve(&record, Path::new(dir)) {
        println!("{line}");
    }
    ExitCode::SUCCESS
}

fn fail(cause: &str) -> ExitCode {
    eprintln!("opi-crash-resolve: {cause}");
    ExitCode::from(FAILED)
}
