//! Tape worker (worker replies read from a fuzz tape)

use std::collections::VecDeque;
use std::sync::mpsc::{self, Sender};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use opi_protocol::{CommandDeadlines, CommandEnvelope, WorkerCommand, WorkerReply};
use serde_json::Value;

use super::{ProbeRecord, SessionWorker, SessionWorkerFactory};
use crate::WorkerError;
use crate::worker::{CancelWaits, Input, Watch, exchange_command};

// Generation every tape worker runs on
const TAPE_GENERATION: u64 = 1;

// One tape line after its prefix
#[derive(Debug)]
enum TapeLine {
    // Prefix <: reply to the command
    Reply(String),
    // Prefix <c: reply to the cancel line
    Cancel(String),
    // Prefix <!abort: abort by opi-hub
    Abort,
    // Prefix <-: end of one exchange
    End,
}

// Lines of the request now running and envelopes written
#[derive(Debug, Default)]
struct Tape {
    lines: VecDeque<TapeLine>,
    written: Vec<String>,
}

/// Worker starts that all read one tape in order
#[derive(Debug, Clone, Default)]
pub(crate) struct TapeWorkerFactory {
    tape: Arc<Mutex<Tape>>,
}

impl TapeWorkerFactory {
    /// Tape lines of one request (leftovers dropped)
    pub(crate) fn load(&self, lines: &[&str]) {
        lock(&self.tape).lines = lines.iter().filter_map(|line| parse(line)).collect();
    }

    /// Take every envelope written so far as JSON text
    pub(crate) fn written(&self) -> Vec<String> {
        std::mem::take(&mut lock(&self.tape).written)
    }
}

impl SessionWorkerFactory for TapeWorkerFactory {
    type Worker = TapeWorker;

    // Never fails (next worker reads on where the last stopped)
    fn start(&mut self, _probe: &ProbeRecord) -> Result<TapeWorker, WorkerError> {
        Ok(TapeWorker {
            tape: Arc::clone(&self.tape),
        })
    }
}

/// Worker whose replies come from the tape through the read loop
#[derive(Debug, Clone)]
pub(crate) struct TapeWorker {
    tape: Arc<Mutex<Tape>>,
}

impl TapeWorker {
    // One command through the worker read loop on a fresh channel
    fn exchange(
        &self,
        command: WorkerCommand,
        watch: Option<&mut dyn Watch>,
    ) -> Result<WorkerReply, WorkerError> {
        let timeout = CommandDeadlines::FROZEN.for_command(&command);
        let (sender, receiver) = mpsc::channel();
        let mut sender = Some(sender);
        let mut write = |envelope: &CommandEnvelope| {
            segment(&mut lock(&self.tape), &mut sender, envelope);
            Ok(())
        };
        exchange_command(
            &mut write,
            &receiver,
            TAPE_GENERATION,
            command,
            timeout,
            watch,
            CancelWaits::of(CommandDeadlines::FROZEN, None),
        )
    }
}

impl SessionWorker for TapeWorker {
    fn generation(&self) -> u64 {
        TAPE_GENERATION
    }

    fn execute(&self, command: WorkerCommand) -> Result<WorkerReply, WorkerError> {
        self.exchange(command, None)
    }

    fn execute_watched_by(
        &self,
        command: WorkerCommand,
        mut watch: Box<dyn Watch>,
        _cutoff: Option<std::time::Instant>,
    ) -> Result<(), WorkerError> {
        let result = self.exchange(command, Some(watch.as_mut()));
        watch.finish(result);
        Ok(())
    }

    fn deadlines(&self) -> CommandDeadlines {
        CommandDeadlines::FROZEN
    }

    // Tape stands in for an abort with its <!abort line
    fn cancel(&self) {}

    fn shutdown(&self) -> Result<(), WorkerError> {
        Ok(())
    }
}

// Tape line of one input line (None for a line of no kind)
fn parse(line: &str) -> Option<TapeLine> {
    match line {
        "<!abort" => Some(TapeLine::Abort),
        "<-" => Some(TapeLine::End),
        _ => {
            if let Some(text) = line.strip_prefix("<c") {
                Some(TapeLine::Cancel(text.trim_start().to_owned()))
            } else {
                let text = line.strip_prefix('<')?;
                Some(TapeLine::Reply(text.trim_start().to_owned()))
            }
        }
    }
}

// Push tape lines that answer one envelope (command or abort cancel)
// Sender dropped at <- or block end, kept at <!abort
fn segment(tape: &mut Tape, sender: &mut Option<Sender<Input>>, envelope: &CommandEnvelope) {
    let text = serde_json::to_string(envelope).unwrap_or_else(|_| format!("{envelope:?}"));
    tape.written.push(text);
    let generation = envelope.generation;
    let (command_id, cancel) = if let WorkerCommand::Cancel { target_request_id } = envelope.body {
        (target_request_id, true)
    } else {
        (envelope.request_id, false)
    };
    let cancel_ids = if cancel {
        (generation, envelope.request_id)
    } else {
        (0, 0)
    };
    let Some(channel) = sender.as_ref() else {
        return;
    };
    while let Some(line) = tape.lines.pop_front() {
        let text = match line {
            TapeLine::End => break,
            TapeLine::Abort => {
                let _ = channel.send(Input::Line(Err(WorkerError::Aborted)));
                if cancel {
                    continue;
                }
                return;
            }
            TapeLine::Reply(text) => stamp(&text, (generation, command_id)),
            // Without a cancel line it keeps 0 and the loop skips it
            TapeLine::Cancel(text) => stamp(&text, cancel_ids),
        };
        let _ = channel.send(Input::Line(Ok(text)));
    }
    *sender = None;
}

// Fill absent or 0 ids of a JSON object line (other text as it is)
fn stamp(line: &str, (generation, request_id): (u64, u64)) -> String {
    let Ok(Value::Object(mut object)) = serde_json::from_str::<Value>(line) else {
        return line.to_owned();
    };
    for (key, id) in [("generation", generation), ("request_id", request_id)] {
        if object.get(key).is_none_or(|value| *value == 0) {
            object.insert(key.to_owned(), id.into());
        }
    }
    Value::Object(object).to_string()
}

// Tape lock (usable after a panicked holder)
fn lock(tape: &Mutex<Tape>) -> MutexGuard<'_, Tape> {
    tape.lock().unwrap_or_else(PoisonError::into_inner)
}
