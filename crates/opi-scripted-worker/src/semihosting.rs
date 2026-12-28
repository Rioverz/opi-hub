//! Semihosting console replay (reports of the real serve loop)

use opi_protocol::{
    ResetAfterProgram, SemihostingExit, SemihostingPiece, SemihostingReport, SemihostingStream,
    StopReason, WorkerCommand, WorkerReply,
};

use crate::scenario::Scenario;

// ADP code of the error exit every later run makes
const ADP_STOPPED_RUN_TIME_ERROR: u32 = 0x20023;

// Calls one status poll answers
struct Poll {
    pieces: &'static [(SemihostingStream, &'static str)],
    calls: u32,
    unsupported: u32,
    exit: bool,
}

const OUT: SemihostingStream = SemihostingStream::Stdout;
const ERR: SemihostingStream = SemihostingStream::Stderr;

// WRITE0 and two WRITEC, :tt w and a opens and a write on each,
// open of a real path, stdin read and seek, then exit
const CONSOLE: &[Poll] = &[
    Poll {
        pieces: &[(OUT, "WRITE0 text\nok")],
        calls: 3,
        unsupported: 0,
        exit: false,
    },
    Poll {
        pieces: &[(OUT, "to stdout\n"), (ERR, "to stderr\n")],
        calls: 4,
        unsupported: 0,
        exit: false,
    },
    Poll {
        pieces: &[],
        calls: 3,
        unsupported: 3,
        exit: false,
    },
    Poll {
        pieces: &[],
        calls: 1,
        unsupported: 0,
        exit: true,
    },
];

// newlib rdimon program: start, three writes and a stdin read, exit
const RDIMON: &[Poll] = &[
    // Served: :tt w and a opens, TIME (not: HEAPINFO, two more opens,
    // GET_CMDLINE, FLEN, ISTTY and two ERRNO)
    Poll {
        pieces: &[],
        calls: 11,
        unsupported: 8,
        exit: false,
    },
    Poll {
        pieces: &[(OUT, "line 1\nline 2\nline 3\n")],
        calls: 4,
        unsupported: 1,
        exit: false,
    },
    Poll {
        pieces: &[],
        calls: 3,
        unsupported: 0,
        exit: true,
    },
];

/// Replay state of one attach (as the console of the real worker)
#[derive(Debug, Default)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "independent facts of the attach and the last run, as the real worker's console"
)]
pub(crate) struct ScriptedConsole {
    enabled: bool,
    client_run: bool,
    // Next poll of the script
    next: usize,
    // Core halted on a call of the next poll, a run or step answers it
    held: bool,
    // Report of the calls a run or step answered
    carry: Option<SemihostingReport>,
    // Exits made since attach (first succeeds, later ones fail)
    exits: u32,
    // Core halted on the exit (a run or step starts the script again)
    exited: bool,
    // No status since attach, the first one only reports
    fresh: bool,
}

/// What the next status reports
pub(crate) enum ConsoleStatus {
    /// Calls answered, core runs on
    Running(SemihostingReport),
    /// Calls answered, the last one an exit
    Exited(SemihostingReport),
    /// Option off, the call halts as a plain breakpoint
    Breakpoint,
    /// Plain status, with the report of a run or step
    Plain(Option<SemihostingReport>),
}

impl ScriptedConsole {
    /// After a verify reply, a verify that ran code starts the program again
    pub(crate) fn verified(&mut self, reply: &WorkerReply) {
        if reply.verify_touched() {
            self.restart(false);
        }
    }

    /// Track the client's core commands, called before every reply
    pub(crate) fn note(&mut self, scenario: Scenario, command: &WorkerCommand) {
        match command {
            WorkerCommand::Attach {
                semihosting,
                under_reset,
                ..
            } => {
                *self = Self {
                    enabled: *semihosting,
                    client_run: !*under_reset,
                    fresh: true,
                    ..Self::default()
                };
            }
            WorkerCommand::Run | WorkerCommand::Step => {
                if std::mem::take(&mut self.exited) {
                    self.next = 0;
                }
                if std::mem::take(&mut self.held) {
                    self.carry = self.take_poll(scenario);
                }
                self.client_run = matches!(command, WorkerCommand::Run);
            }
            // A reset or flash starts the program again
            WorkerCommand::Reset => self.restart(true),
            WorkerCommand::ResetHalt { .. }
            | WorkerCommand::FlashErase { .. }
            | WorkerCommand::FlashEraseRange { .. } => self.restart(false),
            WorkerCommand::FlashProgram { reset, .. } => {
                self.restart(*reset == ResetAfterProgram::Run);
            }
            // A halt lands on a waiting call, but before an exit
            WorkerCommand::Halt { .. } => {
                let waiting = self.poll(scenario).is_some_and(|poll| !poll.exit);
                self.held |= self.enabled && self.client_run && waiting;
                self.client_run = false;
            }
            WorkerCommand::Detach => self.client_run = false,
            _ => {}
        }
    }

    /// Stop reason of a halt on a call (None else, as the real worker)
    pub(crate) fn holds(&self) -> Option<StopReason> {
        if self.exited {
            Some(StopReason::SemihostingExit)
        } else {
            self.held.then_some(StopReason::Breakpoint)
        }
    }

    /// Status of a console scenario
    pub(crate) fn status(&mut self, scenario: Scenario) -> ConsoleStatus {
        if std::mem::take(&mut self.fresh) {
            return ConsoleStatus::Plain(None);
        }
        if let Some(report) = self.carry.take() {
            return ConsoleStatus::Plain(Some(report));
        }
        if !self.client_run || self.poll(scenario).is_none() {
            return ConsoleStatus::Plain(None);
        }
        // Halts once, later runs find no further call
        if !self.enabled {
            self.client_run = false;
            self.next = usize::MAX;
            return ConsoleStatus::Breakpoint;
        }
        match self.take_poll(scenario) {
            Some(report) if report.exit.is_some() => {
                self.client_run = false;
                self.exited = true;
                self.exits += 1;
                ConsoleStatus::Exited(report)
            }
            Some(report) => ConsoleStatus::Running(report),
            None => ConsoleStatus::Plain(None),
        }
    }

    // Program starts again from its first call
    fn restart(&mut self, run: bool) {
        self.next = 0;
        self.held = false;
        self.exited = false;
        self.client_run = run;
    }

    // Next poll of the scenario's script (None at its end)
    fn poll(&self, scenario: Scenario) -> Option<&'static Poll> {
        let script = match scenario {
            Scenario::SemihostingConsole => CONSOLE,
            Scenario::SemihostingRdimon => RDIMON,
            _ => return None,
        };
        script.get(self.next)
    }

    // Next poll as a report
    fn take_poll(&mut self, scenario: Scenario) -> Option<SemihostingReport> {
        let poll = self.poll(scenario)?;
        self.next += 1;
        Some(SemihostingReport {
            pieces: poll
                .pieces
                .iter()
                .map(|&(stream, text)| SemihostingPiece {
                    stream,
                    bytes: text.as_bytes().to_vec(),
                })
                .collect(),
            calls: poll.calls,
            unsupported: poll.unsupported,
            exit: poll.exit.then(|| self.exit()),
        })
    }

    // Exit of this run (success first, an error after)
    fn exit(&self) -> SemihostingExit {
        let success = self.exits == 0;
        SemihostingExit {
            success,
            reason: (!success).then_some(ADP_STOPPED_RUN_TIME_ERROR),
            exit_status: None,
            subcode: None,
        }
    }
}
