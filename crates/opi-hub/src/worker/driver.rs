//! Driver thread of one worker (exchanges, restarts, timing lines)
//!
//! One loop takes each request in order, one method per kind

use std::ops::ControlFlow;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};

use opi_protocol::{CommandDeadlines, CommandEnvelope, WorkerCommand, WorkerReply};
use opi_spawn::SESSION_WORKER_PRIORITY;

use super::{
    ColdStarts, Ending, ExchangeTiming, HeldProbe, Hello, Interrupt, KillPath, MemoryKind,
    ProbeClock, Request, Respond, RestartOutcome, RunningWorker, SpawnTiming, Stop,
    SupervisorConfig, Watch, WorkerError, WorkerEvent, WorkerTag, answer_result, envelope,
    exchange, restart_line, session_worker_line, spawn_worker, start_expired, start_line, stop,
    terminate, timing_line,
};

// Driver-side state of one supervised worker
pub(super) struct Driver {
    config: SupervisorConfig,
    held: Option<HeldProbe>,
    generation: Arc<AtomicU64>,
    interrupt: Interrupt,
    queued: Arc<AtomicUsize>,
    tag: Arc<WorkerTag>,
    clock: Arc<ProbeClock>,
    timing: bool,
    // Worker holds the probe open (attached, not detached since)
    attached: bool,
    restarts: u32,
    // File mapped by running worker (dropped only once it let go)
    kept: Option<Box<dyn Send>>,
}

impl Driver {
    pub(super) fn new(
        config: SupervisorConfig,
        held: Option<HeldProbe>,
        generation: Arc<AtomicU64>,
        interrupt: Interrupt,
        queued: Arc<AtomicUsize>,
        tag: Arc<WorkerTag>,
        clock: Arc<ProbeClock>,
    ) -> Self {
        Self {
            config,
            held,
            generation,
            interrupt,
            queued,
            tag,
            clock,
            timing: opi_protocol::timing_enabled(),
            attached: false,
            restarts: 0,
            kept: None,
        }
    }

    // Run first spawn, then one request at a time
    pub(super) fn run(
        mut self,
        cold: Option<Arc<ColdStarts>>,
        requests: &mpsc::Receiver<Request>,
        started: &mpsc::SyncSender<Result<(), WorkerError>>,
    ) {
        let Some(mut worker) = self.first_spawn(cold, started) else {
            return;
        };
        while let Ok(request) = requests.recv() {
            match request {
                Request::Command {
                    command,
                    timeout,
                    response,
                    queued: handed_over,
                    depth,
                    cutoff,
                } => {
                    if start_expired(cutoff, Instant::now()) {
                        self.expired(command, timeout, response, handed_over, depth);
                        continue;
                    }
                    let flow =
                        self.command(&mut worker, command, timeout, response, handed_over, depth);
                    if flow.is_break() {
                        return;
                    }
                }
                Request::Shutdown { response } => {
                    self.shutdown(&mut worker, &response);
                    return;
                }
                // Earlier file goes (worker replaced what it mapped)
                // Bound first so it drops last (keeper wakes after files)
                Request::Keep {
                    done: _done,
                    file,
                    generation,
                } => {
                    if generation == self.generation.load(Ordering::Acquire) {
                        self.kept = Some(file);
                    }
                }
            }
        }
        self.end(&mut worker);
    }

    // Spawn first worker and tell the starter its outcome
    fn first_spawn(
        &self,
        cold: Option<Arc<ColdStarts>>,
        started: &mpsc::SyncSender<Result<(), WorkerError>>,
    ) -> Option<RunningWorker> {
        // An opi-hub stop aborts a cold first Hello through its line slot
        let cold = cold.filter(|cold| cold.applies(self.config.startup_timeout));
        let hello = match &cold {
            Some(cold) => {
                cold.register(&self.interrupt);
                Hello::Cold(cold)
            }
            None => Hello::Warm,
        };
        let first = spawn_worker(
            &self.config,
            self.generation.load(Ordering::Acquire),
            &self.interrupt,
            &mut SpawnTiming::default(),
            hello,
            self.clock.waits(),
        );
        if let Some(cold) = &cold {
            cold.unregister(&self.interrupt);
        }
        match first {
            Ok(worker) => {
                self.tag.pid.store(worker.process.id(), Ordering::Release);
                let _ = started.send(Ok(()));
                Some(worker)
            }
            Err(error) => {
                let _ = started.send(Err(error));
                None
            }
        }
    }

    // Command refused at its start cutoff (nothing written, worker kept)
    fn expired(
        &self,
        command: WorkerCommand,
        timeout: Duration,
        response: Respond,
        handed_over: Instant,
        depth: usize,
    ) {
        self.queued.fetch_sub(1, Ordering::AcqRel);
        let result = Err(WorkerError::Expired);
        if self.timing {
            let envelope = envelope(self.generation.load(Ordering::Acquire), command);
            let sample = ExchangeTiming {
                at_unix_ms: opi_protocol::timing_clock_ms(),
                request_id: envelope.request_id,
                depth,
                queue_wait: handed_over.elapsed(),
                exchange: Duration::ZERO,
                deadline: timeout,
            };
            crate::lifecycle::hub_log(&timing_line(&sample, &envelope.body, &result));
        }
        response.send(result);
    }

    // Run one command exchange (break ends driver after an abort)
    fn command(
        &mut self,
        worker: &mut RunningWorker,
        command: WorkerCommand,
        timeout: Duration,
        mut response: Respond,
        handed_over: Instant,
        depth: usize,
    ) -> ControlFlow<()> {
        self.queued.fetch_sub(1, Ordering::AcqRel);
        let queue_wait = handed_over.elapsed();
        let memory = MemoryKind::of(&command);
        let envelope = envelope(self.generation.load(Ordering::Acquire), command);
        let sent = Instant::now();
        let watch: Option<&mut dyn Watch> = match &mut response {
            Respond::Watched(watch) => Some(&mut **watch),
            Respond::Plain(_) => None,
        };
        let result = exchange(worker, &envelope, timeout, watch, self.clock.waits())
            .and_then(|reply| answer_result(reply, memory));
        // Open of a marked probe is its recovery attempt
        if matches!(
            envelope.body,
            WorkerCommand::Attach { .. } | WorkerCommand::Detect { .. }
        ) && let Some(held) = &self.held
        {
            held.marks.opened(&held.probe, &result);
        }
        // A command in flight holds the probe, as an attach does
        let holds = self.attached || !matches!(envelope.body, WorkerCommand::Hello { .. });
        // Store clock before replying so the next command reads it
        if let Ok(WorkerReply::Attached { speed_khz, .. }) = &result {
            self.attached = true;
            self.clock.set(*speed_khz);
        }
        if let Ok(WorkerReply::Detached { .. }) = &result {
            self.attached = false;
            // Detached worker dropped what it mapped
            self.kept = None;
        }
        // Watched deadline in force at end (the one fired on timeout)
        let deadline = match &response {
            Respond::Watched(watch) => watch.next().saturating_duration_since(sent),
            Respond::Plain(_) => timeout,
        };
        if self.timing {
            let sample = ExchangeTiming {
                at_unix_ms: opi_protocol::timing_clock_ms(),
                request_id: envelope.request_id,
                depth,
                queue_wait,
                exchange: sent.elapsed(),
                deadline,
            };
            crate::lifecycle::hub_log(&timing_line(&sample, &envelope.body, &result));
        }
        if result == Err(WorkerError::Aborted) {
            self.abort_end(worker, &envelope, holds);
            response.send(result);
            return ControlFlow::Break(());
        }
        if let Err(
            cause @ (WorkerError::Timeout
            | WorkerError::Malformed(_)
            | WorkerError::Crashed
            | WorkerError::Ipc(_)),
        ) = &result
        {
            self.restart(worker, &envelope, cause, holds);
        }
        response.send(result);
        ControlFlow::Continue(())
    }

    // Stop and reap before caller hears, then end (never replaced)
    fn abort_end(&mut self, worker: &mut RunningWorker, envelope: &CommandEnvelope, holds: bool) {
        let class = CommandDeadlines::class_of(&envelope.body);
        let session = self.tag.session.get().copied();
        let (_, ended) = stop(
            worker,
            envelope.generation,
            &self.clock,
            Some(class),
            session,
        );
        if ended == Stop::Killed {
            HeldProbe::killed(self.held.as_ref(), holds, KillPath::Abort);
        }
        self.kept = None;
    }

    // Stop or terminate lost worker, then spawn its replacement
    fn restart(
        &mut self,
        worker: &mut RunningWorker,
        envelope: &CommandEnvelope,
        cause: &WorkerError,
        holds: bool,
    ) {
        let held = self.held.as_ref();
        let restart = Instant::now();
        let ending = if *cause == WorkerError::Timeout {
            let class = CommandDeadlines::class_of(&envelope.body);
            let session = self.tag.session.get().copied();
            let ended = stop(
                worker,
                envelope.generation,
                &self.clock,
                Some(class),
                session,
            )
            .1;
            if ended == Stop::Killed {
                HeldProbe::killed(held, holds, KillPath::Deadline);
            }
            Ending::Stopped(ended)
        } else {
            let _ = terminate(&mut worker.process);
            HeldProbe::killed(held, holds, KillPath::Crash);
            Ending::Terminated
        };
        // Replacement only says Hello (holds nothing)
        self.attached = false;
        self.kept = None;
        let kill = restart.elapsed();
        let mut spawn = SpawnTiming::default();
        self.restarts += 1;
        let (restarted, outcome) = if self.restarts <= self.config.max_restarts {
            let next = self.generation.fetch_add(1, Ordering::AcqRel) + 1;
            let waits = self.clock.waits();
            match spawn_worker(
                &self.config,
                next,
                &self.interrupt,
                &mut spawn,
                Hello::Warm,
                waits,
            ) {
                Ok(replacement) => {
                    self.tag
                        .pid
                        .store(replacement.process.id(), Ordering::Release);
                    *worker = replacement;
                    (next, RestartOutcome::Ok)
                }
                Err(_) => (next, RestartOutcome::Failed),
            }
        } else {
            (
                self.generation.load(Ordering::Acquire),
                RestartOutcome::Exhausted,
            )
        };
        if self.timing {
            crate::lifecycle::hub_log(&restart_line(
                opi_protocol::timing_clock_ms(),
                restarted,
                cause,
                kill,
                &spawn,
                restart.elapsed(),
                outcome,
                ending,
            ));
        }
        if outcome == RestartOutcome::Ok
            && let Some(session) = self.tag.session.get()
        {
            crate::lifecycle::hub_log(&start_line(*session, self.tag.pid.load(Ordering::Acquire)));
        }
        if self.timing
            && outcome == RestartOutcome::Ok
            && let Some(session) = self.tag.session.get()
        {
            crate::lifecycle::hub_log(&session_worker_line(
                opi_protocol::timing_clock_ms(),
                *session,
                self.tag.pid.load(Ordering::Acquire),
                restarted,
                WorkerEvent::Restart,
                SESSION_WORKER_PRIORITY,
            ));
        }
    }

    // Reap before telling caller (no stop at driver end)
    fn shutdown(
        &mut self,
        worker: &mut RunningWorker,
        response: &mpsc::Sender<Result<(), WorkerError>>,
    ) {
        let (result, ended) = stop(
            worker,
            self.generation.load(Ordering::Acquire),
            &self.clock,
            None,
            self.tag.session.get().copied(),
        );
        if ended == Stop::Killed {
            HeldProbe::killed(self.held.as_ref(), self.attached, KillPath::Stop);
        }
        // Before caller hears, as reap
        self.kept = None;
        let _ = response.send(result);
    }

    // Stop worker once requests close
    fn end(&mut self, worker: &mut RunningWorker) {
        let (_, ended) = stop(
            worker,
            self.generation.load(Ordering::Acquire),
            &self.clock,
            None,
            self.tag.session.get().copied(),
        );
        if ended == Stop::Killed {
            HeldProbe::killed(self.held.as_ref(), self.attached, KillPath::Stop);
        }
        self.kept = None;
    }
}
