//! First start of a worker build (cold until one start succeeds)
//!
//! A new exe pays a first scan on its first start
//! First Hello and first discovery of a build wait the cold budget
//! Build key: exe path, size and modification time

use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use opi_spawn::{BuildKey, WorkerProgram};

use super::{Input, Interrupt, WorkerError, lock};

/// Production cold start budget (provisional, 1.5x a slow first start)
///
/// Protects the first start and discovery of a new worker exe
pub const COLD_START_BUDGET: Duration = Duration::from_secs(26);

/// Cold state of one opi-hub (builds seen warm, cold Hellos in flight)
#[derive(Debug)]
pub(crate) struct ColdStarts {
    program: WorkerProgram,
    budget: Duration,
    warm: Mutex<HashSet<BuildKey>>,
    stopping: AtomicBool,
    starts: Mutex<Vec<Interrupt>>,
}

/// Wait one start or discovery gets (key set while its build is cold)
#[derive(Debug)]
pub(crate) struct ColdStart {
    pub(crate) timeout: Duration,
    key: Option<BuildKey>,
}

impl ColdStart {
    fn warm(timeout: Duration) -> Self {
        Self { timeout, key: None }
    }

    /// Whether this wait is the cold budget
    pub(crate) fn is_cold(&self) -> bool {
        self.key.is_some()
    }
}

impl ColdStarts {
    pub(crate) fn new(program: WorkerProgram, budget: Duration) -> Arc<Self> {
        Arc::new(Self {
            program,
            budget,
            warm: Mutex::new(HashSet::new()),
            stopping: AtomicBool::new(false),
            starts: Mutex::new(Vec::new()),
        })
    }

    /// Whether budget is above `warm` (else no start or discovery is cold)
    pub(crate) fn applies(&self, warm: Duration) -> bool {
        self.budget > warm
    }

    /// Hello wait, the budget while the build is cold, else `warm`
    ///
    /// Fails [`WorkerError::Aborted`] once the hub stop began
    pub(crate) fn hello(&self, warm: Duration) -> Result<ColdStart, WorkerError> {
        if self.stopping.load(Ordering::SeqCst) {
            return Err(WorkerError::Aborted);
        }
        Ok(self.wait(warm))
    }

    /// Discovery child run limit, same rule as [`Self::hello`]
    pub(crate) fn discovery(&self, warm: Duration) -> ColdStart {
        self.wait(warm)
    }

    // Read exe metadata before the state lock (no hub lock held)
    fn wait(&self, warm: Duration) -> ColdStart {
        if !self.applies(warm) {
            return ColdStart::warm(warm);
        }
        // Wait warm on unreadable exe (the spawn then fails)
        let Ok(key) = self.program.build_key() else {
            return ColdStart::warm(warm);
        };
        if lock(&self.warm).contains(&key) {
            return ColdStart::warm(warm);
        }
        ColdStart {
            timeout: self.budget,
            key: Some(key),
        }
    }

    /// A successful start or discovery marks its build warm
    pub(crate) fn warmed(&self, start: &ColdStart) {
        if let Some(key) = &start.key {
            lock(&self.warm).insert(key.clone());
        }
    }

    /// Stop flag a cold discovery child passes to opi-spawn
    pub(crate) fn stop_flag(&self) -> &AtomicBool {
        &self.stopping
    }

    /// End cold waits and abort cold Hellos in flight at opi-hub stop
    ///
    /// Flag set before slots read, Hello reads it after slot, no stop lost
    pub(crate) fn stop(&self) {
        self.stopping.store(true, Ordering::SeqCst);
        for slot in lock(&self.starts).iter() {
            if let Some((_, lines)) = lock(slot).as_ref() {
                let _ = lines.send(Input::Line(Err(WorkerError::Aborted)));
            }
        }
    }

    // Line slot of a cold first start, aborted by stop
    pub(super) fn register(&self, slot: &Interrupt) {
        lock(&self.starts).push(Arc::clone(slot));
    }

    pub(super) fn unregister(&self, slot: &Interrupt) {
        lock(&self.starts).retain(|held| !Arc::ptr_eq(held, slot));
    }
}
