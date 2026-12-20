//! Session operation queue

use std::sync::atomic::AtomicBool;
use std::time::Instant;

use opi_protocol::OperationSummary;

use super::*;

impl<W: SessionWorker> SessionHub<W> {
    #[cfg(test)]
    pub(crate) fn queue_operation(
        &mut self,
        session: SessionId,
        credential: &ConnectionCredential,
        kind: Method,
        policy: CommandPolicy,
    ) -> Result<u64, SessionError> {
        self.queue_operation_with(session, credential, kind, policy, None)
    }

    pub(super) fn queue_operation_with(
        &mut self,
        session: SessionId,
        credential: &ConnectionCredential,
        kind: Method,
        policy: CommandPolicy,
        summary: Option<OperationSummary>,
    ) -> Result<u64, SessionError> {
        let one_shot = match self.leases.write_access(session, credential) {
            WriteAccess::Holder => false,
            WriteAccess::Free => true,
            WriteAccess::Refused(hold) => {
                return Err(self.refuse_observer(session, credential, kind, hold));
            }
        };
        let operation_id = self.enqueue_operation(session, credential, kind, policy, summary)?;
        // Hold free session for this one write (one-shot)
        if one_shot {
            self.leases.begin_one_shot(
                session,
                credential.connection_id(),
                operation_id,
                kind,
                crate::unix_time_ms(),
            );
        }
        Ok(operation_id)
    }

    // Queue operation without lease check (caller checked)
    pub(super) fn enqueue_operation(
        &mut self,
        session: SessionId,
        credential: &ConnectionCredential,
        kind: Method,
        policy: CommandPolicy,
        summary: Option<OperationSummary>,
    ) -> Result<u64, SessionError> {
        self.refuse_closed(credential.connection_id())?;
        if self.is_detached(session)? {
            return Err(SessionError::SessionDetached);
        }
        let operation_id = self.next_operation_id;
        self.next_operation_id += 1;
        self.coordinator.enqueue_owned(
            session,
            QueuedOperation {
                operation_id,
                owner: Some(credential.connection_id()),
                origin: Some(self.client_ref(credential.connection_id())),
                kind,
                destructive: policy.destructive,
                lease_free_read: policy.lease_free_read,
                summary,
            },
        )?;
        Ok(operation_id)
    }

    pub fn start_next(
        &mut self,
        session: SessionId,
    ) -> Result<Option<QueuedOperation>, SessionError> {
        match &self.runtime(session)?.slot {
            WorkerSlot::Idle => {}
            WorkerSlot::Command(..) => return Err(SessionError::OperationInFlight),
            WorkerSlot::Status => return Err(SessionError::StatusInFlight),
        }
        let Some(operation) = self.coordinator.pop_owned(session)? else {
            return Ok(None);
        };
        self.emit(
            session,
            SessionEventKind::OperationIssued {
                operation_id: operation.operation_id,
                kind: operation.kind,
                origin: operation.origin.clone(),
                summary: operation.summary.clone(),
            },
        )?;
        self.runtime_mut(session)?.slot = WorkerSlot::Command(
            operation.clone(),
            Arc::new(AtomicBool::new(false)),
            Instant::now(),
        );
        Ok(Some(operation))
    }

    /// End in-flight operation
    ///
    /// Observers see result with any refusal, or cancel at a safe point
    #[cfg(test)]
    pub fn complete_in_flight(
        &mut self,
        session: SessionId,
        generation: u64,
        outcome: &CommandOutcome,
    ) -> Result<u64, SessionError> {
        self.complete_in_flight_with(session, generation, outcome, None)
    }

    /// End in-flight operation (success result carries worker answer)
    pub(super) fn complete_in_flight_with(
        &mut self,
        session: SessionId,
        generation: u64,
        outcome: &CommandOutcome,
        answer: Option<OperationSummary>,
    ) -> Result<u64, SessionError> {
        let runtime = self.runtime_mut(session)?;
        if generation != runtime.generation {
            return Err(SessionError::StaleGeneration);
        }
        let duration_ms = runtime
            .slot
            .command_started()
            .map(|started| u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX));
        let operation = runtime
            .slot
            .take_command()
            .ok_or(SessionError::NoOperationInFlight)?;
        let operation_id = operation.operation_id;
        let kind = operation.kind;
        let origin = operation.origin;
        self.leases.end_one_shot(session, operation_id);
        let ended = match outcome {
            CommandOutcome::Cancelled(stop) => SessionEventKind::OperationCancelled {
                operation_id,
                kind,
                origin,
                duration_ms,
                stop: stop.clone(),
            },
            CommandOutcome::Succeeded(_) => SessionEventKind::OperationResult {
                operation_id,
                kind,
                origin,
                refusal: None,
                error: None,
                summary: answer,
                duration_ms,
            },
            CommandOutcome::FinishedWithError(_, error) => SessionEventKind::OperationResult {
                operation_id,
                kind,
                origin,
                refusal: None,
                error: Some(error.clone()),
                summary: answer,
                duration_ms,
            },
            CommandOutcome::Refused(error) => SessionEventKind::OperationResult {
                operation_id,
                kind,
                origin,
                refusal: Some(error.clone()),
                error: None,
                summary: None,
                duration_ms,
            },
        };
        self.emit(session, ended)?;
        Ok(operation_id)
    }
}
