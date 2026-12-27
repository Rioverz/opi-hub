//! Soak actions (one method per drawn action, called by act)
use std::time::Instant;

use super::{
    ATTACH_DEADLINE, Action, BASE64, BLOCK_READ_BYTES, CALL_DEADLINE, CAPABILITY_UNAVAILABLE,
    CODE_WINDOW, DEBUG_UNITS_EXHAUSTED, METHOD_NOT_FOUND, OBSERVER_MUTATION, STATUS_DEADLINE, Soak,
    Value, WRITABLE_REGISTERS, Who, json, lease_dropped, memory_bytes,
};
use base64::Engine as _;

// Debug execution command of the shared execution action
#[derive(Clone, Copy)]
pub(super) enum Execution {
    Halt,
    Run,
    Step,
    Reset,
    ResetHalt,
}

// Listed names found in WRITABLE_REGISTERS, in WRITABLE_REGISTERS order
// Match names ignoring case as worker does
pub(super) fn writable_among<'a>(listed: impl IntoIterator<Item = &'a str>) -> Vec<&'static str> {
    let listed: Vec<&str> = listed.into_iter().collect();
    WRITABLE_REGISTERS
        .into_iter()
        .filter(|name| listed.iter().any(|given| given.eq_ignore_ascii_case(name)))
        .collect()
}

impl Soak {
    pub(super) async fn act_hub_status(&mut self, action: Action) {
        let started = Instant::now();
        if let Some(response) = self
            .call(
                Who::Owner,
                action,
                "hub.status",
                Value::Null,
                STATUS_DEADLINE,
            )
            .await
        {
            let elapsed = started.elapsed();
            self.status_latency_max = self.status_latency_max.max(elapsed);
            if response
                .result
                .is_none_or(|result| result["api_version"] != opi_protocol::RPC_API_VERSION)
            {
                self.fail(action, "hub.status", "hub not ready");
            }
        }
    }

    pub(super) async fn act_session_list(&mut self, action: Action) {
        if let Some(response) = self
            .call(
                Who::Observer,
                action,
                "session.list",
                Value::Null,
                CALL_DEADLINE,
            )
            .await
        {
            self.check_session_list(action, response);
        }
    }

    pub(super) async fn act_probe_list(&mut self, action: Action) {
        if let Some(response) = self
            .call(
                Who::Observer,
                action,
                "probe.list",
                Value::Null,
                CALL_DEADLINE,
            )
            .await
        {
            self.expect_ok(action, "probe.list", &response);
        }
    }

    pub(super) async fn act_target_list(&mut self, action: Action) {
        // target.list refuses params member, even empty
        if let Some(response) = self
            .call(
                Who::Observer,
                action,
                "target.list",
                Value::Null,
                CALL_DEADLINE,
            )
            .await
        {
            self.expect_ok(action, "target.list", &response);
        }
    }

    pub(super) async fn act_target_search(&mut self, action: Action) {
        let query = ["stm32", "f072", "nrf", "zzz-no-such-target"][self.rng.below(4) as usize];
        if let Some(response) = self
            .call(
                Who::Observer,
                action,
                "target.search",
                json!({"query": query}),
                CALL_DEADLINE,
            )
            .await
        {
            self.expect_ok(action, "target.search", &response);
        }
    }

    pub(super) async fn act_subscribe(&mut self, action: Action, has_session: bool) {
        if let Some(response) = self
            .call(
                Who::Observer,
                action,
                "session.subscribe",
                Value::Null,
                CALL_DEADLINE,
            )
            .await
        {
            if self.expect_ok(action, "session.subscribe", &response) {
                let sessions = response.result.unwrap()["sessions"]
                    .as_array()
                    .map_or(0, Vec::len);
                if self.strict && (sessions > 0) != has_session {
                    self.fail(
                        action,
                        "session.subscribe",
                        format!("snapshot lists {sessions} sessions, soak holds {has_session}"),
                    );
                }
            }
        }
    }

    pub(super) async fn act_attach(&mut self, action: Action, has_session: bool) {
        if has_session {
            return;
        }
        let params = self.attach_params();
        if let Some(response) = self
            .call(
                Who::Owner,
                action,
                "session.attach",
                params,
                ATTACH_DEADLINE,
            )
            .await
        {
            if self.expect_ok(action, "session.attach", &response) {
                let status = &response.result.unwrap()["status"];
                if status["session_id"].is_null() {
                    self.fail(action, "session.attach", "attach result has no session_id");
                } else {
                    self.session = Some(status["session_id"].clone());
                    self.owner_controls = true;
                    self.running = true;
                    self.held_reason = status["stop_reason"].as_str().map(str::to_owned);
                    // An attach under reset boots the image, zeroing its rate
                    if self.config.under_reset {
                        self.rate_reset();
                    }
                    self.breakpoint_units = None;
                    self.watchpoint_units = None;
                    let capabilities = self.session_params(json!({}));
                    if let Some(response) = self
                        .call(
                            Who::Owner,
                            action,
                            "session.capabilities",
                            capabilities,
                            CALL_DEADLINE,
                        )
                        .await
                    {
                        let result = response.result.unwrap_or(Value::Null);
                        self.breakpoint_units = result["hardware_breakpoint_count"].as_u64();
                        self.watchpoint_units = result["watchpoint_count"].as_u64();
                    }
                }
            } else {
                self.refused_attach(action, &response);
            }
        }
    }

    pub(super) async fn act_detach(&mut self, action: Action, has_session: bool) {
        if !has_session {
            return;
        }
        let params = self.session_params(json!({}));
        if let Some(response) = self
            .call(Who::Owner, action, "session.detach", params, CALL_DEADLINE)
            .await
        {
            let ok = self.expect_ok(action, "session.detach", &response);
            // Refused detach (lease lost on worker loss) keeps the session
            if ok {
                self.session = None;
                self.owner_controls = false;
            } else if response
                .error
                .as_ref()
                .is_some_and(|error| error.code == OBSERVER_MUTATION)
            {
                self.owner_controls = false;
            }
            if ok {
                if let Some(list) = self
                    .call(
                        Who::Observer,
                        action,
                        "session.list",
                        Value::Null,
                        CALL_DEADLINE,
                    )
                    .await
                {
                    self.check_session_list(action, list);
                }
                if self.config.mock() {
                    self.check_probe_free(action).await;
                }
            }
        }
    }

    pub(super) async fn act_execution(
        &mut self,
        action: Action,
        execution: Execution,
        has_session: bool,
    ) {
        if !has_session {
            return;
        }
        let method = match execution {
            Execution::Halt => "debug.halt",
            Execution::Run => "debug.run",
            Execution::Step => "debug.step",
            Execution::Reset => "debug.reset",
            Execution::ResetHalt => "debug.reset_halt",
        };
        // Only halts take a timeout
        let params = self.session_params(match execution {
            Execution::Halt | Execution::ResetHalt => json!({"timeout_ms": 1000}),
            Execution::Run | Execution::Step | Execution::Reset => json!({}),
        });
        // A halted core keeps its reason through a halt
        let held = self.held_reason.clone();
        if self.owner_mutation(action, method, params).await.is_some() {
            self.running = matches!(action, Action::Run | Action::Reset);
            if matches!(action, Action::Reset | Action::ResetHalt) {
                self.rate_reset();
            }
            let stop_reason = match execution {
                Execution::Halt => Some(held.as_deref().unwrap_or("user_halt")),
                Execution::Step => Some("step"),
                Execution::ResetHalt => Some("reset"),
                Execution::Run | Execution::Reset => None,
            };
            self.held_reason = stop_reason.map(str::to_owned);
            self.check_execution(action, method, stop_reason).await;
        }
    }

    pub(super) async fn act_read_memory(&mut self, action: Action, has_session: bool) {
        if !has_session {
            return;
        }
        let length = 4 << self.rng.below(5);
        let address = self.scratch_address(length);
        self.read_and_check(action, address, length).await;
    }

    pub(super) async fn act_read_block(&mut self, action: Action, has_session: bool) {
        if !has_session {
            return;
        }
        let address = self
            .config
            .block_read
            .expect("checked at start: ReadBlock is drawn only with a block address");
        self.read_and_check(action, address, BLOCK_READ_BYTES).await;
    }

    pub(super) async fn act_write_memory_round_trip(&mut self, action: Action, has_session: bool) {
        if !has_session {
            return;
        }
        let length = 4 << self.rng.below(3);
        let address = self.scratch_address(length);
        let bytes: Vec<u8> = (0..length).map(|_| self.rng.next() as u8).collect();
        let read = self.session_params(json!({"address": address, "length": length}));
        // Halt first, save original (real target left as found)
        let halt = self.session_params(json!({"timeout_ms": 1000}));
        if self
            .owner_mutation(action, "debug.halt", halt)
            .await
            .is_none()
        {
            return;
        }
        let Some(before) = self
            .owner_mutation(action, "debug.read_memory", read.clone())
            .await
        else {
            return;
        };
        let write = self.session_params(json!({"address": address, "data": BASE64.encode(&bytes)}));
        if self
            .owner_mutation(action, "debug.write_memory", write)
            .await
            .is_none()
        {
            return;
        }
        if let Some(after) = self.owner_mutation(action, "debug.read_memory", read).await {
            let got = memory_bytes(&after);
            // Scripted worker has no memory (only real target echoes bytes)
            if !self.config.mock() && got.as_ref() != Some(&bytes) {
                self.fail(
                    action,
                    "debug.read_memory",
                    format!("wrote {bytes:?} at {address:#x}, read back {got:?}"),
                );
            }
        }
        let restore =
            self.session_params(json!({"address": address, "data": before["data"].clone()}));
        self.owner_mutation(action, "debug.write_memory", restore)
            .await;
    }

    pub(super) async fn act_list_registers(&mut self, action: Action, has_session: bool) {
        if !has_session {
            return;
        }
        let params = self.session_params(json!({}));
        if let Some(response) = self
            .owner_mutation(action, "debug.list_registers", params)
            .await
        {
            if response["registers"].as_array().is_none_or(Vec::is_empty) {
                self.fail(action, "debug.list_registers", "no registers listed");
            }
        }
    }

    pub(super) async fn act_read_register(&mut self, action: Action, has_session: bool) {
        if !has_session {
            return;
        }
        let name = ["pc", "sp"][self.rng.below(2) as usize];
        let params = self.session_params(json!({"name": name}));
        self.owner_mutation(action, "debug.read_register", params)
            .await;
    }

    pub(super) async fn act_breakpoint_round_trip(&mut self, action: Action, has_session: bool) {
        if !has_session {
            return;
        }
        // Code region only: Cortex-M0 FPB cannot hit RAM, scratch is ARM error
        // Fill all comparators 1 trip in 4, expect typed refusal of one more
        let available = self.breakpoint_units.unwrap_or(0);
        if available == 0 {
            // No comparator reported: each set is refused
            let address = self.config.code_base + 4 * self.rng.below(CODE_WINDOW / 4);
            let set = json!({"address": address, "kind": "hardware"});
            self.expect_refusal(
                action,
                "debug.set_breakpoint",
                set,
                DEBUG_UNITS_EXHAUSTED,
                "breakpoint_units_exhausted",
            )
            .await;
            return;
        }
        // Halt running core first, no armed comparator stops it mid-trip
        // Resume once all cleared
        let resume = self.running;
        if resume && !self.halt_for_trip(action).await {
            return;
        }
        let units = if self.rng.below(4) == 0 { available } else { 1 };
        let base = self.config.code_base + 4 * self.rng.below(CODE_WINDOW / 4 - units);
        let addresses: Vec<u64> = (0..units).map(|unit| base + 4 * unit).collect();
        let mut set_ok = Vec::new();
        for address in &addresses {
            let set = self.session_params(json!({"address": address, "kind": "hardware"}));
            if self
                .owner_mutation(action, "debug.set_breakpoint", set)
                .await
                .is_some()
            {
                set_ok.push(*address);
            } else {
                break;
            }
        }
        if set_ok.len() == units as usize && units > 1 {
            let set = json!({"address": base + 4 * units, "kind": "hardware"});
            self.expect_refusal(
                action,
                "debug.set_breakpoint",
                set,
                DEBUG_UNITS_EXHAUSTED,
                "breakpoint_units_exhausted",
            )
            .await;
        }
        for address in set_ok {
            let clear = self.session_params(json!({"address": address}));
            self.owner_mutation(action, "debug.clear_breakpoint", clear)
                .await;
        }
        if resume {
            self.resume_after_trip(action).await;
        }
    }

    // Writable names kept for the current session, if listed already
    fn kept_writable(&self) -> Option<&Vec<&'static str>> {
        match (&self.session, &self.writable) {
            (Some(session), Some((listed_for, names))) if listed_for == session => Some(names),
            _ => None,
        }
    }

    // Writable registers of the session, listed once per session id
    // None when the list call fails (nothing kept, the trip ends)
    async fn session_writable(&mut self, action: Action) -> Option<Vec<&'static str>> {
        if let Some(names) = self.kept_writable() {
            return Some(names.clone());
        }
        let session = self.session.clone()?;
        let params = self.session_params(json!({}));
        let response = self
            .owner_mutation(action, "debug.list_registers", params)
            .await?;
        let names = writable_among(
            response["registers"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|entry| entry["name"].as_str()),
        );
        self.writable = Some((session, names.clone()));
        Some(names)
    }

    pub(super) async fn act_register_write_round_trip(
        &mut self,
        action: Action,
        has_session: bool,
    ) {
        if !has_session {
            return;
        }
        // Session kept an empty list: skip without halting the core
        if self.kept_writable().is_some_and(Vec::is_empty) {
            self.register_trips_skipped += 1;
            return;
        }
        let resume = self.running;
        if resume && !self.halt_for_trip(action).await {
            return;
        }
        let listed = self.session_writable(action).await;
        if listed.as_ref().is_some_and(Vec::is_empty) {
            self.register_trips_skipped += 1;
        }
        let Some(listed) = listed.filter(|names| !names.is_empty()) else {
            if resume {
                self.resume_after_trip(action).await;
            }
            return;
        };
        let name = listed[self.rng.below(listed.len() as u64) as usize];
        let read = self.session_params(json!({"name": name}));
        let Some(original) = self.read_register(action, read.clone()).await else {
            if resume {
                self.resume_after_trip(action).await;
            }
            return;
        };
        let value = u64::from(self.rng.next() as u32);
        let write = self.session_params(json!({"name": name, "value": value}));
        if self
            .owner_mutation(action, "debug.write_register", write)
            .await
            .is_none()
        {
            if resume {
                self.resume_after_trip(action).await;
            }
            return;
        }
        let read_back = self.read_register(action, read.clone()).await;
        if read_back != Some(value) {
            self.fail(
                action,
                "debug.read_register",
                format!("register {name}: wrote {value:#x}, read back {read_back:?}"),
            );
        }
        // Restore original (r0-r7 are live firmware state)
        let restore = self.session_params(json!({"name": name, "value": original}));
        let after = if self
            .owner_mutation(action, "debug.write_register", restore)
            .await
            .is_some()
        {
            self.read_register(action, read).await
        } else {
            None
        };
        if after != Some(original) {
            self.fail(
                action,
                "debug.write_register",
                format!(
                    "register {name}: wrote {value:#x}, original {original:#x}, after restore {after:?}"
                ),
            );
            self.unrestored = Some(json!({
                "register": name,
                "written": value,
                "original": original,
                "after_restore": after,
                "iteration": self.iteration,
            }));
            return;
        }
        if resume {
            self.resume_after_trip(action).await;
        }
    }

    pub(super) async fn act_watchpoint_round_trip(&mut self, action: Action, has_session: bool) {
        if !has_session {
            return;
        }
        let set = json!({"address": self.config.scratch, "access": "write"});
        let clear = json!({"address": self.config.scratch});
        if self.watchpoint_units.unwrap_or(0) == 0 {
            // No watchpoint unit (both refused before worker, nothing halted)
            self.expect_refusal(
                action,
                "debug.set_watchpoint",
                set,
                CAPABILITY_UNAVAILABLE,
                "watchpoints",
            )
            .await;
            self.expect_refusal(
                action,
                "debug.clear_watchpoint",
                clear,
                CAPABILITY_UNAVAILABLE,
                "watchpoints",
            )
            .await;
            return;
        }
        // Core halted from set to clear (watchpoint cannot stop it)
        let resume = self.running;
        if resume && !self.halt_for_trip(action).await {
            return;
        }
        let set = self.session_params(set);
        if self
            .owner_mutation(action, "debug.set_watchpoint", set)
            .await
            .is_some()
        {
            let clear = self.session_params(clear);
            self.owner_mutation(action, "debug.clear_watchpoint", clear)
                .await;
        }
        if resume {
            self.resume_after_trip(action).await;
        }
    }

    pub(super) async fn act_observer_takes_control(&mut self, action: Action, has_session: bool) {
        if !has_session {
            return;
        }
        // acquire_control needs a free lease, a held one gives -32011
        // Owner releases, observer takes and returns, owner refused between
        let params = self.session_params(json!({}));
        if self.owner_controls {
            let released = self
                .call(
                    Who::Owner,
                    action,
                    "session.release_control",
                    params.clone(),
                    CALL_DEADLINE,
                )
                .await;
            // A failed or unanswered release never leaves the belief held
            self.owner_controls = false;
            let Some(released) = released else {
                return;
            };
            if lease_dropped(&released) {
                self.check_after_loss(action, "session.release_control", OBSERVER_MUTATION)
                    .await;
                return;
            }
            if !self.expect_ok(action, "session.release_control by owner", &released) {
                return;
            }
        }
        if let Some(response) = self
            .call(
                Who::Observer,
                action,
                "session.acquire_control",
                params.clone(),
                CALL_DEADLINE,
            )
            .await
        {
            if self.expect_ok(action, "session.acquire_control", &response) {
                self.observer_controls = true;
                let halt = self.session_params(json!({"timeout_ms": 1000}));
                if let Some(refused) = self
                    .call(Who::Owner, action, "debug.halt", halt, CALL_DEADLINE)
                    .await
                {
                    self.expect_error(
                        action,
                        "debug.halt without the lease",
                        &refused,
                        Some(OBSERVER_MUTATION),
                    );
                }
                let released = self
                    .call(
                        Who::Observer,
                        action,
                        "session.release_control",
                        params.clone(),
                        CALL_DEADLINE,
                    )
                    .await;
                self.observer_controls = false;
                if let Some(released) = released {
                    if lease_dropped(&released) {
                        self.check_after_loss(action, "session.release_control", OBSERVER_MUTATION)
                            .await;
                        return;
                    }
                    self.expect_ok(action, "session.release_control by observer", &released);
                }
            }
        }
        if let Some(back) = self
            .call(
                Who::Owner,
                action,
                "session.acquire_control",
                params,
                CALL_DEADLINE,
            )
            .await
        {
            if self.expect_ok(action, "session.acquire_control back", &back) {
                self.owner_controls = true;
            }
        }
    }

    pub(super) async fn act_owner_forces_control(&mut self, action: Action, has_session: bool) {
        if !has_session {
            return;
        }
        let params =
            self.session_params(json!({"approval": "interactive", "reason": "soak takeover"}));
        if let Some(response) = self
            .call(
                Who::Owner,
                action,
                "session.force_control",
                params,
                CALL_DEADLINE,
            )
            .await
        {
            if self.expect_ok(action, "session.force_control", &response) {
                self.owner_controls = true;
            }
        }
    }

    pub(super) async fn act_invalid_method(&mut self, action: Action) {
        if let Some(response) = self
            .call(
                Who::Observer,
                action,
                "soak.no_such_method",
                json!({}),
                CALL_DEADLINE,
            )
            .await
        {
            self.expect_error(
                action,
                "soak.no_such_method",
                &response,
                Some(METHOD_NOT_FOUND),
            );
        }
    }

    pub(super) async fn act_invalid_params(&mut self, action: Action) {
        let params = json!({"session_id": "not-a-session", "address": "not-hex", "length": -1});
        if let Some(response) = self
            .call(
                Who::Owner,
                action,
                "debug.read_memory",
                params,
                CALL_DEADLINE,
            )
            .await
        {
            self.expect_error(action, "debug.read_memory", &response, None);
        }
    }

    pub(super) async fn act_competitor_attach(&mut self, action: Action, has_session: bool) {
        if !has_session {
            return;
        }
        let params = json!({"client_id": "soak-competitor", "probe": self.config.probe});
        if let Some(response) = self
            .call(
                Who::Observer,
                action,
                "session.attach",
                params,
                ATTACH_DEADLINE,
            )
            .await
        {
            // Probe in session (second attach refused, not stacked)
            self.expect_error(action, "session.attach competitor", &response, None);
            if let Some(result) = response.result {
                let stray = result["status"]["session_id"].clone();
                let _ = self
                    .call(
                        Who::Observer,
                        action,
                        "session.detach",
                        json!({"session_id": stray}),
                        CALL_DEADLINE,
                    )
                    .await;
            }
        }
    }

    pub(super) async fn act_observer_reconnect(&mut self, action: Action) {
        self.reconnect(Who::Observer).await;
        if let Some(response) = self
            .call(
                Who::Observer,
                action,
                "session.list",
                Value::Null,
                CALL_DEADLINE,
            )
            .await
        {
            self.check_session_list(action, response);
        }
    }
}
