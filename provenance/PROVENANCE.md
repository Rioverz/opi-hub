# opi-hub source and provenance inventory

This file records what this repository reuses, adapts, or removes from the
read-only legacy opi-hub, and the licensing basis. The probe-rs fork has its own
inventory in [`probe-rs-fork.md`](probe-rs-fork.md).

## Baselines

| Baseline | Path | Role | Commit / version |
| --- | --- | --- | --- |
| Legacy opi-hub | a local copy of the legacy OPI workspace (`<legacy>`) | read-only reuse source | workspace v0.2.0, `RPC_API_VERSION` 1.0.0 |
| OPI probe-rs fork (production) | `https://github.com/Rioverz/opi-engine` (branch `opi/master-27677f28349a`) | current controlled engine source | probe-rs 0.32.0, OPI fork revision `890a279cff84379988b308ce7516cda53f712604`, upstream base `27677f28349a7795c54a647a6d9f043bbfeced74` (upstream master) |
| Legacy vendored probe-rs core | `<legacy>/vendor/probe-rs-0.32.0-opi` | historical input only (core crate; not the production fork) | probe-rs 0.32.0, `.cargo_vcs_info` sha1 `48f5e4d53c690a1d40c2454033c6f785b4f4f95c` |
| Upstream probe-rs | an upstream probe-rs checkout | read-only comparison checkout | HEAD `27677f28349a7795c54a647a6d9f043bbfeced74` (the pinned upstream base of the fork, upstream master) |
| Arm CMSIS-DAP | (specification) | probe-protocol reference | v2.1.2 `1fd47bed…` |

The exact fork identity and downstream patch stack are in
[`probe-rs-fork.md`](probe-rs-fork.md).

## Licensing basis

Legacy files written for OPI are Rioverz-owned first-party code under Apache-2.0
and may be copied, adapted, or relicensed for current OPI repositories. The
legacy top-level GPL-3.0 label does not by itself block reuse of code first
written for OPI. Third-party sources (probe-rs, CMSIS-DAP, generated target
assets, flash algorithms) keep their original provenance and terms; probe-rs is
`MIT OR Apache-2.0`. Each copied unit gets an origin classification before it
enters this repository. No legacy code was copied for the engine baseline. The
reusable shell adds Rioverz-owned adaptations of the listed envelope, server,
ownership, and supervisor shapes, and copies no third-party implementation
source or native target engine. opi-hub uses the published fork at a fixed Git
revision; probe-rs target data, flash geometry, and debug sequences stay owned
by that dependency.

## Reusable shell mapping

| Current unit | Legacy design input | Classification |
| --- | --- | --- |
| `crates/opi-protocol/src/lib.rs` | `crates/opi-proto/src/lib.rs` | adapted first-party envelope; reduced to the frozen v1 and worker boundary |
| `crates/opi-hub/src/rpc.rs` | `hub/src/rpc/server.rs`, dispatcher shape | rewritten first-party WebSocket/dispatcher shell with loopback and Origin enforcement |
| `crates/opi-hub/src/ownership.rs` | `hub/src/session/ownership.rs` | adapted first-party connection-scoped credential and stale-release invariant |
| `crates/opi-hub/src/worker.rs` | `hub/src/probe/flash/probe_rs_worker.rs` | rewritten generic supervisor; F072, probe-rs, USB, and native-engine coupling removed |
| `crates/opi-hub/src/target.rs` | `hub/src/target_db/` concepts | rewritten schema-facing ingest; executable geometry rejected |
| `crates/opi-scripted-worker/` | legacy PowerShell test fixture behavior | new cross-platform Rust child using the production IPC boundary |
| `crates/opi-worker-runtime/` | legacy worker process envelope | new first-party shared adapter/runtime seam |
| `crates/opi-probe-rs-worker/` | legacy probe-rs worker intent, not its native-coupled implementation | new first-party adapter over the pinned published probe-rs fork; sole production `Session` owner |

## Reuse / adapt / remove classification

**Reuse** (starting shape of the v1 surface):

| Legacy unit | Path | Notes |
| --- | --- | --- |
| JSON-RPC envelope + versions | `crates/opi-proto/src/lib.rs` | `RpcRequest/Notification/Response/Error`, `RpcId`, `RPC_API_VERSION` |
| Dispatcher + WS server shape + OpenRPC gen | `hub/src/rpc/` | reused; method set reduced |
| Controller lease primitives | `hub/src/session/ownership.rs` | `ControllerCredential` keyed by connection id |
| Supervised worker + IPC | `hub/src/probe/flash/probe_rs_worker.rs` | envelope, generations, queue, deadlines, restart budget, parent-death |
| Target ingest concepts | `hub/src/target_db/`, flash gating | behind frozen schemas; no executable geometry |
| Error codes | `crates/opi-proto` `RpcErrorCode` | reused verbatim; extended -32020..-32027 |

**Adapt** (rewrite the native-coupled parts):

| Legacy unit | Path | Adaptation |
| --- | --- | --- |
| Services on `SessionManager`/native flash | `hub/src/services/`, `hub/src/session/` | retarget onto worker/session interfaces |
| `opi-client` | `crates/opi-client` | drop native flash/stream/transport methods |
| Discovery / diagnostics | `hub/src/probe/client/discovery.rs`, doctor | rebuild over the CMSIS-DAP path |
| udev rule | `contrib/99-opi.rules` | adapt from legacy MI_00/MI_02/MI_04 layout to the CMSIS-DAP-bulk layout (design input, re-verified later; not evidence) |

**Remove**: native routes that must not return. `tools/validate_contract.py`
and `tools/hub_tests/guards/target_route.py` enforce this.

| Removed | Legacy location | v1 disposition |
| --- | --- | --- |
| `stream.*`, `swo.*`, `stream.data` | `hub/src/rpc/methods/mod.rs`, `notifications.rs` | gone |
| `debug.flash_page`, `debug.flash_write_word`, `debug.program_flash_flm` | `hub/src/rpc/methods/flash.rs` | gone (`flash.program`/`flash.erase` remain) |
| `probe.transport_status` + OPST metrics | `hub/src/rpc/methods/mod.rs` | gone |
| native RSP GDB server | `hub/src/rsp/` | gone; the hub serves GDB through gdbstub, and the worker owns the probe and builds the target description |
| native transport / client / flash engines | `hub/src/transport/`, `probe/client`, `probe/flash` (native) | gone; probe-rs is the only engine |
| native-engine feature/env switches | `hub` `probe-rs-worker` feature, `OPI_PROBE_RS_WORKER` | gone; probe-rs is the default and only engine |

## Legacy → v1 method-name mapping

The v1 surface normalizes the legacy `debug.*`-crowded names into
`session.*`/`probe.*`/`target.*`/`flash.*` while keeping the envelope and
dispatcher. Notable renames:

| Legacy | v1 |
| --- | --- |
| `debug.acquire_controller` / `release_controller` / `force_attach` | `session.acquire_control` / `session.release_control` / `session.force_control` |
| `debug.attach` / `debug.detach` | `session.attach` / `session.detach` |
| `debug.status` / `debug.capabilities` | `session.status` / `session.capabilities` |
| `debug.list_probes` | `probe.list` |
| `debug.detect_target` | `target.resolve` |
| `debug.resume` | `debug.run` |
| `debug.reset_run` | `debug.reset`; `debug.reset` (reset+halt) → `debug.reset_halt` |
| `debug.program_flash` / `flash_erase` | `flash.program` / `flash.erase` |
| `hub.usb_doctor` | `hub.doctor` |
| controller change via `controller_owner` status field | new `session.control_seized` broadcast event |
| (none) | new `session.subscribe` snapshot-on-connect |

## Third-party descendants

- The probe-rs fork and its transitive crates: see `probe-rs-fork.md` and the
  workspace `Cargo.lock`.
- Two opi-hub files copy probe-rs source (`MIT OR Apache-2.0`,
  `Copyright (c) 2019 probe-rs`): `crates/opi-hub/src/gdb/arch.rs` and
  `crates/opi-target-catalog/src/user_file_checks.rs`. Both are adapted copies,
  not byte-verbatim. Each header names its upstream commit and file, and the
  probe-rs license texts sit in each crate's `licenses/probe-rs/`. The GDB
  target description and memory map are not copied: the worker builds them
  with the fork's `probe-rs-gdb` crate (see `probe-rs-fork.md`).
- Bundled probe-rs target YAML and flash algorithms carry their own upstream
  licenses and notices.
