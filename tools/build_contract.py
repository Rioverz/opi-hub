#!/usr/bin/env python3
"""Deterministic source of the opi-hub v1 public contract

This module is the exact definition of the current hub/OpenRPC and worker-IPC machine shapes,
and docs/CONTRACTS.md governs policy, precedence and compatibility. It emits, byte-for-byte deterministically:

  contracts/openrpc.json          the complete v1 OpenRPC document
  contracts/schemas/*.json        JSON Schemas (errors, capabilities,
                                   worker-ipc, version negotiation)
  contracts/fixtures/*.json       golden request/response/notification/error
                                   and worker-IPC fixtures
  contracts/connect.json          connect rules of a client and their cases

It also fills the generated tables of docs/ERRORS.md and docs/CONTRACTS.md

Determinism: every file is json.dumps(..., sort_keys=True, indent=2) plus a
trailing newline. Re-running must produce identical bytes, checked by
tools/validate_contract.py and the fixture test

Stdlib only, nothing here imports a third-party package
"""

from __future__ import annotations

import base64
import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
CONTRACTS = ROOT / "contracts"
SCHEMAS = CONTRACTS / "schemas"
FIXTURES = CONTRACTS / "fixtures"

API_VERSION = "0.4.0"          # RPC_API_VERSION, pre-1.0 caret (docs/CONTRACTS.md section 2)
JSONRPC_VERSION = "2.0"
WORKER_IPC_VERSION = 29
# What a verify did to the target, worker to hub only
VERIFY_EFFECT = {"type": "string", "enum": ["none", "algorithm", "host_sequence"]}
# Largest kHz whose Hz fit 32 bits (MAX_SPEED_KHZ in opi-protocol)
MAX_SPEED_KHZ = 4294967
OPENRPC_SPEC = "1.3.2"

# Shared JSON Schema Fragments (referenced by $ref where reused)

U64 = {"type": "integer", "minimum": 0}
U32 = {"type": "integer", "minimum": 0, "maximum": 4294967295}
# Probe clock a client may ask for, in kHz
SPEED_KHZ = {"type": "integer", "minimum": 1, "maximum": MAX_SPEED_KHZ}
HEX_ADDR = {"type": "integer", "minimum": 0, "description": "byte address"}
# debug.halt and debug.reset_halt probe wait
# Max is hub 5 s halt envelope less 250 ms IPC margin
HALT_TIMEOUT = {"type": "integer", "minimum": 0, "maximum": 4750,
                "default": 1000,
                "description": "probe wait in ms, 1000 when absent; never past opi-hub's 5 s halt envelope"}
BYTES_B64 = {"type": "string", "contentEncoding": "base64",
             "description": "base64-encoded bytes"}
# Same value as MAX_REQUEST_MESSAGE_BYTES in opi-protocol
REQUEST_LIMIT = ("One request message is at most 16 MiB (16777216 bytes); "
                 "base64 grows bytes by 4/3, so {} holds about 12 MiB. "
                 "A larger file goes in pieces as an upload (upload.create).")
# Same values as MAX_OPEN_UPLOADS and UPLOAD_PIECE_BYTES in opi-protocol
MAX_OPEN_UPLOADS = 4
UPLOAD_PIECE_BYTES = 1024 * 1024
UPLOAD_ID = {"type": "integer", "minimum": 1,
             "description": "upload_id from upload.create on this connection"}
# Exactly one of the inline bytes and an upload
IMAGE_OR_UPLOAD = ("Give exactly one of {} and upload: upload names an "
                   "upload of this connection that holds the whole file, "
                   "else -32602.")
IMAGE_FORMATS = ["elf", "hex", "raw"]
FLASH_OUTCOMES = ["programmed", "verified", "verify_failed", "erased"]
# Stages of flash.progress (the worker also has fill)
FLASH_STAGES = ["compare", "erase", "program", "verify"]
# Flash addresses, end not included
FLASH_RANGE = {"type": "object", "additionalProperties": False,
               "required": ["start", "end"],
               "properties": {"start": HEX_ADDR, "end": HEX_ADDR}}
# Flash region of a full erase (status lists them, the token repeats them)
ERASE_REGION = {"type": "object", "additionalProperties": False,
                "required": ["start", "end", "erasable"],
                "properties": {"start": U64, "end": U64,
                               "name": {"type": "string"},
                               "erasable": {"type": "boolean"}}}
BREAKPOINT_KINDS = ["hardware", "software"]
WATCH_ACCESSES = ["read", "write", "access"]
# How session.control_changed says key changed hands
CONTROL_HOWS = ["acquire", "release", "force", "disconnect", "loss"]
# Managed log sinks hub.status names (opi-hub log, session files)
LOG_SINKS = ["hub", "session"]
# Max value bytes in operation summary (opi-hub OPERATION_VALUE_BYTES)
OPERATION_VALUE_BYTES = 16
# Session id (server-issued, opaque, stable for session life)
# Not connection_id (lease authority within a session)
# sess- plus 32 lowercase hex (128-bit, process-unique)
# Random in production, injected in tests
SESSION_ID = {"type": "string", "pattern": r"^sess-[0-9a-f]{32}$",
              "description": "server-issued opaque session id: sess- plus "
                             "32 lowercase hex digits (128 bits)"}
# Max debug.read_memory block (larger is InvalidParams)
# Limit set in docs/CONTRACTS.md section 7
MAX_MEMORY_BLOCK_BYTES = 16384
# debug.stack_trace max_frames range and default (opi-protocol debug.rs)
MAX_STACK_FRAMES = 256
DEFAULT_STACK_FRAMES = 64
# One call stack frame (debug.stack_trace result, worker stack_trace)
FRAME_LOCATION = {
    "type": "object", "additionalProperties": False, "required": ["file"],
    "properties": {"file": {"type": "string"}, "line": U64, "column": U64},
}
STACK_FRAME = {
    "type": "object", "additionalProperties": False,
    "required": ["function", "pc", "inlined"],
    "properties": {"function": {"type": "string"}, "pc": HEX_ADDR,
                   "inlined": {"type": "boolean"}, "location": FRAME_LOCATION},
}
# Max session.force_control reason (UTF-8 bytes after trim)
# opi-hub MAX_FORCE_REASON_BYTES pinned to it by a test
MAX_FORCE_REASON_BYTES = 200
# Base64 at most MAX_MEMORY_BLOCK_BYTES decoded (worker RTT write)
# maxLength bounds base64 text only, opi-hub checks decoded length
B64_AT_MOST_BLOCK = {**BYTES_B64,
                     "maxLength": 4 * -(-MAX_MEMORY_BLOCK_BYTES // 3),
                     "description": "base64-encoded bytes, at most "
                                    f"{MAX_MEMORY_BLOCK_BYTES} bytes once decoded"}
# Base64 1 to MAX_MEMORY_BLOCK_BYTES decoded (memory and RTT writes)
# minLength 4 is one byte, opi-hub checks decoded length
B64_ONE_TO_BLOCK = {**BYTES_B64, "minLength": 4,
                    "maxLength": B64_AT_MOST_BLOCK["maxLength"],
                    "description": "base64-encoded bytes, 1 to "
                                   f"{MAX_MEMORY_BLOCK_BYTES} bytes once decoded"}
# Memory access widths (opi-protocol AccessWidth)
ACCESS_WIDTHS = [8, 16, 32]
# Max RTT range scan bytes (opi-protocol MAX_RTT_SCAN_BYTES)
# Rust checks the range length, schema cannot
MAX_RTT_SCAN_BYTES = 16 * 1024 * 1024
# What target does on full RTT up channel (opi-protocol RttChannelMode)
RTT_CHANNEL_MODES = ["skip", "trim", "block"]
# rtt.read caps (opi-protocol MAX_RTT_READ_BYTES and MAX_RTT_WAIT_MS)
MAX_RTT_READ_BYTES = 65536
MAX_RTT_WAIT_MS = 10000
# Semihosting exit of a firmware (opi-protocol SemihostingExit)
SEMIHOSTING_EXIT = {
    "type": "object", "additionalProperties": False,
    "required": ["success"],
    "properties": {"success": {"type": "boolean"},
                   "reason": {**U32, "description": "ADP code of a failure"},
                   "exit_status": U32, "subcode": U32},
}
# RTT up channel (worker rtt_attached reply and rtt.subscribe result)
RTT_UP_CHANNEL = {
    "type": "object", "additionalProperties": False,
    "required": ["number", "size", "mode"],
    "properties": {"number": U32, "name": {"type": "string"}, "size": U32,
                   "mode": {"type": "string", "enum": RTT_CHANNEL_MODES}}}
# RTT down channel (same two places)
RTT_DOWN_CHANNEL = {
    "type": "object", "additionalProperties": False,
    "required": ["number", "size"],
    "properties": {"number": U32, "name": {"type": "string"}, "size": U32}}
# rtt.subscribe control block (one address or a range, never both)
RTT_CONTROL_BLOCK = {"oneOf": [
    {"type": "object", "additionalProperties": False, "required": ["address"],
     "properties": {"address": U64}},
    {"type": "object", "additionalProperties": False, "required": ["start", "end"],
     "properties": {"start": U64, "end": U64},
     "description": "end above start and at most "
                    f"{MAX_RTT_SCAN_BYTES} bytes past it"},
]}
ACCESS_WIDTH = {"type": "integer", "enum": ACCESS_WIDTHS,
                "description": "bits per access; the address and the length (for "
                               "a write, the data length) must be multiples of "
                               "its bytes, else InvalidParams, and a width the "
                               "access port cannot do is CapabilityUnavailable. "
                               "Absent, the probe-rs default access is "
                               "used"}


def sref(name: str) -> dict:
    return {"$ref": f"#/components/schemas/{name}"}


# Core states around detach, worker detach reasons
# opi-hub adds own reasons in DetachResultReason
DETACH_STATES = ["running", "halted", "locked_up", "unknown"]
WORKER_DETACH_REASONS = ["resume_failed", "state_read_failed",
                         "release_step_failed", "release_not_observed"]
# Worker codes in error, write_fault or read_fault replies
# Closed list, opi-protocol WorkerErrorCode::ALL
WORKER_ERROR_CODES = [
    "access_fault", "already_attached", "ambiguous_main_flash",
    "breakpoint_cleanup_failed", "core_not_halted", "core_state_unknown", "flash_erase_failed",
    "flash_failed", "flash_gate_rejected", "image_staging_failed", "invalid_debug_info",
    "invalid_image_encoding", "invalid_worker_state", "no_debug_info", "not_attached",
    "probe_busy", "probe_disconnected", "probe_failed", "probe_open_failed",
    "probe_selection_required", "read_failed", "rtt_ambiguous", "rtt_channel_missing", "rtt_corrupted", "rtt_not_attached",
    "rtt_not_found", "target_attach_failed", "target_locked", "target_lost", "target_not_detected",
    "target_operation_failed", "transport_mismatch", "transport_select_failed", "transport_unknown",
    "unsupported_access_width", "unsupported_flash_region", "unsupported_operation", "unsupported_speed",
    "watchpoint_cleanup_failed", "watchpoint_refused",
    "watchpoint_units_exhausted",
]
# Worker codes never sent (hub answers its own reason)
HUB_ANSWERED_WORKER_CODES = ("probe_busy", "probe_open_failed", "target_not_detected")


# Next safe step a client takes after an error (closed list)
# Client reads an unknown word as stop
ERROR_ACTIONS = ["retry", "retry_later", "check_target", "acquire_control",
                 "reattach", "replug_probe", "fix_request", "fix_setup",
                 "confirm", "stop"]
# Where a failure was proven to start (absent means unknown)
ERROR_ORIGINS = ["request", "hub", "worker", "probe_rs", "probe", "target"]


def _detach_variant(state: str) -> dict:
    """The DetachResult member whose core was left in state"""
    required = ["ok", "operation_id", "initial_state", "resulting_state",
                "outcome", "target_state_uncertain"]
    if state != "running":
        required.append("reason")
    return {
        "type": "object", "additionalProperties": False,
        "required": required,
        "properties": {
            "ok": {"type": "boolean", "const": True},
            "operation_id": U64,
            "initial_state": sref("DetachState"),
            "resulting_state": {"const": state},
            "outcome": {"const": f"released_{state}"},
            "reason": sref("DetachResultReason"),
            "target_state_uncertain": ({"type": "boolean", "const": True}
                                       if state == "unknown"
                                       else {"type": "boolean"}),
        },
    }


# Static checks a user target file can fail (check order)
USER_FILE_CHECKS = ["algorithm_outside_ram", "regions_overlap", "sectors_do_not_tile"]


# Component Schemas (shared by methods, events, capabilities, IPC)

SCHEMAS_DEFS: dict[str, dict] = {
    # Transport
    # Target wire protocol (cJTAG long and short forms, never RunState)
    "Transport": {"type": "string", "enum": ["swd", "jtag", "cjtag", "cjtag_short"]},
    "SessionId": SESSION_ID,
    # Identity and Discovery
    "ProbeKind": {
        "type": "string", "enum": ["cmsis_dap", "stlink", "jlink", "blackmagic", "xds110",
                                   "ftdi", "wlink", "ch347", "ti_icdi", "other"],
        "description": "`other`: none of the kinds this contract version names; a "
                       "later version may name it, so a probe may move from `other` "
                       "to a named kind and a client must not treat `other` as a "
                       "fixed identity."},
    "ProbeIdentity": {
        "type": "object",
        "description": "Stable probe identity fields. `serial` is nullable: "
                       "some CMSIS-DAP probes expose no USB serial, so identity "
                       "falls back to the opaque `selector`.",
        "additionalProperties": False,
        "required": ["selector", "serial", "kind", "session_id", "attaching", "access"],
        "properties": {
            "selector": {"type": "string",
                         "description": "opaque stable probe selector"},
            "serial": {"type": ["string", "null"]},
            "kind": sref("ProbeKind"),
            "firmware_version": {"type": ["string", "null"]},
            "capabilities": {"type": "array", "items": {"type": "string"}},
            "session_id": {"oneOf": [sref("SessionId"), {"type": "null"}],
                           "description": "The session of this hub that holds the probe, "
                                          "a closing one included until its worker stopped. "
                                          "A detached session holds no probe."},
            "attaching": {"type": "boolean",
                          "description": "This hub holds the probe for an attach or a "
                                         "target resolve that has no session yet."},
            "access": {"type": "string", "enum": ["allowed", "denied", "not_checked"],
                       "description": "Whether this user may open the probe, read without "
                                      "opening it. `allowed`: the Linux check of the probe's "
                                      "USB or serial device node passed. A missing node is "
                                      "`denied`. The check does not cover a probe opened "
                                      "over HID. `not_checked` (Windows and macOS) says "
                                      "nothing about rights."},
        },
    },
    "SessionProbe": {
        "type": "object",
        "description": "The probe of a session.",
        "additionalProperties": False,
        "required": ["selector", "serial", "kind"],
        "properties": {
            "selector": {"type": "string",
                         "description": "opaque stable probe selector"},
            "serial": {"type": ["string", "null"]},
            "kind": sref("ProbeKind"),
        },
    },
    "TargetIdentity": {
        "type": "object",
        "description": "Stable resolved-target identity fields.",
        "additionalProperties": False,
        "required": ["probe_rs_target", "transport", "provenance"],
        "properties": {
            "probe_rs_target": {"type": "string",
                                "description": "exact probe-rs target name"},
            "transport": sref("Transport"),
            "identity_confidence": {"type": "string",
                                    "enum": ["explicit", "resolved"]},
            "identity_warning": {
                "type": "string",
                "enum": ["identity_unverified", "core_mismatch"],
                "description": "identity_unverified: the target comes from a "
                               "user target file (user or opi_correction "
                               "provenance) and nothing checks that the file "
                               "describes the attached chip; core_mismatch: "
                               "the chip has another kind of core than the "
                               "named target (session targets only); absent "
                               "otherwise; a later opi-hub may add values"},
            "provenance": {"type": "string",
                           "enum": ["builtin", "user", "opi_correction"]},
        },
    },
    # Offline Catalog
    # Catalog entry is a candidate known before any probe attach
    # No transport, observed identity or confidence (unlike TargetIdentity)
    "TargetCatalogEntry": {
        "type": "object",
        "description": "One target variant in the offline catalog (pinned "
                       "built-in plus user target-family YAML). Not a resolved "
                       "or observed target.",
        "additionalProperties": False,
        "required": ["target", "family", "provenance"],
        "properties": {
            "target": {"type": "string",
                       "description": "exact probe-rs target name, as accepted "
                                      "by session.attach `target`"},
            "family": {"type": "string",
                       "description": "probe-rs target family name"},
            "provenance": {"type": "string",
                           "enum": ["builtin", "user", "opi_correction"]},
        },
    },
    # Lease and Control
    # client_id is display name only (authority is connection_id)
    # Plain param on methods needing it, not a shared schema
    "ControlOwner": {
        "type": "object",
        "additionalProperties": False,
        "required": ["role", "connection_id"],
        "properties": {
            "role": {"type": "string", "enum": ["controller"]},
            "connection_id": {"allOf": [U64],
                              "description": "server-issued lease authority"},
            "client_id": {"type": ["string", "null"]},
            "kind": {"type": "string",
                     "enum": ["rpc", "gdb"], "default": "rpc"},
        },
    },
    # Operation sender (connection, last label or null, its path to opi-hub)
    # Not ControlOwner, a read sender need not be controller
    "OperationOrigin": {
        "type": "object",
        "additionalProperties": False,
        "required": ["connection_id", "client_id", "kind"],
        "properties": {
            "connection_id": {"allOf": [U64],
                              "description": "server-issued lease authority"},
            "client_id": {"type": ["string", "null"],
                          "description": "display label only; never authority"},
            "kind": {"type": "string", "enum": ["rpc", "gdb"]},
        },
    },
    # Why a hub stop hit a session (forced or not, caller, authority)
    # Not StopReason, which is the worker halt reason
    "HubStopCause": {
        "type": "object", "additionalProperties": False,
        "required": ["forced", "caller", "authority"],
        "properties": {
            "forced": {"type": "boolean"},
            "caller": {"oneOf": [
                {"type": "object", "additionalProperties": False,
                 "required": ["kind", "connection_id"],
                 "properties": {"kind": {"const": "connection"},
                                "connection_id": U64,
                                "client_id": {"type": "string"}}},
                {"type": "object", "additionalProperties": False,
                 "required": ["kind"],
                 "properties": {"kind": {"const": "signal"}}}]},
            "authority": {"type": "string",
                          "enum": ["operator", "holder", "none"]},
        },
    },
    # Flash a forced hub.stop aborts unless it ends first
    "CutFlash": {
        "type": "object", "additionalProperties": False,
        "required": ["session_id", "probe"],
        "properties": {
            "session_id": sref("SessionId"),
            "probe": {"type": "object", "additionalProperties": False,
                      "required": ["selector"],
                      "properties": {"selector": {"type": "string"},
                                     "serial": {"type": "string"}}},
            "target": {"type": "string"},
            "last_progress": sref("FlashLastProgress"),
        },
    },
    # Session State
    "RunState": {"type": "string",
                 "enum": ["detached", "running", "halted", "recovering",
                          "locked_up", "unknown"],
                 "description": "`unknown`: opi-hub has no core state from "
                                "probe-rs yet, after an attach or recovery "
                                "whose status read was refused; the next "
                                "status read, halt or stop replaces it."},
    "StopReason": {"type": "string",
                   "enum": ["user_halt", "breakpoint", "watchpoint", "fault",
                            "reset", "step", "unknown", "semihosting_exit"]},
    # Why rebuilt session stayed detached (stable code, not backend text)
    "SessionDetachedReason": {"type": "string",
                       "enum": ["reattach_failed", "identity_mismatch",
                                "capability_mismatch", "worker_start_failed",
                                "probe_needs_replug"],
                       "description": "why a rebuild left the session detached: "
                                      "reattach_failed, the replacement worker "
                                      "did not attach again; identity_mismatch, "
                                      "it reached another target, probe or "
                                      "transport; capability_mismatch, the same "
                                      "target reported other facts; "
                                      "worker_start_failed, the replacement "
                                      "worker did not start, or the session's "
                                      "crash budget of 2 rebuilds was spent and "
                                      "its third worker crash started none; "
                                      "probe_needs_replug, the probe open after "
                                      "a worker kill failed and the probe may "
                                      "need a replug"},
    # Core state around detach (worker run states, or unknown if unseen)
    # Not RunState, which feeds every status and event
    "DetachState": {"type": "string",
                    "enum": DETACH_STATES},
    # Why detach did not leave an observed core running
    "DetachResultReason": {"type": "string",
                     "enum": WORKER_DETACH_REASONS + [
                         "session_recovering", "session_lost",
                         "reattach_failed", "transport_loss",
                         "command_outcome_unknown", "operation_cancelled",
                         "operation_timeout", "worker_crashed", "queue_full"]},
    "SessionStatus": {
        "type": "object",
        "description": "Authoritative status of one probe-keyed session. v1 "
                       "supports concurrent sessions (one per selected probe / "
                       "per-target worker); `session_id` addresses this one.",
        "additionalProperties": False,
        "required": ["session_id", "run_state", "controller", "target",
                     "probe", "target_epoch"],
        "properties": {
            "session_id": sref("SessionId"),
            "run_state": sref("RunState"),
            "stop_reason": {"oneOf": [sref("StopReason"), {"type": "null"}]},
            # Watchpoint that stopped the core (stop_reason watchpoint)
            "watchpoint_address": U64,
            # Non-null only while run_state is detached
            "detached_reason": {"oneOf": [sref("SessionDetachedReason"), {"type": "null"}]},
            "controller": {"oneOf": [sref("ControlOwner"), {"type": "null"}]},
            "observers": {"type": "integer", "minimum": 0},
            # Target resolved or chosen exactly
            "target": {"oneOf": [
                {"allOf": [sref("TargetIdentity"),
                           {"required": ["identity_confidence"],
                            "properties": {"identity_confidence": {
                               "enum": ["resolved", "explicit"]}}}]},
                {"type": "null"}]},
            "probe": {"oneOf": [sref("SessionProbe"), {"type": "null"}]},
            "target_epoch": {"allOf": [U64],
                             "description": "increments on every rebuild and on every "
                                            "reset opi-hub did not command"},
            # Session GDB door 127.0.0.1:port, null when none
            # Optional so an older hub status still reads
            "gdb_address": {"type": ["string", "null"]},
            # Door on system-chosen port though probe should have fixed one
            # Optional so an older hub status still reads
            "gdb_port_fallback": {"type": "boolean"},
            # Door withheld for a fixed port another account holds
            # Absent while a door is open, optional for an older hub
            "gdb_door_withheld": {
                "type": "object", "additionalProperties": False,
                "required": ["port", "holder"],
                "properties": {
                    "port": {"type": "integer", "minimum": 1, "maximum": 65535},
                    "holder": {"type": ["string", "null"]}}},
            # Uncertain flash mark, absent when none
            # Optional so older hub status still reads
            "flash_uncertain_since_ms": {
                **U64,
                "description": "opi-hub time an uncertain flash marked the "
                               "session, Unix milliseconds; absent once a "
                               "program ends verified"},
            # Worker flash step, absent when none (flash then refused)
            # Optional so older hub status still reads
            "flash_step_ms": {
                **U32,
                "description": "longest silent flash step the worker "
                               "reported at attach, milliseconds; opi-hub "
                               "times a flash idle by it plus 2 s, and "
                               "refuses a flash when absent"},
            # Chip erase step and full erase regions, absent when none
            # Optional so older hub status still reads
            "chip_erase_step_ms": {
                **U32,
                "description": "longest time a chip erase may stay silent, "
                               "milliseconds; opi-hub times flash.erase with "
                               "erase_all and flash.program with chip_erase "
                               "by it plus 2 s in place of flash_step_ms"},
            "erase_all_regions": {
                "type": "array", "items": ERASE_REGION,
                "description": "flash regions of flash.erase with erase_all, "
                               "in address order; erasable is false for OTP, "
                               "which an erase does not clear, for one with "
                               "several flash algorithms and no single "
                               "default, for which probe-rs refuses the whole "
                               "full erase, for one whose flash algorithm runs "
                               "on the host when the target has no erase "
                               "sequence (there it speaks of flash.erase only: "
                               "a program with chip_erase still erases that "
                               "region), and for one with no flash "
                               "algorithm: it is not handed to the erase, but "
                               "a chip erase of another region may clear it "
                               "too; "
                               "its erase_token repeats the list"},
            # Target's debug erase sequence, absent when false
            "erase_sequence": {
                "type": "boolean", "default": False,
                "description": "true when the target has a debug erase "
                               "sequence, which flash.erase with erase_all "
                               "runs and which may clear more than "
                               "erase_all_regions; flash.program with "
                               "chip_erase may run a host flash sequence's "
                               "chip erase instead; "
                               "absent when "
                               "false; the erase_token repeats it, and a "
                               "token without it is refused when the status "
                               "has it"},
            # Probe clock reported at attach, asked or not
            "speed_khz": {
                **U32,
                "description": "probe clock in kHz the probe driver "
                               "reported with the session open at attach, "
                               "asked or not, absent when the driver "
                               "reports none; some drivers, CMSIS-DAP "
                               "among them, report "
                               "the asked value, a maximum the probe may "
                               "run below; the value at attach, which "
                               "probe-rs may lower later in the session"},
            # Budgets at probe clock, absent with no clock (negotiate ones apply)
            # Memory-class and RTT subscribe budgets grow as the clock falls
            "call_budgets": sref("MethodBudgets"),
        },
    },
    "SessionEntry": {
        "type": "object",
        "description": "One open session with its stable capabilities.",
        "additionalProperties": False,
        "required": ["status", "capabilities"],
        "properties": {
            "status": sref("SessionStatus"),
            "capabilities": sref("Capabilities"),
        },
    },
    "SessionSnapshot": {
        "type": "object",
        "description": "Connection-scoped snapshot sent once on subscribe, "
                       "before any event. Lists every session currently open on "
                       "opi-hub; the ordered event stream (each event carrying "
                       "session_id) resumes at event_seq+1.",
        "additionalProperties": False,
        "required": ["generated_at_ms", "sessions", "event_seq"],
        "properties": {
            "generated_at_ms": U64,
            "sessions": {"type": "array", "items": sref("SessionEntry")},
            "event_seq": {"allOf": [U64],
                          "description": "seq of the last event folded into "
                                         "this snapshot; events resume at "
                                         "event_seq+1"},
        },
    },
    # Capabilities
    "Capabilities": {
        "type": "object",
        "description": "Stable opi-hub capability model. Never leaks probe-rs "
                       "types. A capability is true only when the resolved "
                       "target AND probe actually support it. "
                       "`hardware_breakpoint_count` and `watchpoint_count` "
                       "are null when probe-rs could not read the count; "
                       "the matching flag is then false. The counts are "
                       "read at attach and kept for the session.",
        "additionalProperties": False,
        "required": ["debug", "flash", "hardware_breakpoints",
                     "software_breakpoints", "watchpoints", "trace",
                     "swd", "jtag", "attach_under_reset",
                     "hardware_breakpoint_count", "max_memory_block_bytes"],
        "properties": {
            "debug": {"type": "boolean"},
            "flash": {"type": "boolean",
                      "description": "`flash` is true when probe-rs finds "
                                     "one flash algorithm for at least one "
                                     "flash region that is not an alias."},
            "hardware_breakpoints": {"type": "boolean"},
            "software_breakpoints": {"type": "boolean"},
            "watchpoints": {"type": "boolean"},
            "trace": {"type": "boolean"},
            "swd": {"type": "boolean"},
            "jtag": {"type": "boolean"},
            "attach_under_reset": {"type": "boolean"},
            "hardware_breakpoint_count": {"type": ["integer", "null"],
                                          "minimum": 0},
            "watchpoint_count": {"type": ["integer", "null"], "minimum": 0},
            "max_memory_block_bytes": {"type": "integer", "minimum": 0},
        },
    },
    "WorkerCapabilities": {
        "type": "object",
        "additionalProperties": False,
        "required": ["debug", "flash", "hardware_breakpoints",
                     "watchpoints", "trace"],
        "properties": {
            "debug": {"type": "boolean"},
            "flash": {"type": "boolean"},
            "hardware_breakpoints": {"type": "boolean"},
            "watchpoints": {"type": "boolean"},
            "trace": {"type": "boolean"},
        },
    },
    # Operations and Progress
    # Operation in session.operation event (keyless refusal drew no id)
    "OperationEventRef": {
        "type": "object",
        "additionalProperties": False,
        "required": ["operation_id", "kind"],
        "properties": {
            "operation_id": {"oneOf": [U64, {"type": "null"}],
                             "description": "monotonic per-session id; null "
                                            "exactly when the phase is "
                                            "refused"},
            "kind": {"type": "string"},
        },
    },
    # Command running at a force_control seize (same id as its events)
    "InFlightOperation": {
        "type": "object",
        "additionalProperties": False,
        "required": ["operation_id", "kind"],
        "description": "The command the worker runs at the seize, whoever "
                       "issued it. It keeps running, and until it replies the "
                       "new controller's commands are refused with -32012 "
                       "operation_in_flight. An opi-hub stop may still cancel a "
                       "flash before its safe point. Watch session.operation "
                       "for its result or cancelled event. kind is the method "
                       "name; the kind at the top level and in origin is an "
                       "owner kind. Absent when no command runs. A debug.* "
                       "command, session.detach, flash.program, flash.verify, "
                       "flash.erase or rtt.write request whose start_within_ms "
                       "passed "
                       "before the hub started it is refused -32012 "
                       "operation_in_flight too, never started.",
        "properties": {
            "operation_id": {"allOf": [U64]},
            "kind": {"type": "string"},
            "origin": sref("OperationOrigin"),
        },
    },
    "Ack": {
        "type": "object",
        "description": "Result of a mutating target operation. Every such "
                       "operation allocates a monotonic per-session "
                       "operation_id, so it is required here. Read-only and "
                       "control/lease methods "
                       "do NOT return Ack and carry no operation_id.",
        "additionalProperties": False,
        "required": ["ok", "operation_id"],
        "properties": {
            "ok": {"type": "boolean", "const": True},
            "operation_id": U64,
        },
    },
    # session.detach (accepted detach always releases, states before after)
    # One variant per outcome (outcome is released_ plus resulting_state)
    # Every outcome but released_running has reason, unknown never certain
    "DetachResult": {
        "description": "Result of session.detach. Once accepted, a detach "
                       "always releases the session; a failure after that is "
                       "a released_unknown result with a reason, never an "
                       "error.",
        "oneOf": [_detach_variant(state) for state in DETACH_STATES],
    },
    "StoppedSink": {
        "type": "object",
        "description": "A managed log file sink that stopped, and why.",
        "additionalProperties": False,
        "required": ["sink", "reason"],
        "properties": {
            "sink": {"enum": LOG_SINKS},
            "reason": {"enum": ["rotation_failed", "deletion_failed"]},
        },
    },
    # hub.status logging (one variant per state, ok has empty list)
    # maxItems is sink count, each sink listed at most once
    "LogHealth": {
        "description": "Health of opi-hub's managed log files. A sink whose "
                       "rotation fails stops; it is listed here and reported "
                       "on stderr. degraded never permits unbounded disk use. "
                       "deletion_failed is no longer sent (a failed delete is "
                       "skipped and warned); it stays for older readers.",
        "oneOf": [
            {"type": "object", "additionalProperties": False,
             "required": ["state", "stopped_sinks"],
             "properties": {"state": {"const": "ok"},
                            "stopped_sinks": {"type": "array",
                                              "items": sref("StoppedSink"),
                                              "maxItems": 0}}},
            {"type": "object", "additionalProperties": False,
             "required": ["state", "stopped_sinks"],
             "properties": {"state": {"const": "degraded"},
                            "stopped_sinks": {
                                "type": "array",
                                "items": sref("StoppedSink"),
                                "minItems": 1, "maxItems": len(LOG_SINKS),
                                "allOf": [
                                    {"contains": {
                                        "required": ["sink"],
                                        "properties": {"sink": {"const": sink}}},
                                     "minContains": 0, "maxContains": 1}
                                    for sink in LOG_SINKS]}}},
        ],
    },
    "AttachResult": {
        "type": "object",
        "description": "session.attach outcome. attach is a mutating target "
                       "operation, so it carries operation_id alongside the new "
                       "session's status (which includes its session_id).",
        "additionalProperties": False,
        "required": ["operation_id", "status"],
        "properties": {
            "operation_id": U64,
            "status": sref("SessionStatus"),
        },
    },
    "LeaseReleased": {
        "type": "object",
        "description": "session.release_control outcome. A control change is "
                       "not a target operation, so it has no operation_id; it is "
                       "observed by peers via session.control_changed.",
        "additionalProperties": False,
        "required": ["released"],
        "properties": {"released": {"type": "boolean", "const": True}},
    },
    # Memory and Registers
    "MemoryBlock": {
        "type": "object",
        "additionalProperties": False,
        "required": ["address", "data"],
        "properties": {"address": HEX_ADDR, "data": BYTES_B64,
                       "truncated": {"type": "boolean"}},
    },
    "StackTrace": {
        "type": "object",
        "description": "Frame 0 is the current pc, each next frame its caller. "
                       "truncated: the walk reached max_frames or the reply "
                       "size bound dropped frames.",
        "additionalProperties": False,
        "required": ["frames", "truncated"],
        "properties": {"frames": {"type": "array", "items": STACK_FRAME},
                       "truncated": {"type": "boolean"}},
    },
    "DebugInfoLoaded": {
        "type": "object",
        "additionalProperties": False,
        "required": ["elf_bytes"],
        "properties": {"elf_bytes": {**U64, "description": "length of the ELF file read"}},
    },
    "RegisterValue": {
        "type": "object",
        "additionalProperties": False,
        "required": ["name", "value"],
        "properties": {"name": {"type": "string"},
                       "value": {"type": "integer"},
                       "available": {"type": "boolean", "default": True}},
    },
    # Flash
    "FlashRegionKind": {"type": "string",
                        "enum": ["main", "option", "otp", "external"]},
    "FlashResult": {
        "type": "object",
        "additionalProperties": False,
        "required": ["outcome", "operation_id"],
        "properties": {
            "operation_id": U64,
            "outcome": {"type": "string", "enum": FLASH_OUTCOMES},
            "affected_address": {"oneOf": [HEX_ADDR, {"type": "null"}],
                                 "description": "flash.program and "
                                                "flash.verify: the lowest "
                                                "address of the image, "
                                                "leaving out skipped "
                                                "sections; null when the "
                                                "image has no data"},
            "affected_region": {"oneOf": [sref("FlashRegionKind"),
                                          {"type": "null"}]},
            "bytes_written": U64,
            # Optional lines, such as on a program outside boot flash
            # or a base address the image does not use
            "warnings": {"type": "array", "items": {"type": "string"}},
        },
    },
    # session.operation summary of issued command or worker result
    # Every member optional, never the image
    "OperationSummary": {
        "type": "object",
        "additionalProperties": False,
        "properties": {
            "image_bytes": {"allOf": [U64],
                            "description": "flash.program: the decoded "
                                           "image's length"},
            "base_address": {"allOf": [HEX_ADDR],
                             "description": "flash.program and "
                                            "flash.verify: of a raw image "
                                            "only"},
            "format": {"type": "string", "enum": IMAGE_FORMATS},
            "region": sref("FlashRegionKind"),
            "address": HEX_ADDR,
            "length": U64,
            "access_width": ACCESS_WIDTH,
            "data": {**BYTES_B64,
                     "description": "base64-encoded bytes, present only when "
                                    f"at most {OPERATION_VALUE_BYTES} bytes"},
            "outcome": {"type": "string", "enum": FLASH_OUTCOMES},
            "bytes_written": U64,
            "register": {"type": "string"},
            "value": U64,
            "breakpoint_kind": {"type": "string", "enum": BREAKPOINT_KINDS},
            "access": {"type": "string", "enum": WATCH_ACCESSES},
            "stop_reason": sref("StopReason"),
            "watchpoint_address": U64,
        },
    },
    # Errors on the Wire
    "RpcErrorData": {
        "type": "object",
        "description": "Structured error detail. `code` is a stable "
                       "machine reason string within the numeric code; "
                       "`action` and `target_state_uncertain` are on every "
                       "error.",
        "properties": {
            "code": {"type": "string"},
            "detail": {"type": "string"},
            "target_state_uncertain": {"type": "boolean"},
            # Faulted debug.write_memory (failing chunk start, bytes accepted)
            "address": U64,
            "completed_bytes": U64,
            # -32011 names key holder if any (holder, since when, how held)
            "holder": sref("ControlOwner"),
            "since_ms": {**U64,
                         "description": "when the holder took the key, Unix "
                                        "milliseconds; for display only"},
            "hold": {"type": "string", "enum": ["explicit", "gdb", "one_shot"],
                     "description": "how the holder holds the key; a later "
                                    "opi-hub may add values"},
            # Uncertain flash worker received, last progress and what to rerun
            "last_progress": {
                "allOf": [sref("FlashLastProgress")],
                "description": "last flash.progress opi-hub forwarded for "
                               "the failed flash"},
            # Flash a hub stop cut or cancelled carries the stop cause
            "stop": sref("HubStopCause"),
            # Forced hub.stop decided as unforced, and why
            "force_refused": {"type": "string", "enum": ["not_holder"]},
            "not_held": {"type": "array", "items": sref("SessionId"),
                         "description": "started sessions whose control "
                                        "the forcing caller does not hold"},
            "next_step": {"type": "string",
                          "description": "method to run again: flash.program "
                                         "or flash.erase; a later opi-hub may add "
                                         "values"},
            # user_file_check_failed: every failing check and the first
            "checks": {"type": "array",
                       "items": {"type": "string", "enum": USER_FILE_CHECKS},
                       "description": "every check the session target "
                                      "fails (its user target file's static "
                                      "checks in check order); a later opi-hub "
                                      "may add values"},
            "check": {"type": "string", "enum": USER_FILE_CHECKS,
                      "description": "the first failing check; a later opi-hub "
                                     "may add values"},
            # probe_needs_replug names the probe whose recovery open failed
            "probe": {"type": "string",
                      "description": "selector of the probe that may need a "
                                     "replug"},
            "action": {"type": "string", "enum": ERROR_ACTIONS,
                       "description": "next safe step; a client reads a "
                                      "word it does not know as stop"},
            "origin": {"type": "string", "enum": ERROR_ORIGINS,
                       "description": "where the failure was proven to "
                                      "start; absent means unknown; a "
                                      "later opi-hub may add values"},
            # ambiguous_probe, target_mismatch choices
            "candidates": {"type": "array",
                           "description": "probe selectors or target names "
                                          "to choose from"},
            # program_reset_failed: what the write did before the reset
            "outcome": {"type": "string"},
            "bytes_written": U64,
            # and its warning lines, absent when none
            "warnings": {"type": "array", "items": {"type": "string"}},
            # opi-hub breakpoint or watchpoint units in use (all of them)
            "limit": U32,
            # flash_in_progress: started flashes, and those cancelled
            "sessions": {"type": "array", "items": sref("SessionId")},
            "cancelled": {"type": "array", "items": sref("SessionId")},
        },
        "required": ["code", "action", "target_state_uncertain"],
    },
    "FlashLastProgress": {
        "type": "object", "additionalProperties": False,
        "required": ["stage", "bytes_done", "total_bytes"],
        "properties": {"stage": {"type": "string",
                                 "enum": FLASH_STAGES},
                       "bytes_done": U64, "total_bytes": U64},
    },
    # Call budgets an accepting hub.negotiate carries (open, a later hub
    # may add members)
    "MethodBudgets": {
        "type": "object",
        "description": "opi-hub's own time to answer each method, without "
                       "the client's transport slack. A client that knows "
                       "another budgets_version uses its own call bounds",
        "required": ["budgets_version", "methods"],
        "properties": {
            "budgets_version": U32,
            "methods": {"type": "array", "items": sref("MethodBudget")},
        },
    },
    "MethodBudget": {
        "type": "object",
        "description": "one method by its wire name. budget_ms absent is a "
                       "method opi-hub leaves unbounded; flash is present "
                       "only for flash.program, flash.erase and flash.verify",
        "required": ["method", "restarts_on_progress"],
        "properties": {
            "method": {"type": "string"},
            "budget_ms": U64,
            "restarts_on_progress": {"type": "boolean"},
            "flash": sref("FlashBudget"),
        },
    },
    "FlashBudget": {
        "type": "object",
        "description": "flash budget at a reported step: the idle "
                       "(idle_override_ms, else the step plus step_margin_ms) "
                       "plus added_ms",
        "required": ["added_ms", "step_margin_ms"],
        "properties": {
            "added_ms": U64,
            "step_margin_ms": U64,
            "idle_override_ms": U64,
        },
    },
}

# Force reply (ControlOwner members plus in_flight)
SCHEMAS_DEFS["SessionForceControlResult"] = {
    **SCHEMAS_DEFS["ControlOwner"],
    "properties": {**SCHEMAS_DEFS["ControlOwner"]["properties"],
                   "in_flight": sref("InFlightOperation")},
}

# hub.negotiate result, one copy for both schema files
NEGOTIATE_RESULT = {
    "additionalProperties": False,
    "required": ["accepted", "api_version", "min_client_api_version"],
    "properties": {"accepted": {"type": "boolean"},
                   "api_version": {"type": "string"},
                   "min_client_api_version": {"type": "string"},
                   "budgets": sref("MethodBudgets"),
                   "start_within": {"type": "boolean"}},
}

# opi-hub budgets at the frozen values, in contract method order
# A Rust test pins them to the hub ones
NEGOTIATE_BUDGETS_MS = [
    ("hub.status", 21000), ("hub.negotiate", 21000),
    ("hub.stop", 22140), ("hub.doctor", None), ("probe.list", None),
    ("probe.vtref", None), ("probe.temperature", None),
    ("target.list", 21000), ("target.search", 21000),
    ("target.resolve", None), ("session.attach", None),
    ("session.detach", 146070), ("session.list", None),
    ("session.status", 135070), ("session.capabilities", 21000),
    ("session.subscribe", None), ("session.acquire_control", 21000),
    ("session.release_control", 21000), ("session.force_control", 21000),
    ("debug.halt", 135070), ("debug.run", 133140), ("debug.step", 133140),
    ("debug.reset", 135070), ("debug.reset_halt", 135070),
    ("debug.list_registers", None), ("debug.read_register", 133140),
    ("debug.write_register", 133140), ("debug.read_memory", 146070),
    ("debug.write_memory", 146070), ("debug.set_breakpoint", 133140),
    ("debug.clear_breakpoint", 133140), ("debug.set_watchpoint", 133140),
    ("debug.clear_watchpoint", 133140), ("debug.load_debug_info", 146070),
    ("debug.stack_trace", 146070),
    ("flash.program", 141070), ("flash.verify", 141070),
    ("flash.erase", 141070), ("gdb.info", 21000), ("rtt.subscribe", 227070),
    ("rtt.unsubscribe", 21000), ("rtt.read", 26000), ("rtt.write", 135070),
    ("upload.create", 21000), ("upload.append", 21000),
    ("upload.discard", 21000), ("semihosting.read", 26000),
]
NEGOTIATE_FLASH_BUDGET = {"added_ms": 135070, "step_margin_ms": 2000}


def negotiate_budgets() -> dict:
    methods = []
    for name, budget_ms in NEGOTIATE_BUDGETS_MS:
        entry = {"method": name}
        if budget_ms is not None:
            entry["budget_ms"] = budget_ms
        flash = name.startswith("flash.")
        entry["restarts_on_progress"] = flash
        if flash:
            entry["flash"] = dict(NEGOTIATE_FLASH_BUDGET)
        methods.append(entry)
    return {"budgets_version": 1, "methods": methods}


# Stable Typed Error Codes
# JSON-RPC reserved range reused verbatim
# OPI codes -32010 to -32039 (extends legacy -32010 to -32019 block)

# How a row sets target_state_uncertain (by_knowledge: the hub per call)
UNCERTAINTY_RULES = ["false", "true", "by_knowledge"]
# Typed input that splits one reason into two rows
REASON_CONDITIONS = ["not_started", "may_have_started", "before_command",
                     "no_bytes_written", "bytes_written", "changes_target",
                     "does_not_change_target"]

# Class of each worker code, same as opi-hub sessions code_class
# A drift test holds the two equal
WORKER_CODE_CLASS = {
    **{code: "refusal" for code in WORKER_ERROR_CODES},
    "target_lost": "loss", "probe_failed": "loss", "probe_disconnected": "loss",
    "rtt_not_attached": "rtt_gone", "rtt_corrupted": "rtt_gone",
    "unsupported_access_width": "unavailable",
}
# Worker codes with their own code wherever they occur, attach included
WORKER_OWN_CODE = {"target_locked": -32029, "access_fault": -32030,
                   "watchpoint_units_exhausted": -32031,
                   "watchpoint_refused": -32602}
# Worker codes the user gets as plain invalid_params, in no other row
PLAIN_PARAMS_WORKER_CODES = [c for c, code in WORKER_OWN_CODE.items()
                             if code == -32602]
# Probe discovery faults the PC setup causes
SETUP_FAULTS = ["permission", "driver", "busy_device", "no_device"]
# Members of a setup fault row (busy selector, driver cause)
SETUP_MEMBERS = {"busy_device": ("detail",), "driver": ("detail",)}
# -32012 reasons the hub raises itself
HUB_STATE_REFUSALS = [
    "breakpoint_not_set", "flash_in_progress", "no_operation_in_flight",
    "observer_read_in_flight", "operation_in_flight", "probe_in_session",
    "probe_mismatch", "probe_releasing", "probe_reserved", "reservations_exhausted",
    "rtt_channel_missing", "rtt_not_subscribed", "session_detached",
    "stale_reservation", "status_in_flight", "unknown_probe", "unknown_session",
    "watchpoint_not_set",
]
# -32012 opi-hub reasons that clear when another operation ends
HUB_BUSY_REFUSALS = [
    "flash_in_progress", "observer_read_in_flight", "operation_in_flight",
    "probe_releasing", "probe_reserved", "status_in_flight",
]
# -32012 opi-hub reasons no client call reaches while the hub rules hold
HUB_UNREACHABLE_REFUSALS = ["no_operation_in_flight", "stale_reservation"]
# -32012 opi-hub reasons that clear once the session is attached again
HUB_REATTACH_REFUSALS = ["session_detached"]
# -32015 reasons of target.resolve and attach the hub names itself
DETECTION_REASONS = [
    "catalog_error", "malformed_reply", "not_detected", "probe_mismatch",
    "target_mismatch", "transport_mismatch", "worker_busy", "worker_lost",
    "worker_timeout", "worker_unavailable",
]
# Worker faults that end the worker (-32025)
WORKER_CRASH_WORDS = ["malformed_reply", "worker_crashed", "worker_ipc",
                      "worker_stopped"]
# Members of an uncertain flash the hub adds (any code that replaced it)
FLASH_MEMBERS = ("next_step", "last_progress")


def _members(*names):
    """Members of a row, a name ending in ! is required"""
    return [{"name": n.rstrip("!"), "required": n.endswith("!")}
            for n in names]


def _row(reason, action, uncertainty, members=(), condition=None,
         origin=None):
    row = {"reason": reason, "action": action, "uncertainty": uncertainty,
           "members": _members(*members)}
    if condition is not None:
        row["condition"] = condition
    if origin is not None:
        row["origin"] = origin
    return row


def _worker_words(*classes, without=()):
    return [c for c in WORKER_ERROR_CODES
            if WORKER_CODE_CLASS[c] in classes and c not in without
            and c not in HUB_ANSWERED_WORKER_CODES
            and c not in PLAIN_PARAMS_WORKER_CODES]


# Worker reply members (text, and the failing chunk of a read or write)
WORKER_MEMBERS = ("detail", "address", "completed_bytes")


def _error_rows() -> dict[int, list[dict]]:
    def standard(reason):
        return [_row(reason, "fix_request", "false", origin="request")]
    refused = _worker_words("refusal", "rtt_gone",
                            without=[*WORKER_OWN_CODE, "not_attached",
                                     "flash_gate_rejected"])
    state_words = sorted(set(HUB_STATE_REFUSALS) | set(refused))
    # Every worker word (an uncertain locked chip at attach stays -32015)
    worker_detection = (set(WORKER_ERROR_CODES) - set(HUB_ANSWERED_WORKER_CODES)
                        - set(PLAIN_PARAMS_WORKER_CODES))
    detection = sorted(set(DETECTION_REASONS) | worker_detection)
    stopped = ("stop", *FLASH_MEMBERS)
    return {
        -32700: standard("parse_error"),
        -32600: standard("invalid_request"),
        -32601: standard("method_not_found"),
        -32602: standard("invalid_params"),
        -32603: [_row("internal_error", "stop", "by_knowledge")],
        -32010: [
            *[_row(f, "fix_setup", "false", SETUP_MEMBERS.get(f, ()))
              for f in SETUP_FAULTS],
            _row("ambiguous_probe", "fix_request", "false", ["candidates!"]),
            *[_row(c, "replug_probe", "by_knowledge",
                   [*WORKER_MEMBERS, *FLASH_MEMBERS])
              for c in _worker_words("loss")],
        ],
        -32011: [_row("no_controller", "acquire_control", "false",
                      ["holder", "since_ms", "hold"], origin="hub")],
        -32012: [
            _row("not_attached", "reattach", "false", WORKER_MEMBERS),
            *[_row(w, ("retry_later" if w in HUB_BUSY_REFUSALS
                       else "stop" if w in HUB_UNREACHABLE_REFUSALS
                       else "reattach" if w in HUB_REATTACH_REFUSALS
                       else "fix_request"), "false",
                   (["sessions!", "cancelled!", "force_refused", "not_held"]
                    if w == "flash_in_progress"
                    else WORKER_MEMBERS if w in refused else ["detail"]
                    if w == "probe_mismatch" else []),
                   origin=None if w in refused or w == "probe_mismatch"
                   else "hub")
              for w in state_words],
        ],
        -32013: [_row("unknown_target", "fix_request", "false",
                      origin="request")],
        -32014: [
            _row("negotiation_required", "fix_request", "false", origin="hub"),
            _row("version_incompatible", "fix_setup", "false", origin="hub"),
        ],
        -32015: [
            *[_row(f, "fix_setup", "false", SETUP_MEMBERS.get(f, ()))
              for f in SETUP_FAULTS],
            _row("ambiguous_probe", "fix_request", "false", ["candidates!"]),
            _row("probe_in_session", "fix_request", "false"),
            _row("probe_releasing", "retry_later", "false"),
            _row("probe_reserved", "retry_later", "false"),
            _row("cancelled", "stop", "false"),
            *[_row(w, "stop",
                   "by_knowledge" if w in worker_detection else "false",
                   ["candidates!"] if w == "target_mismatch"
                   else ["detail"])
              for w in detection],
        ],
        -32016: [
            _row("stale_generation", "check_target", "true"),
            *[_row(c, "check_target", "true",
                   [*WORKER_MEMBERS, *FLASH_MEMBERS])
              for c in _worker_words("refusal", "rtt_gone")],
        ],
        -32017: [_row("session_recovering", "retry_later", "false",
                      origin="hub")],
        -32018: [_row("probe_needs_replug", "replug_probe", "true",
                      ["probe!", "detail"])],
        -32019: [
            _row("user_file_check_failed", "confirm", "false",
                 ["checks!", "check!", "detail"], origin="hub"),
            *[_row(r, "fix_request", "false", origin="hub")
              for r in ["erase_token_mismatch", "identity_not_exact",
                        "no_target"]],
            # Older Hubs only (this hub never sends it, clients still read it)
            {**_row("qualification_stale", "fix_request", "false",
                    origin="hub"), "older_hubs": True},
            # Worker gate refusal (a ruled row, not one of the picks)
            _row("flash_gate_rejected", "stop", "false", ["detail"]),
        ],
        -32021: [
            _row("no_flash_step", "stop", "false", ["detail"]),
            _row("software_breakpoints", "stop", "false"),
            _row("watchpoints", "stop", "false"),
            *[_row(c, "stop", "by_knowledge", WORKER_MEMBERS)
              for c in _worker_words("unavailable")],
        ],
        -32022: [
            _row("aborted", "stop", "false", stopped,
                 condition="before_command"),
            _row("aborted", "check_target", "true", stopped,
                 condition="may_have_started"),
            _row("cancelled", "stop", "false", stopped,
                 condition="not_started"),
            _row("cancelled", "check_target", "true",
                 ["completed_bytes!", *stopped], condition="bytes_written"),
        ],
        -32023: [
            _row("deadline_exceeded", "check_target", "true",
                 ["completed_bytes", *stopped], condition="may_have_started"),
            _row("deadline_exceeded", "retry_later", "false", stopped,
                 condition="no_bytes_written"),
        ],
        -32024: [_row("queue_full", "retry_later", "false", origin="hub")],
        -32025: [
            row
            for w in WORKER_CRASH_WORDS
            for row in (
                _row(w, "check_target", "true", ["detail", *FLASH_MEMBERS],
                     condition="changes_target", origin="worker"),
                _row(w, "reattach", "true", ["detail", *FLASH_MEMBERS],
                     condition="does_not_change_target", origin="worker"),
            )
        ],
        -32027: [_row("origin_rejected", "stop", "false")],
        -32028: [_row("program_reset_failed", "check_target", "false",
                      ["outcome!", "bytes_written!", "warnings"])],
        -32029: [_row("target_locked", "stop", "false", WORKER_MEMBERS,
                      origin="target")],
        -32030: [_row("access_fault", "fix_request", "false", WORKER_MEMBERS,
                      origin="target")],
        -32031: [
            _row("breakpoint_units_exhausted", "fix_request", "false",
                 ["limit"]),
            _row("watchpoint_units_exhausted", "fix_request", "false",
                 ["limit", *WORKER_MEMBERS]),
        ],
        -32032: [_row("policy_refused", "stop", "false")],
    }


ERROR_CODES = [
    (-32700, "ParseError", "Invalid JSON was received by the server."),
    (-32600, "InvalidRequest", "The JSON sent is not a valid Request object."),
    (-32601, "MethodNotFound", "The method does not exist or is not available."),
    (-32602, "InvalidParams", "Invalid method parameters."),
    (-32603, "InternalError", "Internal JSON-RPC error."),
    # OPI stable codes
    (-32010, "TransportLoss", "The probe transport dropped."),
    (-32011, "NoController", "The control lease is not held by this client."),
    (-32012, "InvalidState",
     "The operation is invalid in the current session state."),
    (-32013, "UnknownTarget", "The requested target is not in the catalog."),
    (-32014, "ProtocolMismatch", "Client and opi-hub API versions are incompatible."),
    (-32015, "DetectionFailed", "Target auto-detection failed."),
    (-32016, "CommandOutcomeUnknown",
     "The call may have affected the target; the outcome is unverified."),
    (-32017, "TargetRecovering", "Debug-link recovery is in progress."),
    (-32018, "TargetRecoveryFailed", "Recovery failed; replug the probe, list probes, then attach."),
    (-32019, "FlashGateRejected",
     "A destructive flash op was refused by policy."),
    (-32021, "CapabilityUnavailable",
     "The requested capability is unavailable on this target/probe."),
    (-32022, "OperationCancelled", "The operation was cancelled."),
    (-32023, "OperationTimeout", "The operation exceeded its deadline."),
    (-32024, "QueueFull",
     "Too many calls with a start deadline wait for the session's running command."),
    (-32025, "WorkerCrashed",
     "The supervised worker crashed; session was rebuilt."),
    (-32027, "OriginRejected",
     "The WebSocket Origin is not on the allowlist."),
    (-32028, "FlashResetFailed",
     "The image was written but the reset after it failed."),
    (-32029, "TargetLocked", "The target is locked; it refuses debug access."),
    (-32030, "AccessFault",
     "The target refused the memory or register access."),
    (-32031, "DebugUnitsExhausted",
     "No free hardware breakpoint or watchpoint unit."),
    (-32032, "Forbidden",
     "The request was refused by an access policy."),
]


class ContractError(Exception):
    pass


def check_error_rows(rows: dict[int, list[dict]]) -> None:
    """Refuse a table a client could misread (one action per row, no retry
    of an uncertain call, one row per reason and condition)"""
    for code, _, _ in ERROR_CODES:
        if not rows.get(code):
            raise ContractError(f"{code}: no reason row")
    for code, code_rows in rows.items():
        seen = set()
        for row in code_rows:
            where = f"{code} {row['reason']}"
            action = row["action"]
            if not isinstance(action, str):
                raise ContractError(f"{where}: one action per row")
            if action not in ERROR_ACTIONS:
                raise ContractError(f"{where}: unknown action {action}")
            if row["uncertainty"] not in UNCERTAINTY_RULES:
                raise ContractError(f"{where}: unknown uncertainty")
            if row["uncertainty"] != "false" and action in ("retry",
                                                            "retry_later"):
                raise ContractError(
                    f"{where}: {action} on a row that may be uncertain")
            if row.get("condition", "not_split") not in (
                    *REASON_CONDITIONS, "not_split"):
                raise ContractError(f"{where}: unknown condition")
            if row.get("origin", "request") not in ERROR_ORIGINS:
                raise ContractError(f"{where}: unknown origin")
            for key in [(row["reason"], row.get("condition")),
                        (row["reason"], action)]:
                if key in seen:
                    raise ContractError(f"{where}: row twice")
                seen.add(key)


def _data_branch(row: dict) -> dict:
    props = {"code": {"const": row["reason"]},
             "action": {"const": row["action"]}}
    if row["uncertainty"] != "by_knowledge":
        props["target_state_uncertain"] = {
            "const": row["uncertainty"] == "true"}
    if "origin" in row:
        props["origin"] = {"const": row["origin"]}
    required = ["code", "action", "target_state_uncertain",
                *[m["name"] for m in row["members"] if m["required"]]]
    return {"properties": props, "required": required}


def build_errors(rows: dict[int, list[dict]] | None = None) -> list[dict]:
    rows = _error_rows() if rows is None else rows
    check_error_rows(rows)
    return [{"code": code, "name": name, "message": message,
             "reasons": rows[code],
             "data_schema": {
                 "allOf": [{"$ref": "#/components/schemas/RpcErrorData"}],
                 "oneOf": [_data_branch(row) for row in rows[code]]}}
            for code, name, message in ERROR_CODES]


ERRORS: list[dict] = build_errors()


# Acceptance of failing user target file static checks (one request)
USER_FILE_ACCEPTANCE = {
    "type": "object", "additionalProperties": False,
    "required": ["target", "checks"],
    "properties": {"target": {"type": "string"},
                   "checks": {"type": "array",
                              "items": {"type": "string",
                                        "enum": USER_FILE_CHECKS}}}}
USER_FILE_GATE = (
    "A session target from a user target file that fails a static check is "
    "refused -32019 (data.code user_file_check_failed, data.checks every "
    "failing check, data.check the first) unless accept_failed_checks names "
    "the target and every failing check; the acceptance holds for this "
    "request only.")


def _params(props, required):
    return {"type": "object", "additionalProperties": False,
            "required": required, "properties": props}


def _sess(props=None, required=None, client=True):
    """Params for a session-scoped method, session_id always required
    so a call names exactly one of the concurrent sessions. client adds the optional
    display client_id, a label only (connection is authority), reads omit it"""
    p = {"session_id": sref("SessionId")}
    req = ["session_id"]
    if client:
        p["client_id"] = {"type": ["string", "null"]}
    if props:
        p.update(props)
    if required:
        req = req + list(required)
    return _params(p, req)


# Method Surface
# Entry: name, summary, params schema or None, result schema, errors
# Native transport, stream, RSP and FLM verbs removed

COMMON_ERRS = ["InvalidParams", "InvalidState", "NoController",
               "TransportLoss", "TargetRecovering"]
# Every worker-command dispatcher code declared
# Rebuild, client gone, deadline, full queue, lost worker
# crates/opi-hub/src/rpc.rs proves it
WORKER_ERRS = ["CommandOutcomeUnknown", "OperationCancelled",
               "OperationTimeout", "QueueFull", "WorkerCrashed",
               "TargetLocked", "AccessFault", "DebugUnitsExhausted"]
MUTATE_ERRS = COMMON_ERRS + WORKER_ERRS
# Detach fails only before accept (then released_unknown)
DETACH_ERRS = ["InvalidParams", "InvalidState", "NoController", "QueueFull",
               "OperationCancelled"]
# Reads share queue and lease check (observer read is NoController)
READ_ERRS = MUTATE_ERRS
# Missing capability (software breakpoints, watchpoints) refused
# before any worker command
# Access width access port cannot do is refused by worker
CAPABILITY_ERRS = MUTATE_ERRS + ["CapabilityUnavailable"]

# Token of an erase (range or erase_all when it erases that)
ERASE_TOKEN = {"type": "object", "additionalProperties": False,
               "required": ["target", "region"],
               "properties": {"target": {"type": "string"},
                              "region": sref("FlashRegionKind"),
                              "identity_unverified": {"type": "boolean",
                                                      "default": False},
                              "range": FLASH_RANGE,
                              "erase_all": {"type": "array",
                                            "items": ERASE_REGION},
                              "erase_sequence": {
                                  "type": "boolean", "default": False,
                                  "description": "the status's "
                                                 "erase_sequence, with "
                                                 "erase_all; refused when "
                                                 "missing while the status "
                                                 "has it"}}}

METHODS: list[tuple] = [
    # opi-hub lifecycle and discovery
    ("hub.status", "opi-hub runtime status, version, endpoint, and log location. "
     "logging is present when the hub writes a managed log file.",
     None,
     {"type": "object", "additionalProperties": False,
      "required": ["api_version", "hub_version", "pid", "uptime_ms",
                   "endpoint", "discovery_path", "log_dir"],
      "properties": {"api_version": {"type": "string"},
                     "hub_version": {"type": "string"},
                     "pid": U64, "uptime_ms": U64,
                     "endpoint": {"type": "string",
                                  "description": "wss URL, e.g. "
                                                 "wss://127.0.0.1:8391"},
                     "discovery_path": {"type": "string",
                                        "description": "absolute path of the "
                                                       "discovery file"},
                     "log_dir": {"type": "string",
                                 "description": "absolute path of the opi-hub/"
                                                "worker log directory"},
                     "logging": sref("LogHealth")}}, ["InvalidParams"]),
    ("hub.negotiate", "Negotiate the API version. MANDATORY once per WebSocket "
     "connection before any versioned method (every method except hub.status "
     "and hub.negotiate). Returns whether the client's version is compatible; it "
     "does not itself raise. opi-hub tracks the accepted version on the "
     "connection, not per frame. A versioned call on a connection that has not "
     "negotiated, or that ignored accepted=false, is rejected pre-dispatch with "
     "ProtocolMismatch (-32014) (see x-precondition-errors). An accepting "
     "result may carry start_within: true: the hub then honours a request's "
     "start_within_ms.",
     _params({"client_api_version": {"type": "string"}},
             ["client_api_version"]),
     sref("VersionNegotiation"), ["InvalidParams"]),
    ("hub.stop", "Stop opi-hub. The hub first decides the stop: it "
     "refuses new commands, status exchanges and attaches (OperationCancelled "
     "aborted, target_state_uncertain false: they never ran and may be sent "
     "again) and asks every flash or erase in flight to cancel, waiting up to "
     "the core deadline class for the answers. A flash that will stop ends "
     "cancelled at its safe point, with nothing written. A flash past its "
     "safe point (or that does not answer) refuses the call with InvalidState "
     "flash_in_progress, naming `sessions` (past their safe point) and "
     "`cancelled` (cancelled by this call); the hub then runs on. With "
     "`force` true the stop goes on and aborts that flash, but only for the "
     "control holder of every such flash or for the hub operator, who sends "
     "`operator_token`, the token the hub writes to the private file "
     "operator.token in its run folder. A wrong token is refused with "
     "InvalidParams before any flash is asked to cancel; any other forced "
     "call is decided as an unforced one, its flash_in_progress data adding "
     "`force_refused` not_holder and `not_held`. A cut flash's reply is "
     "OperationCancelled aborted with target_state_uncertain true, the "
     "session is marked flash-uncertain, and the hub records it in "
     "flash-uncertain.json in its state folder, so the next attach on that "
     "probe and target reports it flash-uncertain until a verified program. "
     "A flash a stop cuts or cancels carries the stop's cause in `stop`. "
     "Once accepted, the hub answers, aborts every other command in flight "
     "(OperationCancelled aborted, target_state_uncertain true), stops the "
     "workers, closes every session, removes the discovery, lock and "
     "operator token files and exits 0, within the stop bound. sessions is "
     "the count open when the call was accepted; `cutting`, only on a "
     "forced call, names each flash past its safe point at the decision, "
     "which the stop aborts unless it ends first. SIGINT and SIGTERM on "
     "Unix, and Ctrl-C and Ctrl-Break for a hub run in a terminal on "
     "Windows, stop the same way but wait for a flash past its safe point "
     "instead of refusing.",
     _params({"force": {"type": "boolean", "default": False,
                        "description": "true aborts a flash past its safe "
                                       "point instead of refusing the stop"},
              "operator_token": {"type": "string",
                                 "description": "opi-hub's operator token; "
                                                "read only with force"}},
             []),
     {"type": "object", "additionalProperties": False,
      "required": ["sessions"],
      "properties": {"sessions": U64,
                     "cutting": {"type": "array",
                                 "items": sref("CutFlash")}}},
     ["InvalidParams", "InvalidState"]),
    ("hub.doctor", "Diagnose probe, permission and driver problems.", None,
     {"type": "object", "additionalProperties": False,
      "required": ["findings"],
      "properties": {"findings": {"type": "array", "items": {
          "type": "object", "additionalProperties": False,
          "required": ["kind", "message"],
          "properties": {"kind": {"type": "string",
                                  "enum": ["no_device", "permission",
                                           "busy_device", "driver", "ok"]},
                         "message": {"type": "string"}}}},
                     "action_log": {
                         "type": "object", "additionalProperties": False,
                         "required": ["path", "unwritten", "first_unwritten_at_ms"],
                         "properties": {
                             "path": {"type": "string"},
                             "unwritten": U64,
                             "first_unwritten_at_ms": {"type": ["integer", "null"],
                                                       "minimum": 0}}}}},
     ["InvalidParams"]),

    # Probe discovery and selection
    ("probe.list", "List discovered probes with stable identity.", None,
     {"type": "object", "additionalProperties": False, "required": ["probes"],
      "properties": {"probes": {"type": "array",
                                "items": sref("ProbeIdentity")}}},
     ["InvalidParams", "TransportLoss"]),
    ("probe.vtref", "Report target reference voltage for a selected probe.",
     _params({"probe": {"type": "string"}}, ["probe"]),
     {"type": "object", "additionalProperties": False,
      "required": ["target_voltage_mv"],
      "properties": {"target_voltage_mv": {"type": ["integer", "null"],
                                           "minimum": 0}}},
     ["InvalidParams", "TransportLoss"]),
    ("probe.temperature", "Chip temperature of a selected probe (die temperature, not a board temperature). "
     "No probe reports one, so both values are always null.",
     _params({"probe": {"type": "string"}}, ["probe"]),
     {"type": "object", "additionalProperties": False,
      "required": ["millicelsius", "peak_millicelsius"],
      "properties": {"millicelsius": {"type": ["integer", "null"]},
                     "peak_millicelsius": {"type": ["integer", "null"]}}},
     ["InvalidParams", "TransportLoss"]),

    # Target catalog and identity
    ("target.list", "List the offline catalog: pinned built-in and user "
     "target-family YAML, with provenance and offline support status. Takes no "
     "params and needs no probe. Ordered by `target` compared ASCII "
     "case-insensitively, then by exact `target` and `family`.", None,
     {"type": "object", "additionalProperties": False, "required": ["targets"],
      "properties": {"targets": {"type": "array",
                                 "items": sref("TargetCatalogEntry")}}},
     ["InvalidParams"]),
    ("target.search", "Search the offline catalog by target name, probe-rs "
     "package alias, or family name, ASCII case-insensitively, ignoring "
     "surrounding ASCII whitespace. Returns the same entries as target.list, "
     "each target at most once (an alias match returns its canonical target), "
     "ranked exact target, exact alias, target prefix, alias prefix, target "
     "substring, alias substring, then family name, with target.list order "
     "breaking ties. A blank query returns every entry in target.list order. "
     "Needs no probe.",
     _params({"query": {"type": "string"}}, ["query"]),
     {"type": "object", "additionalProperties": False, "required": ["targets"],
      "properties": {"targets": {"type": "array",
                                 "items": sref("TargetCatalogEntry")}}},
     ["InvalidParams"]),
    ("target.resolve", "Run probe-rs's own target detection on a selected "
     "probe and answer the target.list entry of the target it names. The "
     "worker opens the probe, attaches with probe-rs's automatic target "
     "selection and drops that session, so the target sees probe-rs's attach "
     "sequence. When probe-rs names no single target, or one target.list "
     "lacks, it fails DetectionFailed not_detected with a detail ending "
     "\"; name a target\".",
     _params({"probe": {"type": "string"},
              "transport": {"oneOf": [sref("Transport"), {"type": "null"}]}},
             ["probe"]),
     sref("TargetIdentity"),
     ["InvalidParams", "DetectionFailed",
      "TargetRecoveryFailed", "TargetLocked", "AccessFault",
      "DebugUnitsExhausted"]),
    # Session lifecycle and lease
    # Concurrent probe-keyed sessions (one hub, per-target workers)
    # attach picks probe, yields session_id other session methods name
    ("session.attach", "Select a probe and attach, atomically creating a new "
     "authoritative session and assigning this WebSocket connection as its "
     "initial controller. It never requires a pre-existing lease (there is no "
     "session to hold one yet); the server-issued connection_id owns the new "
     "lease, and the display client_id is non-authoritative. Emits "
     "session.control_changed (null -> controller). Returns the new session_id "
     "and the attach operation_id. `under_reset` defaults to false (a hot "
     "attach, as OpenOCD and probe-rs attach); pass true to attach under "
     "reset. A rebuild after a loss attaches without reset, whatever "
     "`under_reset` asked. "
     "No read of the chip precedes the attach. A `target` resolves as "
     "probe-rs's name lookup resolves it and is answered with its "
     "target.list spelling; one probe-rs refuses, or a package name two "
     "variants hold, fails UnknownTarget before the probe is touched. A "
     "named `target` attaches by that name with identity_confidence "
     "explicit. An absent or null `target` leaves the choice to probe-rs's "
     "own target detection in the session worker's attach: the session "
     "target is the target.list entry of the name probe-rs attached, with "
     "identity_confidence resolved; when probe-rs names no single target, or "
     "one target.list lacks, the attach fails DetectionFailed not_detected "
     "with a detail ending \"; name a target\" and no session remains. Either "
     "way the TargetIdentity carries identity_warning identity_unverified "
     "exactly when the target comes from a user target file (user or "
     "opi_correction provenance). After the attach of a named Cortex-M "
     "target the worker reads the chip's CPUID; when it shows another kind of "
     "core (v6-M, v7-M or v7E-M, v8-M) than the target has, the attach still "
     "succeeds and the TargetIdentity carries identity_warning core_mismatch, "
     "unless it carries identity_unverified. No core_mismatch does not prove "
     "the name right. The attach uses the requested transport; "
     "with none it leaves the wire protocol to probe-rs, and the "
     "TargetIdentity names the transport the attach used. A locked chip, "
     "an access fault or no free debug unit fail their own codes wherever "
     "they happen. A fault of the session "
     "worker's attach keeps the code it has on any command (TransportLoss, "
     "OperationTimeout, WorkerCrashed and those three); its other "
     "refusals fail DetectionFailed with the worker's reason. "
     "All of the above is the default, `hold` true or absent. With `hold` "
     "false the caller never takes the lease and no session.control_changed "
     "is sent: on a probe with no session the attach runs as above but the "
     "new session is Free and the caller is its observer; on a probe with a "
     "session the caller joins it as an observer and gets that session's "
     "session_id and attach operation_id, with nothing run on the worker. "
     "A join is refused, changing nothing, while a detached session's worker "
     "is being stopped (InvalidState session_detached), with under_reset true or any "
     "speed_khz (InvalidState "
     "probe_in_session), or when a named `target` or an explicit `transport` "
     "is not the session's (DetectionFailed target_mismatch or "
     "transport_mismatch). A join does not subscribe the caller.",
     _params({"client_id": {"type": ["string", "null"]},
              "probe": {"type": "string",
                        "description": "probe selector from probe.list"},
              "target": {"type": ["string", "null"],
                         "description": "target.list target, or a name "
                                        "probe-rs's name lookup takes and "
                                        "no two variants hold as a package "
                                        "name (answered with the target.list "
                                        "spelling); null lets probe-rs "
                                        "detect the target in the attach"},
              "transport": {"oneOf": [sref("Transport"), {"type": "null"}]},
              "hold": {"type": "boolean", "default": True,
                       "description": "false attaches without the lease: "
                                      "a Free session, or a join of the "
                                      "probe's session, as an observer"},
              "under_reset": {"type": "boolean", "default": False},
              "speed_khz": {
                  **SPEED_KHZ,
                  "description": "probe clock in kHz, set before the "
                                 "target is touched; absent keeps the "
                                 "probe driver default; a clock the "
                                 "driver refuses fails the attach with "
                                 "DetectionFailed unsupported_speed; a "
                                 "join may not name it"},
              "semihosting": {
                  "type": "boolean", "default": False,
                  "description": "true has the worker answer the "
                                 "firmware's semihosting console calls "
                                 "while a client's run or reset runs the "
                                 "core (read them with semihosting.read); "
                                 "a join asking true of a session attached "
                                 "without it is refused InvalidParams"}},
             ["probe"]),
     sref("AttachResult"), ["InvalidParams", "InvalidState", "UnknownTarget",
                            "DetectionFailed",
                            "TransportLoss", "OperationCancelled",
                            "TargetRecoveryFailed", "OperationTimeout",
                            "WorkerCrashed", "TargetLocked", "AccessFault",
                            "DebugUnitsExhausted"]),
    ("session.detach", "Detach one session and release its worker/probe. A "
     "mutating operation: carries operation_id. The worker clears hardware "
     "breakpoints, resumes the core unless it is already running, verifies "
     "that it is running, and releases the probe; probe-rs then performs "
     "target-specific session cleanup. Once accepted it always releases the "
     "session; a failure after acceptance is a released_unknown result with a "
     "reason. On a detached session that no longer holds its probe it ends the "
     "read-only record and speaks to no worker.",
     _sess(), sref("DetachResult"), DETACH_ERRS),
    ("session.list", "List every open session with its status. A detached "
     "session stays listed as a read-only record until session.detach, a new "
     "session on its probe or opi-hub stop, and holds no probe once its worker is "
     "stopped. A closed session leaves the list at once; when its worker did not "
     "confirm the release, its probe stays held until the worker has stopped, and "
     "an attach on it meanwhile fails probe_releasing (retry later).", None,
     {"type": "object", "additionalProperties": False, "required": ["sessions"],
      "properties": {"sessions": {"type": "array",
                                  "items": sref("SessionStatus")}}}, ["InvalidParams"]),
    ("session.status", "Status of one session. Refused OperationCancelled "
     "aborted while opi-hub stops.", _sess(client=False),
     sref("SessionStatus"), ["InvalidParams", "OperationCancelled"]),
    ("session.capabilities", "Stable opi-hub capabilities for one session.",
     _sess(client=False), sref("Capabilities"), ["InvalidParams"]),
    ("session.subscribe", "Subscribe this connection to the ordered event "
     "stream across all sessions. The reply is the connect snapshot (all open "
     "sessions); events follow at event_seq+1, each tagged with its session_id.",
     None, sref("SessionSnapshot"), ["InvalidParams"]),
    ("session.acquire_control", "Acquire one session's transferable control "
     "lease if unowned. A lease change, not a target operation: no operation_id.",
     _sess(), sref("ControlOwner"), ["InvalidParams", "NoController",
                                     "InvalidState"]),
    ("session.release_control", "Voluntarily drop to observer on one session. "
     "A lease change: no operation_id.",
     _sess(), sref("LeaseReleased"), ["InvalidParams", "NoController"]),
    ("session.force_control", "Seize one session's control, demoting the "
     "current holder to observer (it stays connected). Broadcasts "
     "session.control_changed with the request's reason. Unattended requires "
     "explicit host opt-in (opi-hub --allow-unattended-takeover). The force "
     "itself has no operation_id; in_flight names the running command's. "
     "A refused control request (-32011) names "
     "the session's holder in its data.",
     _sess({"approval": {"type": "string",
                         "enum": ["interactive", "unattended"]},
            "reason": {"type": "string",
                       "description": "why the seize happens, shown to every "
                                      "subscriber in session.control_changed; "
                                      f"at most {MAX_FORCE_REASON_BYTES} UTF-8 "
                                      "bytes after trimming white space at "
                                      "both ends, and not empty"}},
           ["approval", "reason"]),
     sref("SessionForceControlResult"), ["InvalidParams", "InvalidState"]),

    # Execution (mutating, Ack with operation_id)
    ("debug.halt", "Halt the core.", _sess({"timeout_ms": HALT_TIMEOUT}),
     sref("Ack"), MUTATE_ERRS),
    ("debug.run", "Resume the core.", _sess(), sref("Ack"), MUTATE_ERRS),
    ("debug.step", "Single-step.", _sess(), sref("Ack"), MUTATE_ERRS),
    ("debug.reset",
     "Reset. The core normally runs after it. On some chips the reset itself "
     "leaves it halted, and a breakpoint or a reset catch can halt it; "
     "`session.status` says which.",
     _sess(), sref("Ack"), MUTATE_ERRS),
    ("debug.reset_halt", "Reset and halt.",
     _sess({"timeout_ms": HALT_TIMEOUT}), sref("Ack"), MUTATE_ERRS),

    # Registers (observer-allowed reads, session_id only, no operation_id)
    ("debug.list_registers", "List register descriptors for a session.",
     _sess(client=False),
     {"type": "object", "additionalProperties": False,
      "required": ["registers"],
      "properties": {"registers": {"type": "array",
                                   "items": sref("RegisterValue")}}},
     READ_ERRS),
    ("debug.read_register", "Read one register.",
     _sess({"name": {"type": "string"}}, ["name"], client=False),
     sref("RegisterValue"),
     READ_ERRS),
    ("debug.write_register", "Write one register.",
     _sess({"name": {"type": "string"}, "value": {"type": "integer"}},
           ["name", "value"]),
     sref("Ack"), MUTATE_ERRS),

    # Memory
    ("debug.read_memory", "Read a memory block.",
     _sess({"address": HEX_ADDR,
            "length": {"type": "integer", "minimum": 1,
                       "maximum": MAX_MEMORY_BLOCK_BYTES},
            "access_width": ACCESS_WIDTH},
           ["address", "length"], client=False),
     sref("MemoryBlock"), CAPABILITY_ERRS),
    ("debug.write_memory", "Write a memory block.",
     _sess({"address": HEX_ADDR, "data": B64_ONE_TO_BLOCK,
            "access_width": ACCESS_WIDTH}, ["address", "data"]),
     sref("Ack"), CAPABILITY_ERRS),

    # Breakpoints and watchpoints
    ("debug.set_breakpoint",
     "Set a breakpoint. On a Cortex-M core, bit 0 of address (the Thumb "
     "bit) is ignored: the breakpoint is at the half-word address. On other "
     "cores the address is used as given.",
     _sess({"address": HEX_ADDR,
            "kind": {"type": "string", "enum": BREAKPOINT_KINDS}},
           ["address", "kind"]),
     sref("Ack"), CAPABILITY_ERRS),
    ("debug.clear_breakpoint",
     "Clear a breakpoint. On a Cortex-M core, bit 0 of address (the Thumb "
     "bit) is ignored, as at set. On other cores the address is used as "
     "given.",
     _sess({"address": HEX_ADDR}, ["address"]), sref("Ack"), MUTATE_ERRS),
    ("debug.set_watchpoint",
     "Set a hardware watchpoint on the length bytes at address (length 4 "
     "when left out). length is 1, 2, 4 or a power of two up to the largest "
     "the target takes, at most 32768, and address a multiple of it.",
     _sess({"address": HEX_ADDR,
            "length": {"type": "integer", "minimum": 1,
                       "maximum": 4294967295, "default": 4},
            "access": {"type": "string", "enum": WATCH_ACCESSES}},
           ["address", "access"]),
     sref("Ack"), CAPABILITY_ERRS),
    ("debug.clear_watchpoint",
     "Clear the watchpoint this session set at address.",
     _sess({"address": HEX_ADDR}, ["address"]), sref("Ack"), CAPABILITY_ERRS),

    # Debug info (held by the session worker, no target access)
    ("debug.load_debug_info",
     "Load the debug info of an ELF file for this session. The session keeps "
     "it until session.detach or until its worker restarts; after a restart "
     "load it again. A later load replaces it. A file the debug engine cannot "
     "parse is refused -32012 (data.code invalid_debug_info) and the debug info "
     "loaded before stays. The ELF is not compared with the target's flash: "
     "load the ELF of the image the target runs. While a client holds the "
     "control lease only that client may call it; with no holder it runs as a "
     "one-shot. " + REQUEST_LIMIT.format("elf") + " "
     + IMAGE_OR_UPLOAD.format("elf") + " A load uses the upload up (it "
     "leaves the connection); after a refusal it stays.",
     _sess({"elf": BYTES_B64, "upload": UPLOAD_ID}),
     sref("DebugInfoLoaded"), MUTATE_ERRS),
    ("debug.stack_trace",
     "Walk the call stack of the halted core with the debug info loaded by "
     "debug.load_debug_info. Reads registers and stack memory only. With no "
     "debug info loaded it is refused -32012 (data.code no_debug_info); a core "
     "that is not halted is refused -32012 (data.code core_not_halted), halt "
     "it first. Any connection on the session may call it, with or without "
     "the control lease.",
     _sess({"max_frames": {"type": "integer", "minimum": 1,
                           "maximum": MAX_STACK_FRAMES,
                           "default": DEFAULT_STACK_FRAMES}}),
     sref("StackTrace"), READ_ERRS),

    # Flash (mutating, FlashResult carries operation_id)
    ("flash.program", "Program an ELF/HEX/raw image through probe-rs. Raw "
     "requires an explicit base address; an ELF or HEX image has its own "
     "addresses and does not use base_address (the result's warnings say so "
     "when it is given). Emits flash.progress; returns the "
     "final result. A program erases every flash sector the image touches, "
     "whole, and then writes the image. Bytes in those sectors that the image "
     "does not cover read as erased afterwards, so settings, a bootloader or "
     "other data that share a sector with the image are erased with it. "
     "With restore_unwritten true (probe-rs's --restore-unwritten) those bytes "
     "are read first and written back after the erase; a sector whose old "
     "bytes cannot be read then fails the program. The kept bytes live only "
     "in host memory between the erase and the write: a program that fails "
     "after its erase starts loses them, and a retry does not bring them "
     "back. They are read with the core running, so firmware that writes "
     "flash meanwhile can lose that write; halt the core first. A target "
     "whose flash erases only the whole chip refuses restore_unwritten true "
     "-32012 (data.code unsupported_operation) before anything is "
     "erased. A restore_unwritten that is not a boolean or null is refused "
     "-32602 (null reads as false). "
     "preverify, disable_double_buffering and skip_sections are probe-rs's "
     "options of those names. With preverify true each sector is compared with "
     "the image first and one that matches is not erased or written; the "
     "compare reports flash.progress stage compare, and bytes_written still "
     "counts the whole image. skip_sections names ELF sections not to write; "
     "the result's warnings say what became of each name, and a hex or raw "
     "image is refused -32012 (data.code unsupported_operation) before "
     "anything is erased. A skipped section that shares an ELF load segment "
     "with a section not skipped is not skipped: it is written with it. The "
     "result's warnings say so; a program that fails returns an error without "
     "these lines, except program_reset_failed (-32028), where the image was "
     "written and the error carries them. A skipped section's old bytes are lost where the program "
     "erases a sector it shares, unless restore_unwritten is true and the "
     "program finishes, and wherever a chip erase covers them. "
     "With chip_erase true (probe-rs's --chip-erase) the whole chip is erased "
     "first, flash the image does not touch included; where a flash algorithm "
     "the image needs has no chip erase, only the sectors the image touches "
     "are erased and the result's warnings say so. It needs the erase_token of "
     "a flash.erase with erase_all, or opi-hub refuses it; no other program "
     "takes one. chip_erase true with restore_unwritten or preverify true is "
     "refused -32602. "
     "A program that finished (and verified, when asked) "
     "resets the core and leaves it running, or with reset halt leaves it "
     "halted at the reset vector. An ELF image whose header "
     "(class, encoding, machine) is not one any of the session's core types "
     "runs, or whose Arm build attributes name an architecture the session's "
     "core cannot run, is refused -32019 before any erase. On a target "
     "with a Cortex-A or Cortex-R core, the Arm build attributes and the byte "
     "order of an ELF are not checked. A session whose status has no flash_step_ms is refused "
     "-32021 (data.code no_flash_step) before the worker is asked. "
     + REQUEST_LIMIT.format("image") + " " + IMAGE_OR_UPLOAD.format("image")
     + " The upload stays after the call, so a resend with "
     "accept_failed_checks names it again. " + USER_FILE_GATE,
     _sess({"format": {"type": "string", "enum": IMAGE_FORMATS},
            "image": BYTES_B64,
            "upload": UPLOAD_ID,
            "base_address": {"oneOf": [HEX_ADDR, {"type": "null"}]},
            "verify": {"type": "boolean", "default": True},
            "restore_unwritten": {"type": "boolean", "default": False},
            "preverify": {"type": "boolean", "default": False},
            "disable_double_buffering": {"type": "boolean", "default": False},
            "skip_sections": {"type": "array", "items": {"type": "string"}},
            "reset": {"type": "string", "enum": ["run", "halt"],
                      "default": "run"},
            "chip_erase": {"type": "boolean", "default": False},
            "erase_token": ERASE_TOKEN,
            "accept_failed_checks": USER_FILE_ACCEPTANCE},
           ["format"]),
     sref("FlashResult"),
     MUTATE_ERRS + ["FlashGateRejected", "CapabilityUnavailable",
                    "FlashResetFailed"]),
    ("flash.verify", "Compare flash with an ELF/HEX/raw image through "
     "probe-rs; nothing is erased or written. Raw requires an explicit base "
     "address; an ELF or HEX image has its own addresses and does not use "
     "base_address (the result's warnings say so when it is given). Emits "
     "flash.progress with stage verify; returns the final "
     "result with outcome verified or verify_failed (a mismatch is a result, "
     "not an error) and bytes_written 0. A probe-rs failure during the "
     "compare, after a verify that only read, is flash_failed with probe-rs's "
     "message and the target state known; a lost probe is a loss as for any command. probe-rs loads the "
     "target's flash algorithm only when its compare needs it. The load "
     "resets and halts the core and overwrites target RAM, so run "
     "debug.reset before debug.run; "
     "the result's warnings then hold a line that starts \"verify loaded the "
     "flash algorithm\". On a target "
     "that flashes with its own sequence, probe-rs runs that sequence "
     "instead and the line starts \"verify ran the target's flash "
     "sequence\". If a verify fails after it loaded the flash algorithm or "
     "ran a flash sequence, the error carries the same line and the target "
     "state is uncertain (the core may still be running that code), so use "
     "debug.reset, not debug.run. Otherwise probe-rs only reads flash "
     "through the core, and then the verify leaves the core as it was. On "
     "some NXP MCX A parts that compare also runs a flash controller command, even "
     "while the firmware runs, and no warning says so. On a "
     "target that flashes with its own sequence (such as GD32H7), a verify compares whole flash pages, so bytes in "
     "those pages that the image does not cover must be erased, or the "
     "outcome is verify_failed. A verify that is refused or cancelled leaves "
     "the core, RTT and the semihosting console as they were. A verify may "
     "have run code on the target when it loaded the flash algorithm, ran a "
     "flash sequence or failed in the reset and halt for the flash "
     "algorithm, or when it ended with no clear answer from the "
     "worker: a timeout, an abort, a lost worker or a malformed reply. These "
     "last four are the hub's own errors, not flash_failed. A verify "
     "of this kind that ends in an error leaves the target state uncertain. Only "
     "such a verify ends an attached RTT handle, the semihosting run and "
     "exit. The RTT block of the last ELF "
     "programmed stays. A verify never "
     "sets or clears the flash-uncertain mark and writes no flash record. "
     "skip_sections names ELF sections to skip, as in "
     "flash.program. The target checks are a program's: the session's target "
     "must be exact, and a target user file that fails a check needs "
     "accept_failed_checks; no erase_token is taken. A param of flash.program "
     "that a verify does not take (verify, restore_unwritten, preverify, "
     "disable_double_buffering, reset, chip_erase, erase_token) is refused "
     "-32602. An image with no data is refused with invalid_image_encoding. "
     "An image with bytes outside main flash is refused as "
     "flash.program refuses it. A session whose status has no flash_step_ms is "
     "refused -32021 (data.code no_flash_step), as flash.program. "
     + REQUEST_LIMIT.format("image") + " " + IMAGE_OR_UPLOAD.format("image")
     + " The upload stays after the call. " + USER_FILE_GATE,
     _sess({"format": {"type": "string", "enum": IMAGE_FORMATS},
            "image": BYTES_B64,
            "upload": UPLOAD_ID,
            "base_address": {"oneOf": [HEX_ADDR, {"type": "null"}]},
            "skip_sections": {"type": "array", "items": {"type": "string"}},
            "accept_failed_checks": USER_FILE_ACCEPTANCE},
           ["format"]),
     sref("FlashResult"),
     MUTATE_ERRS + ["FlashGateRejected", "CapabilityUnavailable"]),
    ("flash.erase", "Erase a region. The erase_token must name the session's "
     "target exactly as the attach status reports it (target.probe_rs_target, "
     "e.g. STM32F072RB; a client fills it from the status, not from user input) "
     "and the requested region, and carry identity_unverified true exactly when "
     "the status target carries identity_warning identity_unverified; without "
     "a matching token opi-hub refuses the erase. With start and end (end is "
     "the first address after the range) only the flash sectors the range "
     "touches are erased, whole; the range must lie in main flash, region must "
     "be main and the token must carry the same range. The result's warnings "
     "name the sectors erased; the bytes of those sectors outside the range "
     "are erased too. One of start and end without the other or an empty "
     "range is refused -32602. With erase_all true (region main, no "
     "range, else -32602) every flash region probe-rs has an algorithm for is "
     "erased, not only main flash. The status lists the regions in "
     "erase_all_regions; show them to the user first, and repeat the list as "
     "erase_all in the token, or opi-hub refuses the erase. The result's "
     "warnings name the regions handed to the erase and those it cannot "
     "erase. Special regions on their own stay with the worker's region "
     "policy. A session whose status has no flash_step_ms is refused -32021 "
     "(data.code no_flash_step), as flash.program. " + USER_FILE_GATE,
     _sess({"region": sref("FlashRegionKind"),
            "start": HEX_ADDR,
            "end": HEX_ADDR,
            "erase_all": {"type": "boolean", "default": False},
            "erase_token": ERASE_TOKEN,
            "accept_failed_checks": USER_FILE_ACCEPTANCE},
           ["region"]),
     sref("FlashResult"), MUTATE_ERRS + ["FlashGateRejected", "CapabilityUnavailable"]),

    # GDB door (read, reports per-session door)
    ("gdb.info", "Report a session's GDB door to any connection. The door, a "
     "loopback endpoint, opens when the session attaches and again when a "
     "rebuild after a loss reattaches it; enabled is false from a loss until "
     "its rebuild reattaches, after a loss or rebuild that detaches, or when "
     "it could not be made. GDB is "
     "a lease-holding client of the same worker: on its first valid packet it "
     "takes control by acquire, only into a Free session; into a held one it "
     "gets an E.held by <name> (<kind>) for <n> s error reply; during "
     "another client's one-shot write it gets an E.busy: <kind> by <name>, "
     "try again error reply. "
     "gdb_client_id sets the display label of the next GDB to enter. "
     "any_port true opens a door on a system port when the probe's fixed port "
     "is held by another account and the status shows gdb_door_withheld; on "
     "an open door it answers that door.",
     _sess({"gdb_client_id": {"type": ["string", "null"]},
            "any_port": {"type": "boolean"}}, client=False),
     {"type": "object", "additionalProperties": False,
      "required": ["enabled"],
      "properties": {"enabled": {"type": "boolean"},
                     "connection_string": {"type": ["string", "null"]}}},
     ["InvalidParams", "InvalidState"]),

    # RTT read side (opi-hub drains the target, clients read opi-hub rings)
    ("rtt.subscribe", "Subscribe this connection to an RTT up channel of a "
     "session (holder or observer). channel defaults to 0; control_block is "
     "an address or a start..end range; absent: opi-hub first attaches at "
     "_SEGGER_RTT of the last ELF flashed in this session, if any; with no "
     "address, or when it is not found in time, the hub scans RAM in steps of "
     "at most 64 KiB within a 60 s budget. A range is scanned in the same "
     "steps. Without an RTT "
     "handle the hub attaches first as a lease-free read. A control_block "
     "other than the one the session uses is refused. An exact address at the "
     "block the session's scan has found joins. Subscribing twice is a "
     "no-op. While anyone subscribes, the hub drains the target each "
     "status-poll tick, and again at once while a drain fills its budget, "
     "into a ring per channel. channels and down_channels list the "
     "target's up and down channels. epoch rises with each attach.",
     _sess({"channel": dict(U32, default=0),
            "control_block": RTT_CONTROL_BLOCK}, client=False),
     {"type": "object", "additionalProperties": False,
      "required": ["channel", "channels", "epoch"],
      "properties": {"channel": U32,
                     "channels": {"type": "array", "items": RTT_UP_CHANNEL},
                     "down_channels": {"type": "array", "items": RTT_DOWN_CHANNEL},
                     "epoch": U64}},
     READ_ERRS),
    ("rtt.unsubscribe", "End this connection's subscription to an RTT up "
     "channel. channel defaults to 0; not subscribed is a no-op. "
     "Subscriptions also end when the connection closes and with the "
     "session.",
     _sess({"channel": dict(U32, default=0)}, client=False),
     {"type": "object", "additionalProperties": False,
      "required": ["channel"], "properties": {"channel": U32}},
     ["InvalidParams", "InvalidState"]),
    ("rtt.read", "Read RTT text from the opi-hub ring of a subscribed channel. "
     "from is a byte offset, oldest or latest; the caller keeps next as its "
     "cursor. lost counts bytes between from and the text it will never see. "
     "Text never spans an epoch start or a gap. Without raw, an unfinished "
     "UTF-8 character at the newest byte is held back. wait_ms waits for "
     "bytes; the wait holds this connection's next request, so read on its "
     "own connection. stopped tells why it returned. raw true adds data, "
     "the bytes of this read as they came: they start after the lost bytes "
     "and end at next. Restart your decoder when lost is not 0 or epoch "
     "changed. With raw nothing is held back, so text may show a cut "
     "character as U+FFFD. read_halt_seq can come without new text, so wait "
     "for it with a short wait_ms.",
     _sess({"channel": U32,
            "from": {"oneOf": [U64, {"type": "string",
                                     "enum": ["oldest", "latest"]}]},
            "max_bytes": {"type": "integer", "minimum": 1,
                          "maximum": MAX_RTT_READ_BYTES},
            "wait_ms": {"type": "integer", "minimum": 0,
                        "maximum": MAX_RTT_WAIT_MS, "default": 0},
            "idle_ms": {"type": "integer", "minimum": 1,
                        "maximum": MAX_RTT_WAIT_MS,
                        "description": "at most wait_ms"},
            "raw": {"type": "boolean", "default": False}},
           ["channel", "from", "max_bytes"], client=False),
     {"type": "object", "additionalProperties": False,
      "required": ["text", "next", "lost", "epoch", "stopped", "attached"],
      "properties": {"text": {"type": "string"}, "next": U64, "lost": U64,
                     "epoch": U64,
                     "stopped": {"type": "string",
                                 "enum": ["bytes", "epoch", "idle", "timeout"]},
                     "attached": {"type": "boolean"},
                     "read_halt_seq": dict(U64, description=(
                         "read_halt_seq is the event_seq of the latest halt after "
                         "which opi-hub has read all RTT text on the subscribed up "
                         "channels; it is absent until then, while the core runs and "
                         "without RTT. "
                         "It can stay absent on a halted core, for example after an "
                         "attach to a core already halted, a reset halt (also one "
                         "at the end of a flash), a flash.erase, a flash.verify "
                         "that ran code on the target, a refused command, a failed "
                         "read or a recovery, so keep a time limit. After an "
                         "attach to a halted core it comes with a later halt, for "
                         "example after debug.step. A later event of the same halt "
                         "can raise it, but not every one does, so wait until it is "
                         "at least the event_seq of the event that began the halt: "
                         "the one in which run_state became halted, or the halted "
                         "event after a flash, verify, reset or step that ran the "
                         "core, also when run_state and the stop were the same "
                         "before it. On a target with more than one core, "
                         "another core may still write.")),
                     "data": BYTES_B64}},
     ["InvalidParams", "InvalidState"]),
    ("rtt.write", "Write bytes to an RTT down channel of the target "
     "(controller only). channel defaults to 0. One write is one "
     "non-blocking target write that takes only what fits in the down "
     "buffer, so bytes_written may be less than sent, 0 included, and the "
     "opi-hub never splits, retries, queues or waits; the caller resends from "
     "data[bytes_written..]. Subscribe first: a write needs the RTT handle "
     "a subscriber makes, else rtt_not_attached. A write after the last "
     "subscriber left may still work, but only a subscribed write is "
     "promised. No written byte is logged.",
     _sess({"channel": dict(U32, default=0), "data": B64_ONE_TO_BLOCK},
           ["data"]),
     {"type": "object", "additionalProperties": False,
      "required": ["channel", "bytes_written"],
      "properties": {"channel": U32, "bytes_written": U32}},
     MUTATE_ERRS),

    # Uploads (one file in pieces, held for the connection, no session)
    ("upload.create",
     "Open an upload: an empty file opi-hub holds for this connection. "
     f"A connection holds at most {MAX_OPEN_UPLOADS} open uploads; a "
     "further create is refused -32602 until one is discarded or used up. "
     "An upload is known only on the connection that made it and goes "
     "when that connection ends; a command started with it keeps its "
     "file until that command ends. A file that cannot be made is "
     "refused -32012 (data.code image_staging_failed).",
     _params({"client_id": {"type": ["string", "null"]}}, []),
     {"type": "object", "additionalProperties": False,
      "required": ["upload_id"], "properties": {"upload_id": UPLOAD_ID}},
     ["InvalidParams", "InvalidState"]),
    ("upload.append",
     "Write one piece at the end of an upload. offset must be the "
     "upload's length before the piece, else -32602 and nothing is "
     "written; data that is not base64 is refused the same way. opi-client "
     f"sends pieces of {UPLOAD_PIECE_BYTES} bytes (" + str(UPLOAD_PIECE_BYTES // (1024 * 1024))
     + " MiB), so each request stays well under the message limit. An "
     "upload of another connection, or one discarded or used up, is "
     "refused -32602. A piece that cannot be written is refused -32012 "
     "(data.code image_staging_failed) and leaves the file as it was. "
     "Returns the upload's length after the piece.",
     _params({"upload_id": UPLOAD_ID, "offset": U64, "data": BYTES_B64,
              "client_id": {"type": ["string", "null"]}},
             ["upload_id", "offset", "data"]),
     {"type": "object", "additionalProperties": False,
      "required": ["length"], "properties": {"length": U64}},
     ["InvalidParams", "InvalidState"]),
    ("upload.discard",
     "Close an upload of this connection; its file goes (once a command "
     "started with it has ended). An unknown upload is refused -32602.",
     _params({"upload_id": UPLOAD_ID,
              "client_id": {"type": ["string", "null"]}}, ["upload_id"]),
     {"type": "object", "additionalProperties": False,
      "required": ["upload_id"], "properties": {"upload_id": UPLOAD_ID}},
     ["InvalidParams"]),

    # Semihosting console (session attached with semihosting true)
    ("semihosting.read", "Read the semihosting console text of a session "
     "attached with semihosting true. The worker answers the firmware's "
     "console calls (SYS_WRITE0, SYS_WRITEC, SYS_WRITE on the :tt handles) "
     "and serves the :semihosting-features file, so SYS_EXIT_EXTENDED "
     "carries a C exit status, "
     "while a client's run or reset runs the core, with no breakpoint "
     "halt seen. Other calls are not served and are counted in "
     "unsupported. A firmware exit halts the core "
     "with stop reason semihosting_exit and sets exit, the exit of the "
     "current run: a reset, run or step clears it, and so does a program or "
     "erase that was not refused or cancelled, or a verify that may have run "
     "code, and so does a reset the hub did not start once a status poll sees it (Cortex-M "
     "only). from, max_bytes, "
     "wait_ms, idle_ms, next, lost and stopped work as in rtt.read; text "
     "is of one stream, and stopped epoch means the next text is of the "
     "other stream. Text the firmware wrote that is not UTF-8 is replaced "
     "by U+FFFD. A session without the option is refused InvalidParams. "
     "A semihosting build is for debug sessions only: with no debugger "
     "its first call faults.",
     _sess({"from": {"oneOf": [U64, {"type": "string",
                                     "enum": ["oldest", "latest"]}]},
            "max_bytes": {"type": "integer", "minimum": 1,
                          "maximum": MAX_RTT_READ_BYTES},
            "wait_ms": {"type": "integer", "minimum": 0,
                        "maximum": MAX_RTT_WAIT_MS, "default": 0},
            "idle_ms": {"type": "integer", "minimum": 1,
                        "maximum": MAX_RTT_WAIT_MS,
                        "description": "at most wait_ms"}},
           ["from", "max_bytes"], client=False),
     {"type": "object", "additionalProperties": False,
      "required": ["text", "stream", "next", "lost", "unsupported",
                   "stopped"],
      "properties": {"text": {"type": "string"},
                     "stream": {"type": "string",
                                "enum": ["stdout", "stderr"]},
                     "next": U64, "lost": U64,
                     "unsupported": {**U64, "description": "calls not "
                                     "served since the attach"},
                     "exit": SEMIHOSTING_EXIT,
                     "stopped": {"type": "string",
                                 "enum": ["bytes", "epoch", "idle", "timeout"]}}},
     ["InvalidParams", "InvalidState"]),
]


# Worker IPC v1 (line-delimited JSON on child stdin and stdout)
# Body is union (commands tagged by command, replies by reply)
# No probe-rs types cross it (scripted worker emulates every variant)

WORKER_TRANSPORT = {"type": "string", "enum": ["swd", "jtag", "cjtag", "cjtag_short"]}
WORKER_STOP_REASON = {"type": "string",
                      "enum": ["user_halt", "breakpoint", "watchpoint",
                               "fault", "reset", "step", "unknown",
                               "semihosting_exit"]}
# Core state in status reply (subset of session run state)
WORKER_RUN_STATE = {"type": "string", "enum": ["running", "halted", "locked_up"]}
WORKER_DETACH_STATE = {"type": "string", "enum": DETACH_STATES}


def _variant(tag_key, tag, props=None, required=None):
    """One discriminated-union member: a const tag plus its payload, closed"""
    p = {tag_key: {"const": tag}}
    req = [tag_key]
    if props:
        p.update(props)
    if required:
        req = req + list(required)
    return {"type": "object", "additionalProperties": False,
            "required": req, "properties": p}


# Addresses of the watchpoints that matched (left out when none)
WORKER_MATCHED = {"type": "array", "items": U64}


def _cmd(tag, props=None, required=None):
    return _variant("command", tag, props, required)


def _rep(tag, props=None, required=None):
    return _variant("reply", tag, props, required)


# Where rtt_attach looks for control block (opi-protocol RttScan)
RTT_SCAN = {"oneOf": [
    {"type": "object", "additionalProperties": False, "required": ["kind"],
     "properties": {"kind": {"const": "ram"}}},
    {"type": "object", "additionalProperties": False, "required": ["kind", "start", "end"],
     "properties": {"kind": {"const": "range"}, "start": U64, "end": U64}},
    {"type": "object", "additionalProperties": False, "required": ["kind", "address"],
     "properties": {"kind": {"const": "exact"}, "address": U64}},
]}
# One run of a GDB load image file
IMAGE_RUN = {"type": "object", "additionalProperties": False,
             "required": ["address", "length"],
             "properties": {"address": U64, "length": U64}}

# Semihosting calls answered since last status (SemihostingReport)
# Text by stream in call order, all calls and those not served counted
WORKER_SEMIHOSTING = {
    "type": "object", "additionalProperties": False,
    "required": ["calls", "unsupported"],
    "properties": {
        "pieces": {"type": "array", "items": {
            "type": "object", "additionalProperties": False,
            "required": ["stream", "bytes"],
            "properties": {"stream": {"type": "string",
                                      "enum": ["stdout", "stderr"]},
                           "bytes": BYTES_B64}}},
        "calls": U32, "unsupported": U32, "exit": SEMIHOSTING_EXIT},
}

# Parent to Child Commands
WORKER_COMMANDS = [
    _cmd("hello", {"parent_pid": U32}, ["parent_pid"]),
    # Absent target lets probe-rs select target (since IPC version 17)
    _cmd("attach", {"target": {"type": ["string", "null"]},
                    "transport": WORKER_TRANSPORT,
                    "under_reset": {"type": "boolean"},
                    # Optional probe clock set first (since IPC version 15)
                    "speed_khz": SPEED_KHZ,
                    # Console calls answered (since IPC version 20)
                    "semihosting": {"type": "boolean"},
                    # Rebuild whose client ran the core (since IPC version 28)
                    "client_running": {"type": "boolean"}},
         # Transport optional since IPC version 7 (absent: probe-rs picks)
         ["under_reset"]),
    _cmd("detach"),
    _cmd("halt", {"timeout_ms": U64}, ["timeout_ms"]),
    _cmd("run"),
    _cmd("step"),
    _cmd("reset"),
    _cmd("reset_halt", {"timeout_ms": U64}, ["timeout_ms"]),
    _cmd("read_memory", {"address": U64, "length": U64,
                         "access_width": ACCESS_WIDTH}, ["address", "length"]),
    _cmd("write_memory", {"address": U64, "data": BYTES_B64,
                          "access_width": ACCESS_WIDTH},
         ["address", "data"]),
    _cmd("read_register", {"name": {"type": "string"}}, ["name"]),
    _cmd("write_register", {"name": {"type": "string"}, "value": U64},
         ["name", "value"]),
    _cmd("list_registers"),
    _cmd("breakpoint_set", {"address": U64,
                            "kind": {"type": "string",
                                     "enum": BREAKPOINT_KINDS}},
         ["address", "kind"]),
    _cmd("breakpoint_clear", {"address": U64}, ["address"]),
    # length since IPC version 24
    _cmd("watchpoint_set", {"address": U64, "length": U32,
                            "access": {"type": "string",
                                       "enum": WATCH_ACCESSES}},
         ["address", "length", "access"]),
    _cmd("watchpoint_clear", {"address": U64}, ["address"]),
    # Image is a file the hub wrote (absolute path, never deleted by worker)
    # A GDB load names its runs (back to back in the file, format raw)
    # Since IPC version 5
    _cmd("flash_program", {"format": {"type": "string",
                                      "enum": IMAGE_FORMATS},
                           "image_path": {"type": "string"},
                           "base_address": {"oneOf": [U64, {"type": "null"}]},
                           "verify": {"type": "boolean"},
                           "runs": {"type": "array", "items": IMAGE_RUN},
                           "reset": {"type": "string", "enum": ["run", "halt"]},
                           "skip_erase": {"type": "boolean"},
                           "restore_unwritten": {"type": "boolean"},
                           "preverify": {"type": "boolean"},
                           "disable_double_buffering": {"type": "boolean"},
                           "skip_sections": {"type": "array",
                                             "items": {"type": "string"}},
                           "chip_erase": {"type": "boolean"}},
         ["format", "image_path", "verify", "reset"]),
    # Compare only: no erase, no write, no reset after
    _cmd("flash_verify", {"format": {"type": "string",
                                     "enum": IMAGE_FORMATS},
                          "image_path": {"type": "string"},
                          "base_address": {"oneOf": [U64, {"type": "null"}]},
                          "skip_sections": {"type": "array",
                                            "items": {"type": "string"}}},
         ["format", "image_path"]),
    _cmd("flash_erase", {"region": {"type": "string",
                                    "enum": ["main", "option", "otp",
                                             "external"]},
                         "authorize_destructive": {"type": "boolean"},
                         "range": FLASH_RANGE,
                         "erase_all": {"type": "boolean"}},
         ["region", "authorize_destructive"]),
    # GDB vFlashErase range in boot flash (since IPC version 14)
    _cmd("flash_erase_range", {"address": U64, "length": U64},
         ["address", "length"]),
    # ELF is a file the hub wrote (absolute path, never deleted by worker)
    # Worker keeps its parsed debug info (since IPC version 20)
    _cmd("load_debug_info", {"elf_path": {"type": "string"}}, ["elf_path"]),
    # Walk the halted core's stack with the held debug info (since IPC 20)
    _cmd("stack_trace", {"max_frames": U32}, ["max_frames"]),
    _cmd("cancel", {"target_request_id": U64}, ["target_request_id"]),
    _cmd("shutdown"),
    # probe-rs auto attach for target.resolve, session dropped (no session)
    # transport absent leaves it to the probe (since IPC version 17)
    _cmd("detect", {"transport": WORKER_TRANSPORT}),
    # Core run state, read without changing it
    _cmd("status"),
    # What GDB needs of the attached core
    _cmd("describe_target"),
    # Find RTT control block (replaces earlier handle)
    _cmd("rtt_attach", {"scan": RTT_SCAN}, ["scan"]),
    # One consuming read of one RTT up channel
    _cmd("rtt_poll", {"channel": U32,
                      "max_bytes": {"type": "integer", "minimum": 1,
                                    "maximum": MAX_MEMORY_BLOCK_BYTES}},
         ["channel", "max_bytes"]),
    # One non-blocking write to one RTT down channel
    _cmd("rtt_write", {"channel": U32, "data": B64_AT_MOST_BLOCK}, ["channel", "data"]),
]

# Child to Parent Replies
WORKER_REPLIES = [
    # Hello handshake (parent validates child identity before use)
    _rep("ready", {"engine": {"type": "string"},
                   "engine_version": {"type": "string"}},
         ["engine", "engine_version"]),
    _rep("attached", {"probe_serial": {"type": ["string", "null"]},
                      "target": {"type": "string"},
                      # Transport attach used (since IPC version 7)
                      "transport": WORKER_TRANSPORT,
                      # Core 0 is Cortex-M (since IPC version 10)
                      "cortex_m": {"type": "boolean"},
                      # Optional (absent means no capability facts)
                      "capabilities": sref("WorkerCapabilities"),
                      # Optional comparator counts and memory limit for target and probe
                      # Append-only, capability booleans derive from them
                      "hardware_breakpoint_count": {"type": "integer", "minimum": 0},
                      "watchpoint_count": {"type": "integer", "minimum": 0},
                      "max_memory_block_bytes": {"type": "integer", "minimum": 0},
                      # Optional longest flash step over every non-alias NVM algorithm
                      # in ms (since IPC version 5)
                      "flash_step_ms": U32,
                      # Optional chip erase step in ms and full erase regions
                      "chip_erase_step_ms": U32,
                      "erase_all_regions": {"type": "array",
                                            "items": ERASE_REGION},
                      # Optional: the target has a debug erase sequence (since IPC version 25)
                      "erase_sequence": {"type": "boolean"},
                      # Optional non-alias RAM of core 0, address order (since IPC version 12)
                      "ram_regions": {"type": "array", "items": {
                          "type": "object", "additionalProperties": False,
                          "required": ["start", "end"],
                          "properties": {"start": U64, "end": U64}}},
                      # Optional clock the probe driver reports with the
                      # session open (since IPC version 15, every attach
                      # since 18)
                      "speed_khz": U32,
                      # Optional text, named target core is not the chip's
                      # (since IPC version 21)
                      "core_mismatch": {"type": "string"},
                      # Optional, clear of old watchpoints failed
                      # (since IPC version 23)
                      "watchpoints_may_stay": {"type": "boolean"}},
         ["target", "transport", "cortex_m"]),
    # Core state before and after release, and why unless left running
    # Since IPC version 2
    _rep("detached", {"initial_state": WORKER_DETACH_STATE,
                      "resulting_state": WORKER_DETACH_STATE,
                      "reason": {"type": "string",
                                 "enum": WORKER_DETACH_REASONS},
                      "target_state_uncertain": {"type": "boolean"}},
         ["initial_state", "resulting_state", "target_state_uncertain"]),
    _rep("shutdown"),
    # Generic success (stop_reason only when core stopped)
    # watchpoints: matched, in set order (halt and step since IPC version 24,
    # reset since IPC version 29)
    _rep("ack", {"stop_reason": WORKER_STOP_REASON,
                 "watchpoints": WORKER_MATCHED,
                 # Halt on a semihosting call (since IPC version 28)
                 "semihosting": WORKER_SEMIHOSTING}),
    _rep("memory", {"address": U64, "data": BYTES_B64}, ["address", "data"]),
    _rep("register", {"name": {"type": "string"}, "value": U64,
                      "available": {"type": "boolean"}},
         ["name", "value"]),
    _rep("register_list", {"registers": {"type": "array", "items": {
        "type": "object", "additionalProperties": False,
        "required": ["name", "value"],
        "properties": {"name": {"type": "string"}, "value": U64,
                       "available": {"type": "boolean"}}}}},
         ["registers"]),
    # Flash progress before one final reply (same request and generation)
    # Fill is worker-only, client flash.progress has no fill
    _rep("flash_progress", {"stage": {"type": "string",
                                      "enum": ["fill", *FLASH_STAGES]},
                            "bytes_done": U64, "total_bytes": U64},
         ["stage", "bytes_done", "total_bytes"]),
    _rep("flash_result", {"outcome": {"type": "string",
                                      "enum": FLASH_OUTCOMES},
                          "bytes_written": U64,
                          "restarted": {"type": "boolean"},
                          # Optional RTT block of finished ELF program (since IPC version 11)
                          "rtt_control_block": U64,
                          # Optional lowest flash address of the image, none
                          # for an erase (since IPC version 29)
                          "lowest_address": U64,
                          # Optional warning lines of a program outside
                          # boot flash (since IPC version 13)
                          "warnings": {"type": "array",
                                       "items": {"type": "string"}},
                          # What a verify did, on every verify reply
                          # (since IPC version 26)
                          "verify_effect": VERIFY_EFFECT,
                          # Core at a reset halt probe-rs reported Ok, none
                          # ran after (since IPC version 29, absent: false)
                          "reset_halted": {"type": "boolean"}},
         ["outcome", "bytes_written", "restarted"]),
    # Final reply of command stopped at safe point (never the cancel reply)
    # A memory write also names bytes it completed, absent when 0
    _rep("cancelled", {"target_request_id": U64, "completed_bytes": U64},
         ["target_request_id"]),
    # Cancel own reply, sent at once (whether target will stop)
    _rep("cancel_ack", {"target_request_id": U64,
                        "will_stop": {"type": "boolean"}},
         ["target_request_id", "will_stop"]),
    # Typed failure (target_state_uncertain required, never absent)
    # Upstream CommandOutcomeUnknown comes from this field
    # Optional flash_unchanged: no step that may change flash started
    # (since IPC version 25, absent reads as changed)
    _rep("error", {"code": {"type": "string", "enum": WORKER_ERROR_CODES},
                   "message": {"type": "string"},
                   "target_state_uncertain": {"type": "boolean"},
                   "flash_unchanged": {"type": "boolean"},
                   # What a verify did, on every verify reply
                   # (since IPC version 26, absent reads as ran)
                   "verify_effect": VERIFY_EFFECT},
         ["code", "message", "target_state_uncertain"]),
    # detect reply (target probe-rs attached, transport used)
    _rep("detected", {"target": {"type": "string"},
                      "transport": WORKER_TRANSPORT},
         ["target", "transport"]),
    # status reply (stop_reason present exactly when run_state halted)
    # reset_seen: reset since last status (DHCSR S_RESET_ST)
    # semihosting: console calls answered since last status (IPC version 20)
    # watchpoints: matched at this halt, in set order (IPC version 24)
    _rep("status", {"run_state": WORKER_RUN_STATE,
                    "stop_reason": WORKER_STOP_REASON,
                    "reset_seen": {"type": "boolean"},
                    "semihosting": WORKER_SEMIHOSTING,
                    "watchpoints": WORKER_MATCHED},
         ["run_state", "reset_seen"]),
    # write_memory faulted part way (error fields, address, completed_bytes)
    # Failing chunk start, bytes accepted before it as lower bound
    # Write still all or nothing
    _rep("write_fault", {"code": {"type": "string", "enum": WORKER_ERROR_CODES},
                         "message": {"type": "string"},
                         "target_state_uncertain": {"type": "boolean"},
                         "address": U64, "completed_bytes": U64},
         ["code", "message", "target_state_uncertain", "address",
          "completed_bytes"]),
    # describe_target reply (GDB target and memory-map XML)
    # Registers in GDB numbering (list place is number), core names
    _rep("target_description", {
        "target_xml": {"type": "string"},
        "memory_map_xml": {"type": "string"},
        "registers": {"type": "array", "items": {
            "type": "object", "additionalProperties": False,
            "required": ["bits", "source"],
            "properties": {"bits": U32, "source": {"oneOf": [
                {"type": "object", "additionalProperties": False,
                 "required": ["kind", "name"],
                 "properties": {"kind": {"const": "single"},
                                "name": {"type": "string"}}},
                {"type": "object", "additionalProperties": False,
                 "required": ["kind", "low", "high"],
                 "properties": {"kind": {"const": "two_word"},
                                "low": {"type": "string"},
                                "high": {"type": "string"}}},
                {"type": "object", "additionalProperties": False,
                 "required": ["kind"],
                 "properties": {"kind": {"const": "unavailable"}}},
            ]}}}}},
         ["target_xml", "memory_map_xml", "registers"]),
    # read_memory faulted part way (error fields, failing chunk address)
    # Read still all or nothing (no data returned)
    _rep("read_fault", {"code": {"type": "string", "enum": WORKER_ERROR_CODES},
                        "message": {"type": "string"},
                        "target_state_uncertain": {"type": "boolean"},
                        "address": U64},
         ["code", "message", "target_state_uncertain", "address"]),
    # rtt_attach reply (channels as found, up channels with mode)
    _rep("rtt_attached", {
        "up_channels": {"type": "array", "items": RTT_UP_CHANNEL},
        "down_channels": {"type": "array", "items": RTT_DOWN_CHANNEL},
        # Optional address of the block found (since IPC version 12)
        "control_block": U64},
         ["up_channels", "down_channels"]),
    # rtt_poll reply (lost: bytes source dropped since last poll)
    _rep("rtt_data", {"channel": U32, "data": BYTES_B64, "lost": U64},
         ["channel", "data", "lost"]),
    # rtt_write reply (fewer bytes when target buffer full)
    _rep("rtt_written", {"channel": U32, "bytes_written": U32}, ["channel", "bytes_written"]),
    # load_debug_info reply (length of the file read, since IPC version 20)
    _rep("debug_info_loaded", {"elf_bytes": U64}, ["elf_bytes"]),
    # stack_trace reply (truncated: max_frames reached or frames dropped)
    _rep("stack_trace", {"frames": {"type": "array", "items": STACK_FRAME},
                         "truncated": {"type": "boolean"}},
         ["frames", "truncated"]),
]


def _worker_envelope(body_ref):
    return {
        "type": "object", "additionalProperties": False,
        "required": ["version", "generation", "request_id", "body"],
        "properties": {
            "version": {"const": WORKER_IPC_VERSION},
            "generation": U64,
            "request_id": U64,
            "body": {"$ref": body_ref},
        },
    }


# Server to Client Notifications (JSON-RPC, no id)
# In x-notifications extension (OpenRPC has no server push)
# Session events carry session_id (demux one ordered stream)
# hub events are global
# Max sessions per overflow notice (opi-hub MAX_OVERFLOW_SESSIONS)
OVERFLOW_MAX_SESSIONS = 16
# What overflowed subscriber missed (halts by seen reason, recoveries)
MISSED_PROPERTIES = {
    "halts": {"type": "object", "additionalProperties": False,
              "properties": {reason: U64 for reason
                             in SCHEMAS_DEFS["StopReason"]["enum"]}},
    "recoveries": U64,
}

# Event store time (every notification with event_seq has it)
TIME_MS = {**U64, "description": "opi-hub wall clock (Unix ms) when the event "
                                 "was stored; display only, order is "
                                 "event_seq"}

NOTIFICATIONS: list[tuple] = [
    ("session.state_changed", "Ordered session state change.",
     {"type": "object", "additionalProperties": False,
      "required": ["event_seq", "time_ms", "session_id", "status"],
      "properties": {"event_seq": U64, "time_ms": TIME_MS,
                     "session_id": sref("SessionId"),
                     "status": sref("SessionStatus")}}),
    ("session.control_changed", "Broadcast on EVERY control change for a session, "
     "so a subscriber has one unambiguous signal for ownership transitions. It "
     "is emitted for: initial acquisition on attach or acquire-from-unowned "
     "(from=null -> to=controller); voluntary release_control and disconnect "
     "release (from=controller -> to=null); and forced takeover "
     "(from=old controller -> to=new controller). Both `from` and `to` are "
     "nullable and are always present. `reason` is the force's trimmed reason "
     "on a forced takeover and null on every other change; it is always "
     "present. `how` says how the key changed: acquire (an attach or an "
     "acquire), release, force, disconnect, or loss (opi-hub ended the "
     "session's commands on a recovery; the session.target_recovered event "
     "that follows names the cause); it is always present. It is separate "
     "from the force_control request/response.",
     {"type": "object", "additionalProperties": False,
      "required": ["event_seq", "time_ms", "session_id", "from", "to",
                   "reason", "how"],
      "properties": {"event_seq": U64, "time_ms": TIME_MS,
                     "session_id": sref("SessionId"),
                     "from": {"oneOf": [sref("ControlOwner"),
                                        {"type": "null"}]},
                     "to": {"oneOf": [sref("ControlOwner"),
                                      {"type": "null"}]},
                     "reason": {"type": ["string", "null"]},
                     "how": {"type": "string", "enum": CONTROL_HOWS}}}),
    ("session.operation", "Operation lifecycle: issued -> result or "
     "cancelled; a command refused for want of the key is one refused event "
     "with a null operation_id and the reply's error data. issued carries a "
     "summary of a flash or memory command, result the answer's summary "
     "(none when refused) and duration_ms, a cancel at the command's safe "
     "point duration_ms. A read or write stopped at a stop point carries its "
     "reply's error data in error: code deadline_exceeded or cancelled, and "
     "target_state_uncertain true once a write chunk landed. error_code, "
     "present only on the event that ends a failed operation (with error), "
     "is opi-hub's stable error classification: the JSON-RPC code of the "
     "reply that error data belongs to. It is not a CLI exit code.",
     {"type": "object", "additionalProperties": False,
      "required": ["event_seq", "time_ms", "session_id", "operation",
                   "phase"],
      "properties": {"event_seq": U64, "time_ms": TIME_MS,
                     "session_id": sref("SessionId"),
                     "operation": sref("OperationEventRef"),
                     "phase": {"type": "string",
                               "enum": ["issued", "result", "cancelled",
                                        "refused"]},
                     "origin": sref("OperationOrigin"),
                     "error": {"oneOf": [sref("RpcErrorData"),
                                         {"type": "null"}]},
                     "summary": sref("OperationSummary"),
                     "duration_ms": {"allOf": [U64],
                                     "description": "whole ms from issue to "
                                                    "this event"},
                     "error_code": {"type": "integer"}}}),
    ("flash.progress", "Flash progress.",
     {"type": "object", "additionalProperties": False,
      "required": ["event_seq", "time_ms", "session_id", "operation_id",
                   "stage", "bytes_done", "total_bytes"],
      "properties": {"event_seq": U64, "time_ms": TIME_MS,
                     "session_id": sref("SessionId"),
                     "operation_id": U64,
                     "stage": {"type": "string", "enum": FLASH_STAGES},
                     "bytes_done": U64, "total_bytes": U64}}),
    ("session.target_recovered", "Session rebuilt after loss.",
     {"type": "object", "additionalProperties": False,
      "required": ["event_seq", "time_ms", "session_id", "target_epoch",
                   "reason"],
      "properties": {"event_seq": U64, "time_ms": TIME_MS,
                     "session_id": sref("SessionId"),
                     "target_epoch": U64,
                     "reason": {"type": "string"}}}),
    ("session.subscription_overflowed",
     "Sent once, in place of events, to a subscription more than opi-hub's "
     "lag limit behind; the subscription then ends and the connection stays "
     "open, so the client calls session.subscribe for a fresh snapshot. "
     "`lost` is the inclusive range of the hub-wide event_seq counter the "
     "subscriber did not receive. `sessions` lists, for at most "
     "OVERFLOW_MAX_SESSIONS sessions, the halts it missed by stop reason and "
     "the recoveries (session.target_recovered); `other_sessions` totals the "
     "rest.",
     {"type": "object", "additionalProperties": False,
      "required": ["lost", "sessions", "other_sessions"],
      "properties": {
          "lost": {"type": "object", "additionalProperties": False,
                   "required": ["first_event_seq", "last_event_seq"],
                   "properties": {"first_event_seq": U64,
                                  "last_event_seq": U64}},
          "sessions": {"type": "array", "maxItems": OVERFLOW_MAX_SESSIONS,
                       "items": {
                           "type": "object", "additionalProperties": False,
                           "required": ["session_id", "halts", "recoveries"],
                           "properties": {"session_id": sref("SessionId"),
                                          **MISSED_PROPERTIES}}},
          "other_sessions": {"type": "object", "additionalProperties": False,
                             "required": ["halts", "recoveries"],
                             "properties": MISSED_PROPERTIES}}}),
    ("hub.stopping",
     "Sent once to every negotiated connection when an opi-hub stop commits, "
     "before any reply or event the connection gets after it; the hub then "
     "closes the connection (Close 1001, reason `hub stopping`). `stop` is "
     "why and who (the cause the hub logs), `sessions` the sessions open at "
     "the commit, each of which then closes.",
     {"type": "object", "additionalProperties": False,
      "required": ["stop", "sessions"],
      "properties": {"stop": sref("HubStopCause"),
                     "sessions": {"type": "array",
                                  "items": sref("SessionId")}}}),
]


def error_by_name(name: str) -> dict:
    for e in ERRORS:
        if e["name"] == name:
            return {"code": e["code"], "message": e["message"]}
    raise KeyError(name)


def build_openrpc() -> dict:
    methods = []
    for name, summary, params, result, errs in METHODS:
        m = {
            "name": name,
            "summary": summary,
            # Optional when no member is required (a plain hub.stop)
            "params": ([{"name": "params",
                         "required": bool(params.get("required", True)),
                         "schema": params}] if params is not None else []),
            "result": {"name": "result", "schema": result},
        }
        if errs:
            m["errors"] = [error_by_name(n) for n in errs]
        methods.append(m)

    schemas = dict(SCHEMAS_DEFS)
    schemas["VersionNegotiation"] = {
        "type": "object",
        "description": "hub.negotiate result. `accepted` is true iff the "
                       "client's version is compatible with api_version "
                       "under the caret rule (below 1.0: same major and "
                       "minor; from 1.0: same major); all three fields are always "
                       "present so a rejected client learns the supported band. "
                       "accepted=false records an incompatible version on the "
                       "connection: subsequent versioned calls then fail "
                       "ProtocolMismatch until the client renegotiates a "
                       "compatible version. An accepting result may carry "
                       "`budgets`, opi-hub's call budgets, the same on every "
                       "negotiation of the hub's life; a refusal carries none.",
        **NEGOTIATE_RESULT,
    }

    return {
        "openrpc": OPENRPC_SPEC,
        "info": {
            "title": "opi-hub API",
            "version": API_VERSION,
            "description": "opi-hub public contract. JSON-RPC "
                           f"{JSONRPC_VERSION} over WebSocket. Server->client "
                           "notifications are in x-notifications.",
        },
        "x-jsonrpc-version": JSONRPC_VERSION,
        "x-worker-ipc-version": WORKER_IPC_VERSION,
        # Pre-dispatch rule (global precondition before any method body)
        # ProtocolMismatch not in per-method errors, applies to every
        # versioned method (all but exempt_methods) on a connection that
        # never negotiated or negotiated an incompatible version
        "x-precondition-errors": [
            {"error": error_by_name("ProtocolMismatch"),
             "applies_to": "all_versioned_methods",
             "exempt_methods": ["hub.status", "hub.negotiate"],
             "rule": "hub.negotiate is mandatory once per WebSocket connection "
                     "before any versioned method; the accepted version is "
                     "tracked on the connection. A versioned call with no prior "
                     "negotiation, or after accepted=false, is rejected "
                     "pre-dispatch with ProtocolMismatch."}],
        # Errors any method may answer (not repeated per method)
        # JSON-RPC parse, invalid request and unknown method rejections
        # hub-internal InternalError -32603 (unlistable catalog, panicked job)
        "x-universal-errors": [
            error_by_name(name) for name in
            ("ParseError", "InvalidRequest", "MethodNotFound", "InternalError")],
        "x-notifications": [
            {"name": n, "summary": s, "params": [
                {"name": "params", "required": True, "schema": sch}]}
            for n, s, sch in NOTIFICATIONS
        ],
        "x-error-codes": ERRORS,
        "methods": methods,
        "components": {"schemas": schemas},
    }


# Golden Fixtures (contract-conformant messages, one file each)

SESSION_ID_EXAMPLE = "sess-7f3b2c9d4e1a4b8c9d0e1f2a3b4c5d6e"

# Lease fixture controllers (control_changed endpoints are controllers)
_CTRL_CLI = {"role": "controller", "connection_id": 7, "client_id": "cli",
             "kind": "rpc"}
_CTRL_GDB = {"role": "controller", "connection_id": 9, "client_id": "gdb",
             "kind": "gdb"}
# Fixture event store time
_EVENT_TIME_MS = 1710000001000

_STATUS = {
    "session_id": SESSION_ID_EXAMPLE,
    "run_state": "halted", "stop_reason": "user_halt",
    "observers": 1, "target_epoch": 1,
    "controller": _CTRL_CLI, "gdb_address": "127.0.0.1:50123",
    "gdb_port_fallback": False,
    "target": {"probe_rs_target": "STM32F072RB",
               "transport": "swd",
               "identity_confidence": "resolved",
               "provenance": "builtin"},
    "probe": {"selector": "dap:0", "serial": "DAP-XXXX",
              "kind": "cmsis_dap"}}
_CAPS = {"debug": True, "flash": True, "hardware_breakpoints": True,
         "software_breakpoints": True, "watchpoints": False, "trace": False,
         "swd": True, "jtag": True, "attach_under_reset": True,
         "hardware_breakpoint_count": 6, "watchpoint_count": 0,
         "max_memory_block_bytes": 16384}


# Example frames: leaf with a column, inlined caller, main, no location
STACK_FRAMES_EXAMPLE = [
    {"function": "leaf", "pc": 134218048, "inlined": False,
     "location": {"file": "src/main.rs", "line": 12, "column": 5}},
    {"function": "middle", "pc": 134218016, "inlined": True,
     "location": {"file": "src/main.rs", "line": 20}},
    {"function": "main", "pc": 134217984, "inlined": False},
]


def _rpc_fixtures() -> dict[str, dict]:
    fx: dict[str, dict] = {}

    fx["req_hub_status"] = {"jsonrpc": "2.0", "id": 1, "method": "hub.status"}
    fx["res_hub_status"] = {
        "jsonrpc": "2.0", "id": 1,
        "result": {"api_version": API_VERSION, "hub_version": "0.1.0",
                   "pid": 4242, "uptime_ms": 1500,
                   "endpoint": "wss://127.0.0.1:8391",
                   "discovery_path": "C:\\Users\\dev\\AppData\\Local\\OPI\\Hub\\endpoint.json",
                   "log_dir": "C:\\Users\\dev\\AppData\\Local\\OPI\\Hub\\logs"}}
    status = fx["res_hub_status"]["result"]
    rotation = {"sink": "hub", "reason": "rotation_failed"}

    def with_logging(state: str, sinks: list) -> dict:
        logging = {"state": state, "stopped_sinks": sinks}
        return {"jsonrpc": "2.0", "id": 1, "result": dict(status, logging=logging)}

    fx["res_hub_status_logging_ok"] = with_logging("ok", [])
    fx["res_hub_status_logging_degraded"] = with_logging("degraded", [rotation])
    fx["res_hub_status_logging_session_stopped"] = with_logging(
        "degraded", [{"sink": "session", "reason": "deletion_failed"}])
    # Logging schema must refuse (degraded with nothing stopped, ok with
    # stopped sink, unknown reason, sink listed twice)
    fx["neg_res_hub_status_degraded_no_sink"] = with_logging("degraded", [])
    fx["neg_res_hub_status_ok_with_sink"] = with_logging("ok", [rotation])
    fx["neg_res_hub_status_write_failed"] = with_logging(
        "degraded", [{"sink": "hub", "reason": "write_failed"}])
    fx["neg_res_hub_status_two_sinks"] = with_logging(
        "degraded", [rotation, {"sink": "hub", "reason": "deletion_failed"}])

    fx["req_hub_stop"] = {"jsonrpc": "2.0", "id": 1,
                              "method": "hub.stop"}
    fx["res_hub_stop"] = {"jsonrpc": "2.0", "id": 1,
                              "result": {"sessions": 1}}
    fx["req_hub_stop_force"] = {
        "jsonrpc": "2.0", "id": 1, "method": "hub.stop",
        "params": {"force": True,
                   "operator_token": "3f9c" * 16}}
    fx["err_hub_stop_operator_token"] = {
        "jsonrpc": "2.0", "id": 1,
        "error": {"code": -32602,
                  "message": "operator_token is not this opi-hub's operator "
                             "token",
                  "data": {"code": "invalid_params",
                           "action": "fix_request",
                           "target_state_uncertain": False,
                           "origin": "request"}}}
    fx["err_hub_stop_not_holder"] = {
        "jsonrpc": "2.0", "id": 1,
        "error": {"code": -32012,
                  "message": "session sess-7f3b2c9d4e1a4b8c9d0e1f2a3b4c5d6e: "
                             "flash in progress",
                  "data": {"code": "flash_in_progress",
                           "action": "retry_later", "origin": "hub",
                           "sessions": ["sess-7f3b2c9d4e1a4b8c9d0e1f2a3b4c5d6e"],
                           "cancelled": [],
                           "target_state_uncertain": False,
                           "force_refused": "not_holder",
                           "not_held": ["sess-7f3b2c9d4e1a4b8c9d0e1f2a3b4c5d6e"]}}}
    fx["err_hub_stop_flash_in_progress"] = {
        "jsonrpc": "2.0", "id": 1,
        "error": {"code": -32012,
                  "message": "session sess-7f3b2c9d4e1a4b8c9d0e1f2a3b4c5d6e: "
                             "flash in progress",
                  "data": {"code": "flash_in_progress",
                           "action": "retry_later", "origin": "hub",
                           "sessions": ["sess-7f3b2c9d4e1a4b8c9d0e1f2a3b4c5d6e"],
                           "cancelled": [],
                           "target_state_uncertain": False}}}

    fx["req_hub_negotiate"] = {
        "jsonrpc": "2.0", "id": 1, "method": "hub.negotiate",
        "params": {"client_api_version": API_VERSION}}
    fx["res_hub_negotiate"] = {
        "jsonrpc": "2.0", "id": 1,
        "result": {"accepted": True, "api_version": API_VERSION,
                   "min_client_api_version": API_VERSION}}
    # Incompatible negotiation records accepted false, does not raise
    # Version outside opi-hub caret range
    fx["res_hub_negotiate_budgets"] = {
        "jsonrpc": "2.0", "id": 1,
        "result": {"accepted": True, "api_version": API_VERSION,
                   "min_client_api_version": API_VERSION,
                   "budgets": negotiate_budgets(),
                   "start_within": True}}
    fx["res_hub_negotiate_incompatible"] = {
        "jsonrpc": "2.0", "id": 1,
        "result": {"accepted": False, "api_version": API_VERSION,
                   "min_client_api_version": API_VERSION}}
    # Versioned call refused before dispatch without compatible negotiation
    # See x-precondition-errors
    fx["err_protocol_mismatch"] = {
        "jsonrpc": "2.0", "id": 99,
        "error": {"code": -32014,
                  "message": "Client and opi-hub API versions are incompatible.",
                  "data": {"code": "negotiation_required",
                           "action": "fix_request",
                           "target_state_uncertain": False,
                           "origin": "hub"}}}

    # session.attach with real Transport, and RunState as transport
    # Negative regression fixture for RunState bug
    fx["req_session_attach"] = {
        "jsonrpc": "2.0", "id": 2, "method": "session.attach",
        "params": {"client_id": "cli", "probe": "dap:0",
                   "target": "STM32F072RB", "transport": "swd",
                   "under_reset": True}}
    fx["res_session_attach"] = {
        "jsonrpc": "2.0", "id": 2,
        "result": {"operation_id": 1, "status": _STATUS}}
    fx["neg_session_attach_transport_runstate"] = {
        "jsonrpc": "2.0", "id": 2, "method": "session.attach",
        "params": {"client_id": "cli", "probe": "dap:0",
                   "target": "STM32F072RB", "transport": "halted"}}
    # session.attach without target attaches the one observed target
    # Non-string target malformed
    # Join naming a target other than the session one fails DetectionFailed
    fx["req_session_attach_observed"] = {
        "jsonrpc": "2.0", "id": 2, "method": "session.attach",
        "params": {"client_id": "cli", "probe": "dap:0"}}
    fx["neg_session_attach_target_type"] = {
        "jsonrpc": "2.0", "id": 2, "method": "session.attach",
        "params": {"client_id": "cli", "probe": "dap:0", "target": 7}}
    fx["err_session_attach_target_mismatch"] = {
        "jsonrpc": "2.0", "id": 2,
        "error": {"code": -32015,
                  "message": "Target auto-detection failed.",
                  "data": {"code": "target_mismatch", "action": "stop",
                           "target_state_uncertain": False,
                           "candidates": ["STM32F072CB", "STM32F072RB"]}}}
    # session.attach naming a user target file entry
    # Nothing checks the file describes the chip, flagged unverified
    fx["res_session_attach_identity_unverified"] = {
        "jsonrpc": "2.0", "id": 2,
        "result": {"operation_id": 1, "status": {**_STATUS, "target": {
            "probe_rs_target": "OPI-USER-DEBUG", "transport": "swd",
            "identity_confidence": "explicit",
            "identity_warning": "identity_unverified",
            "provenance": "user"}}}}
    # session.attach naming a target with another kind of core than the chip
    fx["res_session_attach_core_mismatch"] = {
        "jsonrpc": "2.0", "id": 2,
        "result": {"operation_id": 1, "status": {**_STATUS, "target": {
            "probe_rs_target": "STM32F072RB", "transport": "swd",
            "identity_confidence": "explicit",
            "identity_warning": "core_mismatch",
            "provenance": "builtin"}}}}

    # target.list offline catalog in frozen order (no observed identity)
    fx["req_target_list"] = {
        "jsonrpc": "2.0", "id": 10, "method": "target.list"}
    fx["res_target_list"] = {
        "jsonrpc": "2.0", "id": 10,
        "result": {"targets": [
            {"target": "OPI-USER-DEBUG", "family": "OPI User Debug Family",
             "provenance": "user"},
            {"target": "STM32F030C8", "family": "STM32F0 Series",
             "provenance": "opi_correction"},
            {"target": "STM32F072RB", "family": "STM32F0 Series",
             "provenance": "builtin"}]}}
    # target.list takes no params (probe selector refused)
    fx["neg_target_list_params"] = {
        "jsonrpc": "2.0", "id": 10, "method": "target.list",
        "params": {"probe": "dap:0"}}
    # session.list takes no params (empty object refused)
    fx["neg_session_list_params"] = {
        "jsonrpc": "2.0", "id": 11, "method": "session.list", "params": {}}

    # target.search for stm32f0 (prefix matches keep target.list order)
    fx["req_target_search"] = {
        "jsonrpc": "2.0", "id": 12, "method": "target.search",
        "params": {"query": "stm32f0"}}
    fx["res_target_search"] = {
        "jsonrpc": "2.0", "id": 12,
        "result": {"targets": fx["res_target_list"]["result"]["targets"][1:]}}
    fx["neg_target_search_query_type"] = {
        "jsonrpc": "2.0", "id": 12, "method": "target.search",
        "params": {"query": 7}}
    # Search never selects a probe
    fx["neg_target_search_probe"] = {
        "jsonrpc": "2.0", "id": 12, "method": "target.search",
        "params": {"query": "stm32f0", "probe": "dap:0"}}

    # target.resolve on one probe
    fx["req_target_resolve"] = {
        "jsonrpc": "2.0", "id": 11, "method": "target.resolve",
        "params": {"probe": "dap:0", "transport": "swd"}}
    fx["res_target_resolve"] = {
        "jsonrpc": "2.0", "id": 11,
        "result": {"probe_rs_target": "STM32F072RB",
                   "transport": "swd",
                   "identity_confidence": "resolved",
                   "provenance": "builtin"}}
    # RunState is not a Transport here either
    fx["neg_target_resolve_transport"] = {
        "jsonrpc": "2.0", "id": 11, "method": "target.resolve",
        "params": {"probe": "dap:0", "transport": "halted"}}

    fx["req_session_subscribe"] = {
        "jsonrpc": "2.0", "id": 3, "method": "session.subscribe"}
    fx["res_session_subscribe_snapshot"] = {
        "jsonrpc": "2.0", "id": 3,
        "result": {"generated_at_ms": 1710000000000, "event_seq": 0,
                   "sessions": [{"status": _STATUS, "capabilities": _CAPS}]}}

    fx["req_session_force_control"] = {
        "jsonrpc": "2.0", "id": 4, "method": "session.force_control",
        "params": {"session_id": SESSION_ID_EXAMPLE, "client_id": "gdb",
                   "approval": "interactive", "reason": "bench reset"}}
    fx["res_session_force_control"] = {
        "jsonrpc": "2.0", "id": 4, "result": {
            **_CTRL_GDB,
            "in_flight": {"operation_id": 12, "kind": "flash.program",
                          "origin": {key: _CTRL_CLI[key] for key in
                                     ("connection_id", "client_id", "kind")}}}}
    # Force takeover (old controller to new controller)
    # from is previous controller (its own connection_id), not observer
    # Changed connection_id is the authority transfer
    fx["ntf_session_control_changed"] = {
        "jsonrpc": "2.0", "method": "session.control_changed",
        "params": {"event_seq": 42, "time_ms": _EVENT_TIME_MS,
                   "session_id": SESSION_ID_EXAMPLE,
                   "from": _CTRL_CLI, "to": _CTRL_GDB,
                   "reason": "bench reset", "how": "force"}}
    # Initial acquire on default hold true attach (null to controller)
    fx["ntf_session_control_changed_attach"] = {
        "jsonrpc": "2.0", "method": "session.control_changed",
        "params": {"event_seq": 1, "time_ms": _EVENT_TIME_MS,
                   "session_id": SESSION_ID_EXAMPLE,
                   "from": None, "to": _CTRL_CLI, "reason": None,
                   "how": "acquire"}}
    # acquire_control from unowned (null to controller, same shape)
    fx["ntf_session_control_changed_acquire"] = {
        "jsonrpc": "2.0", "method": "session.control_changed",
        "params": {"event_seq": 12, "time_ms": _EVENT_TIME_MS,
                   "session_id": SESSION_ID_EXAMPLE,
                   "from": None, "to": _CTRL_CLI, "reason": None,
                   "how": "acquire"}}
    # Voluntary release_control (controller to null)
    fx["ntf_session_control_changed_release"] = {
        "jsonrpc": "2.0", "method": "session.control_changed",
        "params": {"event_seq": 20, "time_ms": _EVENT_TIME_MS,
                   "session_id": SESSION_ID_EXAMPLE,
                   "from": _CTRL_CLI, "to": None, "reason": None,
                   "how": "release"}}
    # Disconnect release by owning connection (controller to null)
    fx["ntf_session_control_changed_disconnect"] = {
        "jsonrpc": "2.0", "method": "session.control_changed",
        "params": {"event_seq": 33, "time_ms": _EVENT_TIME_MS,
                   "session_id": SESSION_ID_EXAMPLE,
                   "from": _CTRL_GDB, "to": None, "reason": None,
                   "how": "disconnect"}}
    # Loss (opi-hub ended commands on recovery, released key)
    # session.target_recovered follows with cause
    fx["ntf_session_control_changed_loss"] = {
        "jsonrpc": "2.0", "method": "session.control_changed",
        "params": {"event_seq": 40, "time_ms": _EVENT_TIME_MS,
                   "session_id": SESSION_ID_EXAMPLE,
                   "from": _CTRL_CLI, "to": None, "reason": None,
                   "how": "loss"}}

    # Notifications after a loss (operation cancelled, lease released)
    # Loss reported, session status re-sent as it changes
    # kind echoes operation as opi-hub names it
    recovering = dict(
        fx["res_session_subscribe_snapshot"]["result"]["sessions"][0]["status"],
        run_state="recovering", gdb_address=None)  # a loss closed its GDB door
    fx["ntf_session_state_changed"] = {
        "jsonrpc": "2.0", "method": "session.state_changed",
        "params": {"event_seq": 9, "time_ms": _EVENT_TIME_MS,
                   "session_id": SESSION_ID_EXAMPLE,
                   "status": recovering}}
    for phase, seq in (("issued", 10), ("result", 11), ("cancelled", 12)):
        params = {"event_seq": seq, "time_ms": _EVENT_TIME_MS,
                  "session_id": SESSION_ID_EXAMPLE,
                  "operation": {"operation_id": 11, "kind": "debug.halt"},
                  "phase": phase,
                  "origin": {"connection_id": 7, "client_id": "cli",
                             "kind": "rpc"}}
        if phase == "result":
            params["error"] = None
            params["duration_ms"] = 2
        if phase == "cancelled":
            params["duration_ms"] = 40
        fx[f"ntf_session_operation_{phase}"] = {
            "jsonrpc": "2.0", "method": "session.operation", "params": params}
    # flash.program issued and result, 16-byte read result (no image)
    flash_origin = {"connection_id": 7, "client_id": "cli", "kind": "rpc"}
    fx["ntf_session_operation_flash_issued"] = {
        "jsonrpc": "2.0", "method": "session.operation",
        "params": {"event_seq": 15, "time_ms": _EVENT_TIME_MS,
                   "session_id": SESSION_ID_EXAMPLE,
                   "operation": {"operation_id": 12, "kind": "flash.program"},
                   "phase": "issued", "origin": flash_origin,
                   "summary": {"image_bytes": 57344,
                               "base_address": 134217728, "format": "raw"}}}
    fx["ntf_session_operation_flash_result"] = {
        "jsonrpc": "2.0", "method": "session.operation",
        "params": {"event_seq": 16, "time_ms": _EVENT_TIME_MS,
                   "session_id": SESSION_ID_EXAMPLE,
                   "operation": {"operation_id": 12, "kind": "flash.program"},
                   "phase": "result", "origin": flash_origin,
                   "summary": {"outcome": "verified", "bytes_written": 57344},
                   "duration_ms": 6360}}
    fx["ntf_session_operation_read_result"] = {
        "jsonrpc": "2.0", "method": "session.operation",
        "params": {"event_seq": 17, "time_ms": _EVENT_TIME_MS,
                   "session_id": SESSION_ID_EXAMPLE,
                   "operation": {"operation_id": 13,
                                 "kind": "debug.read_memory"},
                   "phase": "result", "origin": flash_origin,
                   "summary": {"data": base64.b64encode(
                       bytes(range(OPERATION_VALUE_BYTES))).decode()},
                   "duration_ms": 3}}
    # Read stopped at a stop point past its deadline (why in error)
    fx["ntf_session_operation_cancelled_deadline"] = {
        "jsonrpc": "2.0", "method": "session.operation",
        "params": {"event_seq": 18, "time_ms": _EVENT_TIME_MS,
                   "session_id": SESSION_ID_EXAMPLE,
                   "operation": {"operation_id": 14,
                                 "kind": "debug.read_memory"},
                   "phase": "cancelled", "origin": flash_origin,
                   "error": {"code": "deadline_exceeded",
                             "action": "retry_later",
                             "target_state_uncertain": False},
                   "error_code": -32023,
                   "duration_ms": 1310}}
    # Halt by keyless client while GDB holds key (no id, -32011 data)
    fx["ntf_session_operation_refused"] = {
        "jsonrpc": "2.0", "method": "session.operation",
        "params": {"event_seq": 14, "time_ms": _EVENT_TIME_MS,
                   "session_id": SESSION_ID_EXAMPLE,
                   "operation": {"operation_id": None, "kind": "debug.halt"},
                   "phase": "refused",
                   "origin": {"connection_id": 7, "client_id": "cli",
                              "kind": "rpc"},
                   "error": {"code": "no_controller",
                             "action": "acquire_control",
                             "target_state_uncertain": False, "origin": "hub",
                             "holder": _CTRL_GDB,
                             "since_ms": 1710000000000, "hold": "gdb"},
                   "error_code": -32011}}
    fx["ntf_session_subscription_overflowed"] = {
        "jsonrpc": "2.0", "method": "session.subscription_overflowed",
        "params": {"lost": {"first_event_seq": 7, "last_event_seq": 4200},
                   "sessions": [{"session_id": SESSION_ID_EXAMPLE,
                                 "halts": {"user_halt": 2, "breakpoint": 1},
                                 "recoveries": 1}],
                   "other_sessions": {"halts": {}, "recoveries": 0}}}
    fx["ntf_hub_stopping_operator"] = {
        "jsonrpc": "2.0", "method": "hub.stopping",
        "params": {"stop": {"forced": True,
                            "caller": {"kind": "connection",
                                       "connection_id": 7, "client_id": "cli"},
                            "authority": "operator"},
                   "sessions": [SESSION_ID_EXAMPLE]}}
    # An unforced call always decides with authority none (a holder too)
    fx["ntf_hub_stopping_unforced"] = {
        "jsonrpc": "2.0", "method": "hub.stopping",
        "params": {"stop": {"forced": False,
                            "caller": {"kind": "connection",
                                       "connection_id": 9, "client_id": "gdb"},
                            "authority": "none"},
                   "sessions": [SESSION_ID_EXAMPLE]}}
    fx["ntf_hub_stopping_signal"] = {
        "jsonrpc": "2.0", "method": "hub.stopping",
        "params": {"stop": {"forced": False, "caller": {"kind": "signal"},
                            "authority": "none"},
                   "sessions": []}}
    fx["ntf_session_target_recovered"] = {
        "jsonrpc": "2.0", "method": "session.target_recovered",
        "params": {"event_seq": 13, "time_ms": _EVENT_TIME_MS,
                   "session_id": SESSION_ID_EXAMPLE,
                   "target_epoch": 2, "reason": "target_lost"}}

    # Frozen methods the hub answers
    entry = fx["res_session_subscribe_snapshot"]["result"]["sessions"][0]
    fx["req_hub_doctor"] = {"jsonrpc": "2.0", "id": 20, "method": "hub.doctor"}
    fx["res_hub_doctor"] = {
        "jsonrpc": "2.0", "id": 20,
        "result": {"findings": [{"kind": "ok", "message": "1 probe(s) available: dap:0"}],
                   "action_log": {"path": "/srv/opi/state/actions.jsonl", "unwritten": 0,
                                  "first_unwritten_at_ms": None}}}
    fx["res_hub_doctor_no_device"] = {
        "jsonrpc": "2.0", "id": 20,
        "result": {"findings": [{"kind": "no_device", "message": "No debug probe is connected."}],
                   "action_log": {"path": "/srv/opi/state/actions.jsonl", "unwritten": 0,
                                  "first_unwritten_at_ms": None}}}
    fx["req_probe_vtref"] = {
        "jsonrpc": "2.0", "id": 21, "method": "probe.vtref", "params": {"probe": "dap:0"}}
    fx["res_probe_vtref"] = {"jsonrpc": "2.0", "id": 21, "result": {"target_voltage_mv": None}}
    fx["req_probe_temperature"] = {
        "jsonrpc": "2.0", "id": 35, "method": "probe.temperature", "params": {"probe": "dap:0"}}
    fx["res_probe_temperature"] = {
        "jsonrpc": "2.0", "id": 35,
        "result": {"millicelsius": 41250, "peak_millicelsius": 47500}}
    fx["req_session_status"] = {
        "jsonrpc": "2.0", "id": 22, "method": "session.status",
        "params": {"session_id": SESSION_ID_EXAMPLE}}
    # Session whose worker reported a flash step (F072 sector erase)
    fx["res_session_status"] = {"jsonrpc": "2.0", "id": 22,
                                "result": dict(entry["status"], flash_step_ms=6000,
                                               chip_erase_step_ms=300000,
                                               erase_all_regions=_ERASE_REGIONS)}
    # Session a rebuild left detached names why (stable code)
    # Rebuild after uncertain flash keeps flash mark
    fx["res_session_status_detached"] = {
        "jsonrpc": "2.0", "id": 22,
        "result": dict(entry["status"], run_state="detached", stop_reason=None,
                       detached_reason="identity_mismatch", gdb_address=None,
                       flash_uncertain_since_ms=1710000000000)}
    # Status read after the attach was refused
    fx["res_session_status_unknown"] = {
        "jsonrpc": "2.0", "id": 22,
        "result": dict(entry["status"], run_state="unknown", stop_reason=None)}
    # Door on system-chosen port (probe had no fixed one)
    fx["res_session_status_gdb_port_fallback"] = {
        "jsonrpc": "2.0", "id": 22,
        "result": dict(entry["status"], gdb_port_fallback=True)}
    # Door withheld: fixed port held by another account, named or not
    fx["res_session_status_gdb_door_withheld"] = {
        "jsonrpc": "2.0", "id": 22,
        "result": dict(entry["status"], gdb_address=None, gdb_port_fallback=False,
                       gdb_door_withheld={"port": 3333, "holder": "other-user"})}
    fx["res_session_status_gdb_door_withheld_unnamed"] = {
        "jsonrpc": "2.0", "id": 22,
        "result": dict(entry["status"], gdb_address=None, gdb_port_fallback=False,
                       gdb_door_withheld={"port": 3333, "holder": None})}
    fx["req_session_capabilities"] = {
        "jsonrpc": "2.0", "id": 23, "method": "session.capabilities",
        "params": {"session_id": SESSION_ID_EXAMPLE}}
    fx["res_session_capabilities"] = {
        "jsonrpc": "2.0", "id": 23, "result": entry["capabilities"]}
    # Counts probe-rs could not read at attach
    fx["res_session_capabilities_counts_unread"] = {
        "jsonrpc": "2.0", "id": 23,
        "result": dict(entry["capabilities"], hardware_breakpoints=False,
                       watchpoints=False, hardware_breakpoint_count=None,
                       watchpoint_count=None)}
    fx["req_gdb_info"] = {
        "jsonrpc": "2.0", "id": 24, "method": "gdb.info",
        "params": {"session_id": SESSION_ID_EXAMPLE}}
    # Door on a system port in place of a withheld one
    fx["req_gdb_info_any_port"] = {
        "jsonrpc": "2.0", "id": 24, "method": "gdb.info",
        "params": {"session_id": SESSION_ID_EXAMPLE, "any_port": True}}
    fx["res_gdb_info"] = {
        "jsonrpc": "2.0", "id": 24, "result": {"enabled": False, "connection_string": None}}
    # Session with its door open
    fx["res_gdb_info_enabled"] = {
        "jsonrpc": "2.0", "id": 24,
        "result": {"enabled": True, "connection_string": "127.0.0.1:50123"}}
    # session.detach (worker reports seen state, unobserved release)
    # Until worker resumes and observes release
    # Session a rebuild left detached closes without worker
    fx["req_session_detach"] = {
        "jsonrpc": "2.0", "id": 25, "method": "session.detach",
        "params": {"client_id": "cli", "session_id": SESSION_ID_EXAMPLE}}
    released = {"ok": True, "operation_id": 9, "initial_state": "halted",
                "resulting_state": "unknown", "outcome": "released_unknown",
                "reason": "release_not_observed",
                "target_state_uncertain": True}
    fx["res_session_detach"] = {"jsonrpc": "2.0", "id": 25, "result": released}
    fx["res_session_detach_reattach_failed"] = {
        "jsonrpc": "2.0", "id": 25,
        "result": dict(released, initial_state="unknown", reason="reattach_failed")}
    # Results schema must refuse (outcome disagreeing with state,
    # non-running outcome without reason, certain unknown, extra field)
    fx["neg_res_session_detach_outcome_mismatch"] = {
        "jsonrpc": "2.0", "id": 25,
        "result": dict(released, resulting_state="running", outcome="released_halted")}
    fx["neg_res_session_detach_missing_reason"] = {
        "jsonrpc": "2.0", "id": 25,
        "result": {key: value for key, value in dict(
            released, resulting_state="halted", outcome="released_halted",
            target_state_uncertain=False).items() if key != "reason"}}
    fx["neg_res_session_detach_unknown_certain"] = {
        "jsonrpc": "2.0", "id": 25,
        "result": dict(released, target_state_uncertain=False)}
    fx["neg_res_session_detach_extra_field"] = {
        "jsonrpc": "2.0", "id": 25, "result": dict(released, resumed=True)}

    fx["req_debug_halt_timeout"] = {
        "jsonrpc": "2.0", "id": 4, "method": "debug.halt",
        "params": {"session_id": SESSION_ID_EXAMPLE, "client_id": "cli",
                   "timeout_ms": 200}}
    # Above 4750 probe wait cuts into opi-hub 250 ms margin (5 s halt limit)
    fx["neg_debug_halt_timeout_over"] = {
        "jsonrpc": "2.0", "id": 4, "method": "debug.halt",
        "params": {"session_id": SESSION_ID_EXAMPLE, "client_id": "cli",
                   "timeout_ms": 4751}}

    fx["req_debug_read_memory"] = {
        "jsonrpc": "2.0", "id": 5, "method": "debug.read_memory",
        "params": {"session_id": SESSION_ID_EXAMPLE, "address": 536870912,
                   "length": 4}}
    fx["res_debug_read_memory"] = {
        "jsonrpc": "2.0", "id": 5,
        "result": {"address": 536870912, "data": "3q2+7w==",
                   "truncated": False}}

    fx["req_debug_load_debug_info"] = {
        "jsonrpc": "2.0", "id": 5, "method": "debug.load_debug_info",
        "params": {"session_id": SESSION_ID_EXAMPLE, "client_id": "cli",
                   "elf": "f0VMRg=="}}
    fx["res_debug_load_debug_info"] = {
        "jsonrpc": "2.0", "id": 5,
        "result": {"elf_bytes": 94448}}

    fx["req_debug_stack_trace"] = {
        "jsonrpc": "2.0", "id": 5, "method": "debug.stack_trace",
        "params": {"session_id": SESSION_ID_EXAMPLE, "client_id": "cli",
                   "max_frames": 16}}
    fx["res_debug_stack_trace"] = {
        "jsonrpc": "2.0", "id": 5,
        "result": {"frames": STACK_FRAMES_EXAMPLE, "truncated": False}}

    fx["req_flash_program_upload"] = {
        "jsonrpc": "2.0", "id": 43, "method": "flash.program",
        "params": {"session_id": SESSION_ID_EXAMPLE, "client_id": "cli",
                   "format": "elf", "upload": 3}}
    fx["req_upload_create"] = {
        "jsonrpc": "2.0", "id": 40, "method": "upload.create",
        "params": {"client_id": "cli"}}
    fx["res_upload_create"] = {
        "jsonrpc": "2.0", "id": 40, "result": {"upload_id": 3}}
    fx["req_upload_append"] = {
        "jsonrpc": "2.0", "id": 41, "method": "upload.append",
        "params": {"upload_id": 3, "offset": 0, "data": "f0VMRg==",
                   "client_id": "cli"}}
    fx["res_upload_append"] = {
        "jsonrpc": "2.0", "id": 41, "result": {"length": 4}}
    fx["req_upload_discard"] = {
        "jsonrpc": "2.0", "id": 42, "method": "upload.discard",
        "params": {"upload_id": 3}}
    fx["res_upload_discard"] = {
        "jsonrpc": "2.0", "id": 42, "result": {"upload_id": 3}}
    fx["req_flash_program"] = {
        "jsonrpc": "2.0", "id": 6, "method": "flash.program",
        "params": {"session_id": SESSION_ID_EXAMPLE, "client_id": "cli",
                   "format": "raw", "image": "3q2+7w==",
                   "base_address": 134217728, "verify": True}}
    fx["req_flash_program_options"] = {
        "jsonrpc": "2.0", "id": 44, "method": "flash.program",
        "params": {"session_id": SESSION_ID_EXAMPLE, "client_id": "cli",
                   "format": "elf", "upload": 3, "preverify": True,
                   "disable_double_buffering": True,
                   "skip_sections": [".extflash"], "reset": "halt"}}
    fx["req_flash_verify"] = {
        "jsonrpc": "2.0", "id": 47, "method": "flash.verify",
        "params": {"session_id": SESSION_ID_EXAMPLE, "client_id": "cli",
                   "format": "raw", "image": "3q2+7w==",
                   "base_address": 134217728}}
    fx["req_flash_verify_upload"] = {
        "jsonrpc": "2.0", "id": 48, "method": "flash.verify",
        "params": {"session_id": SESSION_ID_EXAMPLE, "client_id": "cli",
                   "format": "elf", "upload": 3,
                   "skip_sections": [".extflash"]}}
    fx["res_flash_verify"] = {
        "jsonrpc": "2.0", "id": 47,
        "result": {"operation_id": 14, "outcome": "verify_failed",
                   "affected_address": 134217728, "affected_region": "main",
                   "bytes_written": 0, "warnings": []}}
    fx["req_flash_erase_range"] = {
        "jsonrpc": "2.0", "id": 45, "method": "flash.erase",
        "params": {"session_id": SESSION_ID_EXAMPLE, "client_id": "cli",
                   "region": "main", "start": 0x081E0000, "end": 0x08200000,
                   "erase_token": {"target": "STM32H743VITx", "region": "main",
                                   "range": {"start": 0x081E0000,
                                             "end": 0x08200000}}}}
    fx["req_flash_erase_all"] = {
        "jsonrpc": "2.0", "id": 46, "method": "flash.erase",
        "params": {"session_id": SESSION_ID_EXAMPLE, "client_id": "cli",
                   "region": "main", "erase_all": True,
                   "erase_token": {"target": "STM32F407VG", "region": "main",
                                   "erase_all": _ERASE_REGIONS}}}
    fx["ntf_flash_progress"] = {
        "jsonrpc": "2.0", "method": "flash.progress",
        "params": {"event_seq": 50, "time_ms": _EVENT_TIME_MS,
                   "session_id": SESSION_ID_EXAMPLE,
                   "operation_id": 11, "stage": "program",
                   "bytes_done": 2048, "total_bytes": 4096}}
    fx["res_flash_program"] = {
        "jsonrpc": "2.0", "id": 6,
        "result": {"operation_id": 11, "outcome": "verified",
                   "affected_address": 134217728, "affected_region": "main",
                   "bytes_written": 4096,
                   "warnings": ["image bytes 0x08100000-0x081000ff go to DATA, outside "
                                "boot flash; OPI cannot tell from probe-rs data whether "
                                "this region is one-time-programmable or protection"]}}

    fx["err_no_controller"] = {
        "jsonrpc": "2.0", "id": 7,
        "error": {"code": -32011,
                  "message": "The control lease is not held by this client.",
                  "data": {"code": "no_controller",
                           "action": "acquire_control",
                           "target_state_uncertain": False, "origin": "hub",
                           "holder": _CTRL_CLI,
                           "since_ms": 1710000000000, "hold": "explicit"}}}
    fx["err_no_controller_one_shot"] = {
        "jsonrpc": "2.0", "id": 7,
        "error": {"code": -32011,
                  "message": "The control lease is not held by this client.",
                  "data": {"code": "no_controller",
                           "action": "acquire_control",
                           "target_state_uncertain": False, "origin": "hub",
                           "holder": _CTRL_CLI,
                           "since_ms": 1710000000000, "hold": "one_shot"}}}
    fx["err_flash_gate_rejected"] = {
        "jsonrpc": "2.0", "id": 8,
        "error": {"code": -32019,
                  "message": "A destructive flash op was refused by policy.",
                  "data": {"code": "erase_token_mismatch",
                           "action": "fix_request", "origin": "hub",
                           "target_state_uncertain": False}}}
    fx["err_flash_gate_user_file"] = {
        "jsonrpc": "2.0", "id": 8,
        "error": {"code": -32019,
                  "message": "A destructive flash op was refused by policy.",
                  "data": {"code": "user_file_check_failed",
                           "action": "confirm", "origin": "hub",
                           "checks": ["algorithm_outside_ram",
                                      "sectors_do_not_tile"],
                           "check": "algorithm_outside_ram",
                           "detail": "target MYCHIP in mychip.yaml: flash "
                                     "algorithm myalgo has no executable RAM "
                                     "for core main. target MYCHIP in "
                                     "mychip.yaml: flash algorithm myalgo "
                                     "sectors: the sector group at 0x0 (size "
                                     "0x400) does not end on a sector "
                                     "boundary. Fix the target file and "
                                     "restart opi-hub, or accept these checks "
                                     "for this one erase or program "
                                     "(accept_failed_checks naming the target "
                                     "and every failing check); probe-rs then "
                                     "makes the last check, and the readback "
                                     "is the only check of what was written.",
                           "target_state_uncertain": False}}}
    fx["err_command_outcome_unknown"] = {
        "jsonrpc": "2.0", "id": 9,
        "error": {"code": -32016,
                  "message": "The call may have affected the target; the "
                             "outcome is unverified.",
                  "data": {"code": "stale_generation",
                           "action": "check_target",
                           "target_state_uncertain": True}}}

    # RTT read side (subscribe, read, unsubscribe)
    rtt_channel = {"number": 0, "name": "Terminal", "size": 1024, "mode": "skip"}
    fx["req_rtt_subscribe"] = {
        "jsonrpc": "2.0", "id": 30, "method": "rtt.subscribe",
        "params": {"session_id": SESSION_ID_EXAMPLE, "channel": 0,
                   "control_block": {"start": 536870912, "end": 536903680}}}
    fx["res_rtt_subscribe"] = {
        "jsonrpc": "2.0", "id": 30,
        "result": {"channel": 0, "channels": [rtt_channel],
                   "down_channels": [{"number": 0, "name": "Terminal", "size": 16}],
                   "epoch": 1}}
    fx["err_rtt_subscribe_channel_missing"] = {
        "jsonrpc": "2.0", "id": 30,
        "error": {"code": -32012,
                  "message": "the RTT control block does not list this up channel",
                  "data": {"code": "rtt_channel_missing",
                           "action": "fix_request",
                           "target_state_uncertain": False}}}
    fx["req_rtt_read"] = {
        "jsonrpc": "2.0", "id": 31, "method": "rtt.read",
        "params": {"session_id": SESSION_ID_EXAMPLE, "channel": 0,
                   "from": "oldest", "max_bytes": 4096, "wait_ms": 500,
                   "idle_ms": 50}}
    fx["res_rtt_read"] = {
        "jsonrpc": "2.0", "id": 31,
        "result": {"text": "boot ok\n", "next": 8, "lost": 0, "epoch": 1,
                   "stopped": "idle", "attached": True}}
    fx["res_rtt_read_halt_read"] = {
        "jsonrpc": "2.0", "id": 31,
        "result": {**fx["res_rtt_read"]["result"], "read_halt_seq": 42}}
    fx["req_rtt_read_raw"] = {
        "jsonrpc": "2.0", "id": 31, "method": "rtt.read",
        "params": {**fx["req_rtt_read"]["params"], "raw": True}}
    # Text and data of the same two bytes, the second is no UTF-8
    fx["res_rtt_read_raw"] = {
        "jsonrpc": "2.0", "id": 31,
        "result": {**fx["res_rtt_read"]["result"], "text": "a\ufffd",
                   "next": 7, "lost": 3, "data": "Yf8="}}
    fx["err_rtt_read_not_subscribed"] = {
        "jsonrpc": "2.0", "id": 31,
        "error": {"code": -32012,
                  "message": "this connection is not subscribed to this RTT channel",
                  "data": {"code": "rtt_not_subscribed",
                           "action": "fix_request", "origin": "hub",
                           "target_state_uncertain": False}}}
    fx["req_semihosting_read"] = {
        "jsonrpc": "2.0", "id": 36, "method": "semihosting.read",
        "params": {"session_id": SESSION_ID_EXAMPLE, "from": "oldest",
                   "max_bytes": 4096, "wait_ms": 500}}
    fx["res_semihosting_read"] = {
        "jsonrpc": "2.0", "id": 36,
        "result": {"text": "hello\n", "stream": "stdout", "next": 6,
                   "lost": 0, "unsupported": 1, "stopped": "timeout"}}
    fx["req_rtt_unsubscribe"] = {
        "jsonrpc": "2.0", "id": 32, "method": "rtt.unsubscribe",
        "params": {"session_id": SESSION_ID_EXAMPLE, "channel": 0}}
    fx["res_rtt_unsubscribe"] = {
        "jsonrpc": "2.0", "id": 32, "result": {"channel": 0}}
    # rtt.write of 20 bytes, the target takes 16 (short write)
    fx["req_rtt_write"] = {
        "jsonrpc": "2.0", "id": 33, "method": "rtt.write",
        "params": {"session_id": SESSION_ID_EXAMPLE, "client_id": "cli",
                   "channel": 0, "data": "aGVsbG8gZnJvbSB0aGUgaG9zdCE="}}
    fx["res_rtt_write"] = {
        "jsonrpc": "2.0", "id": 33,
        "result": {"channel": 0, "bytes_written": 16}}
    fx["err_rtt_write_no_controller"] = {
        "jsonrpc": "2.0", "id": 33,
        "error": {"code": -32011,
                  "message": "The control lease is not held by this client.",
                  "data": {"code": "no_controller",
                           "action": "acquire_control",
                           "target_state_uncertain": False, "origin": "hub",
                           "holder": _CTRL_CLI,
                           "since_ms": 1710000000000, "hold": "explicit"}}}
    fx["neg_rtt_write_empty"] = {
        "jsonrpc": "2.0", "id": 33, "method": "rtt.write",
        "params": {"session_id": SESSION_ID_EXAMPLE, "client_id": "cli",
                   "data": ""}}
    fx["neg_debug_write_memory_empty"] = {
        "jsonrpc": "2.0", "id": 34, "method": "debug.write_memory",
        "params": {"session_id": SESSION_ID_EXAMPLE, "client_id": "cli",
                   "address": 536870912, "data": ""}}

    return fx


# Payloads for every worker-IPC variant, keyed by tag
# worker_cmd_tag and worker_reply_tag, one positive fixture each
# Validated per direction by validate_contract.py
_WORKER_CMD_BODIES: dict[str, dict] = {
    "hello": {"parent_pid": 4242},
    "attach": {"target": "STM32F072RB", "transport": "swd",
               "under_reset": True},
    "detach": {},
    "halt": {"timeout_ms": 500},
    "run": {},
    "step": {},
    "reset": {},
    "reset_halt": {"timeout_ms": 500},
    "read_memory": {"address": 536870912, "length": 4},
    "write_memory": {"address": 536870912, "data": "3q2+7w=="},
    "read_register": {"name": "pc"},
    "write_register": {"name": "pc", "value": 134217728},
    "list_registers": {},
    "breakpoint_set": {"address": 134217984, "kind": "hardware"},
    "breakpoint_clear": {"address": 134217984},
    "watchpoint_set": {"address": 536870912, "length": 4, "access": "write"},
    "watchpoint_clear": {"address": 536870912},
    "flash_program": {"format": "raw", "image_path": "/srv/opi/state/images/.tmpK3n9Qx",
                      "base_address": 134217728, "verify": True, "reset": "run"},
    "flash_erase": {"region": "main", "authorize_destructive": False},
    "cancel": {"target_request_id": 18},
    "shutdown": {},
    "detect": {"transport": "swd"},
    "status": {},
    "describe_target": {},
    "rtt_attach": {"scan": {"kind": "ram"}},
    "rtt_poll": {"channel": 0, "max_bytes": 1024},
    "rtt_write": {"channel": 0, "data": "cGluZwo="},
    "flash_erase_range": {"address": 134217728, "length": 2048},
    "load_debug_info": {"elf_path": "/srv/opi/state/images/.tmpQ7r2Lw"},
    "stack_trace": {"max_frames": 64},
    "flash_verify": {"format": "elf", "image_path": "/srv/opi/state/images/.tmpV7c2Lm",
                     "skip_sections": [".extflash"]},
}
_WORKER_REPLY_BODIES: dict[str, dict] = {
    "ready": {"engine": "probe-rs", "engine_version": "0.32.0"},
    "attached": {"probe_serial": "DAP-XXXX", "target": "STM32F072RB",
                 "transport": "swd", "cortex_m": True,
                 "capabilities": {"debug": True, "flash": True,
                                  "hardware_breakpoints": False,
                                  "watchpoints": False, "trace": False},
                 "hardware_breakpoint_count": 0, "watchpoint_count": 0,
                 "max_memory_block_bytes": 16384, "flash_step_ms": 2000,
                 "ram_regions": [{"start": 536870912, "end": 536887296}]},
    "detached": {"initial_state": "halted", "resulting_state": "unknown",
                 "reason": "release_not_observed",
                 "target_state_uncertain": True},
    "shutdown": {},
    "ack": {"stop_reason": "user_halt"},
    "memory": {"address": 536870912, "data": "3q2+7w=="},
    "register": {"name": "pc", "value": 134217728, "available": True},
    "register_list": {"registers": [{"name": "pc", "value": 134217728,
                                     "available": True}]},
    "flash_progress": {"stage": "program", "bytes_done": 2048,
                       "total_bytes": 4096},
    "flash_result": {"outcome": "verified", "bytes_written": 4096,
                     "restarted": True, "rtt_control_block": 536870912,
                     "lowest_address": 134217728},
    "cancelled": {"target_request_id": 18},
    "cancel_ack": {"target_request_id": 18, "will_stop": True},
    "error": {"code": "target_operation_failed",
              "message": "child exited during program",
              "target_state_uncertain": True},
    "detected": {"target": "STM32F072RB", "transport": "swd"},
    "status": {"run_state": "halted", "stop_reason": "breakpoint",
               "reset_seen": False},
    "write_fault": {"code": "access_fault",
                    "message": "write faulted at 0x20000010",
                    "target_state_uncertain": False,
                    "address": 536870928, "completed_bytes": 16},
    "read_fault": {"code": "access_fault",
                   "message": "read faulted at 0x20000400",
                   "target_state_uncertain": False,
                   "address": 536871936},
    "target_description": {
        "target_xml": "<?xml version=\"1.0\"?><target version=\"1.0\">"
                      "<architecture>armv6-m</architecture></target>",
        "memory_map_xml": "<memory-map><memory type=\"ram\" "
                          "start=\"0x20000000\" length=\"0x4000\"/>"
                          "</memory-map>",
        "registers": [{"bits": 32, "source": {"kind": "single", "name": "R0"}},
                      {"bits": 64, "source": {"kind": "two_word", "low": "S0",
                                               "high": "S1"}},
                      {"bits": 32, "source": {"kind": "unavailable"}}]},
    "rtt_attached": {"up_channels": [{"number": 0, "name": "Terminal", "size": 1024,
                                      "mode": "skip"}],
                     "down_channels": [{"number": 0, "name": "Terminal", "size": 16}],
                     "control_block": 536871936},
    "rtt_data": {"channel": 0, "data": "dGljayAwCg==", "lost": 0},
    "rtt_written": {"channel": 0, "bytes_written": 5},
    "debug_info_loaded": {"elf_bytes": 94448},
    "stack_trace": {"frames": STACK_FRAMES_EXAMPLE, "truncated": False},
}


# Command each reply answers
# Correlated fixtures share originating generation and request_id
# flash_progress and flash_result reuse flash_program id
_REPLY_ANSWERS: dict[str, str] = {
    "ready": "hello",
    "attached": "attach",
    "detached": "detach",
    "shutdown": "shutdown",
    "ack": "halt",
    "memory": "read_memory",
    "register": "read_register",
    "register_list": "list_registers",
    "flash_progress": "flash_program",
    "flash_result": "flash_program",
    "cancelled": "flash_program",
    "cancel_ack": "cancel",
    "error": "write_memory",
    "detected": "detect",
    "status": "status",
    "write_fault": "write_memory",
    "target_description": "describe_target",
    "read_fault": "read_memory",
    "rtt_attached": "rtt_attach",
    "rtt_data": "rtt_poll",
    "rtt_written": "rtt_write",
    "debug_info_loaded": "load_debug_info",
    "stack_trace": "stack_trace",
}

# Golden set worker generation (model test derives stale and future)
_WORKER_GENERATION = 1


def _worker_fixtures() -> dict[str, dict]:
    fx: dict[str, dict] = {}
    gen = _WORKER_GENERATION
    cmd_rid: dict[str, int] = {}
    rid = 1
    for tag, body in _WORKER_CMD_BODIES.items():
        cmd_rid[tag] = rid
        fx[f"worker_cmd_{tag}"] = {
            "version": WORKER_IPC_VERSION, "generation": gen, "request_id": rid,
            "body": {"command": tag, **body}}
        rid += 1
    for tag, body in _WORKER_REPLY_BODIES.items():
        answers = _REPLY_ANSWERS[tag]
        fx[f"worker_reply_{tag}"] = {
            "version": WORKER_IPC_VERSION, "generation": gen,
            "request_id": cmd_rid[answers],
            "body": {"reply": tag, **body}}
    # Other transport the enum names
    fx["worker_cmd_attach_jtag"] = {
        "version": WORKER_IPC_VERSION, "generation": gen, "request_id": rid,
        "body": {"command": "attach", **_WORKER_CMD_BODIES["attach"], "transport": "jtag"}}
    # Status with answered console calls (base64 "hi\n")
    fx["worker_reply_status_semihosting"] = {
        "version": WORKER_IPC_VERSION, "generation": gen,
        "request_id": cmd_rid[_REPLY_ANSWERS["status"]],
        "body": {"reply": "status", "run_state": "running",
                 "reset_seen": False,
                 "semihosting": {"pieces": [{"stream": "stdout",
                                             "bytes": "aGkK"}],
                                 "calls": 2, "unsupported": 1}}}
    # Attach that could not clear the watchpoints of an earlier session
    fx["worker_reply_attached_watchpoints_may_stay"] = {
        "version": WORKER_IPC_VERSION, "generation": gen,
        "request_id": cmd_rid[_REPLY_ANSWERS["attached"]],
        "body": {"reply": "attached", **_WORKER_REPLY_BODIES["attached"],
                 "capabilities": {**_WORKER_REPLY_BODIES["attached"]["capabilities"],
                                  "watchpoints": True},
                 "watchpoint_count": 4, "watchpoints_may_stay": True}}
    # Other RTT scan kinds
    fx["worker_cmd_rtt_attach_range"] = {
        "version": WORKER_IPC_VERSION, "generation": gen, "request_id": rid + 2,
        "body": {"command": "rtt_attach",
                 "scan": {"kind": "range", "start": 0x20000000, "end": 0x20004000}}}
    fx["worker_cmd_rtt_attach_exact"] = {
        "version": WORKER_IPC_VERSION, "generation": gen, "request_id": rid + 3,
        "body": {"command": "rtt_attach", "scan": {"kind": "exact", "address": 0x20000400}}}
    # GDB load over ranges it erased
    fx["worker_cmd_flash_program_skip_erase"] = {
        "version": WORKER_IPC_VERSION, "generation": gen, "request_id": rid + 4,
        "body": {"command": "flash_program", **_WORKER_CMD_BODIES["flash_program"],
                 "skip_erase": True}}
    # Program that keeps the unwritten bytes of its sectors
    fx["worker_cmd_flash_program_restore_unwritten"] = {
        "version": WORKER_IPC_VERSION, "generation": gen, "request_id": rid + 5,
        "body": {"command": "flash_program", **_WORKER_CMD_BODIES["flash_program"],
                 "restore_unwritten": True}}
    # Program with the probe-rs options it passes through
    fx["worker_cmd_flash_program_options"] = {
        "version": WORKER_IPC_VERSION, "generation": gen, "request_id": rid + 6,
        "body": {"command": "flash_program", **_WORKER_CMD_BODIES["flash_program"],
                 "format": "elf", "preverify": True,
                 "disable_double_buffering": True,
                 "skip_sections": [".extflash"]}}
    # Client range erase of the sectors the range touches
    fx["worker_cmd_flash_erase_sectors"] = {
        "version": WORKER_IPC_VERSION, "generation": gen, "request_id": rid + 7,
        "body": {"command": "flash_erase", "region": "main",
                 "authorize_destructive": True,
                 "range": {"start": 0x081E0000, "end": 0x08200000}}}
    # Client full erase
    fx["worker_cmd_flash_erase_all"] = {
        "version": WORKER_IPC_VERSION, "generation": gen, "request_id": rid + 8,
        "body": {"command": "flash_erase", "region": "main",
                 "authorize_destructive": True, "erase_all": True}}
    return fx


# Worker messages opi-hub and workers refuse (schema rejects shapes)
# Worker checks reject the rest, so schema passes
WORKER_SEMANTIC_NEGATIVES = (
    "neg_worker_rtt_write_over_cap",
    "neg_worker_rtt_attach_range_reversed", "neg_worker_rtt_attach_range_over_cap",
)


def _worker_negative_fixtures() -> dict[str, dict]:
    def rtt(body: dict) -> dict:
        return {"version": WORKER_IPC_VERSION, "generation": _WORKER_GENERATION,
                "request_id": 45, "body": body}

    def rtt_range(start: int, end: int) -> dict:
        return rtt({"command": "rtt_attach", "scan": {"kind": "range", "start": start, "end": end}})

    return {
        # Halt reason outside frozen StopReason vocabulary
        "neg_worker_status_unknown_reason": {
            "version": WORKER_IPC_VERSION, "generation": _WORKER_GENERATION,
            "request_id": 41, "body": {"reply": "status", "run_state": "halted",
                                       "stop_reason": "halted",
                                       "reset_seen": False}},
        # Detach reply from before version 2
        "neg_worker_detached_v1": {
            "version": 1, "generation": _WORKER_GENERATION,
            "request_id": 43,
            "body": {"reply": "detached"} | _WORKER_REPLY_BODIES["detached"]},
        # hub-only reason in worker detach reply
        "neg_worker_detached_hub_reason": {
            "version": WORKER_IPC_VERSION, "generation": _WORKER_GENERATION,
            "request_id": 43, "body": {"reply": "detached",
                                       "initial_state": "halted",
                                       "resulting_state": "unknown",
                                       "reason": "session_lost",
                                       "target_state_uncertain": True}},
        # Transport outside enum (case, and RPC-only value)
        "neg_worker_cmd_attach_transport_case": {
            "version": WORKER_IPC_VERSION, "generation": _WORKER_GENERATION, "request_id": 44,
            "body": {"command": "attach", **_WORKER_CMD_BODIES["attach"], "transport": "SWD"}},
        "neg_worker_cmd_attach_transport_auto": {
            "version": WORKER_IPC_VERSION, "generation": _WORKER_GENERATION, "request_id": 44,
            "body": {"command": "attach", **_WORKER_CMD_BODIES["attach"], "transport": "auto"}},
        # Negative byte count
        "neg_worker_write_fault_negative_bytes": {
            "version": WORKER_IPC_VERSION, "generation": _WORKER_GENERATION,
            "request_id": 42, "body": {"reply": "write_fault",
                                       "code": "access_fault",
                                       "message": "write faulted",
                                       "target_state_uncertain": False,
                                       "address": 536870928,
                                       "completed_bytes": -1}},
        # Negative address
        "neg_worker_read_fault_negative_address": {
            "version": WORKER_IPC_VERSION, "generation": _WORKER_GENERATION,
            "request_id": 42, "body": {"reply": "read_fault",
                                       "code": "access_fault",
                                       "message": "read faulted",
                                       "target_state_uncertain": False,
                                       "address": -1}},
        # Flash result member outside the closed list
        "neg_worker_flash_result_unknown_member": {
            "version": WORKER_IPC_VERSION, "generation": _WORKER_GENERATION,
            "request_id": 43, "body": {"reply": "flash_result",
                                       "outcome": "verified",
                                       "bytes_written": 4096,
                                       "restarted": True,
                                       "rtt_block": 536870912}},
        # Code outside closed worker list
        "neg_worker_reply_error_unknown_code": {
            "version": WORKER_IPC_VERSION, "generation": _WORKER_GENERATION,
            "request_id": 41, "body": {"reply": "error", "code": "not_a_code",
                                       "message": "unknown code",
                                       "target_state_uncertain": False}},
        # RTT read length outside 1 to MAX_MEMORY_BLOCK_BYTES
        "neg_worker_rtt_poll_zero_bytes": rtt(
            {"command": "rtt_poll", "channel": 0, "max_bytes": 0}),
        "neg_worker_rtt_poll_over_cap": rtt(
            {"command": "rtt_poll", "channel": 0, "max_bytes": MAX_MEMORY_BLOCK_BYTES + 1}),
        # One byte over cap (same base64 length, Rust refuses)
        "neg_worker_rtt_write_over_cap": rtt(
            {"command": "rtt_write", "channel": 0,
             "data": base64.b64encode(bytes(MAX_MEMORY_BLOCK_BYTES + 1)).decode()}),
        # Scan kind outside RttScan
        "neg_worker_rtt_attach_unknown_scan": rtt(
            {"command": "rtt_attach", "scan": {"kind": "elf"}}),
        # Empty range and range one byte over MAX_RTT_SCAN_BYTES
        "neg_worker_rtt_attach_range_reversed": rtt_range(0x20004000, 0x20000000),
        "neg_worker_rtt_attach_range_over_cap": rtt_range(0, MAX_RTT_SCAN_BYTES + 1),
    }


# Sample value of each error data member (generated row fixtures)
_ERROR_MEMBER_SAMPLES = {
    "detail": "scripted worker text",
    "address": 536870912,
    "completed_bytes": 256,
    "next_step": "flash.program",
    "last_progress": {"stage": "program", "bytes_done": 256,
                      "total_bytes": 1024},
    "stop": {"forced": True, "caller": {"kind": "signal"},
             "authority": "none"},
    "candidates": ["STM32F072CB", "STM32F072RB"],
    "holder": _CTRL_CLI,
    "since_ms": 1710000000000,
    "hold": "explicit",
    "sessions": [SESSION_ID_EXAMPLE],
    "cancelled": [],
    "force_refused": "not_holder",
    "not_held": [SESSION_ID_EXAMPLE],
    "checks": ["regions_overlap"],
    "check": "regions_overlap",
    "probe": "0483:374b:SCRIPTED",
    "limit": 6,
    "outcome": "programmed",
    "bytes_written": 1024,
    "warnings": ["image bytes 0x08100000-0x081003ff go to DATA, outside "
                 "boot flash; OPI cannot tell from probe-rs data whether "
                 "this region is one-time-programmable or protection"],
}

# -32010 message the hub writes for each reason: the text of the Rust
# error (DiscoveryFailure, or WorkerError::WriteFault for a loss in a
# flash write), filled with the samples above. The code's own message
# stays the contract text of the error table
_SAMPLE_SELECTOR = "dap:0"
# Probes an ambiguous_probe selector matched (target_mismatch keeps
# the target names of the member sample)
_PROBE_CANDIDATES = [_SAMPLE_SELECTOR, "dap:1"]
_TRANSPORT_LOSS_MESSAGES = {
    "no_device": "no matching probe",
    "permission": f"probe permission or udev failure: {_SAMPLE_SELECTOR}",
    "busy_device": (f"probe is busy: {_SAMPLE_SELECTOR}: it is open in another "
                    "program, or this user has no access to it; close that "
                    "program or check the device's access rights, then retry"),
    "driver": f"probe backend or driver failure: {_SAMPLE_SELECTOR}",
    "ambiguous_probe": "selector matches multiple probes: SCRIPTED",
    **{word: (f"worker returned {word} at "
              f"{_ERROR_MEMBER_SAMPLES['address']:#x} after "
              f"{_ERROR_MEMBER_SAMPLES['completed_bytes']} bytes: "
              f"{_ERROR_MEMBER_SAMPLES['detail']}")
       for word in _worker_words("loss")},
}


def _error_row_fixtures() -> dict[str, dict]:
    """One error per reason row, every member of the row present"""
    fx = {}
    for entry in ERRORS:
        for row in entry["reasons"]:
            message = (_TRANSPORT_LOSS_MESSAGES[row["reason"]]
                       if entry["code"] == -32010 else entry["message"])
            name = "_".join(filter(None, ["err", str(-entry["code"]),
                                          row["reason"],
                                          row.get("condition")]))
            data = {"code": row["reason"], "action": row["action"],
                    "target_state_uncertain": row["uncertainty"] == "true"}
            if "origin" in row:
                data["origin"] = row["origin"]
            for member in row["members"]:
                data[member["name"]] = _ERROR_MEMBER_SAMPLES[member["name"]]
            if row["reason"] == "ambiguous_probe":
                data["candidates"] = _PROBE_CANDIDATES
            if row["reason"] == "busy_device":
                # The hub names the busy probe in detail
                data["detail"] = _SAMPLE_SELECTOR
            fx[name] = {"jsonrpc": "2.0", "id": 1,
                        "error": {"code": entry["code"],
                                  "message": message, "data": data}}
    return fx


# Full erase regions of an STM32F407VG
_ERASE_REGIONS = [
    {"start": 0x08000000, "end": 0x08100000, "erasable": True},
    {"start": 0x1FFF7800, "end": 0x1FFF7A10, "name": "OTP", "erasable": False}]


def build_fixtures() -> dict[str, dict]:
    fx = _rpc_fixtures()
    fx.update(_error_row_fixtures())
    fx.update(_worker_fixtures())
    fx.update(_worker_negative_fixtures())
    return fx


# Standalone JSON Schemas (for isolated consumer or CI validation)

def build_standalone_schemas() -> dict[str, dict]:
    base = {"$schema": "https://json-schema.org/draft/2020-12/schema"}

    errors_schema = dict(base)
    errors_schema.update({
        "title": "opi-hub error codes",
        "type": "object",
        "properties": {n["name"]: {"const": n["code"]} for n in ERRORS},
        "$defs": {
            "ErrorAction": {"type": "string", "enum": ERROR_ACTIONS},
            "ErrorOrigin": {"type": "string", "enum": ERROR_ORIGINS},
        },
    })

    capabilities = dict(base)
    capabilities.update({"title": "opi-hub capabilities"})
    capabilities.update(SCHEMAS_DEFS["Capabilities"])

    def standalone_refs(value):
        if isinstance(value, dict):
            return {
                key: (
                    val.replace("#/components/schemas/", "#/$defs/")
                    if key == "$ref" and isinstance(val, str)
                    else standalone_refs(val)
                )
                for key, val in value.items()
            }
        if isinstance(value, list):
            return [standalone_refs(item) for item in value]
        return value

    worker_ipc = dict(base)
    worker_ipc.update({
        "title": "opi-hub worker IPC v1 (line-delimited JSON)",
        "description": "Envelope { version, generation, request_id, body }. "
                       "The parent matches replies to the outstanding command "
                       "by (generation, request_id); a stale generation is "
                       "discarded at runtime. `body` is a discriminated union: "
                       "commandEnvelope carries a parent->child command, "
                       "replyEnvelope a child->parent reply. Validate a "
                       "direction against its specific envelope to reject "
                       "wrong-direction bodies.",
        "$defs": {
            "WorkerCapabilities": SCHEMAS_DEFS["WorkerCapabilities"],
            "command": {"oneOf": standalone_refs(WORKER_COMMANDS)},
            "reply": {"oneOf": standalone_refs(WORKER_REPLIES)},
            "commandEnvelope": _worker_envelope("#/$defs/command"),
            "replyEnvelope": _worker_envelope("#/$defs/reply"),
        },
        # Class of each worker error code (hub mapping input)
        "x-worker-code-class": WORKER_CODE_CLASS,
        "oneOf": [{"$ref": "#/$defs/commandEnvelope"},
                  {"$ref": "#/$defs/replyEnvelope"}],
    })

    version_neg = dict(base)
    version_neg.update({"title": "opi-hub version negotiation"})
    version_neg.update({"type": "object"})
    version_neg.update(standalone_refs(NEGOTIATE_RESULT))
    version_neg["$defs"] = {
        name: standalone_refs(SCHEMAS_DEFS[name])
        for name in ("MethodBudgets", "MethodBudget", "FlashBudget")
    }

    return {
        "errors.schema.json": errors_schema,
        "capabilities.schema.json": capabilities,
        "worker-ipc.schema.json": worker_ipc,
        "version-negotiation.schema.json": version_neg,
    }


# Connect rules of a client and their cases (CONTRACTS.md section 11)

CONNECT_FORMAT = 1

# Refusal reasons a case can expect
CONNECT_REASONS = {
    "readable_by_other": "another account may read, or enter, the folder or "
                         "file",
    "writable_by_other": "another account owns, or may write, the folder or "
                         "file",
    "link": "a symbolic link, or a file with a second hard link",
    "not_plain_file": "a folder, pipe or device where a file belongs",
    "missing": "`access.key` or the key file the user named is not there",
    "not_a_key_file": "the content is not an access key record",
    "no_hub": "no run folder or no `endpoint.json` in it, or the endpoint "
              "refuses the TCP connect",
    "not_the_hub": "the listener did not prove the key in the key file",
    "no_secure_connection": "no TLS 1.3 connection came about",
}

# What the server saw, over every connection the client made
CONNECT_SERVER_GETS = {
    "nothing": "no connection",
    "hello": "one or more TLS hellos, never a request or a token",
    "token": "the upgrade request with the token",
}

# (id, security rule, text), a security rule needs a refuse case
CONNECT_RULES = [
    ("run_folder", True,
     "The run folder is a real folder, not a link. This account owns it and "
     "no other account has any right on it (no group or other bit set in the "
     "mode, such as `0700`; the other bits do not matter). Check the owner "
     "before the mode. Remove a trailing `/` or `/.` from the path first: with "
     "one, the system follows the link."),
    ("folders_above", True,
     "This account or root owns every folder above the run folder or key "
     "file, and no other account may write in it unless its sticky bit is "
     "set. Follow a link on the way only when this account or root owns both "
     "the link and the folder that holds it, and no other account may write "
     "in that folder, sticky bit or not. The folders on the path of a link's "
     "target count too. Resolve `..` by opening the real parent, not by "
     "cutting it from the path text. `/` itself needs the check only when a "
     "link on the way sits in it or a `..` leads back to it. Refuse a path with more than 40 links. The account's "
     "primary group does not count as another account here when it lists no "
     "other member."),
    ("private_files", True,
     "`endpoint.json` and `access.key` are plain files with one hard link. "
     "This account owns them and no other account has any right on them (no "
     "group or other bit set in the mode, such as `0600`; the other bits do "
     "not matter). Check the path first and open only a plain file, without "
     "following a link and without blocking (`O_NONBLOCK`): the open of a "
     "pipe can wait forever. Then check the opened file too. Refuse when `access.key` is missing."),
    ("key_file_by_path", True,
     "A key file the user names by path passes the same file checks, the "
     "owner included. Other accounts may read the folders above it."),
    ("key_file_content", True,
     "The key file is a JSON object with a `token` and one certificate in "
     "`cert`. The token has no control character other than tab (no byte below "
     "0x20 except tab, and no 0x7f): a line break could add lines to the "
     "upgrade request. Ignore members you do not know. Refuse any other content, and "
     "do not show it."),
    ("no_hub", False,
     "When the client was given no URL and the run folder is not there or has "
     "no `endpoint.json`, or when the TCP connect to the endpoint is refused, "
     "no hub is running there. Report "
     "that, and do not retry the connect. A TCP connect that times out is a "
     "timeout, not this."),
    ("pinned_key", True,
     "The listener proves in the TLS handshake that it holds the private key "
     "of the certificate in the key file. Trust that certificate and no "
     "other, not the system's CAs either: a listener with a certificate from "
     "one of them would get the token. Check the handshake signature, not "
     "only the certificate: anyone who can connect to the hub gets a copy of "
     "it."),
    ("token_after_pin", True,
     "The token goes out only after that proof, in the upgrade request, "
     "never as TLS early data."),
    ("tls_1_3", True,
     "The connection uses TLS 1.3 or later. Do not fall back to an older "
     "version or to a plain connection, not even for a URL that starts with "
     "`ws://`. A `ws://` URL still means a TLS 1.3 connect to its address; the "
     "scheme never lowers the connection."),
]


def _folder(path: str, mode: str = "0700", **more) -> dict:
    return {"path": path, "kind": "folder", "mode": mode, **more}


def _file(path: str, content: dict | str, mode: str = "0600") -> dict:
    return {"path": path, "kind": "file", "mode": mode, "content": content}


def _link(path: str, to: str, kind: str = "link") -> dict:
    return {"path": path, "kind": kind, "to": to}


_ENDPOINT = {"pid": 4242, "endpoint": "<url>", "api_version": API_VERSION,
             "started_at_ms": 1766620800000}
_KEY = {"token": "<token>", "cert": "<hub cert>"}


def _run(path: str = "run", folder: dict | None = None,
         endpoint: list[dict] | None = None,
         key: list[dict] | None = None) -> list[dict]:
    """Layout of a correct run folder, the given parts in place of its own"""
    return [folder or _folder(path),
            *(endpoint or [_file(f"{path}/endpoint.json", _ENDPOINT)]),
            *(key or [_file(f"{path}/access.key", _KEY)])]


def _connect_case(name: str, rules: list[str], layout: list[dict],
                  reason: str | None = None, server_gets: str = "nothing",
                  client: dict | None = None,
                  server: dict | None = None,
                  listens: bool = True) -> dict:
    """One case, a connect when no reason is given"""
    expect = ({"outcome": "connect", "server_gets": "token"}
              if reason is None else
              {"outcome": "refuse", "reason": reason,
               "server_gets": server_gets})
    return {"name": name, "rules": rules, "layout": layout,
            "client": client or {"run_folder": "run"},
            "server": {"tls": "1.3", "cert": "hub", "signer": "hub",
                       **(server or {})} if listens else None,
            "expect": expect}


def build_connect_cases() -> list[dict]:
    case = _connect_case
    key_file = {"url": "<url>", "key_file": "keys/hub.key"}
    return [
        case("run_folder", ["run_folder"], _run()),
        case("run_folder_readable_by_group", ["run_folder"],
             _run(folder=_folder("run", "0750")), "readable_by_other"),
        case("run_folder_writable_by_group", ["run_folder"],
             _run(folder=_folder("run", "0770")), "writable_by_other"),
        case("run_folder_readable_by_others", ["run_folder"],
             _run(folder=_folder("run", "0705")), "readable_by_other"),
        case("run_folder_writable_by_others", ["run_folder"],
             _run(folder=_folder("run", "0702")), "writable_by_other"),
        case("run_folder_searchable_by_others", ["run_folder"],
             _run(folder=_folder("run", "0711")), "readable_by_other"),
        case("run_folder_is_a_link", ["run_folder"],
             [*_run("real"), _link("run", "real")], "link"),
        case("run_folder_of_another_account", ["run_folder"],
             [_folder("run", owner="other")], "writable_by_other"),
        case("parent_writable_by_others", ["folders_above"],
             [_folder("open", "0757"), *_run("open/run")],
             "writable_by_other", client={"run_folder": "open/run"}),
        case("run_folder_in_sticky_folder", ["folders_above"],
             [_folder("shared", "1777"), *_run("shared/run")],
             client={"run_folder": "shared/run"}),
        case("path_link_in_shared_folder", ["folders_above"],
             [_folder("shared", "1757"), _folder("real"), *_run("real/run"),
              _link("shared/way", "real")],
             "link", client={"run_folder": "shared/way/run"}),
        case("path_link_into_open_folder", ["folders_above"],
             [_folder("open", "0757"), _folder("open/real"),
              *_run("open/real/run"), _link("way", "open/real")],
             "writable_by_other", client={"run_folder": "way/run"}),
        case("path_link_to_follow", ["folders_above"],
             [_folder("real"), *_run("real/run"), _link("way", "real")],
             client={"run_folder": "way/run"}),
        case("access_key_readable_by_group", ["private_files"],
             _run(key=[_file("run/access.key", _KEY, "0640")]),
             "readable_by_other"),
        case("access_key_writable_by_group", ["private_files"],
             _run(key=[_file("run/access.key", _KEY, "0620")]),
             "writable_by_other"),
        case("access_key_readable_by_others", ["private_files"],
             _run(key=[_file("run/access.key", _KEY, "0604")]),
             "readable_by_other"),
        case("access_key_writable_by_others", ["private_files"],
             _run(key=[_file("run/access.key", _KEY, "0602")]),
             "writable_by_other"),
        case("access_key_is_a_link", ["private_files"],
             _run(key=[_file("real.key", _KEY),
                       _link("run/access.key", "real.key")]), "link"),
        case("access_key_second_hard_link", ["private_files"],
             _run(key=[_file("real.key", _KEY),
                       _link("run/access.key", "real.key", "hard_link")]),
             "link"),
        case("access_key_is_a_folder", ["private_files"],
             _run(key=[_folder("run/access.key")]), "not_plain_file"),
        case("access_key_missing", ["private_files"],
             [_folder("run"), _file("run/endpoint.json", _ENDPOINT)],
             "missing"),
        case("endpoint_missing", ["no_hub"],
             [_folder("run"), _file("run/access.key", _KEY)], "no_hub"),
        case("endpoint_readable_by_group", ["private_files"],
             _run(endpoint=[_file("run/endpoint.json", _ENDPOINT, "0640")]),
             "readable_by_other"),
        case("endpoint_writable_by_group", ["private_files"],
             _run(endpoint=[_file("run/endpoint.json", _ENDPOINT, "0620")]),
             "writable_by_other"),
        case("endpoint_readable_by_others", ["private_files"],
             _run(endpoint=[_file("run/endpoint.json", _ENDPOINT, "0604")]),
             "readable_by_other"),
        case("endpoint_writable_by_others", ["private_files"],
             _run(endpoint=[_file("run/endpoint.json", _ENDPOINT, "0602")]),
             "writable_by_other"),
        case("endpoint_is_a_link", ["private_files"],
             _run(endpoint=[_file("real.json", _ENDPOINT),
                            _link("run/endpoint.json", "real.json")]),
             "link"),
        case("endpoint_second_hard_link", ["private_files"],
             _run(endpoint=[_file("real.json", _ENDPOINT),
                            _link("run/endpoint.json", "real.json",
                                  "hard_link")]),
             "link"),
        case("endpoint_is_a_folder", ["private_files"],
             _run(endpoint=[_folder("run/endpoint.json")]), "not_plain_file"),
        case("url_and_key_file", ["key_file_by_path"],
             [_folder("keys", "0755"), _file("keys/hub.key", _KEY)],
             client=key_file),
        case("key_file_readable_by_group", ["key_file_by_path"],
             [_folder("keys", "0755"), _file("keys/hub.key", _KEY, "0640")],
             "readable_by_other", client=key_file),
        case("key_file_writable_by_group", ["key_file_by_path"],
             [_folder("keys", "0755"), _file("keys/hub.key", _KEY, "0620")],
             "writable_by_other", client=key_file),
        case("key_file_readable_by_others", ["key_file_by_path"],
             [_folder("keys", "0755"), _file("keys/hub.key", _KEY, "0604")],
             "readable_by_other", client=key_file),
        case("key_file_writable_by_others", ["key_file_by_path"],
             [_folder("keys", "0755"), _file("keys/hub.key", _KEY, "0602")],
             "writable_by_other", client=key_file),
        case("key_file_below_open_folder",
             ["folders_above", "key_file_by_path"],
             [_folder("keys", "0757"), _file("keys/hub.key", _KEY)],
             "writable_by_other", client=key_file),
        case("key_file_is_a_link", ["key_file_by_path"],
             [_folder("keys"), _file("keys/real.key", _KEY),
              _link("keys/hub.key", "keys/real.key")],
             "link", client=key_file),
        case("key_file_second_hard_link", ["key_file_by_path"],
             [_folder("keys"), _file("keys/real.key", _KEY),
              _link("keys/hub.key", "keys/real.key", "hard_link")],
             "link", client=key_file),
        case("key_file_is_a_folder", ["key_file_by_path"],
             [_folder("keys"), _folder("keys/hub.key")],
             "not_plain_file", client=key_file),
        case("key_file_missing", ["key_file_by_path"],
             [_folder("keys")], "missing", client=key_file),
        case("key_file_not_json", ["key_file_content"],
             [_folder("keys"), _file("keys/hub.key", "not a key file\n")],
             "not_a_key_file", client=key_file),
        case("access_key_not_json", ["key_file_content"],
             _run(key=[_file("run/access.key", "not a key file\n")]),
             "not_a_key_file"),
        case("access_key_two_certificates", ["key_file_content"],
             _run(key=[_file("run/access.key",
                             {"token": "<token>",
                              "cert": "<hub cert><other cert>"})]),
             "not_a_key_file"),
        case("access_key_token_with_line_break", ["key_file_content"],
             _run(key=[_file("run/access.key",
                             {**_KEY, "token": "<token>\r\nX-Added: 1"})]),
             "not_a_key_file"),
        case("run_folder_missing", ["no_hub"], [], "no_hub"),
        case("nothing_listening", ["no_hub"], _run(), "no_hub",
             listens=False),
        case("server_with_another_key", ["pinned_key", "token_after_pin"],
             _run(), "not_the_hub", "hello",
             server={"cert": "other", "signer": "other"}),
        case("server_replays_hub_cert", ["pinned_key", "token_after_pin"],
             _run(), "not_the_hub", "hello", server={"signer": "other"}),
        case("server_tls_1_2_only", ["tls_1_3"],
             _run(), "no_secure_connection", "hello",
             server={"tls": "1.2"}),
        case("url_with_ws_scheme", ["tls_1_3"],
             [_folder("keys"), _file("keys/hub.key", _KEY)],
             client={**key_file, "url": "ws://<address>"}),
    ]


def check_connect_cases(cases: list[dict]) -> None:
    """Refuse cases that name no rule or reason, and a rule none proves"""
    rules = {rule for rule, _, _ in CONNECT_RULES}
    names, proven, refused = set(), set(), set()
    for case in cases:
        name, expect = case["name"], case["expect"]
        if name in names:
            raise ContractError(f"connect case {name}: name twice")
        names.add(name)
        if not case["rules"] or not rules.issuperset(case["rules"]):
            raise ContractError(f"connect case {name}: unknown rule")
        if expect["server_gets"] not in CONNECT_SERVER_GETS:
            raise ContractError(f"connect case {name}: unknown server_gets")
        proven.update(case["rules"])
        if expect["outcome"] == "refuse":
            if expect["reason"] not in CONNECT_REASONS:
                raise ContractError(f"connect case {name}: unknown reason")
            refused.update(case["rules"])
    for rule, security, _ in CONNECT_RULES:
        if rule not in (refused if security else proven):
            raise ContractError(f"connect rule {rule}: no case proves it")


def build_connect() -> dict:
    cases = build_connect_cases()
    check_connect_cases(cases)
    return {"format": CONNECT_FORMAT,
            "rules": [{"id": rule, "security": security, "text": text}
                      for rule, security, text in CONNECT_RULES],
            "reasons": CONNECT_REASONS,
            "server_gets": CONNECT_SERVER_GETS,
            "cases": cases}


CONTRACTS_MD = ROOT / "docs" / "CONTRACTS.md"
CONNECT_MD_BEGIN = "<!-- generated: connect rules, tools/build_contract.py -->"
CONNECT_MD_END = "<!-- end generated: connect rules -->"


def render_connect_tables() -> str:
    """Markdown rows of every rule and case (the CONTRACTS.md block)"""
    connect = build_connect()
    lines = ["", "| Rule | Security | What a client does |", "|---|---|---|"]
    for rule in connect["rules"]:
        security = "yes" if rule["security"] else "no"
        lines.append(f"| `{rule['id']}` | {security} | {rule['text']} |")
    lines += ["", "| Case | Rule it proves | Outcome | Server gets |",
              "|---|---|---|---|"]
    for case in connect["cases"]:
        rules = ", ".join(f"`{rule}`" for rule in case["rules"])
        expect = case["expect"]
        outcome = (f"refuse, `{expect['reason']}`" if "reason" in expect
                   else expect["outcome"])
        lines.append(f"| `{case['name']}` | {rules} | {outcome} | "
                     f"`{expect['server_gets']}` |")
    for title, meanings in (("Reason", connect["reasons"]),
                            ("Server gets", connect["server_gets"])):
        lines += ["", f"| {title} | Meaning |", "|---|---|"]
        lines += [f"| `{word}` | {text} |" for word, text in meanings.items()]
    return "\n".join(lines) + "\n"


def render_contracts_md(text: str) -> str:
    """CONTRACTS.md text with the block between the markers regenerated"""
    return _render_block(text, "docs/CONTRACTS.md", CONNECT_MD_BEGIN,
                         CONNECT_MD_END, render_connect_tables())


ERRORS_MD = ROOT / "docs" / "ERRORS.md"
ERRORS_MD_BEGIN = "<!-- generated: error table, tools/build_contract.py -->"
ERRORS_MD_END = "<!-- end generated: error table -->"


def render_error_table() -> str:
    """Markdown rows of every code (the generated ERRORS.md block)"""
    lines = []
    for entry in ERRORS:
        lines += ["", f"### {entry['code']} `{entry['name']}`", "",
                  entry["message"], "",
                  "| Reason | Condition | Action | Uncertain | Members | "
                  "Origin |",
                  "|---|---|---|---|---|---|"]
        for row in entry["reasons"]:
            members = ", ".join(
                f"`{m['name']}`" + (" (required)" if m["required"] else "")
                for m in row["members"])
            older = " (older Hubs only)" if row.get("older_hubs") else ""
            lines.append(
                f"| `{row['reason']}`{older} | {row.get('condition', '')} | "
                f"`{row['action']}` | {row['uncertainty']} | {members} | "
                f"{row.get('origin', '')} |")
    return "\n".join(lines) + "\n"


def render_errors_md(text: str) -> str:
    """ERRORS.md text with the block between the markers regenerated"""
    return _render_block(text, "docs/ERRORS.md", ERRORS_MD_BEGIN,
                         ERRORS_MD_END, render_error_table())


def _render_block(text: str, where: str, begin: str, end: str,
                  block: str) -> str:
    if text.count(begin) != 1 or text.count(end) != 1:
        raise ContractError(f"{where} needs each table marker once")
    head, rest = text.split(begin)
    if end not in rest:
        raise ContractError(f"{where} table end marker before begin")
    _, tail = rest.split(end)
    return head + begin + "\n" + block + "\n" + end + tail


def dump(path: pathlib.Path, obj: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(obj, sort_keys=True, indent=2) + "\n"
    path.write_text(text, encoding="utf-8", newline="\n")


def main() -> int:
    dump(CONTRACTS / "openrpc.json", build_openrpc())
    for fname, schema in build_standalone_schemas().items():
        dump(SCHEMAS / fname, schema)
    for name, msg in build_fixtures().items():
        dump(FIXTURES / f"{name}.json", msg)
    dump(CONTRACTS / "connect.json", build_connect())
    for page, render in ((ERRORS_MD, render_errors_md),
                         (CONTRACTS_MD, render_contracts_md)):
        page.write_text(render(page.read_text(encoding="utf-8")),
                        encoding="utf-8", newline="\n")
    print("wrote openrpc.json, %d schemas, %d fixtures, %d connect cases"
          % (len(build_standalone_schemas()), len(build_fixtures()),
             len(build_connect_cases())))
    return 0


if __name__ == "__main__":
    sys.exit(main())
