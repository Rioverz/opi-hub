# OPI contract policy

What is contract in OPI 1.x, how it may change, and who decides.
Lines that state the code's behaviour hold at the last commit that changed this file; each change to such a fact
updates this file in the same commit.

**Read this first:**
- Contract is the hub's JSON-RPC surface, its error codes and reasons, the `hub.negotiate` budget fields, the MCP
  tools, the CLI machine surface and the files the hub writes, among others; section 1 has the full list.
  Error-message prose is not contract.
- The exact hub and worker shapes come from `tools/build_contract.py`; this file sets policy and says which source wins
  (section 6).
- Version numbers follow section 2: a patch adds no public surface, a minor adds compatible surface, a major breaks.
- Only the maintainers decide a minor or major change (section 5).

## 1. What is contract

Contract, within 1.x:
- **opi-hub JSON-RPC:**
  - Covers methods, request and result shapes, events, error codes, error names, each code's reason rows (reason,
    action, uncertainty rule, members) and documented meanings.
  - OpenRPC currently enumerates this surface through its deterministic generator
    (the opening docstring of `tools/build_contract.py`).
- **Errors:**
  - Code, name, reason rows and semantic cause are contract. Every hub error carries `data.code` (the reason),
    `data.action` (the next safe step) and `data.target_state_uncertain`; [ERRORS.md](ERRORS.md) holds the table and
    the rules.
  - Error-message prose is internal.
- **`hub.negotiate` budgets:**
  - Field names, units, meanings and side effects are contract.
  - Measured numeric values may change without an API-version bump.
- **MCP:**
  - Tool names, descriptions that affect use, argument schemas, result schemas and tool error categories.
  - Addresses and values in results are `0x` hex strings. A single address or value has 8 digits when it fits in
    32 bits, else 16; memory words (`opi_memory_read` `words`, `opi_debug_run_until` `word`) are padded to the access
    width, 2, 4 or 8 digits. `opi_memory_read` `data` is hex bytes without `0x`, and addresses inside events,
    refusals and session status stay as the hub sends them. An address argument (`address`, `base_address`,
    `until.address`, `until.at_least`, `control_block`) is a JSON integer 0 or more, or a string `0x` (or `0X`)
    and 1 to 16 hex digits; anything else is refused (today: `opi-mcp/docs/tools.md`, "Results" and
    "Address arguments"; `opi-mcp/src/tools/address.rs`, `hex_value`, `hex_words` and `Address`).
- **CLI:**
  - Options, environment-variable and config-file names and meanings, machine JSON/JSONL, the schema identifier and
    exit codes (today: `opi-cli/docs/configuration.md`, "Variables and files"; `opi-cli/docs/errors.md`,
    "The JSON document" and "Error names"; `opi-cli/docs/exit-codes.md`).
  - Ordinary human-readable output is not contract.
- **opi-hub config file:** `hub-config.json` in the hub data folder (the state folder), JSON. Its key
  `logging.session_files.max_total_bytes` is the session files' total size limit in bytes, an integer of at least
  8 MiB (default 2 GiB without the file). Its key `recovery.reattach_tries` is the re-attach tries after a link loss,
  an integer from 1 to 5 (default 1). Reading is strict: an unknown key, a bad value or bad JSON refuses the start
  (today: `docs/session-files.md`, "Size limit" and "Change the limit"; `docs/run.md`, "Re-attach after a link
  loss").
- **Session files:** the folder, file names, header `format` and reader rules in section 10.
- **opi-hub discovery and connection:** the default address or socket, the Origin policy, the discovery file, and how a
  client finds or starts the hub (today: `opi-cli/docs/configuration.md`, "Which hub" and "Auto-start").
- **GDB server:** the supported packets and their observable meanings.
- **Values the debug engine owns:** target names, the user-target YAML schema, register names, which probes it
  detects, and the USB facts it reports for a probe (its serial text and interface number).
  - They come from the debug engine version pinned in each release.
  - OPI does not promise them across a debug engine update.
  - A change to one of them is listed in the release notes with a migration line.
  - The hub takes a target name when the debug engine's name lookup takes it, unless two variants hold it as a
    package name, and answers with the `target.list` spelling.
  - OPI's own rules on such a value stay contract, for example the static checks OPI runs on a user target file
    before an erase or program.
  - A saved 1.0 user-target file that stops loading after a debug engine update is therefore not an OPI breaking
    change.
- **Probe kinds and selectors:**
  - OPI owns the selector format (`usb:<vid>:<pid>:<serial or ->:<interface or ->`, each id four lowercase hex
    digits, built by `usb_selector` in `crates/opi-probe-rs-worker/src/discovery.rs`) and the meaning of each published
    `kind`. The format is published for people to read. A client compares a selector as a whole string and passes it
    back; it does not build or take one apart (the schema's "opaque").
  - OPI keeps its mapping from the probe type the debug engine reports to a named kind through 1.x, so a probe
    keeps its named kind while the debug engine reports the same probe type for it
    (`probe_protocol` in `crates/opi-probe-rs-worker/src/discovery.rs`,
    `kind` in `crates/opi-hub/src/records.rs`). A probe listed as `other` may move to a named kind (the schema's
    rule). Tests pin the mapping
    (`the_capability_names_the_probe_protocol_probe_rs_reports` in `crates/opi-probe-rs-worker/src/tests.rs`,
    `probe_list_names_each_probe_by_its_kind`, `a_session_status_names_the_kind_of_its_probe` and
    `a_state_change_names_the_kind_of_the_sessions_probe` in `crates/opi-hub/src/rpc/tests.rs`).
  - The same probe gives the same selector on the same PC and OPI release, as long as the probe's identity and
    how it is listed do not change. A selector may match more than one probe when the probe reports no serial.
  - The serial text and the discovery results inside a selector belong to the debug engine (the bullet above).

Internal:
- **Worker IPC:**
  - Internal but exactly versioned; a mismatched version is refused.
  - The current value is `WORKER_IPC_VERSION` in `crates/opi-protocol/src/version.rs`.
  - The OpenRPC file shows it as `x-worker-ipc-version` for diagnosis only; that key is not contract.
- **Rust crates:**
  - A published crate follows Rust semantic versioning for all public types and functions.
  - No OPI Rust crate is published for 1.0, so every current crate API is internal for that release.
  - `opi-protocol` and `opi-client` may first be published in a later 1.x release, after an export and
    source-compatibility audit. Publishing them later does not break the 1.0 archive contract.
- **`publish = false`:** every internal crate must carry it (section 7).

## 2. Version numbers

| Counter | First public release | Note |
|---|---|---|
| Product/package | `1.0.0` | distinct from the opi-hub API counter |
| opi-hub API | `1.0.0` | today `0.3.0` (`RPC_API_VERSION` in `crates/opi-protocol/src/version.rs`) |
| Worker IPC | an integer; the current value is `WORKER_IPC_VERSION` (`crates/opi-protocol/src/version.rs`) | internal; never presented as a product version |
| CLI machine output | `opi-cli/1` | its own schema identifier; does not inherit the hub API number |
| MCP | none of its own | the `opi-mcp` package version identifies its released surface |

- **Negotiation:**
  - Before 1.0, `hub.negotiate` accepts only the current compatible pre-1.0 minor.
  - From 1.0 onward it accepts syntactically valid three-part versions with the same major
    (`api_compatible` in `crates/opi-protocol/src/version.rs`).
  - It always reports accepted, api_version and min_client_api_version. An accepted reply may also advertise per-method
    budgets and `start_within: true`, which says the hub honours a request's `start_within_ms`.
- **Patch:** compatible bug, safety, documentation and performance fixes. It adds no new public surface.
- **Minor:**
  - May add backward-compatible methods, optional fields, output enum or event values, CLI options, MCP tools or
    capabilities.
  - May not change existing meanings.
- **Major:** required for:
  - removing or renaming contract elements;
  - making an optional input required;
  - changing an existing meaning or default incompatibly;
  - narrowing supported valid use without an approved fix or safety exception.
- **When values change:**
  - Development versions stay until the release change. That change edits every release value, and someone other
    than its author checks them against the declared class before it is committed.
  - The release change sets `1.0.0` through unpublished candidates, which may be rebuilt freely.
  - The first public artifact is `1.0.0`; `1.0.1` is not a substitute for an unreleased `1.0.0`.
- **Installation:** the per-platform archive that has passed its release tests is the only supported 1.0
  installation. `cargo install --git` is a
  developer note, not a supported user installation.

## 3. Compatibility inside 1.x

- **Strict inputs:** opi-hub request members, MCP arguments and CLI machine-input schemas reject unknown fields
  where silent acceptance could conceal a typo or an unsafe instruction. Example:
  `HubNegotiateParams` in `crates/opi-protocol/src/version.rs`.
- **Tolerant outputs:**
  - Clients ignore unknown result and event members, and preserve or safely handle unknown output enum and event
    values.
  - Output enums and event kinds may grow in a minor. An old reader keeps the raw unknown value, or fails closed for a
    safety decision; it never misclassifies it as a known value.
- **Growth:** new request members in a minor are optional and default to the old behaviour. New response members are
  optional and appended. The request envelope's optional `start_within_ms` (a whole number of ms, counted from when
  the hub reads the request) is one: a request for any `debug.*` method, `session.detach`, `flash.program`,
  `flash.erase` or `rtt.write` that the hub has not started by then is refused -32012 `operation_in_flight` and
  never reaches the worker; other methods ignore it; absent, `null` or too large for the hub's clock, nothing
  changes.
- **Error codes:** a code may gain another cause only when that cause is semantically equivalent for client recovery
  and user action. A new cause is a new reason row with its own action; one that needs a different recovery gets a
  new code.
- **Defaults:** existing defaults are contract. Changing one is major, unless the old value violated the written
  contract or the value is explicitly documented as measured or tunable.
- **Old and new clients:**
  - An old client may use a newer same-major opi-hub and tolerates additive output.
  - A new client inspects the hub version, capabilities and budgets, and omits unsupported methods or members.
  - The absence of an optional capability or method means "unsupported". The client degrades, uses the older path, or
    gives a typed incompatibility; it does not send and hope.
- **Install unit:**
  - A hub and its workers install atomically from one archive.
  - Mixed worker and build versions are refused.
  - Separately versioned compatible CLIs and other clients are allowed.
- **Deprecation:**
  - Marked in the authoritative schema or docs and in the release notes.
  - User-visible CLI use warns on stderr. RPC replies do not gain an ad-hoc warning field.
  - A deprecated item stays for at least one complete minor release and six months, whichever is longer, and is
    removed only in the next major.
- **1.0 ships only archives.** crates.io publication, `#[non_exhaustive]`, downstream Rust compile fixtures and the
  public-export audit move to the first later crates.io publication.
- **Until automated compatibility gates exist,** a written specification of each contract change, checked by
  someone other than its author, is the semantic barrier.

## 4. Fix versus behaviour change

- **Written contract**, in descending authority: this file, the rest of the public documentation, `--help`. A patch
  fix restores behaviour the written contract promises.
- **If nothing authoritative describes the behaviour,** changing observable behaviour is not automatically a fix. It
  is classified minor or major, unless the implementation is plainly impossible, unsafe or internally inconsistent.
- **A bug users may depend on:**
  - It is still a fix when it contradicts the written contract.
  - The maintainers decide whether compatibility requires preserving or deprecating it.
  - The release note names the relied-on behaviour and the ruling.
- **Timing, patch:** the change stays inside the advertised budget and preserves timeout, ordering, retry,
  target-state and side-effect semantics. Every changed value is measured and its side effects recorded
  by the maintainers.
- **Timing, breaking:**
  - An operation can now time out, refuse, mutate, recover or acknowledge at a materially different contract point.
  - Changing only an advertised tunable numeric budget is not breaking.
- **Safety:**
  - A correction that refuses previously allowed behaviour may be a patch when it enforces an existing safety
    invariant.
  - A new safety policy is normally minor or major. A maintainer-approved emergency patch path exists, with an
    explicit release note.
- **Outcome changes:** success becoming an error, an error becoming success, or an error code changing is breaking,
  unless it restores the written contract. Section 3's semantic-equivalence rule governs new causes.
- **What a patch may change:**
  - May: CLI human prose, log lines and RPC error prose.
  - May not: CLI JSON/JSONL, exit codes, stable names and documented machine fields.
- **Debug engine updates:** classified by OPI's resulting observable behaviour, not by the upstream label. The
  affected flash, attach, debug, timing, recovery and hardware tests pass before release.
  Values that the debug engine owns follow the section 1 bullet on them.
- **Hardware:**
  - Making one supported probe or chip match the written cross-hardware contract is a fix, if other supported
    hardware remains conformant.
  - Intentional hardware-specific behaviour is documented and classified normally.
- **Maintainers' ruling plus a release-note entry, always:** for an ambiguous classification, a depended-on bug, an
  emergency safety exception, and any proposed major break.

## 5. Authority and gates

**How a change is made:**
- A contract change is first proposed and specified in writing, in public: in the issue or pull request that
  proposes it.
- Someone other than its author checks the specification against the code, and later reviews the diff.
- The change is then implemented and verified.
- A maintainer makes the final commit.
- The same chain applies to:
  - opi-hub/OpenRPC;
  - worker IPC;
  - CLI machine output;
  - MCP schemas;
  - timing values and their side effects.

**Who decides:**
- A patch fix the written contract already requires goes through the chain above.
- Ambiguous fixes and every minor or major contract decision require an explicit maintainer ruling.
- These always require explicit maintainer approval:
  - changed meanings or defaults;
  - removals;
  - emergency safety exceptions;
  - release compatibility policy.
- Only the maintainers authorize releases, tags, registry publication and public release artifacts.
- The release change edits the version values. Someone other than its author checks them against the declared
  patch, minor or major class.

**What a contract change must do:**
- regenerate schemas and fixtures where applicable;
- pass deterministic drift checks;
- run the relevant compatibility and timing tests;
- update the release notes;
- carry the correct version change.

**Gates.** A gate with no enforcing check is "not enforced", never assumed. Until automatic semantic-diff checking
lands, the written specification and its independent check are the manual semantic-version barrier.

| Gate | When | Enforcing check today |
|---|---|---|
| Specification review on a contract change | every change | not enforced: no repository rule requires a review |
| opi-hub/OpenRPC schemas and fixtures regenerated, zero drift | every change | enforced: `tools/validate_contract.py` `check_deterministic` re-renders and compares byte for byte. It runs in the hosted Linux suite (`.github/workflows/linux-suite.yml`, the `validate_contract.py` step) and in the mock lane (`tools/hub_tests/mock.py`) |
| CLI and MCP baselines unchanged or deliberately updated | every change | partly enforced: opi-cli and opi-mcp each run their baseline test (`tests/baseline.rs`) in pull-request CI; no complete baseline yet |
| Compatibility and timing tests run | every change | not enforced as a gate |
| Release notes updated, with class and maintainer ruling linked | every change | not enforced |
| Version values match the declared class; one version everywhere | every change | partly enforced: `tools/validate_contract.py` compares the generator's API, JSON-RPC and worker IPC versions with the constants in `crates/opi-protocol/src/version.rs`, and release packaging refuses differing crate versions; hand-written fixture versions are not compared, and the class rule is not enforced |
| Class/ruling fields and linkage, complete CLI/MCP baselines, release-note gate, version consistency of hand-written fixture versions and the class rule | added before 1.0 | not enforced (to be built) |
| 1.0 cross tests: synthetic older and newer messages, frozen release candidate in place of a prior 1.x archive | before 1.0 | not enforced (to be built) |
| Automatic semantic diff and version-bump check; tests against real prior archives | after 1.0 | not enforced; needs a released baseline |

## 6. Source of truth and precedence

- **This file** is the policy and source-map authority. It says:
  - what is contract;
  - the compatibility rules;
  - who may change it;
  - which lower source owns each exact value.
- **On a conflict,** this file's policy selects the lower source that wins. Unresolved conflicts block release rather
  than being resolved silently.
- **Rust conforms to the exact machine shapes below.** Implementation does not silently redefine the public contract.
- **Archives:** a released version's archived contract and fixtures are immutable permanent baselines.

| Value | Owner (exact authority) | Copies |
|---|---|---|
| opi-hub/OpenRPC methods, params, results, events, error codes and names, reason rows and actions | [tools/build_contract.py](../tools/build_contract.py) | generated OpenRPC, schemas and fixtures under `contracts/` (deterministic copies) |
| Worker IPC machine shapes and version | [tools/build_contract.py](../tools/build_contract.py) | the API, JSON-RPC and worker IPC literals in `crates/opi-protocol/src/version.rs` are duplicated in `tools/build_contract.py`, and `tools/validate_contract.py` compares all three |
| Non-schema semantics, invariants and rationale | the public page that states it, one page per value; other pages link to it. [ERRORS.md](ERRORS.md) for error meaning; for timing, the row below | none |
| Timing values and side effects | the implementation; the public form is the budgets `hub.negotiate` reports | budgets reported by `hub.negotiate`. Undocumented timing behaviour is not contract merely by existing in code |
| CLI machine surface | the released CLI baseline | CLI source definitions generate or are checked against it |
| MCP tool surface | the released MCP baseline | MCP source definitions generate or are checked against it |
| Error-message prose | internal (sections 1 and 4) | none |

- **Until the CLI and MCP baselines exist,** section 3's manual barrier applies.
- **`build_contract.py`'s self-description** (the opening docstring of `tools/build_contract.py`) is the exact
  definition of the current hub/OpenRPC and worker-IPC machine shapes; this file governs policy, precedence and
  compatibility.
- **Version values:** development versions stay unchanged until the release change (section 2).

## 7. Changes to the 1.0 surface

Each is a contract fact of 1.0.

- **`client_id`:**
  - Every display-only `client_id` is optional.
  - Connection identity, not `client_id`, remains the authority.
- **`current_operation`:** removed from `SessionStatus` in 1.0. It may return later as an optional field.
- **Memory reads and writes:** a session's advertised max_memory_block_bytes is enforced, and opi-hub's absolute maximum stays
  16 KiB. A write's data is at least 1 byte; an empty write is `InvalidParams`.
- **Named target with the wrong core:** when the chip's CPUID shows another kind of core (v6-M, v7-M or v7E-M, v8-M)
  than the named target has, `session.attach` still succeeds and the session target carries `identity_warning`
  `core_mismatch`. A target from a user target file keeps `identity_unverified` instead. The check does not catch a
  wrong chip with the same kind of core, and it is silent when the CPUID cannot be read or names a core opi-hub does
  not know.
- **Halt reason after a program:**
  - A successful program whose reset or run actually occurred preserves the real startup halt reason.
  - Erase, failed program and halt-after-program retain their existing meanings.
  - An erase that keeps the core reports the status as read; a fallback erase reports `reset`; programs keep reporting
    the cached flash-routine breakpoint as a halt.
  - A failed run reset after a program answers -32028 while the status still reads `reset`.
  - A program whose verify or run reset failed reports the status as read; a program asked to halt reports `reset`.
- **Debug info (`debug.load_debug_info`, added in 0.3.0):**
  - The call sends one ELF file, inline as `elf` or as an `upload` of the connection (exactly one of the two); the
    session's worker parses its debug info and keeps it for later calls. The result reports elf_bytes, the length of
    the file the worker read. A load uses its upload up; after a refusal the upload stays.
  - The session keeps one: a later load replaces it, and a file that cannot be parsed is refused -32012
    (`invalid_debug_info`) and leaves the one loaded before in place.
  - It is gone after `session.detach`, and a restarted worker holds no debug info: load it again.
  - opi-hub does not compare the ELF with the target's flash. A client loads the ELF of the image the target runs;
    an ELF of another build gives wrong answers, not an error.
  - While a client holds the control lease only that client may call it; with no holder it runs as a one-shot. It
    reads nothing from the target.
- **Call stack (`debug.stack_trace`, added in 0.3.0):**
  - The call walks the stack of the halted core with the debug info `debug.load_debug_info` loaded, at most
    `max_frames` frames (1 to 256, default 64). Frame 0 is the current pc, each next frame its caller; an inlined
    call gives one frame per inlined function, innermost first. On Arm cores it reads registers and stack memory
    only.
  - Function names, file paths and the texts that end a walk are the debug engine's, passed on as given. On a
    Cortex-M fault the handler frame's text may name one cause where `FaultStatus` lists every set bit.
  - `truncated` is true when the walk reached `max_frames`, so also for a stack exactly `max_frames` deep, and when
    frames were dropped to keep the reply under its size bound. A function name or file over 1 KiB is cut and ends
    with ` [cut]`.
  - With no debug info loaded it is refused -32012 (`no_debug_info`); a core that is not halted (running, sleeping,
    locked up or unknown) is refused -32012 (`core_not_halted`): halt it first.
  - A walk may end early, for example on a link lost in the middle of it; the last frame may carry the debug
    engine's text. After a lost link the session's next command reports the loss.
  - An ELF of another build than the one the target runs gives a wrong stack, not an error.
  - Any connection on the session may call it, with or without the control lease.
- **Uploads (`upload.create`, `upload.append`, `upload.discard`, added in 0.3.0):**
  - A file larger than one request goes to opi-hub in pieces. `upload.create` opens an empty file for the connection
    and answers its `upload_id`; each `upload.append` writes one base64 piece at the file's end, its `offset` naming
    the length before the piece; `upload.discard` closes it.
  - `flash.program` takes `upload` in place of `image`, and `debug.load_debug_info` takes it in place of `elf`; a
    call names exactly one of the two, else -32602. The flash leaves the upload open, so a resend with
    `accept_failed_checks` names it again; a successful load uses it up.
  - An upload is known only on the connection that made it; another connection's upload, a discarded one and a used
    up one all read as unknown, -32602. One connection holds at most 4 open uploads; a fifth create is -32602.
  - A wrong `offset` or `data` that is not base64 is -32602 and writes nothing. A file that cannot be made or written
    is -32012 (`image_staging_failed`), and a failed piece leaves the file as it was.
  - The uploads of a connection go when it ends. An upload's file outlives its connection only while a command
    started with it runs.
  - A piece is `UPLOAD_PIECE_BYTES` (1 MiB) of the file, about 1.4 MB as a request, so opi-hub holds about one
    piece of a file at a time. Each `upload.append` has the short call budget (21 s), so the slowest usable link is
    about 67 kB/s. The three methods need no session and no lease.
- **Semihosting console (`semihosting.read` and the `semihosting` attach option, added in 0.3.0):**
  - `session.attach` with `semihosting: true` has the session's worker answer the firmware's console calls while a
    client's `debug.run`, `debug.reset` or a program with a run reset runs the core; the client sees no breakpoint
    halt. An attach to a running core counts as a run. A halt, step, reset halt, erase or program with a halt reset
    ends that until the next run, and the next run or step first answers the call the core stands on. A PC written
    away from the call drops it; a PC written back to the same call still has it answered on the next run. A join
    keeps the first attach's option and is refused -32602 when it asks for `true` in a session attached without it.
  - Served: `SYS_WRITE0` and `SYS_WRITEC` (to stdout), `SYS_OPEN` of `:tt` for writing (stdout) or appending (stderr),
    `SYS_WRITE` and `SYS_CLOSE` on those two, `SYS_TIME` (the host's time), `SYS_EXIT` and `SYS_EXIT_EXTENDED`.
    Also `SYS_OPEN` of `:semihosting-features` for reading, and `SYS_FLEN`, `SYS_READ`, `SYS_SEEK` and `SYS_CLOSE` on
    it: five bytes that offer `SYS_EXIT_EXTENDED` and stdout and stderr as `:tt` opens.
  - Every other call is not served: the firmware goes on with whatever the debug engine left as the result, often -1,
    and `unsupported` counts the call. That covers host files, console input, the command line, `errno`, `clock()`,
    `isatty()`, the file length of the console and the heap information of librdimon's own start-up code
    (rdimon-crt0), which can then set up a wrong stack or heap: use the board's start-up code. Armv8-A cores and
    vendor calls are not served either.
  - Firmware that opened its console before the attach gets its `SYS_WRITE` text served only after it opens the
    console again, usually after a reset. `SYS_WRITE0` and `SYS_WRITEC` text arrives at once.
  - `semihosting.read` reads like `rtt.read`, with text of one stream (`stream`) and `stopped: "epoch"` when the next
    text is of the other stream. Bytes that are not UTF-8 become U+FFFD. A session without the option is refused
    -32602.
  - A firmware exit halts the core with stop reason `semihosting_exit`, and `exit` carries it. Only a nonzero
    application exit sent with `SYS_EXIT_EXTENDED` carries `exit_status`; `exit(0)` is a plain success. newlib and
    picolibc send `SYS_EXIT_EXTENDED` once the features file offers it, so `exit(1)` gives `success: false` and
    `exit_status: 1`. A program that sends plain `SYS_EXIT` (older newlib) reports every application exit as
    `success: true`.
  - `exit` is the exit of the current run. A reset, run, step, program or erase clears it, and so does the board's
    reset button once a status poll sees it, on Cortex-M only. The text and `unsupported` last as long as the session.
    The text of the next run follows the last run's with no mark between them.
  - After a detach the firmware's next semihosting call faults, as no debugger answers it. After a new attach, reset
    the core.
  - Limits of the debug engine:
    - After a step at a call, the next run can give that call's text twice.
    - After a step that ends on a call, the next run can lose that call. A lost open of `:tt` loses the rest of that
      stream until the next open.
    - After an exit and the board's reset button, the core halts at the next call, reported as `reset` (or
      `breakpoint` when a status poll saw it running first). The next `debug.run` serves that call and the rest.
    - A core that restarts on its own (the reset button, a watchdog or a firmware reset) and halts at the same
      call within one status poll is reported with the kept call, so a new exit there can show the old exit status.
    - A halt sent at the moment a call arrives can lose that call.
    - With the core halted on a call, calling a function from GDB (`call f(x)`) works, but the firmware's call is then
      lost: the next run does not answer it, and `unsupported` goes up by one. After a lost open of `:tt`, reset and run
      again to get that stream back.
  - The option slows a halt, run or step by one status read. Use a probe clock of 500 kHz or more, so that the largest
    write fits in one status poll.
  - Firmware built for semihosting is for debug sessions only: with no debugger its first call faults.
- **Request size:** one request message is at most 16 MiB (16,777,216 bytes of JSON text), for every method. Base64
  grows bytes by 4/3, so the `image` of `flash.program` and the `elf` of `debug.load_debug_info` hold about 12 MiB.
  A larger file goes in pieces as an upload.
  opi-hub ends a connection that sends a longer message without reading it; opi-client refuses such a call before it
  sends anything, and the connection stays usable.
- **What a program erases:** a program erases every flash sector the image touches, whole, and then writes the image.
  Bytes in those sectors that the image does not cover read as erased afterwards, so settings, a bootloader or other
  data that share a sector with the image are erased with it.
- **Keeping the other bytes of a sector:** `flash.program` takes the optional boolean `restore_unwritten` (default
  false), probe-rs's `--restore-unwritten`. With it true the bytes of each erased sector that the image does not
  cover are read first and written back; a sector whose old bytes cannot be read then fails the program. The kept
  bytes live only in host memory between the erase and the write: a program that fails after its erase starts loses
  them, and a retry does not bring them back. They are read with the core running, so firmware that writes flash
  meanwhile can lose that write; halt the core first. A target whose flash erases only the whole chip refuses
  `restore_unwritten: true` -32012 (`data.code` `unsupported_operation`) before anything is erased (a check that
  goes when probe-rs refuses it itself). A value that is not a boolean or null is refused -32602 (null reads as
  false). An additive change: an older hub refuses the param as unknown.
- **Other probe-rs options of a program:** `flash.program` takes `preverify` (compare each sector with the image
  first, and skip those that match), `disable_double_buffering` (for a program that times out) and `skip_sections`
  (names of ELF sections not to write; the result's `warnings` say what became of each name). Their defaults are
  probe-rs's: off, off and none. `reset` is `run` (the default) or `halt`, which leaves the core halted at the reset
  vector. A compare sends `flash.progress` with the stage `compare`. `bytes_written` counts the whole image, skipped
  sectors included.
- **Erasing a range:** `flash.erase` takes `start` and `end` (`end` is the first address after the range) with region
  `main`. The sectors the range touches are erased whole, and the result's `warnings` name them. The range must lie in
  main flash. `restore_unwritten: true` reads the bytes of those sectors outside the range first and writes them back.
  The erase token carries the same `range`, so a token for one range never erases another, nor the whole region. With
  no range the erase is as before.
- **Chip erase and full erase:** `flash.program` takes `chip_erase` (probe-rs's `--chip-erase`): the whole chip is
  erased before the write, and it is refused -32602 with `restore_unwritten` or `preverify`. It needs the erase token
  of a full erase (below); no other program takes one. Where a flash algorithm the image needs has no chip erase,
  probe-rs erases by sector and the result's `warnings` say so. `flash.erase` takes `erase_all` with region `main` and
  no range: every flash region with an algorithm is handed to its erase, data flash and second banks included. The
  status lists the regions in `erase_all_regions` before anything is erased, with `erasable: false` on a region with no
  algorithm, which is not touched, and on OTP, which is handed over but which an erase does not clear. The result's
  `warnings` name the regions handed over, those erased by sector, OTP and those with no algorithm. The erase token
  repeats the list as `erase_all`, so it covers exactly what the user was shown, and no other token passes a full erase.
- **Time of a chip erase:** a chip erase is silent, so the hub times these two by the status's `chip_erase_step_ms`
  plus the usual margin. It is the time probe-rs itself allows: the sector erase timeout times the sectors, at least
  300 s, summed over the flash algorithms. A target that can only erase the whole chip reports it as `flash_step_ms`
  too, because every program there starts with one.
- **A program whose run reset failed:** the success it answered becomes -32028 `FlashResetFailed`, a breaking outcome
  change allowed under 0.1.0, where every client moves with the hub pin (opi-cli and opi-mcp follow).
- **A full worker queue at attach:** its -32015 answer takes `worker_busy`, the word `target.resolve` gives, and the
  -32015 `queue_full` word is removed; -32024 `queue_full` stays declared for the worker's queue. A data-word change
  allowed under 0.1.0; no RPC path reaches a full worker queue today. -32024's live sender is the busy-wait cap: a call
  with `start_within_ms` that would wait behind a running command while 16 such calls already wait on its session is
  refused `queue_full` at once, never started.
- **`session.operation` `error_code`:** an optional integer, present only on
  the terminal event of a failed operation, the one that carries `error`. It is the hub's stable error
  classification: the JSON-RPC code from ERRORS.md that the call's reply carries. It is not a CLI exit code and never
  a raw debug engine, OS or platform number. A client maps it through its own table; an event without it, or with a code
  the client does not know, gives no classification.
- **`SessionId`:**
  - Its Rust representation is private, and its wire form is unchanged.
  - This is internal hardening, not a published-crate compatibility blocker.
- **`target_locked`:**
  - Added only when the debug engine explicitly reports missing permissions.
  - STM32 protection detection is not checked; it moves to later family-specific fork and bench work.
  - OPI never unlocks automatically.
- **`ControlOwner.role`:** the value observer is removed; controller is the only role
  (`ControlOwner` in `tools/build_contract.py`). Observer-originated work uses `OperationOrigin`.
- **State refusals:** the hub's own refusal reasons are one closed set, carried in `data.code`
  (`StateRefusal` in `crates/opi-hub/src/rpc/reply.rs`).
- **MCP arguments:** every MCP tool argument struct rejects unknown members, the tools whose only argument is the
  optional `detail` included (`DetailArgs` in `opi-mcp/src/tools/args.rs`; `RttReadArgs` in
  `opi-mcp/src/tools/rtt.rs`).
- **opi-hub `--version`:**
  - It reports the product version, the hub API version, the worker IPC version and the debug engine base, and exits
    before host setup (`run` in `crates/opi-hub/src/main.rs`).
  - Its four line keys and their order are contract: `opi-hub`, `hub-api`, `worker-ipc`, `probe-rs`
    (`version_text` in `crates/opi-hub/src/main.rs`; user-facing statement `docs/run.md`, "Version").
- **CLI compatibility wording:** the incompatible-hub message names the negotiated compatible opi-hub API range: the hub
  accepts an opi-cli by the caret rule keyed to its own API version, so the message names that rule and that version
  (the `ClientError::Incompatible` arm of `Failure::client` in `opi-cli/src/output.rs`).
- **`publish = false`:**
  - Every OPI crate carries it: the 16 opi-hub workspace members, opi-cli and opi-mcp (the `publish` key in
    `opi-cli/Cargo.toml` and `opi-mcp/Cargo.toml`).
  - opi-hub's boundary check fails a workspace member without it (the "must declare publish = false" check in
    `xtask/src/lib.rs`); the opi-cli and opi-mcp lines are not enforced.

## 9. Action log

opi-hub appends one line per board change to `actions.jsonl` in its state folder (the folder of `hub.state.lock`).

- **File:** opened through the checked state folder for each batch, never following a link at its name. When
  the file reaches the roll size it is renamed to `actions.jsonl.1`, and the new file starts with a `rotated`
  line; older previous files move up one number, and the oldest past the kept count is deleted. Once the file
  has rolled, `actions.jsonl.1` is the newest previous file. The roll size and the number of previous files are
  not contract. Readers ignore fields and events they do not know; new fields and events may be added without a
  new `format`.
- **Line:** one JSON object per line, UTF-8, ending in `\n`. Every line has `format` (format number, 2), `time_ms` (Unix ms
  when queued, or when written for a `gap` or `rotated` line), `event` and `outcome`, then the event's fields below, in
  this order; a field with no value is left out.
  Lines are in the order they are queued. An `attach` line and a refused-connection line are queued after their
  reply or refusal is sent; every other call line is queued before its reply. So an `attach` or refused-connection
  line can follow a line that another connection's later call caused: read cause across connections from
  `session_id` and `path`, not from file position.
- **Outcome words:** `done`, `refused`, `failed`, `unknown` (a flash whose result is not known).
- **Fields:** `path` is `api:<method>` for a call, or `api` for a refused connection; `session_id` and `probe` (the probe
  selector) where known; `principal` is `owner` on a call whose connection passed the owner token, never on a refused
  connection; `reason` is a fixed word; `flash_record` names the crash-safe flash record file when the call kept one;
  `erase_all` is `true` on a full erase and left out otherwise;
  `authority` (`operator`, `holder`, `signal`, `none`) and `cut` (the sessions whose flash the stop cut) on a stop;
  `count`, `from_ms` and `to_ms` on `dropped` and `gap` lines.
- **GDB flash, for now:** a GDB `load` or `vFlashErase` writes the same `flash_program` or `flash_erase` line as
  the call, with `path` `api:flash.program` or `api:flash.erase` and `principal`; the GDB door's own lines come later.
- **Reason words:** `token` (401), `origin` and `host` (403) on a refused connection; a reply's `error.data.code` word
  on a refused or failed call; `unattended` on a refused force; `reply_unsent` on an attach whose reply could not be
  sent (its board change was undone); `actions.jsonl.1` on a `rotated` line.
- **Never in a line:** the key, the owner token, the `Authorization` value or request bytes.
- **Refusals:** at most 10 `refused` lines per reason in each 60 s; past that they are counted, and one `dropped`
  line per reason gives the count before the next line or at the stop.
- **Unwritten lines:** a failed write never stops the action. The first failure of a run writes one hub log line,
  every unwritten line is counted, and the next written line is preceded by a `gap` line for that run. `hub.doctor`
  shows the path, the count since start and the first unwritten time (`action_log`).

| event | fields |
|---|---|
| `attach` | `path`, `session_id`, `probe`, `principal`, `reason` |
| `detach` | `path`, `session_id`, `principal`, `reason` |
| `control_acquire` | `path`, `session_id`, `principal`, `reason` |
| `control_release` | `path`, `session_id`, `principal`, `reason` |
| `control_force` | `path`, `session_id`, `principal`, `reason` |
| `flash_program` | `path`, `session_id`, `principal`, `reason`, `flash_record` |
| `flash_erase` | `path`, `session_id`, `principal`, `reason`, `flash_record`, `erase_all` |
| `hub_stop` | `path`, `principal`, `authority`, `cut` |
| `refused` | `path`, `reason` |
| `dropped` | `reason`, `count`, `from_ms`, `to_ms` |
| `rotated` | `reason` |
| `gap` | `count`, `from_ms`, `to_ms` |

## 10. Session files

Each session's events are kept in `sessions/` directly in opi-hub's log folder, as `<start>-<session>.jsonl` and
rolled segments `<start>-<session>.jsonl.<n>`. This folder and these names are contract.

Each file and segment starts with a `log.segment` header line whose params carry `format` (now 2; the file's
format number, as section 9 puts `format` on every line). A change readers cannot ignore raises `format`. A reader that
finds a `format` above the one it knows should warn that it may misread the file. A header without `format` is
format 1.

Readers ignore header members and line kinds they do not know. New optional members and new line kinds are added
without a new `format` and are not breaking. Renaming or removing a line kind or a header member is breaking.

The last line of a file may be cut short after a crash; readers skip or mark a line they cannot parse.

Retention and segment size are not contract. The size limit's config key and default are: see the hub config file
entry in section 1.

Consequence: moving files into subfolders (for example by date) later is a breaking change, because current readers
list the folder flat. Later log discovery or export goes through the hub (deferred).
