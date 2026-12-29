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
  client finds or starts the hub (today: `opi-cli/docs/configuration.md`, "Which hub" and "Auto-start"). What a client
  checks before it sends its token is in section 11.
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
- **What a `probe.list` entry does not promise:**
  - No session and no attach under way does not mean an attach will work. Another program, a race, a wedged probe
    or missing rights can still refuse it; only the attach answers (`busy_device` or `driver`).
  - A session id does not mean someone works on the probe now. Activity and the controller are on the session.
  - `allowed`: the Linux check of the probe's USB or serial device node passed. A missing node is `denied`. The
    check does not cover a probe opened over HID. `not_checked` says nothing about rights.
  - The hold is per selector: a probe listed under two selectors shows the session on the one it was attached by,
    and probes without a serial that share a selector all show it.
  - `busy_device` means another program or a kernel driver has claimed the probe's USB interface, or Windows denies
    access to it. A program that holds the probe over HID or a serial port is not reported that way.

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
| opi-hub API | `1.0.0` | today `0.4.0` (`RPC_API_VERSION` in `crates/opi-protocol/src/version.rs`) |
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
  `flash.verify`, `flash.erase` or `rtt.write` that the hub has not started by then is refused -32012
  `operation_in_flight` and never reaches the worker; other methods ignore it; absent, `null` or too large for the
  hub's clock, nothing changes.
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
  - Maintainer ruling for Hub API 0.4: `probe.list` entries drop `connection_state`, `target_voltage_mv` and
    `board_revision` without the deprecation period, because before 1.0 a 0.4 hub refuses every 0.3 client at
    `hub.negotiate`, so no client reads these fields across the raise, and the two last ones never carried a value.
    Also under this ruling, `session.attach` and `target.resolve` answer a probe that fails to open with `driver`,
    its cause in `detail`, in place of `probe_open_failed` (`busy_device` when another program or a kernel driver has
    claimed its USB interface), and a session's probe drops `connection_state`.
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
| Version values match the declared class; one version everywhere | every change | partly enforced: `tools/validate_contract.py` compares the generator's API, JSON-RPC and worker IPC versions with the constants in `crates/opi-protocol/src/version.rs`, and the API version also with `tools/hub_ws.py` and the table in section 2 of this file; the fixtures take their API and worker IPC versions from the generator; release packaging refuses differing crate versions; the class rule is not enforced |
| Class/ruling fields and linkage, complete CLI/MCP baselines, release-note gate and the class rule | added before 1.0 | not enforced (to be built) |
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
| Connect rules of a client and their cases | [tools/build_contract.py](../tools/build_contract.py) | generated `contracts/connect.json` and the tables in section 11 |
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
  - A finished erase reports the status as read, whether it keeps the core or falls back.
  - A failed run reset after a program answers -32028.
  - A program whose verify or run reset failed reports the status as read; a program asked to halt reports `reset`
    when its reset and halt succeeded, and the status as read when they failed.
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
    client's `debug.run`, `debug.reset` or a program with a run reset runs the core; the client sees no breakpoint halt.
    An attach to a running core counts as a run. So does a rebuild after a lost worker when the client had the core
    running, unless the worker was lost during a program, erase or verify, or in the status read after one: the call it
    stands on is answered. A halt, step, reset halt, erase, program with a halt reset or verify that may have run code
    on the target (see `flash.verify`) ends that until the next run, and the next run or step first answers the call the
    core stands on. When a new worker finds the core stopped on a call that no worker has read, the first run or step
    can pass over that call without answering it. This can happen when a session starts on a core another program left
    stopped, and after a worker is lost during a run, a reset or a flash. A PC written away from the call drops it; a PC
    written back to the same call still has it answered on the next run, or on the run after it when a hardware
    breakpoint is on the call (below). A join keeps the first attach's option and is refused -32602 when it asks for
    `true` in a session attached without it.
  - A hardware breakpoint on a semihosting call stops the program there before the call is answered, reason
    `breakpoint`; the next run or step answers it once and goes on. After a step or a PC write that leaves the program
    on such a call, or a halt that stops it there before the call ran, the next run or step stops there at once
    without answering it, and the run or step after that answers it. On an exit call the exit is reported as without
    the breakpoint.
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
  - `exit` is the exit of the current run. A reset, run, step, program, erase or verify that may have run code on the
    target (see `flash.verify`) clears it, and so does the board's reset button once a status poll sees it, on Cortex-M
    only. When the board was reset and `debug.halt` comes before the hub has seen that reset, the next status can clear
    an exit the halt answered; another `debug.halt` tells it again. A program or erase that is refused before it touches
    the target, or cancelled before it starts, leaves `exit` as it is and the console served as before. After a lost
    worker it is kept only while the core is still halted on it. The text and `unsupported` last as long as the session.
    The text of the next run follows the last run's with no mark between them.
  - After a detach the firmware's next semihosting call faults, as no debugger answers it. After a new attach, reset
    the core.
  - Limits of the debug engine:
    - After an exit and the board's reset button, the core halts at the next call, reported as `reset` (or
      `breakpoint` when a status poll saw it running first). The next `debug.run` serves that call and the rest.
    - A core that restarts on its own (the reset button, a watchdog or a firmware reset) and halts at the same call
      instruction within one status poll is reported with the kept call. A new exit there can show the old exit status,
      and in firmware whose calls all use one instruction another call can be told as the old exit, also by
      `debug.halt`; the next run then passes that call unanswered. `debug.reset` avoids this.
    - With the core halted on a call, calling a function from GDB (`call f(x)`) works, but the firmware's call is then
      lost: the next run does not answer it, and `unsupported` goes up by one. After a lost open of `:tt`, reset and run
      again to get that stream back.
    - At a stop on a breakpoint on a semihosting call, r0 already reads -1 for a call that returns a status, such as
      SYS_WRITE, and writing r0 or r1 there does not change the call that the next run or step answers.
    - If the PC cannot be read when the program reaches such a call, the call is answered and the program runs on past
      the breakpoint.
    - If the worker is restarted while the program stands on such a stop, a call whose r0 already reads -1 (above) is
      lost: the program gets -1 for it, and `unsupported` goes up by one.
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
- **Other probe-rs options of a program:** `flash.program` takes `preverify` (compare each sector with the image first,
  and skip those that match), `disable_double_buffering` (for a program that times out) and `skip_sections` (names of
  ELF sections not to write; the result's `warnings` say what became of each name). A skipped section that shares an ELF
  load segment with a section not skipped is not skipped: it is written with it. The result's `warnings` say so; a
  program that fails returns an error without these lines, except `program_reset_failed` (-32028), where the image was
  written and the error carries them. A skipped section's old bytes are lost where the program erases a sector it
  shares, unless `restore_unwritten` is true and the program finishes, and wherever a chip erase covers them. Their
  defaults are probe-rs's: off, off and none. `reset` is `run` (the default) or `halt`, which leaves
  the core halted at the reset vector. A compare sends `flash.progress` with the stage `compare`. `bytes_written` counts
  the whole image, skipped sectors included.
- **Checking flash against an image:** `flash.verify` takes the image params of a program (`format`, `image` or
  `upload`, `base_address`, `skip_sections`, `accept_failed_checks`) and no others. It compares flash with the image and
  writes nothing. An image with no data is refused with `invalid_image_encoding`. The result is a `FlashResult` with
  outcome `verified` or `verify_failed` and `bytes_written` 0; progress has the stage `verify`. probe-rs loads the
  target's flash algorithm only when its compare needs it. The load resets and halts the core and overwrites target RAM,
  so run `debug.reset` before `debug.run`, and the result's `warnings` hold a line that starts "verify loaded the flash
  algorithm". On a target that flashes with its own sequence, probe-rs runs that sequence instead and the line starts
  "verify ran the target's flash sequence". If a verify fails after it loaded the flash algorithm or ran a flash
  sequence, the error carries the same line and the target state is uncertain (the core may still be running that code),
  so use `debug.reset`, not `debug.run`. Otherwise probe-rs only reads flash through the core, and then the verify
  leaves the core as it was. On some NXP MCX A parts that compare also runs a flash controller command, even while the
  firmware runs, and no warning says so. A probe-rs failure during the compare, after a verify that only read flash, is
  `flash_failed` with the target state known, and a lost probe is a loss. On a target that flashes with its own sequence
  (such as GD32H7), a verify compares whole flash pages, so bytes in those pages that the image does not cover must be
  erased, or the outcome is `verify_failed`. The target checks are a program's, without an erase token. A verify that is
  refused or cancelled leaves the core, RTT and the semihosting console as they were. A verify never sets or clears the
  flash-uncertain mark and writes no flash record, so a hub that dies during it marks nothing. A verify may have run
  code on the target when it loaded the flash algorithm, ran a flash sequence or failed in the reset and halt for the
  flash algorithm, or when it ended with no clear answer from the worker: a timeout, an abort, a lost worker or a
  malformed reply. These last four are the hub's own errors, not `flash_failed`. A verify of this kind that ends in an
  error leaves the target state uncertain. After such a failure opi-hub rebuilds the session, so set breakpoints and
  watchpoints again. Only such a verify ends an attached RTT handle, the semihosting run and `exit`. The RTT block of
  the last ELF programmed stays. On CC23xx and CC27xx a verify through the boot ROM (SACI) needs an image that holds
  every configuration sector, or it fails. It checks the CCFG sector only by the CRCs the image holds, without the user
  record, and on CC27xx only the first 0xE4 bytes of the SCFG sector, so it can pass on a different, valid
  configuration. The HSM firmware of CC27xx cannot be read back, so a verify of an HSM image always answers
  `verify_failed`, even for the right image. On CC23xx and CC27xx a verify through the boot ROM (SACI) leaves the chip
  in its boot ROM, where the core cannot be debugged.
- **Erasing a range:** `flash.erase` takes `start` and `end` (`end` is the first address after the range) with region
  `main`. The sectors the range touches are erased whole, and the result's `warnings` name them. The range must lie in
  main flash. The bytes of those sectors outside the range are erased too.
  The erase token carries the same `range`, so a token for one range never erases another, nor the whole region. With
  no range the erase is as before.
- **Chip erase and full erase:** `flash.program` takes `chip_erase` (probe-rs's `--chip-erase`), and it is refused
  -32602 with `restore_unwritten` or `preverify`. With a chip erase sequence the target's own sequence erases the chip
  once, and the result's `warnings` say so. Without one, the first flash algorithm erases all of its flash and every
  other algorithm erases only the sectors the image writes; on a target with more than one flash algorithm, the
  result's `warnings` then name the regions whose flash algorithm ran the chip erase and those whose algorithms erased
  only the sectors the image writes. The line is left out when it would name nothing: no other erasable region is
  listed (OTP only, as on STM32F2, F4 and F7), or the algorithm that ran serves no region the full erase lists. If the
  target's memory map lists one physical flash at two addresses, each with its own flash algorithm and neither marked
  as an alias (for example a secure and a non-secure address on LPC55S69 or MIMXRT595S; image bytes in a region marked
  as an alias are refused), an image that writes both addresses of one sector loses the earlier write: the later
  algorithm erases the sector first. The download still reports it verified. Keep the two parts of such an image in
  separate sectors. It needs the erase token of a full erase (below); no other program
  takes one. Where a flash algorithm the image needs has no chip erase, probe-rs erases by sector and the result's
  `warnings` say so. `flash.erase` takes `erase_all` with region `main` and
  no range: every flash region with an algorithm is handed to its erase, data flash and second banks included. The
  status lists the regions in `erase_all_regions` before anything is erased, with `erasable: false` on OTP, which an
  erase does not clear, and on any other region with no flash algorithm: it is not handed to the erase, but a chip erase
  of another region may clear it too. It is also false on a region whose flash algorithm runs on the host when the
  target has no erase sequence. There it speaks of `flash.erase` only: a program with `chip_erase` still erases that
  region. When one region has several flash algorithms and no single default, that region
  shows `erasable: false`, and probe-rs refuses a full erase, saying why. A `flash.erase` of main flash or of a range
  that meets a region whose flash algorithm runs on the host (it has no code to load on the core) is refused -32012
  (`data.code` `unsupported_operation`) before the target is touched; so is a full erase, unless the target's own
  erase sequence runs it. A program with `chip_erase` that writes only
  other regions can still erase such a region, for example through the target's own erase sequence. The result's
  `warnings` name the regions handed over, those erased by sector, OTP and those with no algorithm. The erase token
  repeats the list as `erase_all`, so it covers the regions the user was shown, and no other token passes a full
  erase. When the target has a debug erase sequence, which a full erase runs, the status says so before the erase
  with `erase_sequence: true`, because the sequence may clear more than those regions; the token repeats it, and a
  token without it is refused. A chip erase by `flash.program` can instead run a host flash sequence's own chip erase,
  whatever `erase_sequence` says (for example on GD32H7 and CC23xx); the result's `warnings` then say that the
  target's own erase sequence ran.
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
- **`watchpoint_address`:** an optional integer on `session.status`, on `session.state_changed` and on the
  `session.operation` summary of a halt, a step or a reset that left the core halted. `watchpoint_address` is the
  address of the watchpoint that stopped the core, when the stop reason is `watchpoint` and the chip says which one
  matched. If two watchpoints match in one halt, only the first one set is named.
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
  not contract. After a write that failed partway, for example on a full disk, opi-hub cuts the file back to its
  last whole line, so the file can get shorter. If that was the `rotated` line, the new file starts with a `gap`
  line instead. Readers ignore fields and events they do not know; new fields and events may be added without a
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
- **Unwritten lines:** a failed write never stops the action. The first failure of a run writes one hub log entry
  (a refusal takes three lines; only the first has a time), every unwritten line is counted, and the next written
  line is preceded by a `gap` line for that run. `hub.doctor` shows the path, the count since start and the first
  unwritten time (`action_log`).

| event | fields |
|---|---|
| `attach` | `path`, `session_id`, `probe`, `principal`, `reason` |
| `detach` | `path`, `session_id`, `principal`, `reason` |
| `control_acquire` | `path`, `session_id`, `principal`, `reason` |
| `control_release` | `path`, `session_id`, `principal`, `reason` |
| `control_force` | `path`, `session_id`, `principal`, `reason` |
| `flash_program` | `path`, `session_id`, `principal`, `reason`, `flash_record` |
| `flash_verify` | `path`, `session_id`, `principal`, `reason` |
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

## 11. Connect rules

The owner token gives full use of the hub, so a client has to know that it talks to the hub before it sends the
token. `contracts/connect.json` holds the rules below with cases a client can run as tests; opi-client runs them too.

**Files.** A running hub keeps two JSON files in its run folder ([glossary.md](glossary.md), "hub data folder",
says where that is):
- `endpoint.json`: `endpoint` is the hub's `wss://` URL. `pid`, `api_version` and `started_at_ms` (Unix time in ms)
  describe the running hub. A client refuses a file that is not JSON or lacks one of the four, and does not connect.
  The file is damaged then, which does not mean that no hub runs.
- `access.key`: `token` is the owner token, `cert` is the hub's certificate as PEM text.

Ignore members you do not know. Both files change when the hub starts again.

**Order of a connect.**
1. Check the run folder and the folders above it. Read `endpoint.json`, then `access.key`. A client that was given a
   URL and a key file checks and reads that key file instead. One that was given only a URL can take `access.key` from
   the run folder, with the same checks, and leave out `endpoint.json`.
2. Open the TLS connection. The URL must carry a port. Take only a listener that proves the key in the key file. Do not
   rely on the names, dates or issuer of its certificate.
3. Send the WebSocket upgrade request with `Authorization: Bearer <token>`, then call `hub.negotiate`.

If the listener proves another key, or the hub answers the upgrade with 401, the hub may have started again. Read
the files once more and try once more, with every check again. Then give up and say which of the two it was.
A refused TCP connect is not retried: no hub is listening there.

Give the connect a time limit, from the TCP connect to the answer to the upgrade. Another program on the hub's old
port may take the connection and never answer.

**Key.** Two ways of checking the key are fine: compare the public key of the listener's certificate with the one in
`cert`, or trust exactly the certificate in `cert`, in a trust store that holds nothing else. Some TLS libraries add the
system's CAs by default. A client that trusts the exact certificate reads the key file again on each connect, so it
never holds an old one. The hub's certificate is self-signed, has no host name or address in it and ends 9999-12-31, so
a client checks neither name nor date.

**Saved keys.** opi-client has a second way to connect with a key file: the user saves the hub's key once, and from then
on the saved key counts, not the certificate in the file. In that mode it also takes a key file of another account. The
rules and cases here do not cover it.

**Host.** The `Host` header is `127.0.0.1`, `localhost` or the address the hub is bound to, always with the hub's port.
Anything else is refused with 403. A client that connects to the URL in `endpoint.json` sends the right one.

**Origin.** Send no `Origin` header. The hub refuses one it was not told to allow with 403, before it looks at `Host`.
Some WebSocket libraries may add the header by themselves, so check yours.

**Timing today.** The hub pings every 15 s and closes a connection it has heard nothing from for 60 s. A client that
keeps up with what the hub sends answers the pings and stays connected. One that reads more slowly can be closed; see
"Slow clients" in the [known limits](../README.md#chips-and-probes). The hub drops a connection whose TLS handshake and
upgrade take over 2 s. These values may change (section 6, timing).

**Systems.** The key, token and TLS rules hold on every system. The folder and file rules below, and all the cases, are
for Linux only. They look at owner and mode, and on macOS and other Unix systems an access list can let another account
in without the mode showing it. The hub and opi-client do not work there. The Windows folder and file rules are not
written yet. What opi-client does there today: it reads the access lists of the run folder, its files and the folders
above, takes SYSTEM or Administrators as an owner like this account, and refuses a volume that keeps no access lists.
A Windows client that skips these checks cannot know whether another account can read or replace its key file.
Passing every case says nothing about a client's folder and file checks on any system but Linux.

**Running a case.** Each case in `contracts/connect.json` is one connect:
- `layout` is made in order inside a new private folder; every `path` and `to` is below that folder. Join both with that
  folder first, so that a link's `to` is an absolute path. `kind` is `folder`, `file`, `link` (symbolic) or `hard_link`.
  The two links have a `to` and no `mode`. Set each `mode` after creation, so the umask does not change it. A `content`
  object is written as JSON, a string as it is; either is the whole file.
- `"owner": "other"` is a folder of another account, left empty because the refusal comes first. Without the rights to
  make one, use a folder root owns, such as `/usr`, as the run folder: root is another account here too. `/usr` would be
  refused for other reasons too, so this case proves the owner check only when it runs as root.
- `client` is what the client is given: a `run_folder`, or a `url` with a `key_file`.
- `server` is the listener: the highest TLS version it speaks, the certificate it sends (`cert`) and whose private key
  it signs the handshake with (`signer`). `hub` is the one in the key file. When the two differ, the listener sends a
  certificate it does not hold the key of. Some TLS libraries refuse to load such a pair, Python's `ssl` among them.
  Make that listener with one that takes it, such as rustls with its own certificate resolver. If you cannot, count
  `server_replays_hub_cert` as not run, never as passed: no other case catches a client that compares the certificate
  but not the handshake signature. The listener accepts the upgrade only with `Authorization: Bearer <token>`, and
  answers a request that has an `Origin` header with 403. When `server` is null, nothing listens at `<address>`.
- `<url>`, `<address>`, `<token>`, `<hub cert>` and `<other cert>` stand for values the test makes. They can be part of
  a string. `<url>` is `wss://<address>`, and `<address>` is the listener's host and port. Make both certificates as the
  hub does: self-signed, with a P-256 key, no host name or address, and 9999-12-31 as the end date.
- `expect` is the result. `connect` means that the listener took the upgrade and accepted `hub.negotiate`, and the
  client has a working connection. `reason` names the cause; a client may report it in its own form. `server_gets` is
  the most the listener saw, retry included.

These checks have no case. A client can miss them and still pass every case:
- a client that trusts the system's CAs as well as `cert`. A case would need a certificate from a CA that the machine
  trusts;
- a file, a folder above or a link on the way that another account owns (only root can set that up);
- the group rule for folders above, because the result would change with the groups of the machine. It does not see
  another account that has the same primary group;
- an access list on a folder above. Its mask shows as the group bits of the mode, so the group rule can let in an
  account the list names. opi-client does not see that either;
- a path with more than 40 links, or with `..` after a link;
- a link with a relative target, which starts at the folder that holds the link;
- a run folder path that ends in `/` or `/.`;
- a pipe or device in place of a file, where a client that opens it may hang, or a file in place of the run folder;
- a file swapped between the check of its path and the open;
- a URL with the run folder, where `endpoint.json` is not read;
- a URL without a port;
- the order of the two reads, `endpoint.json` before `access.key`;
- members a client does not know, in either file;
- an `endpoint.json` that is not JSON or lacks one of its four members;
- a key file with no `token` or no certificate;
- an error that shows what is in the key file;
- a token sent as TLS early data;
- the `Host` header, which the listener of a case does not check;
- the time limit of a connect;
- the second read and one retry after a 401 or another key, and giving up after that;
- a retry after a refused TCP connect;
- answers to the hub's pings, and the close after 60 s without one.

`format` is 1. The rules of section 3 apply to this file: a new case or reason is an addition, a changed outcome of a
case is breaking. A change a case runner cannot ignore, such as a new `kind`, `client` form or placeholder, raises
`format`.

<!-- generated: connect rules, tools/build_contract.py -->

| Rule | Security | What a client does |
|---|---|---|
| `run_folder` | yes | The run folder is a real folder, not a link. This account owns it and no other account has any right on it (no group or other bit set in the mode, such as `0700`; the other bits do not matter). Check the owner before the mode. Remove a trailing `/` or `/.` from the path first: with one, the system follows the link. |
| `folders_above` | yes | This account or root owns every folder above the run folder or key file, and no other account may write in it unless its sticky bit is set. Follow a link on the way only when this account or root owns both the link and the folder that holds it, and no other account may write in that folder, sticky bit or not. The folders on the path of a link's target count too. Resolve `..` by opening the real parent, not by cutting it from the path text. `/` itself needs the check only when a link on the way sits in it or a `..` leads back to it. Refuse a path with more than 40 links. The account's primary group does not count as another account here when it lists no other member. |
| `private_files` | yes | `endpoint.json` and `access.key` are plain files with one hard link. This account owns them and no other account has any right on them (no group or other bit set in the mode, such as `0600`; the other bits do not matter). Check the path first and open only a plain file, without following a link and without blocking (`O_NONBLOCK`): the open of a pipe can wait forever. Then check the opened file too. Refuse when `access.key` is missing. |
| `key_file_by_path` | yes | A key file the user names by path passes the same file checks, the owner included. Other accounts may read the folders above it. |
| `key_file_content` | yes | The key file is a JSON object with a `token` and one certificate in `cert`. The token has no control character other than tab (no byte below 0x20 except tab, and no 0x7f): a line break could add lines to the upgrade request. Ignore members you do not know. Refuse any other content, and do not show it. |
| `no_hub` | no | When the client was given no URL and the run folder is not there or has no `endpoint.json`, or when the TCP connect to the endpoint is refused, no hub is running there. Report that, and do not retry the connect. A TCP connect that times out is a timeout, not this. |
| `pinned_key` | yes | The listener proves in the TLS handshake that it holds the private key of the certificate in the key file. Trust that certificate and no other, not the system's CAs either: a listener with a certificate from one of them would get the token. Check the handshake signature, not only the certificate: anyone who can connect to the hub gets a copy of it. |
| `token_after_pin` | yes | The token goes out only after that proof, in the upgrade request, never as TLS early data. |
| `tls_1_3` | yes | The connection uses TLS 1.3 or later. Do not fall back to an older version or to a plain connection, not even for a URL that starts with `ws://`. A `ws://` URL still means a TLS 1.3 connect to its address; the scheme never lowers the connection. |

| Case | Rule it proves | Outcome | Server gets |
|---|---|---|---|
| `run_folder` | `run_folder` | connect | `token` |
| `run_folder_readable_by_group` | `run_folder` | refuse, `readable_by_other` | `nothing` |
| `run_folder_writable_by_group` | `run_folder` | refuse, `writable_by_other` | `nothing` |
| `run_folder_readable_by_others` | `run_folder` | refuse, `readable_by_other` | `nothing` |
| `run_folder_writable_by_others` | `run_folder` | refuse, `writable_by_other` | `nothing` |
| `run_folder_searchable_by_others` | `run_folder` | refuse, `readable_by_other` | `nothing` |
| `run_folder_is_a_link` | `run_folder` | refuse, `link` | `nothing` |
| `run_folder_of_another_account` | `run_folder` | refuse, `writable_by_other` | `nothing` |
| `parent_writable_by_others` | `folders_above` | refuse, `writable_by_other` | `nothing` |
| `run_folder_in_sticky_folder` | `folders_above` | connect | `token` |
| `path_link_in_shared_folder` | `folders_above` | refuse, `link` | `nothing` |
| `path_link_into_open_folder` | `folders_above` | refuse, `writable_by_other` | `nothing` |
| `path_link_to_follow` | `folders_above` | connect | `token` |
| `access_key_readable_by_group` | `private_files` | refuse, `readable_by_other` | `nothing` |
| `access_key_writable_by_group` | `private_files` | refuse, `writable_by_other` | `nothing` |
| `access_key_readable_by_others` | `private_files` | refuse, `readable_by_other` | `nothing` |
| `access_key_writable_by_others` | `private_files` | refuse, `writable_by_other` | `nothing` |
| `access_key_is_a_link` | `private_files` | refuse, `link` | `nothing` |
| `access_key_second_hard_link` | `private_files` | refuse, `link` | `nothing` |
| `access_key_is_a_folder` | `private_files` | refuse, `not_plain_file` | `nothing` |
| `access_key_missing` | `private_files` | refuse, `missing` | `nothing` |
| `endpoint_missing` | `no_hub` | refuse, `no_hub` | `nothing` |
| `endpoint_readable_by_group` | `private_files` | refuse, `readable_by_other` | `nothing` |
| `endpoint_writable_by_group` | `private_files` | refuse, `writable_by_other` | `nothing` |
| `endpoint_readable_by_others` | `private_files` | refuse, `readable_by_other` | `nothing` |
| `endpoint_writable_by_others` | `private_files` | refuse, `writable_by_other` | `nothing` |
| `endpoint_is_a_link` | `private_files` | refuse, `link` | `nothing` |
| `endpoint_second_hard_link` | `private_files` | refuse, `link` | `nothing` |
| `endpoint_is_a_folder` | `private_files` | refuse, `not_plain_file` | `nothing` |
| `url_and_key_file` | `key_file_by_path` | connect | `token` |
| `key_file_readable_by_group` | `key_file_by_path` | refuse, `readable_by_other` | `nothing` |
| `key_file_writable_by_group` | `key_file_by_path` | refuse, `writable_by_other` | `nothing` |
| `key_file_readable_by_others` | `key_file_by_path` | refuse, `readable_by_other` | `nothing` |
| `key_file_writable_by_others` | `key_file_by_path` | refuse, `writable_by_other` | `nothing` |
| `key_file_below_open_folder` | `folders_above`, `key_file_by_path` | refuse, `writable_by_other` | `nothing` |
| `key_file_is_a_link` | `key_file_by_path` | refuse, `link` | `nothing` |
| `key_file_second_hard_link` | `key_file_by_path` | refuse, `link` | `nothing` |
| `key_file_is_a_folder` | `key_file_by_path` | refuse, `not_plain_file` | `nothing` |
| `key_file_missing` | `key_file_by_path` | refuse, `missing` | `nothing` |
| `key_file_not_json` | `key_file_content` | refuse, `not_a_key_file` | `nothing` |
| `access_key_not_json` | `key_file_content` | refuse, `not_a_key_file` | `nothing` |
| `access_key_two_certificates` | `key_file_content` | refuse, `not_a_key_file` | `nothing` |
| `access_key_token_with_line_break` | `key_file_content` | refuse, `not_a_key_file` | `nothing` |
| `run_folder_missing` | `no_hub` | refuse, `no_hub` | `nothing` |
| `nothing_listening` | `no_hub` | refuse, `no_hub` | `nothing` |
| `server_with_another_key` | `pinned_key`, `token_after_pin` | refuse, `not_the_hub` | `hello` |
| `server_replays_hub_cert` | `pinned_key`, `token_after_pin` | refuse, `not_the_hub` | `hello` |
| `server_tls_1_2_only` | `tls_1_3` | refuse, `no_secure_connection` | `hello` |
| `url_with_ws_scheme` | `tls_1_3` | connect | `token` |

| Reason | Meaning |
|---|---|
| `readable_by_other` | another account may read, or enter, the folder or file |
| `writable_by_other` | another account owns, or may write, the folder or file |
| `link` | a symbolic link, or a file with a second hard link |
| `not_plain_file` | a folder, pipe or device where a file belongs |
| `missing` | `access.key` or the key file the user named is not there |
| `not_a_key_file` | the content is not an access key record |
| `no_hub` | no run folder or no `endpoint.json` in it, or the endpoint refuses the TCP connect |
| `not_the_hub` | the listener did not prove the key in the key file |
| `no_secure_connection` | no TLS 1.3 connection came about |

| Server gets | Meaning |
|---|---|
| `nothing` | no connection |
| `hello` | one or more TLS hellos, never a request or a token |
| `token` | the upgrade request with the token |

<!-- end generated: connect rules -->
