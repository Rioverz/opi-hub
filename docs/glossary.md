# Glossary

The terms the OPI docs use, what each one means, and how they relate. One term has one meaning here. Field names and
error names are written as the API spells them.

## The parts

**OPI**: the whole project. It has opi-hub at its centre, with a probe worker, opi-cli and opi-mcp around it.

**opi-hub**: the local service that owns the debug probes and serves one JSON-RPC API over a loopback WebSocket.
After the first mention, docs call it "the hub". It starts one probe worker per session, serves many clients, and
holds the sessions, control leases, RTT buffers, GDB ports, session files and its identity key. Every target
operation goes through a probe worker; there is no other path to a target.

**probe worker** (binary `opi-probe-rs-worker`): the child process of opi-hub that holds the probe and runs the debug
engine for one session. The hub supervises it and starts it from its own folder. A hub and its workers install
together from one archive, and mixed versions are refused. A bare "worker" in the docs means this process.

**opi-cli**: the command-line client of opi-hub. You type it as `opi`. It starts a hub when a command needs one.

**opi-mcp**: the [MCP](https://modelcontextprotocol.io) server that lets an AI agent use opi-hub over stdio. It never
starts a hub; a person starts one first. The agent cannot lift its limits (read-only mode, readable folders, accepted
target checks) from inside a call. After the first mention, docs call it "the MCP server".

**client**: any program that holds a WebSocket connection to the hub: opi-cli, opi-mcp, a script. A client calls
`hub.negotiate` once per connection before any versioned method, and compares selectors as whole strings.

**connection**: one WebSocket link from a client to the hub, with a hub-assigned `connection_id`. Control belongs to a
connection, not to a client program. Closing the connection ends its subscriptions and its control lease.

## Hardware

**probe**: the USB debug adapter between the computer and the chip, such as an ST-LINK or a CMSIS-DAP probe.
Its `kind` is `cmsis_dap`, `stlink`, `jlink`, `blackmagic`, `xds110`, `ftdi`, `wlink`, `ch347`, `ti_icdi` or `other`.
A probe serves at most one session at a time on a hub.

**selector**: the opaque string that names one probe, in the form `usb:<vid>:<pid>:<serial or ->:<interface or ->`.
Clients do not build or split it. It can match more than one probe when the probe reports no serial.

**access** (`access`): whether this user may open the probe, as `probe.list` read it without opening it: `allowed`,
`denied` or `not_checked` (Windows and macOS). A probe whose USB interface another program or a kernel driver has
claimed can be `allowed`; `session.attach` refuses it with `busy_device`.

**target**: the chip being debugged. A session has one target, chosen with `--target` or found by detection at attach.
Its **target name** is the name the debug engine uses for a chip, the value of `--target`. OPI's built-in chip list is
the one its debug engine ships. If detection cannot name the chip, attach fails with `not_detected` and you name it.

**target catalog** (`target.list`, `target.search`, `target.resolve`): the offline list of built-in and user-supplied
chip families, with where each came from. A row of `target.list` is a **catalog entry**; `target.resolve` returns the
target identity built from the matching entry. `target.list` and `target.search` need no probe; `target.resolve` runs
detection on a selected probe.

**user target file**: a YAML file you supply to describe a chip the built-in list lacks. A chip attached from one
carries `identity_unverified`, and erasing it needs a token that says so.

## Sessions and control

**session**: one attached debug connection of one probe to one target. The hub holds it and keeps it open after the
client leaves. `session.attach` creates it and makes the creating connection its first controller; `session.detach`
ends it. A detached session stays listed as a read-only **session record** until a new session starts on its probe or
the hub stops.

**attach** and **detach**: `session.attach` selects a probe, resolves the target, starts the probe worker and creates
the session. `session.detach` clears hardware breakpoints, resumes the core where it can, releases the probe and ends
the session. Once a detach has begun the session is always released; a failure after that returns a `released_unknown`
outcome with a reason.

**controller**: the one connection that holds a session's control lease and may change the target: run control, writes,
breakpoints, flash and `rtt.write`. While another connection holds the lease, a command that changes the target fails
with `no_controller` (-32011), and the client calls `session.acquire_control` again. On a session with no controller,
such a command runs once without the lease (a one-shot). The word means only this role.

**control lease** (or "lease"): the transferable right to be a session's controller. `session.acquire_control` takes it
when no controller exists, `session.release_control` drops it, and `session.force_control` seizes it, which demotes the
controller to observer and broadcasts `session.control_changed`. A lease change is not a target operation and carries no
`operation_id`.

**observer**: any connection on a session that does not hold the lease. It stays connected, may read status and
subscribe to RTT, and may change the target only by a one-shot while no connection holds the lease. A busy refusal on an
observer read is `observer_read_in_flight`.

**owner**: only the client that passed the owner token. The owner is not the controller unless it also holds the
lease. The frozen field `holder` names the controller.

**operation** (`operation_id`): one call that changes a session's target, tracked by a number the hub assigns. Lease
changes and reads carry none. After a lost command the hub may report an operation's outcome as unknown (-32016).

**target state uncertain** (`data.target_state_uncertain`): the hub's answer, on every error, to whether the chip may
be in an unknown state (`true` or `false`). After an uncertain flash, `next_step` says what to do.

## Data paths

**flash** and **image**: `flash.program` writes an image to the chip's flash, and `flash.erase` erases a region. An
image is the file you send: ELF, Intel HEX, or raw with an explicit base address. Both calls follow the controller rule
above. Erase needs an `erase_token` that names the session's target exactly. `flash.progress` events stream during a
program.

**RTT** (Real-Time Transfer) and **RTT channel**: SEGGER's scheme for moving text through a RAM buffer on the target. A
channel is one numbered buffer, up (target to host) or down (host to target); `channel` defaults to 0 where a call may
leave it out. The hub keeps one ring per subscribed up channel, and a subscriber reads with a byte-offset cursor. A slow
reader sees what it missed as `lost`. An `rtt.read` that waits holds its connection's next request, so read RTT on its
own connection.

**GDB port**: the loopback TCP port the hub opens when a session attaches, so GDB can connect to that session. It
reopens at the same port after a loss. If the port is still in use, it falls back to a system port when this user holds
the port, and opens no GDB door when another account does. `gdb.info` reports it to any connection. opi-cli prints the
one line GDB needs (`target extended-remote 127.0.0.1:<port>`) and never starts GDB.

**session file**: the on-disk record of what a session did, written by the hub for replay. Memory and register values
are kept only with `--log-values`. Its total size is bounded by a size limit. The hub's own logs are separate
and are never called session files.

**hub data folder**: the hub's own folder for its state, `$XDG_STATE_HOME/opi-hub` or `~/.local/state/opi-hub` on Linux.
It holds `hub-config.json`, the session files and logs. Run files go in `$XDG_RUNTIME_DIR/opi-hub` when that is set,
else in `run` inside the data folder. With `--data-dir` or `OPI_HUB_DATA_DIR` they go in the folder you give. An
empty variable counts as unset. A hub started without `XDG_RUNTIME_DIR`, such as from cron or a system service, uses
`run` in the data folder. opi-cli looks there too when no hub answers in the first folder; other clients may.

**key file** (`access.key`) and **owner token**: the key file sits in the hub's run folder and holds the owner token and
the hub's certificate. Its contents are never written to a log. Clients keep the saved hub key; a restart rewrites the
key file once, and a connect with a saved key retries once.

## Contract words

**contract**: what OPI promises not to break from 1.0 on: the hub's JSON-RPC methods, shapes, events, error codes and
reasons; MCP tool names and schemas; opi-cli options and machine output; config names; session files; discovery; GDB
packets. The prose of error messages, human-readable opi-cli output and the worker's private protocol are not contract.
Before 1.0, `hub.negotiate` accepts only the current pre-1.0 minor version. [CONTRACTS.md](CONTRACTS.md) holds the
rules.

**error code**, **reason** and **action**: the **error code** is the JSON-RPC number (such as -32011) and its name. The
**reason** is `data.code`, the finer cause. The **action** is `data.action`, the next safe step: `fix_setup`,
`acquire_control`, `retry_later`, `stop` and others. A new cause that needs different recovery gets a new error code.
[ERRORS.md](ERRORS.md) lists them.

**budget** (in `hub.negotiate`): the per-method time bound the hub gives in milliseconds, plus `start_within`. The field
names and meanings are contract; the measured values may change without an API version change. The cap on session files
is a size limit, not a budget.

**versions**: four separate counters. The product version, the hub API version (`api_version`, shown as `hub-api` by
`opi-hub --version`), the worker IPC version, and opi-cli's machine output schema `opi-cli/1`. MCP has none of its own.
The OpenRPC document's `info.version` is the hub API version; its `openrpc` field is the OpenRPC spec version, a fifth
number that is not one of these. No counter stands in for another.

**pinned**: fixed to an exact revision. opi-mcp is pinned to one opi-hub commit, and the hub's debug engine is pinned in
its `Cargo.toml`. The install command with a fixed version is the one CI uses. The client's stored key of a hub is "the
saved hub key".

## Engine and drivers

**debug engine**: the library inside the probe worker that talks to probes and chips. Its origin is in the Credits of
the umbrella README.

**worker runtime** (`opi-worker-runtime`): the library the probe worker is built on. **test worker**
(`opi-scripted-worker`): a stand-in worker used in tests only.

**driver**: used only as the error reason for a wrong or missing USB driver.
