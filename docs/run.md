# Running the hub

This page covers starting and stopping `opi-hub` and every start-up option. It is for anyone who runs the hub by hand or inside a script.

## Start

The hub starts the worker from its own directory, so build first.

```console
$ ./target/debug/opi-hub
READY wss://127.0.0.1:<port>
```

On Windows the binary is `.\target\debug\opi-hub.exe`.

## Stop

The hub runs until a stop signal or a client's `hub.stop`: SIGINT (Ctrl+C) or SIGTERM on Unix, Ctrl+C or Ctrl+Break in a terminal on Windows. A hub that opi-cli starts on Windows has no console; stop it with `opi hub stop`.

A stop waits for a flash to pass its safe point. A kill before the stop ends cuts the stop and that flash, leaves the target state uncertain, and the next hub reports the unsettled flash. These count as such a kill: SIGKILL, a container stop after its wait, and a console close after about 5 s.

## Options

| Option | Environment | Meaning |
| --- | --- | --- |
| `--port <n>` | `OPI_HUB_PORT` | Listen on this port. Conflicts with `--listen`. |
| `--listen <addr:port>` | `OPI_HUB_LISTEN` | Listen on this loopback address and port. |
| `--data-dir <path>` | `OPI_HUB_DATA_DIR` | The hub's data folder (its state folder). |
| `--user-target-dir <path>` | `OPI_HUB_USER_TARGET_DIR` | Folder of user target files. |
| `--allow-origin <origin>` | | Allow a browser origin. Repeatable. |
| `--log-values` | | Session files keep memory and register values. |
| `--allow-unattended-takeover` | | A client may take a session with no person asking, as `opi control force --yes` does. |

With no port or address, the hub takes the first free port of 8391 to 8399. An empty `OPI_HUB_PORT`, `OPI_HUB_LISTEN` or `OPI_HUB_DATA_DIR` counts as unset.

## The data folder

On Linux and Windows the hub refuses a data folder that belongs to another account and refuses a planted link. A folder open to other accounts is made owner-only. It also refuses a folder below one that other accounts may write to, or below one that belongs to an account other than yours or root (on Windows SYSTEM or Administrators), so pick one under your home folder or user profile. A shared folder like `/tmp`, where accounts can't touch each other's files, is fine.

Another data folder means a new hub key and none of the old settings, GDB ports or record of an unsettled flash. Pins that clients saved for the old key no longer match. Nothing in the old folder is deleted.

On Windows the hub can do that only when you may change the folder's rights. A folder that belongs to Administrators, such as one made from an elevated prompt, can still stop the hub with "Access is denied". Pick a folder of your own then.

On Windows only the folder itself is made owner-only. The files already in it keep their rights. Every start stops at a file it checks that is open to other accounts: `hub-identity.key`, `hub.lock` or `endpoint.json`. To close all files in the folder, start the hub once so the folder is owner-only, then run this and start the hub again:

```
icacls "<data folder>\*" /reset /t
```

You can also remove the file. If you remove `hub-identity.key` the hub makes a new key, so its fingerprint changes.

Files the hub does not check stay as open as they were, and other accounts may still reach them by their full path. One of them is `hub-config.json`, which the hub reads and follows. If the folder was open to other accounts, check what is in it or remove it.

## Re-attach after a link loss

When the hub loses a session's probe link, it starts a new worker and repeats the session's attach once. A loose wire that comes back a second later still ends the session. To try more than once, set `recovery.reattach_tries` in `hub-config.json` in the data folder:

```json
{"recovery": {"reattach_tries": 3}}
```

- The value is an integer from 1 to 5. Without it the hub tries once, as before. Any other value refuses the start.
- A try is tried again when the new worker does not start, or when its attach or status read fails as a lost link (`target_lost`, `probe_failed`, `probe_disconnected`) or its attach finds no target (`target_not_detected`, `target_attach_failed`). Any other failure ends the session at once.
- The next try starts 1 second after a failed one. All the tries together take at most (tries − 1) × 86 seconds more than the first.
- A try repeats only the attach and one status read. No write, flash, breakpoint or RTT command is sent again.
- Every try attaches without reset, also for a session attached under reset, so no try resets the target. A target that attaches only under reset is left detached: attach it again under reset.
- The call that met the loss is answered after the first try. Until the last try ends, other calls on the session get `session_recovering`.

## Version

`opi-hub --version` prints four lines and exits without starting anything:

1. `opi-hub`
2. `hub-api`
3. `worker-ipc`
4. `probe-rs` (crate version, then the `fork` and `upstream` revisions)

## See also

- [Session files and logs](session-files.md) for what the hub writes while it runs.
- The [README](../README.md).
