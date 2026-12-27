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

The data folder holds the hub's key, its settings and its records: `~/.local/state/opi-hub` on Linux (`$XDG_STATE_HOME/opi-hub` if that is set), `%LOCALAPPDATA%\OPI\Hub` on Windows, or the folder you give with `--data-dir` or `OPI_HUB_DATA_DIR`. On Linux the hub also has a run folder, `$XDG_RUNTIME_DIR/opi-hub` (or `run` in the data folder without it); with `--data-dir`, and on Windows, the run folder is the data folder itself. Clients find a hub in another folder only when `OPI_HUB_DATA_DIR` names it for them too.

The hub does not start, and a client does not connect, when another account could read or change a file or folder OPI trusts. The message names the path and the reason. Find the path below; each entry says what it is and what to do. Do not delete a refused file.

- **The data folder or the run folder, open to or writable by other accounts** (the hub's own folders): Start the hub: it makes them owner-only. A client refuses them until then.
- **The data folder, belongs to another account or is a link** (the hub's own folder): Use a folder of your own with `--data-dir`, and set `OPI_HUB_DATA_DIR` to it for clients. For a link, give the folder it leads to.
- **A folder above, writable by other accounts or belonging to another account** (not the hub's, never changed by it): Use a folder of your own with `--data-dir`, or ask its owner to take the right away (`chmod go-w`).
- **A link on the way that another account could have made** (a link the hub will not follow): Give the path without the link with `--data-dir`.
- **More than 40 links** (a loop of links): Fix the links so the path ends.
- **`hub-identity.key`** (the hub's key): `opi hub identity rotate` writes a new one. Clients that saved the old key with `opi hub trust` trust the hub again.
- **`client-pins.json` or its folder** (the hub keys you trusted, in the default data folder even when the hub uses another): A hub start does not fix the file, nor the folder when the hub uses another data folder. If no other account could have changed it, make the file `chmod 600` and the folder `chmod 700`; otherwise trust each hub again.
- **`logs`** (the hub's log folder: the hub does not start without it): Make it a folder of your own, owner-only. If it is a link, remove the link itself and the hub makes a new folder.
- **`diagnostics`** (crash reports): The hub goes on without it and says so in `hub.log`. Fix it as `logs`.
- **`sessions`** (session files): Fix it as `logs`.
- **Any other file in the data folder** (a record or lock the hub writes): End the hub. Make the file your own and owner-only, then start the hub.
- **A file you named (`opi hub trust --cert`, `OPI_HUB_KEY_FILE`)** (your copy): If it is yours and only its rights are wrong, `chmod 600`. Otherwise get it again from the hub's machine.
- **Any path, on a drive that keeps no access lists** (FAT or exFAT): Use a folder on an NTFS drive, or on Linux mount it as yours and owner-only.

On Windows, take other accounts' rights away in the file's Properties, Security, or with `icacls`. `could not make the folder <path> owner-only: Access is denied` means the folder belongs to Administrators, for example because it was made from an elevated prompt: use a folder of your own.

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
