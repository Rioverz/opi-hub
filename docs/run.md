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

The hub runs until a stop signal or a client's `hub.stop`: SIGINT (Ctrl+C) or SIGTERM on Unix, SIGHUP (the terminal closes) on Linux, Ctrl+C or Ctrl+Break in a terminal on Windows. A hub that opi-cli starts on Windows has no console; stop it with `opi hub stop`. A hub started with `nohup` or by opi-cli keeps running when the terminal closes.

A stop waits for a flash to pass its safe point. SIGKILL, a container stop after its wait, and a console close after about 5 s end the hub before its stop is done. The target state is then uncertain, and the next hub reports the unsettled flash. A container stop ends the flash too. After a console close, or a kill of the hub alone, the worker lets a running flash go on until it ends or makes no more progress. The probe stays in use until then.

## Options

| Option | Environment | Meaning |
| --- | --- | --- |
| `--port <n>` | `OPI_HUB_PORT` | Listen on this port. Conflicts with `--listen`. |
| `--listen <addr:port>` | `OPI_HUB_LISTEN` | Listen on this loopback address and port. |
| `--data-dir <path>` | `OPI_HUB_DATA_DIR` | The hub's data folder (its state folder). |
| `--user-target-dir <path>` | `OPI_HUB_USER_TARGET_DIR` | Folder of user target files, see [Your own target files](#your-own-target-files). |
| `--allow-origin <origin>` | | Allow a browser origin. Repeatable. |
| `--log-values` | | Session files keep memory and register values. |
| `--allow-unattended-takeover` | | A client may take a session with no person asking, as `opi control force --yes` does. |

With no port or address, the hub takes the first free port of 8391 to 8399. An empty `OPI_HUB_PORT`, `OPI_HUB_LISTEN` or `OPI_HUB_DATA_DIR` counts as unset.

## Your own target files

If your chip is missing or only partly supported, you can describe it in a target file: a YAML file in probe-rs's format. probe-rs's [target-gen](https://github.com/probe-rs/probe-rs/tree/v0.32.0/target-gen) makes one from the chip maker's CMSIS-Pack.

1. Put the file in the folder below. OPI does not create the folder; make it yourself.
   - Windows: `%LOCALAPPDATA%\OPI\targets`
   - Linux: `~/.local/share/opi/targets` (`$XDG_DATA_HOME/opi/targets` if that is set)
   - or the folder you give, as an absolute path, with `--user-target-dir` or `OPI_HUB_USER_TARGET_DIR`
2. Restart the hub: `opi hub stop`, then `opi hub start`. It reads the folder only when it starts.
3. Run `opi target search <chip>`. The PROVENANCE column shows `user` for a new chip and `opi_correction` for a corrected one. If it does not, the file was skipped: `hub.log`, in `logs` in the [data folder](#the-data-folder), says why.
4. Attach with `opi session attach --target <chip>`.

- The file name must end in `.yaml`, not `.yml`. Folders inside the folder are not read.
- To correct a chip that OPI already lists, give your file the `name` of its family, as `opi target search` shows it. Chips and flash algorithms you leave out stay as they are.
- For a chip OPI does not list, use a family `name` of your own. A file with a new family name that holds a chip of a built-in family is skipped.

## The data folder

The data folder holds the hub's key, its settings and its records: `~/.local/state/opi-hub` on Linux (`$XDG_STATE_HOME/opi-hub` if that is set), `%LOCALAPPDATA%\OPI\Hub` on Windows, or the folder you give with `--data-dir` or `OPI_HUB_DATA_DIR`. On Linux the hub also has a run folder, `$XDG_RUNTIME_DIR/opi-hub` (or `run` in the data folder without it); with `--data-dir`, and on Windows, the run folder is the data folder itself. Clients find a hub in another folder only when `OPI_HUB_DATA_DIR` names it for them too.

The hub does not start, and a client does not connect, when another account could read or change a file or folder that OPI checks. The exception is its own folders (the data or run folder, `logs` and the folders in it): if one is yours and open, the hub makes it owner-only and starts. On Windows the files already in them keep their rights, and other accounts may still reach them by their full path. The message names the path and the reason. For some records the hub starts without them and says so in `hub.log`.

**A folder above** (OPI never changes it): only its owner can take away the other accounts' write right (`chmod go-w`). Otherwise use a new folder, as below.

**More than 40 links** (a loop of links): fix the links so the path ends.

**Any other reason** (open to or writable by other accounts, a link, a second hard link, not a plain file, another account's, a folder of Administrators that gives "Access is denied", or a drive that keeps no access lists, such as FAT or exFAT): do not repair it; another account may already have read or changed it. For `client-pins.json` and files you named yourself, see the end of this section. Use a new folder:

1. End the old hub (see [Stop](#stop)). If `opi hub stop` is refused, end the `opi-hub` process, but not while a flash runs.
2. Set `OPI_HUB_DATA_DIR` to a new folder of your own, for the hub and every client; not on a FAT or exFAT drive, and on Windows under your user profile. If you start the hub with `--data-dir`, give it the same folder: `--data-dir` wins over the variable.
3. Leave the old folder as it is. Other accounts may still read what is in it.

In the new folder the hub starts with:

- a new key: clients that trusted the old one run `opi hub trust` again;
- default settings: take what you need from the old `hub-config.json` after you have read it;
- no records: the old session files stay in the old folder;
- no list of flashes that did not settle: that list stays in `flash-uncertain.json` in the old folder; flash those chips again.

If you use `OPI_HUB_KEY_FILE`, the hub keys you trusted stay in `client-pins.json` in the default data folder, whatever `OPI_HUB_DATA_DIR` says. If that file or `client-pins.lock` is refused, move it aside and run `opi hub trust` again for each hub; if the default data folder itself is refused, have it moved aside (by its owner if it is not yours) and trust each hub again. Copy `access.key` again into a folder of your own after the hub's last start; if the old copy was refused, restart the hub first, since each start makes a new token. For a file you gave to `opi hub trust --cert`, copy `hub.crt` again into a folder of your own.

The hub does not check `hub-config.json`; it reads and follows it. If its folder was ever open to or writable by other accounts, read it and correct it before you start the hub.

## Re-attach after a link loss

When the hub loses a session's probe link, it starts a new worker and repeats the session's attach once. A loose wire that comes back a second later still ends the session. To try more than once, set `recovery.reattach_tries` in `hub-config.json` in the data folder:

```json
{"recovery": {"reattach_tries": 3}}
```

- The value is an integer from 1 to 5. Without it the hub tries once, as before. Any other value refuses the start.
- A try is tried again when the new worker does not start, or when its attach or status read fails as a lost link (`target_lost`, `probe_failed`, `probe_disconnected`) or its attach finds no target (`target_not_detected`, `target_attach_failed`). Any other failure ends the session at once.
- The next try starts 1 second after a failed one. All the tries together take at most (tries − 1) × 86 seconds more than the first.
- A try repeats only the attach and one status read. No write, flash, breakpoint or RTT command is sent again.
- After a re-attach the session has no breakpoints and no watchpoints: the new attach clears them. Set them again. If the attach could not clear the watchpoints, the session keeps them: clear each with `debug.clear_watchpoint` before you set it again.
- In a semihosting session whose firmware the hub knew to be running, a core that waits on a call is run on and the call is answered. An exit call halts it with `semihosting_exit`. A core halted anywhere else stays halted. After a loss during a program, erase or verify the core is left as it is found.
- Semihosting text the lost worker had read but not sent is lost, and `unsupported` can count the call it was cut off in. In rare cases that call is taken for another one.
- If the core was halted when the worker was lost, or the loss came during a program, erase or verify or the status read after one, or during a run of a halted core, text the firmware writes to a console it had already opened is lost until it opens the console again, usually after a reset. `SYS_WRITE0` and `SYS_WRITEC` text still arrives.
- In a semihosting session, a halt sent just before the loss can be cancelled if the core stopped on a semihosting call. Halt it again if it runs.
- Every try attaches without reset, also for a session attached under reset, so no try resets the target. A target that attaches only under reset is left detached: attach it again under reset.
- The call that met the loss is answered after the first try. The loss also ends control of the session. While it recovers, commands for the target get `session_recovering`; `session.acquire_control` and `session.force_control` work, and `session.detach` ends it.

## Version

`opi-hub --version` prints four lines and exits without starting anything:

1. `opi-hub`
2. `hub-api`
3. `worker-ipc`
4. `probe-rs` (crate version, then the `fork` and `upstream` revisions)

## See also

- [Session files and logs](session-files.md) for what the hub writes while it runs.
- The [README](../README.md).
