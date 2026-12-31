# What OPI sends, listens on and keeps

This page covers the Linux install of opi-hub, opi-cli and opi-mcp at this release. It says what the
code does. It makes no promise about later versions. On Windows the folders differ; this page names them too.

## What OPI sends

Installing downloads the install script and the programs. The install page says where each download comes from
and how it is checked.

After that, none of the programs connects to another machine on its own. There is no update check, no usage
report and no crash upload. The connections they make are these:

- opi-cli and opi-mcp connect to the hub at the address in the hub's endpoint file, or at the URL you give with
  `--hub` or `OPI_HUB_URL`. If that URL names another machine, your commands go to that machine.
- At start, the hub connects to the address in an endpoint file left by an earlier hub, to check whether that hub
  still answers.
- The hub opens only probes and ports on this machine. It opens no network probe.

## What it listens on

The hub listens on the loopback address only: the first free port of 8391 to 8399, or the port you give. It
refuses an address that is not loopback, and checks the address again after it binds. GDB ports bind on
`127.0.0.1` only. Other machines cannot reach the hub or its GDB ports.

## What it keeps and where

The hub's state folder is `$XDG_STATE_HOME/opi-hub`, or `~/.local/state/opi-hub` when that variable is not set.
Its run folder is `$XDG_RUNTIME_DIR/opi-hub`, or `run` inside the state folder. With `--data-dir`, the state
files and the run files both sit in the folder you give. Logs go in `logs` inside the state folder.

On Windows the state folder and the run folder are both `%LOCALAPPDATA%\OPI\Hub`.

| File | Folder | What it holds | Probe serial |
| --- | --- | --- | --- |
| `hub.log`, `hub.log.1` | logs | the hub's lines and its workers' error output, with the probe selector | yes |
| `sessions/` | logs | one file per session: each event, with the probe | yes |
| `hub-output.log` | logs | what the hub printed at each start that opi-cli made | yes |
| `diagnostics/` | logs | crash records of the hub and opi-mcp: message, source site, stack frames, module names; can hold paths or target values | no |
| `actions.jsonl` and older copies | state | one line per action, with the probe | yes |
| `gdb-ports.json` | state | the fixed GDB port of each probe | yes |
| `flash-uncertain.json` | state | a flash a stop cut off or left unsettled, with the probe | yes |
| `opi-cli.json` | state | the probe opi-cli remembers | yes |
| `hub-config.json` | state | settings | no |
| `images/` | state | a firmware image while it is flashed | no |
| `operator.token` | run | the operator token | no |
| `access.key` | run | the owner token and the hub certificate | no |
| `hub-identity.key` | state | the hub's private key | no |
| `hub.crt` | run | the hub's certificate | no |
| `client-pins.json` | the default state folder, also with `--data-dir` | the hub keys opi-cli and opi-mcp trust | no |
| `endpoint.json` | run | the hub's address | no |
| `opi/targets` | `$XDG_DATA_HOME`, else `~/.local/share`; on Windows `%LOCALAPPDATA%` | target files you add | no |

How large the logs may grow is in [Session files and logs](session-files.md). `hub-output.log` has no size limit:
opi-cli adds to it at each hub start.

The hub does not keep:

- RTT data. Session files record each subscribe and unsubscribe and the byte counts, not the bytes.
- Memory and register values, unless you start the hub with `--log-values`.
- Firmware paths. opi-cli and opi-mcp send the image bytes, not the path. The hub writes the bytes to `images/` and
  deletes the file after the command. A file left by a killed hub is deleted at the next start.

## Before you report a bug

Do not attach `hub.log` or session files unless a maintainer asks for them. If one asks, read them first: they
hold your probe serial, and crash records can hold paths or target values. `opi diagnostics` shows its report
before it saves it.

Never attach `operator.token`, `access.key` or `hub-identity.key`. With `--data-dir` all three sit in the data
folder itself, so do not attach that folder or an archive of it either.

## How to delete it all

Follow the uninstall steps on the install page. Then remove the state folder, `~/.local/share/opi/` and the run
folder, or the folder you gave with `--data-dir`. On Windows remove `%LOCALAPPDATA%\OPI`, and the folder you gave
with `--data-dir`. Target files in a folder you gave with `--user-target-dir` stay until you delete them.
