# opi-hub

opi-hub is the host service that talks to your debug probe. Tools on your PC use it to halt, flash and read a microcontroller through one local connection.

[![version](https://img.shields.io/github/v/release/Rioverz/opi?label=version)](https://github.com/Rioverz/opi/releases)
[![licence](https://img.shields.io/badge/licence-Apache--2.0-blue)](LICENSE)
[![build](https://github.com/Rioverz/opi-hub/actions/workflows/linux-suite.yml/badge.svg?branch=main)](https://github.com/Rioverz/opi-hub/actions/workflows/linux-suite.yml)

It is the Rust service at the centre of OPI. The opi-cli command-line client and the opi-mcp server for AI agents both connect to it. The OPI umbrella README shows how the parts fit together.

## What it does

- Serves a WebSocket JSON-RPC API on the loopback address. The shapes are defined in `tools/build_contract.py` and generated into [`contracts/openrpc.json`](contracts/openrpc.json). [`docs/CONTRACTS.md`](docs/CONTRACTS.md) says what is contract and how it may change.
- Sends every target operation through a supervised probe worker that runs OPI's debug engine (exact revision pinned in `Cargo.toml`). There is no other path to a target.
- Gives one client at a time control of a session: run control, registers, memory, breakpoints, watchpoints and flash. Other clients observe.
- Streams SEGGER RTT text from the target ([RTT](#rtt)).
- Saves every session to a file you can replay ([Session files](docs/session-files.md)).
- Reports which session holds each probe and whether this user may open it, so a USB permission problem shows up before an attach fails ([Probe access](#probe-access)).

## Chips and probes

OPI's built-in chip list is the one its debug engine ships. OPI also reaches the probes that engine supports and chips described by a user target file. It does not limit targets by processor architecture.

**Tested on:** boards with Arm Cortex-M0, M0+, M4, M7 and M33 cores; the [results page](https://github.com/Rioverz/opi#supported-hardware) lists each board, probe and wire protocol. OPI should work with any Arm Cortex-M chip that [probe-rs supports](https://probe.rs/targets/) as of version 0.32, the one OPI ships. The list is what we ran, not a limit.

Hardware watchpoints work on Armv6-M and Armv7-M cores (Cortex-M0, M0+, M3, M4, M7), not yet on Armv8-M cores (Cortex-M23, M33, M55, M85), where the hub refuses `debug.set_watchpoint` with -32021 `watchpoints`.

A watchpoint watches 1, 2, 4 or more bytes at an address that is a multiple of its length, up to the largest length the chip allows and never more than 32768 bytes. The core stops just after the access, so the PC is past the instruction that made it, and the stop can come more than one instruction after the access. A wider access that covers a watched byte also stops, which GDB's `watch` hides when the value did not change. Watchpoints stay set over a reset and a flash. If writing a watchpoint back after `debug.reset` or `debug.reset_halt` fails, it stays listed but is off until the same watchpoint is set again; the hub log does not name it. After an attach that could not clear the watchpoints, the next watchpoint set or clear turns every comparator off, also one the firmware set since that attach. After such a reconnect the watchpoints stay listed so you can clear them, and they stay listed but off until you clear or set them again. If the core is not halted, or its state cannot be read, at the end of a flash, its watchpoints can be gone although they are still listed; clear them and set them again. On a chip with two cores only the first core can be watched. Every attach turns off all watchpoint comparators of core 0, so comparators an earlier debugger left set are cleared. After a lost probe and a new attach every watchpoint is gone, unless the attach could not clear them.

A new GDB connection removes every watchpoint of the session, also those set with opi or MCP, also on a running core, and the hub log says how many. GDB shows its own text for a refused watchpoint, and the reason is in the hub log.

Known limits:

- **Attach.** Every chip in the built-in chip list attaches the same way, whatever its architecture; OPI keeps no list of supported chips of its own. With no `--target`, the debug engine's own detection picks the chip. When it names no single chip, the attach fails `not_detected` and you name the chip with `--target`. OPI reads nothing from the chip before the attach.
- **User target files.** [How to add one](docs/run.md#your-own-target-files). A chip named from a user target file attaches with its identity marked `identity_unverified`, and an erase needs a token that says so.
- **Flash program.** It works on any chip whose flash the debug engine lists and one of its flash algorithms covers. An image with bytes outside flash, in a flash alias region, or in flash that is not boot memory and that no algorithm covers, is refused `unsupported_flash_region`. Where probe-rs cannot pick one flash algorithm for a region, the program is refused `flash_failed` with the reason, before anything is written. probe-rs checks only the chip an image names in its metadata, because OPI passes it no instruction set. OPI also checks that a core of the target can run an ELF: its machine and class, its byte order (little-endian, except on a target with a Cortex-A or Cortex-R core), and on Arm targets with no Cortex-A or Cortex-R core the architecture its build attributes name. A hex or raw image gets none of these checks. An ELF with no such attribute, or an Arm ELF on a target with a Cortex-A or Cortex-R core, is written without the architecture check.
- **Erase of main flash.** It needs a flash region the debug engine marks as boot memory. Without one it is refused `ambiguous_main_flash`. It is also refused, as `flash_erase_failed`, when one such region has no flash algorithm.
- **STM32G471, G473 and G474 with 256 KB, and G473 and G474 with 128 KB, in dual-bank mode.** Bit 22 of the word at 0x40022020 is 1 in this mode. Only the first bank can be programmed: keep the image and every erase range below 0x08020000 on 256 KB and below 0x08010000 on 128 KB. From there to the end of the listed flash, an image is expected to fail and will usually have erased pages of the second bank, and an erase reports success but erases pages of the second bank. Single-bank mode makes all the flash usable (see the next limit). Read ST's reference manual RM0440 before you change the mode: we have not checked what the change does to the data in flash. Not run on a chip of either size.
- **STM32G471, G473, G474, G483 and G484 of every flash size, in single-bank mode.** The same bit is 0. The flash pages are 4 KB in this mode, but the built-in chip list has 2 KB sectors. Keep nothing you need in a 4 KB page that an image or an erase range touches: the reply does not name the other half of the page, and `restore_unwritten` does not keep it. Do not use `preverify`: it can leave half a page erased and still report the program as verified. Not run in this mode.
- **JTAG.** It reaches a single target on the chain ([JTAG quickstart](docs/jtag.md)). It is tested on Arm Cortex-M4 (STM32F446, at 1 MHz) and Cortex-M7 (STM32H743, at 1, 4 and 12 MHz) with our in-house CMSIS-DAP probe. No commercial probe has been tested on JTAG yet.
- **Transport default.** A CMSIS-DAP probe whose default is SWD, and an ST-LINK, start on SWD. A JTAG-only chip needs the transport set to JTAG: `opi session attach --transport jtag`, or the MCP attach's `transport`. See the JTAG limit above.
- **ESP32.** ESP32 chips and the ESP USB-JTAG probe need an add-on that OPI does not include yet.
- **Slow clients.** The hub can close the connection of a client that reads more slowly than the hub sends, even though the client is still reading. The hub's pings wait behind the data the client has not read yet, and while full socket buffers block a send, the hub sends no pings. The hub closes a connection it has heard nothing from for 60 s. Any request or WebSocket ping from the client starts the 60 s again. Use pings for this: the hub also closes a connection with more than 64 requests waiting. It takes a custom client that reads slowly, or a very slow link between the client and the hub, such as a tunnel to another computer. `opi` and `opi-mcp` read the socket as fast as the data arrives, so while they run only a very slow link can cause it.

SEGGER is a trademark of SEGGER Microcontroller GmbH. Raspberry Pi is a trademark of Raspberry Pi Ltd. OPI is not affiliated with, endorsed by or sponsored by any of them. The names appear only to say which hardware works with OPI.

## Install

OPI supports Linux on x86_64 (aarch64 is planned) and, from 0.11.0 on, Windows 11 on x86_64. On Linux, the release installer puts `opi-hub`, its probe worker, `opi` and
`opi-mcp` in `~/.opi/bin`:

```console
$ curl -fsSL https://rioverz.com/opi/install.sh | sh
```

The [OPI README](https://github.com/Rioverz/opi#install) and its [install page](https://github.com/Rioverz/opi/blob/main/install/README.md) have the install lines, also for a fixed version, and from 0.11.0 on those for Windows 11. The install page also says how the download is checked and how to update and uninstall. To build from source instead, see [Build from source](#build-from-source).

## Probe access

On Linux a probe needs a udev rule before a normal user can open it. When a probe cannot be opened, `opi doctor` prints the rule and the commands that install it. The rule covers ST-LINK probes and the Raspberry Pi Debug Probe only; any other probe needs a rule of your own.

`probe.list` reads what the system says about each probe and opens none. For each probe it gives the session of this hub that holds it (`session_id`), whether this hub is taking it (`attaching`), and whether this user may open it (`access`: `allowed`, `denied`, or `not_checked` on Windows and macOS). For `denied`, install the udev rule `packaging/linux/60-opi.rules` (it covers ST-LINK probes and the Raspberry Pi Debug Probe only). Whether another program or a kernel driver has claimed a probe's USB interface is found when a session opens it: `session.attach` then answers -32010 `busy_device`, or `driver` for any other failure to open it. A program that holds the probe over HID or a serial port is not reported as `busy_device`.

## Quick start

After the installer, open a new shell so `~/.opi/bin` is on your `PATH`. Connect a probe wired to your board, then:

```console
$ opi probe list
$ opi session attach --target STM32F072RB
$ opi session detach
```

opi-cli finds a running hub and starts one when none answers. `opi probe list` prints one row per connected probe with the columns `SELECTOR`, `KIND`, `SERIAL` and `SESSION`. If no listed probe is usable, `opi doctor` says what to do. The commands are described in the opi-cli documentation.

To run the hub yourself, start it in a terminal. A source build has only the hub and its worker, so opi-cli comes from the installer or from its own repository. The hub starts its worker from its own directory, so [build](#build-from-source) first:

```console
$ ./target/debug/opi-hub
READY wss://127.0.0.1:8391
```

The port is the first free one of 8391 to 8399. The hub runs until you press Ctrl+C or a client sends `hub.stop`.

To see the hub's version and the debug engine it was built with, run `opi-hub --version`. It starts nothing and prints four lines: the hub version, the API version, the worker protocol version and the debug engine's version and revisions. [Running the hub](docs/run.md#version) names them.

## RTT

This part is for people writing a hub client; `opi rtt` does all of this for you.

A client calls `rtt.subscribe`, then `rtt.read` from a byte offset (or `oldest` or `latest`), and keeps the reply's `next` as its cursor. `rtt.unsubscribe` or closing the connection ends the subscription. The session holder and observers may all subscribe.

While anyone subscribes, the hub reads the target on every status-poll tick (every 100 ms while the core runs). It reads again straight after any read that took the whole 512 bytes. When the core halts, it keeps reading until every subscribed channel is empty, unless a reset, flash or detach comes first. A halt before the hub has found the RTT block again after a reset or flash, a panic at boot for example, is read as well. On the halted core the hub tries each block address it knows, the first on the first status poll after the hub knows of the halt, then one a second: the exact `control_block` address you gave, else the block address in the ELF of the last flash through the hub, then the address where it last found a block (with a `control_block` range, only that last address). Each address is tried once until the core runs again. After an erase, a `flash.verify` that may have run code on the target (see `flash.verify` in docs/CONTRACTS.md), a flash that did not finish ok, or a halted try that lost the target, it tries nothing while halted until a finished flash, a reset through the hub or a found block, since an old block header may still be in RAM. The poll starts no RAM scan on a core it knows is halted. When every try missed, or there was nothing to try, it logs one line and waits until the core runs: to see a panic at boot, reset or flash through the hub with the ELF, or give the exact address. It does not try while the core still stands at a reset the hub made, since the firmware has not run there. The data goes into a ring per channel, twice the largest read. A slow reader therefore never slows the target or another client; it sees what it missed as `lost`.

A reply's `text` holds back an unfinished UTF-8 character at the newest byte. For a binary stream such as defmt, send `raw: true`: the reply then also has `data`, base64 of the bytes of this read as they came. They start after the `lost` bytes and end at `next`. Pass them to your decoder, and restart it when `lost` is not 0 or `epoch` changed. With `raw` nothing is held back, so `text` may show a cut character as U+FFFD.

- In an `rtt.read` reply, `read_halt_seq` is the `event_seq` of the latest halt after which opi-hub has read all RTT text on the subscribed up channels; it is absent until then, while the core runs and without RTT. It can stay absent on a halted core, so keep a time limit. Its description in [`contracts/openrpc.json`](contracts/openrpc.json) names the cases and how to compare it.
- An `rtt.read` that waits (`wait_ms`, up to 10 s) holds its connection's next request, so read RTT on its own connection.
- When the last subscriber leaves, the hub forgets the control block. The next `rtt.subscribe` attaches again and the reply's `epoch` rises.
- After a flash, a RAM scan can find the old firmware's block and text. Only an exact block address avoids the scan: OPI also scans when the flashed image is not an ELF with the RTT symbol, and when the block of that ELF is not ready within about 4 s. After each finished flash OPI clears the RTT block of the last ELF with the RTT symbol that the same probe worker flashed. A new session, a lost probe or a flash that breaks off partway means a new worker, and it doesn't know the earlier block. Any other old block stays in RAM too, for example from a hex or raw image, a GDB `load` or another tool. A scan goes through RAM in 64 KiB steps and takes the first block in each step, so an old block at a lower address in the same step can keep winning after the new firmware has set up RTT. A broken old block can also hide the new one from the scan. If the scan finds no other block, the error says to pass `control_block` or `opi rtt --elf`. A reader that is already subscribed when the scan meets the broken block gets no hint; it keeps waiting for the block. While another reader is subscribed with a RAM scan, `control_block` or `--elf` at another address is refused until that reader stops. If a clear fails the worker logs it, and the next flash tries again unless the image flashed in between has a block of its own.
- A target channel in block mode stalls the target while nobody is subscribed.

The session's controller sends bytes to a down channel with `rtt.write`. `channel` defaults to 0, and `data` is base64, 1 to 16384 bytes.

One write takes only what fits in the target's buffer. `bytes_written` may be less than sent, even 0, and the caller resends the rest; the hub never retries. Subscribe first, because a write needs the RTT handle a subscriber makes. Written bytes are never logged.

`docs/session-files.md` says what `log.rtt` records.

## Build from source

You need Git, so Cargo can fetch its pinned git dependencies, a C compiler, and Rust. `rust-toolchain.toml` pins Rust 1.96.0 with clippy and rustfmt; rustup installs it on first use.

```console
$ cargo fetch --locked      # once; the checks run offline
$ cargo build --frozen      # the hub, its probe worker and the other default members
```

Tests need more tools (`cargo-deny`, Python 3.11 or newer). [Contributing](CONTRIBUTING.md#build-and-test) lists them, with the release build and the test commands.

## Configuration

| Option | Environment | What it does |
| --- | --- | --- |
| `--port <n>` or `--listen <addr:port>` | `OPI_HUB_PORT`, `OPI_HUB_LISTEN` | Where to listen, on loopback. Default: first free port of 8391 to 8399. The two options conflict. |
| `--data-dir <path>` | `OPI_HUB_DATA_DIR` | The hub's state folder. Default on Linux: `$XDG_STATE_HOME/opi-hub`, else `~/.local/state/opi-hub`. On Windows: `%LOCALAPPDATA%\OPI\Hub`. |
| `--user-target-dir <path>` | `OPI_HUB_USER_TARGET_DIR` | Folder of user target files. Default on Linux: `$XDG_DATA_HOME/opi/targets`, else `~/.local/share/opi/targets`. On Windows: `%LOCALAPPDATA%\OPI\targets`. |
| `--allow-origin <origin>` | | Allow a browser origin. Repeatable. |
| `--log-values` | | Session files keep memory and register values. |
| `--allow-unattended-takeover` | | A client may take a session with no person asking. |

How the hub stops, what an empty variable means, the data-folder rules and what a kill during a flash leaves behind are in [Running the hub](docs/run.md).

## More

- [Running the hub](docs/run.md): options, stopping and the data folder.
- [JTAG quickstart](docs/jtag.md): attach, halt, flash and GDB over JTAG, one target.
- [Privacy](docs/privacy.md): what OPI sends, listens on and keeps.
- [Glossary](docs/glossary.md): the words OPI uses.
- [Contract](docs/CONTRACTS.md): what is contract and how it may change.
- [Error reasons](docs/ERRORS.md)
- [Contributing](CONTRIBUTING.md): build, test, workspace crates and maintainer pages.

## Report a bug

Open an issue on the [issue tracker](https://github.com/Rioverz/opi-hub/issues) and fill in the bug form. opi-cli's `opi diagnostics create` writes a report file you can read and then attach. Never attach the key files (`operator.token`, `access.key`, `hub-identity.key`). Attach `hub.log`, session files or the data folder only when a maintainer asks for them.

Report a security problem privately, as [SECURITY.md](SECURITY.md) says, not in a public issue.

## Licence

Licensed under `Apache-2.0` (`LICENSE`). Third-party notices: `THIRD_PARTY_NOTICES.md`.
