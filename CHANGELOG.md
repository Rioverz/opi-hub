# Changelog

All notable changes to opi-hub are listed here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) 1.1.0, and the project uses [semantic versioning](https://semver.org/).

Entries are written as fragments in `changelog/` and merged here at each release.

## [Unreleased]

## [0.10.0] - 2026-12-24

### Added

- A target that needs cJTAG can now attach: ask for `cjtag` or `cjtag_short` as the transport, or ask for `jtag` and the session reports `cjtag` when the probe used it. A CMSIS-DAP or ST-LINK probe cannot drive cJTAG and the attach says so. Not yet tested on a cJTAG target.
- New call `debug.load_debug_info`: send the ELF file of the running firmware once and the session keeps its debug info until detach. The hub API version is now 0.3.0, so clients built for 0.2.0 must be updated.
- opi-client can read the fault status of an Arm Cortex-M3 or later core (Armv7-M, Armv8-M Mainline) in one call and name each fault cause, with the faulting address when the core recorded one.
- `flash.program` has a new option, `restore_unwritten` (default false), like probe-rs `--restore-unwritten`. It keeps the bytes of each erased sector that the image does not cover, now that `flash.program` erases whole sectors. A target whose flash erases only the whole chip refuses it before anything is erased.
- New GDB command `monitor load-warnings`: it prints the warning lines of the last `load` on this connection. When the reset halt after a load fails, the load still answers OK, and the failure is now one of those lines, so you can see that the core may be running.
- The hub can now try the re-attach after a lost probe link more than once: set `recovery.reattach_tries` (1 to 5) in `hub-config.json`, so a loose wire that comes back within seconds keeps the session.
- Firmware semihosting console output: attach with the new `semihosting` option, then read the firmware's console text with the new call `semihosting.read`. A firmware exit halts the core with the new stop reason `semihosting_exit`.
- New call `debug.stack_trace`: with the debug info loaded and the core halted, it returns the call stack, frame 0 first, each frame with its function name, pc, inlined flag and source place when known.
- A file larger than one request now goes to opi-hub in pieces with the new `upload.*` calls, and `flash.program` and `debug.load_debug_info` take that `upload` in place of the inline bytes. opi-client sends one with `Client::upload`.

### Changed

- An attach with a probe speed that gets no answer from the target now names the speed and says to check power and wiring, then try a lower speed or none. The error is still `target_lost`.
- The hub's probe advice and the client's key errors now tell you to run `opi doctor`, the command's new name.
- `flash.program` now erases every flash sector the image touches, whole, and no longer keeps the bytes the image does not cover. Settings, a bootloader or other data that share a sector with the image are erased with it. To keep those bytes, set the new `flash.program` option `restore_unwritten`.
- A `flash.program` with verify on, right after a `flash.erase` of main flash, no longer erases the same sectors again, so it ends much sooner (0.1 s in place of 5 s on an STM32H743 over JTAG). A call in between that can write flash or run the core, or verify off, makes it erase as before. If the flash changed under it, the program answers `verify_failed`.
- One request message is at most 16 MiB, so a `flash.program` image or a `debug.load_debug_info` ELF holds about 12 MiB. opi-client now refuses a longer request with an error instead of losing its connection.

### Fixed

- 16-bit memory reads and writes longer than one transfer block through one probe type now read and write the right addresses. Before, every block after the first used the wrong address: a read returned part of the first block again, and a write landed past the range asked for.
- A client that closes its connection cleanly is in most cases no longer logged as `lost, send failed` when the hub had one more message to send it. A client gone without a clean close is still logged as lost.
- A session ended by its third worker crash now says so in the hub log. The `worker_start_failed` code covers that case too: each session gets 2 crash rebuilds.
- On a Cortex-M target, a detach after a program that ended with a semihosting exit no longer reports the target state as uncertain (exit code 9). The detach now succeeds and reports the core as left halted. Before, reading the core status at that exit call failed, so the hub could not tell how the detach left the core.
- The GDB door now answers a `qSupported` packet with no feature list, which the GDB protocol allows, with the usual feature list. Before, the hub closed the connection.
- The GDB door now lets GDB read the addresses the target data leaves out, such as the Cortex-M system area and the peripherals, so a backtrace through an FPU exception frame and a read of a peripheral register work with GDB's defaults.
- GDB now stops when the firmware runs a `BKPT` instruction that GDB did not set, such as one at the end of an `assert`, and reports it as a SIGTRAP; before, GDB resumed at once and the core kept hitting the same `BKPT`. The PC stays on the `BKPT`, so `continue` stops there again: step past it with `set $pc = $pc + 2`.
- A `session.attach` or `target.resolve` refused `probe_reserved` now writes one line to the hub log naming the call that holds the probe and for how long, such as `held by target.resolve for 12 ms`. The reply does not change.
- When the hub rebuilds a session's worker after a crash or a lost probe link, it now attaches without reset, so the program on the target keeps running. A target that attaches only under reset is left detached after such a loss instead: attach it again under reset.
- After a halt, RTT subscribers now get what the firmware wrote before it, such as a panic message, on every subscribed channel. A subscribe on a halted core gets it too. Before, only up to 512 bytes came. A reset, flash or detach right after the halt still drops the unread rest.
- An RTT subscribe that names the exact control block address the session's RAM or range scan found now joins the session instead of being refused. It reads the session's scan, so if the hub later loses the block and its scan finds another one, it reads that block, like a subscriber that named no block. A subscribe for any other block is still refused, and the refusal now names the block the session uses.
- A panic at boot after a reset or flash, before the hub has found the RTT block again, now reaches RTT subscribers while the core is still halted. The hub tries each block address it knows once until the core runs: yours, else the ELF's, then the last found. After an erase it waits for a reset or flash through the hub. To be sure, flash through the hub with the ELF.
- A semihosting firmware built with newlib now reports its exit status: `exit(1)` reads as `success: false` with `exit_status: 1`, where it read as `success: true` before. The worker now serves the `:semihosting-features` file that newlib reads to decide.
- On a probe whose access port has no 8-bit transfers, a memory write whose start or end is not word aligned is now refused `access_fault` with the target state known, the same answer as a write past the end of memory. Before, it answered `target_operation_failed` with the target state uncertain. Nothing is written either way.
