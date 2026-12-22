# JTAG quickstart

This page takes you from a wired board to a halted core over JTAG with one target on the chain. It is for someone who already has a probe that speaks JTAG and a target that exposes the JTAG pins.

## Before you start

- A probe that can drive JTAG, and OPI installed ([Install](../README.md#install)). A probe that opens without trouble shows state `available` in `opi probe list`; [Probe access](../README.md#probe-access) lists every state.
- A target with a single JTAG device on the chain. OPI claims one target per chain. A chain with several devices is not supported.
- Wires from the probe to the board: `TCK`, `TMS`, `TDI`, `TDO`, ground, and the probe's target-voltage sense pin to the board's supply. Wire `nRST` too if you want to attach under reset. Pin names differ between boards and probes, so check both pinouts.

## Attach over JTAG

A CMSIS-DAP probe whose default is SWD, and an ST-LINK, start on SWD. Name JTAG with `--transport`:

```console
$ opi probe list
$ opi session attach --target STM32H743VI --transport jtag --speed 1000
```

`--target` names the chip. Without it, the hub detects the chip when it can, and the attach fails with `not_detected` when it cannot. `--speed` asks for a probe clock in kHz; the output shows the clock the session holds. With more than one probe, add `--probe <selector|serial|kind|serial-prefix>`.

Check that the session runs over JTAG:

```console
$ opi session capabilities
```

The `jtag` capability is true for a session attached over JTAG and `swd` is false.

## Halt and read

```console
$ opi debug halt
$ opi mem read 0x20000000 16
```

`debug halt` takes control of the session for that one command and releases it. `mem read` needs no control.

## Flash an image

```console
$ opi flash program app.elf
```

The commands, options and exit codes are in the opi-cli documentation.

## Connect GDB

```console
$ arm-none-eabi-gdb app.elf -ex "$(opi gdb)"
```

`opi gdb` prints the one line that connects GDB to the session and exits. It joins the JTAG session you opened.

## Limits

- JTAG reaches a single target on the chain.
- Ask for cJTAG with the transport `cjtag` (long activation) or `cjtag_short`. A JTAG request reports cJTAG when the probe used it. The debug engine supports cJTAG on a J-Link (both forms) and on an XDS110 (`cjtag` only); a CMSIS-DAP or ST-LINK probe cannot, and the attach says so. cJTAG has not been run on a cJTAG target yet.
- JTAG is tested on Arm Cortex-M4 (STM32F446, at 1 MHz) and Cortex-M7 (STM32H743, at 1, 4 and 12 MHz) with our in-house CMSIS-DAP probe. No commercial probe has been tested on JTAG yet. The tested chip and probe pairs are on the [results page](https://github.com/Rioverz/opi#supported-hardware); a pair that is not listed there is not claimed.
- A user target file can describe a chip that is not in the built-in list ([Chips and probes](../README.md#chips-and-probes)).

## See also

- [Chips and probes](../README.md#chips-and-probes) for transport defaults and flash rules.
- [Probe access](../README.md#probe-access) for connection states.
- The [README](../README.md).
