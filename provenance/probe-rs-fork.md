# OPI probe-rs fork manifest and patch inventory

This file records the engine baseline and the patch stack only OPI carries. It
is the authoritative patch inventory and removal-condition record.
Production uses probe-rs through a thin synchronized OPI fork pinned to an
upstream release or an exact master commit the maintainers approve.
The synchronized production fork is published; the catalog lock and binding
are removed.

## Engine baseline

| Field | Value |
| --- | --- |
| probe-rs version | 0.32.0 |
| upstream repo | `https://github.com/probe-rs/probe-rs` |
| upstream commit | `c4171da1021f144ff385643a7b9e30ec452f31b4` (upstream `master`, an exact upstream master commit) |
| OPI fork repo (production) | `https://github.com/Rioverz/opi-engine` |
| OPI fork branch | `opi/main` |
| OPI fork revision | `6bea7af8a09dd3a58d9c54cc91528654dae63df3` |
| legacy vendored core (input) | `<legacy>/vendor/probe-rs-0.32.0-opi` in a local copy of the legacy OPI workspace (`.cargo_vcs_info` sha1 `48f5e4d5…`; historical input only, not the production fork) |

The `origin` remote is OPI's own production fork; `upstream` names the
official probe-rs repository. The fork branch tracks an upstream release or an exact
master commit the maintainers approve and carries the OPI patch stack on top of it.
The branch is named for its base: `opi/vX.Y.Z` for a release, and
`opi/master-<first 12 hex of the commit>` for a master commit. The cleaned
series on the approved base is `opi/main`. Since 2026-12-28 `opi/main` is the
fork's default branch, and changes reach it by pull request and merge commit.

## Published production fork

The synchronized OPI probe-rs fork is published at
`https://github.com/Rioverz/opi-engine`, on the fork branch named above,
revision `6bea7af8a…`, with the local and remote branch tips synchronized. It
carries the OPI patch stack on top of the pinned upstream base `c4171da10…`,
an exact upstream master commit (the workspace version there is still 0.32.0);
the tip is the merge commit of row 40. Before it the branch was at
`b00ab7588…`, the merge commit of rows 37 and 38, and before that merge,
then named `opi/master-c4171da1021f`, at `87de16f80…`. The previous
publication was branch `opi/master-27677f28349a` at `87e9f9a81…` (now the tag
`v0.11.0-opi.pre.1`) on the master
commit `27677f283…`, before it branch `opi/main` at `3c74ae57b…` (now the tag
`v0.10.0-opi.old.main`) on the master commit `92325c7a4…`, and before that branch
`opi/master-92325c7a4ec8` at `02a6b4874f5d76d164653222cbbe399ada8d6e7b`.
The earlier bases were the master commit `0da5ec5c…`
(branch `opi/master-0da5ec5c5e3d`) and before it the release v0.32.0
(`48f5e4d5…`, branch `opi/v0.32.0`). No upstream pull request, release, tag, or
upstream merge is claimed. The upstream base stays
pinned — it is not upgraded or rebased without a separate rebaseline decision.

### Downstream commit stack

The fork adds exactly forty-one commits on top of the upstream base, in
`git rev-list --reverse` order: thirty-nine OPI commits and the merge commits
of rows 39 and 41:

| Order | Commit | Patch ids | Upstream equivalent | Change |
| --- | --- | --- | --- | --- |
| base | `c4171da1021f144ff385643a7b9e30ec452f31b4` | — | — | upstream probe-rs master, an exact commit |
| 1 | `f8e26175a96652831c20b9cbdc2c319e373e7047` | OPI-CLOCK-PRESERVE | — | an opt-in flag keeps a prepared target clock across flashing |
| 2 | `bda9fca144cef48bb99bf5b91bbf4e410dcd5914` | OPI-GDB-LIB | — | the `probe-rs-gdb` fork crate, the GDB target description and memory map as a library |
| 3 | `f06dc8f76936fe70b271be05993225e7c01d2f49` | OPI-CMSISDAP-CLAIM-ERROR | — | a CMSIS-DAP v2 probe whose interface cannot be claimed reports the USB error instead of hiding it |
| 4 | `82347daaca566948506a895179b018eb1cc96106` | OPI-ARMV6M-WATCHPOINTS, OPI-ARMV7M-WATCHPOINTS | — | hardware data watchpoints on ARMv6-M and ARMv7-M cores through the shared DWT code |
| 5 | `69e8f78bb5d8b5f63fee48c9c674cd216fd8755e` | OPI-HWBP-CLEAR-ONCE | — | the hardware breakpoint clear-all lists the units once |
| 6 | `27bfcc5d968b09e5089160d8f5274fa9d03b51a2` | OPI-STLINK-CLAIM-ONCE | — | ST-LINK claims the USB endpoints once and refuses a transfer while one is pending |
| 7 | `0c52bf509788b4cfbc24313f4a9cb19cd01d0687` | OPI-PUB-TIMING-CONSTS | — | the probe and flash timing values are public constants, values unchanged |
| 8 | `32296e7620f1207ae32491ec843a77deda9fb39e` | OPI-CMSISDAP-LATE-STALE-INFO | — | tests only: replies from an earlier session are drained when the probe opens |
| 9 | `008ef8be7baffd53d4db4394f9e43f81f6d18103` | OPI-CORTEXM-DFSR-TESTS | — | tests only: the DFSR clear with only C_STEP or only C_MASKINTS set |
| 10 | `93c921f9b7372939aea3242968a678e75c1c9012` | OPI-ERASE-KEEP-CORE | — | an erase can leave the core as it was, opt-in by `EraseOptions::keep_core` |
| 11 | `13fc7bbb9388f8cfc078156c61e9262e4f56834a` | OPI-VERIFY-CHUNK-PROGRESS | — | the read-back verify reads in chunks and reports progress per chunk |
| 12 | `9da327afc11aa8cc43c949dc3d06c9ac02dfc8aa` | OPI-RESET-HALT-TIMEOUT | — | Cortex-M reset and halt waits the timeout its caller gives |
| 13 | `4e8289a2d2e0e6a086bd6ba730751584b2513d06` | OPI-STATUS-KEEPS-PC-WRITE | — | on RISC-V and Xtensa a status read keeps a PC write |
| 14 | `a93ccc43984b5e62330466f6da8740e2846865cd` | OPI-CMSISDAP-CLAIM-ERROR, OPI-STLINK-CLAIM-ONCE | — | tests restored |
| 15 | `05ea3b4e41abd3beee9c7e4ad2bfa53636d922a4` | OPI-GDB-MAP-GAPS | — | the GDB memory map lists the addresses the target data leaves out as RAM |
| 16 | `827c3f99f031bdd2c2b563ecabbfb903c3ec4eca` | OPI-UNWIND-EXCEPTION-LEAF | — | the stack unwinder goes on past a leaf function an exception interrupted |
| 17 | `add633cb8103ba735b7da8f0c61fd481a46bdb74` | OPI-SEMIHOSTING-CALL-AFTER-RUN | — | a semihosting call is forgotten once the core runs, and reused only at its own program counter |
| 18 | `8966d393e8c8effb322ee3e792c87f10a782299f` | OPI-STLINK-ALIGNMENT-ERROR | — | an unaligned ST-LINK 16-bit or 32-bit memory access fails with `MemoryNotAligned` before any USB traffic |
| 19 | `9d5c408bc5fd87db6c4945307d2617aba3eddeae` | OPI-SEMIHOSTING-UNALIGNED-BLOCK | — | a semihosting call whose block pointer is refused as unaligned decodes as an unknown call |
| 20 | `5d29b62b11e27830b161f971d1bd24941c71bfd9` | OPI-STLINK-HALFWORD-CHUNK-ADDRESS | — | a 16-bit ST-LINK read or write longer than one chunk uses the right address for every chunk after the first |
| 21 | `03fd028b07c4e9daf0f1e6ec2adede6247a6fd03` | OPI-ARMV6M-BKPT-TYPED-REFUSAL | — | an ARMv6-M hardware breakpoint at or above 0x2000_0000 is refused with `UnsupportedBreakpointAddress`, as on ARMv7-M |
| 22 | `d2aa459dccf9957090ba7efb798c4f152adba86f` | OPI-STM32G47X-256K-ALGORITHM | — | the 256 KB STM32G471, G473 and G474 variants use the size-aware `stm32g47x-8x_512` flash algorithm |
| 23 | `94940a63efda556f220ce7e7bdb39b096aac6391` | OPI-USB-BUSY-PROBE-CLAIM | — | a USB interface claim refused because another program, a kernel driver or a handle holds it, or because Windows denies access, is reported as busy (`DebugProbeError::is_busy`); a CMSIS-DAP probe held over v2 no longer falls back to HID |
| 24 | `f7b4a092d643b0494bd9589a76b87a7c6a235798` | OPI-DWT-SESSION-TABLE | — | Armv6-M and Armv7-M watchpoints from one table per core: lengths up to 32768, units that are not the session's left alone, a refused set not listed as set, every attach turns the units of core 0 off |
| 25 | `79698ce09c0125582618bab3ced8cc55858194c0` | OPI-DWT-MATCHED | — | the watchpoints that matched at a halt are kept (a failed read is logged and leaves none), and a watchpoint halt with another cause but BKPT decodes as `Watchpoint` |
| 26 | `46fd95839212d52e31412e6390c447bcbe91af41` | OPI-DWT-RESET-WRITE-BACK | — | the session's watchpoints are written back after a reset |
| 27 | `b557198c86f69b7e83077751535eac4b0a0ad2db` | OPI-CORTEXM-RUN-STEP-BREAKPOINT | — | run steps first only over a breakpoint it halted on or a breakpoint unit at the PC, and keeps a halt the step raised |
| 28 | `43cbbfd219492a095ae9cee7cf85da4444bdb343` | OPI-DWT-FLASH-OFF | — | watchpoints are off while a flash routine runs, written back after it |
| 29 | `1825d5a4abdfa443a5d235fd8496d52efc76ba28` | OPI-CHIP-ERASE-LATER-ALGORITHMS | — | a chip erase download whose image spans more than one flash algorithm erases the sectors each later algorithm writes |
| 30 | `1f4bef23ddbb63ffd442d3e7591cc3e6556b7981` | OPI-FLASH-TARGET-EFFECTS | — | program, verify and erase can report what they did to the target (`TargetEffects`): per core an algorithm load, a reset, code run after it, a step that may change flash |
| 31 | `66919c5990cfcb74bde0abd42c05b44762ef1ef8` | OPI-ELF-WRITTEN-SKIPPED-SECTIONS | — | the ELF sections `skip_sections` named but that are written anyway, because they share a load segment, are logged and returned |
| 32 | `20c2e6e18e0c29073381eac146301c98bd17c824` | OPI-SEMIHOSTING-CONSOLE-RAW-BYTES | — | `WriteConsoleRequest::read_bytes` returns a semihosting console write without a UTF-8 conversion |
| 33 | `a9fa792e4843ebd8f7aa9d8abca3d5b61ef967dd` | OPI-SEMIHOSTING-STRING-NEAR-UNREADABLE | — | a zero-terminated semihosting string that ends close to memory the probe cannot read is read in bytes, then words, up to the zero |
| 34 | `433381743718225b0a54d203e20697eff700b032` | OPI-ERASE-KEEP-CORE-CATCH | — | the reset catch an erase that keeps the core sets for its run is no longer recorded, so a later reset does not turn it on again |
| 35 | `11237df39f20a86ad8ddfde397165e0a8a8a5830` | OPI-ERASE-KEEP-CORE-WATCHPOINT-MATCHES | — | an erase that kept the core puts the matched watchpoints back with the halt reason |
| 36 | `87de16f8076a312f21c0f42f24f78e657d26663c` | OPI-ELF-SEGMENT-64BIT-ADDRESS | — | an ELF segment keeps its full 64-bit address, and a chunk past the end of the address space is refused |
| 37 | `e2ac5423879a2cc966a85bde88b027ffcd93cc4c` | OPI-STM32G47X-256K-ALGORITHM | — | the `stm32g47x-8x_256` flash algorithm, which no variant uses since row 22, is removed |
| 38 | `4fdfd8e558e5ce263ec1bdf54cb5a624e8c59187` | OPI-FLASH-TARGET-EFFECTS | — | a test counter in the `loader.rs` shared RAM tests is renamed `erase_all_calls`; test only |
| 39 | `b00ab758864110406623724fcd65da6165274b09` | OPI-STM32G47X-256K-ALGORITHM, OPI-FLASH-TARGET-EFFECTS | — | the merge commit of rows 37 and 38 into `opi/main` |
| 40 | `12dffc9354374ca79382f54e24e0728e8ada54e0` | OPI-DETACH-KEEP-TRCENA | `d33c90597e9295eab2ac39d27a173a1208d5abdb` | when a core is released, the Cortex-M core stop clears only the vector catch bits in DEMCR and keeps TRCENA |
| 41 | `6bea7af8a09dd3a58d9c54cc91528654dae63df3` | OPI-DETACH-KEEP-TRCENA | — | the merge commit of row 40 into `opi/main` (fork tip) |

The table is read by `tools/probe_rs_update.py`: full SHAs only, and every patch
id must have its section under "Patch inventory". An upstream equivalent is an
upstream commit carrying the same change; when the update target contains it,
the updater skips that row as already upstream.

`c4171da10…` is an ancestor of the fork tip `6bea7af8a…`. The root
`Cargo.toml` pins the fork revision; no per-target hashes are kept (removed
2026-12-01).

### Merge of the detach fix that keeps TRCENA (2026-12-31)

`opi/main` took one commit by pull request and merge commit `6bea7af8a…`,
whose parents are `b00ab7588…` and `12dffc935…`. Row 40 is the core stop
part of upstream PR 5013, `d33c90597…`. When a session ended, the core stop
wrote 0 to DEMCR, which also cleared TRCENA, so firmware that waits on its
own DWT cycle counter hung after a detach or a hub stop. It now clears only
the vector catch bits. The tracing part of PR 5013 is left out, since opi-hub
starts no tracing. Its NXP and Microchip sequence changes are left out too: in
this tree the MCX, i.MX RT5xxS, RT6xxS, RT7xx and RW61x reset sequences and
the MEC172x core start set TRCENA themselves, and since the session end no longer clears
it, TRCENA can now stay on after the session on those chips. Upstream turns
TRCENA off again after those resets if it was off before and the halt came
from the DWT, and drops the MEC172x write. The rest of
PR 5013 comes with the next base move. Attach turns
TRCENA on for core 0 when it is Armv6-M or Armv7-M, to clear old watchpoints,
and it now stays on after the session; the watchpoint comparators are still
turned off before the core is released. opi-hub also turns TRCENA on after it
sees a reset it did not ask for, on any Cortex-M core (`restore_after_reset`),
and that stays on too. A base move that contains
`d33c90597…` skips row 40 as already upstream.

### Merge of the G4 algorithm removal and a test rename (2026-12-28)

`opi/main` took two commits by pull request and merge commit `b00ab7588…`,
whose parents are `87de16f80…` and `4fdfd8e55…`. Row 37 removes the
`stm32g47x-8x_256` block that row 22 left with no user; `target-gen reformat
--check` in the fork's CI drops a flash algorithm no variant uses, so the file
failed it. Row 38 renames a test counter the fork's spell check flags. No
behaviour changes under opi-hub: no variant chose the removed algorithm, and
the rename is inside a test module.

`tools/probe_rs_update.py` replays a linear stack and stops at a merge commit
(`stack_invalid`). The next base move needs it to handle the merge row first.

### Move to upstream `c4171da10` (2026-12-28)

The thirty-six commits on `27677f283…` (`opi/master-27677f28349a` at
`87e9f9a81…`, now the tag `v0.11.0-opi.pre.1`) were rebased onto `c4171da10…` on a new branch, in the same
order with the same subjects. Upstream added three commits: #4975 (a CC23xx or
CC27xx stand-alone erase erases everything, the HSM firmware and the CCFG and
SCFG included, when erase-all is allowed), #4979 (a CI action) and #4978
(dependency updates and Rust 1.101.0 for the fork's own toolchain file). None
of the thirty-six is dropped or new. `git range-diff` shows thirty-five with
the same change as before. One changed
on purpose: row 2 (OPI-GDB-LIB) gives the `probe-rs-gdb` crate's `probe-rs`
dependency a version, `version = "0.32.0"` beside its path, so upstream's
`cargo deny` bans check passes; the crate's code is unchanged.

No behaviour changes under opi-hub with the base. The worker attaches with
probe-rs's default permissions, which do not allow erase-all
(`crates/opi-probe-rs-worker/src/adapter.rs`), so a CC23xx or CC27xx
stand-alone erase still erases the main application area and keeps the CCFG,
the SCFG and the HSM firmware, as before.

The opi-hub lock takes only the new engine revision: no crate is added or
moved, and opi-hub stays on its own Rust 1.96.0.

Each new commit and the old commit it replaces:

| New | Old |
|---|---|
| `f8e26175a` | `efe90010` |
| `bda9fca14` | `aa90a305` |
| `f06dc8f76` | `75f892e9` |
| `82347daac` | `f29b8ed3` |
| `69e8f78bb` | `43d3a591` |
| `27bfcc5d9` | `59740aa8` |
| `0c52bf509` | `9b3855a1` |
| `32296e762` | `9718a422` |
| `008ef8be7` | `1e7d7aaf` |
| `93c921f9b` | `4a225b48` |
| `13fc7bbb9` | `2debe978` |
| `9da327afc` | `204be753` |
| `4e8289a2d` | `fac3b7fd` |
| `a93ccc439` | `14f26d99` |
| `05ea3b4e4` | `6b88e5a5` |
| `827c3f99f` | `aaa6c2fb` |
| `add633cb8` | `40e62ad1` |
| `8966d393e` | `5e43ce94` |
| `9d5c408bc` | `46d92dba` |
| `5d29b62b1` | `8a4e37e1` |
| `03fd028b0` | `c0225832` |
| `d2aa459dc` | `890a279c` |
| `94940a63e` | `1b3e343d` |
| `f7b4a092d` | `e364b784` |
| `79698ce09` | `c0cdca1b` |
| `46fd95839` | `bb0fbf0f` |
| `b557198c8` | `fc379046` |
| `43cbbfd21` | `f268c054` |
| `1825d5a4a` | `35b8334b` |
| `1f4bef23d` | `a4dea7fe` |
| `66919c599` | `a44141d0` |
| `20c2e6e18` | `467721d9` |
| `a9fa792e4` | `57419d9f` |
| `433381743` | `5802bb43` |
| `11237df39` | `d1951cb7` |
| `87de16f80` | `87e9f9a8` |

### Move to upstream `27677f283` (2026-12-25)

The stack on `92325c7a4…` (`opi/main` at `3c74ae57b…`) was cherry-picked onto
`27677f283…` on a new branch, one commit per kept commit with the same subject.
Each resolution is inside its own commit. Twenty of the twenty-eight commits are
kept; one is new (row 22).

Dropped because upstream carries the same change (see "Patch history" below);
`git merge-base --is-ancestor` of each named upstream commit against
`27677f283…` exits 0:
- OPI-MEMMANAGE-CAUSE (`fd59b3568…`): upstream `8963cb8a7…`.
- OPI-UNWIND-PROCESS-STACK (`82c61739a…`): upstream `3163adc12…`.
- OPI-UNWIND-STACK-REALIGN (`6f3946df3…`): upstream `d0896a327…`, which reads
  xPSR bit 9.

Dropped by the maintainers' decision, not carried upstream:
- OPI-RTT-SCAN-VALIDATE (`f8bce8ab6…`, `095918510…`): the upstream pull
  request for it was closed unmerged. An RTT scan of a RAM range again stops at
  the first control block ID, as upstream's does.
- OPI-STLINK-WAIT-NO-LAST-SLEEP (`b6b463a28…`): the WAIT retry sleeps after
  its last attempt again, as upstream's does.
- The fix commit of OPI-CMSISDAP-LATE-STALE-INFO (`1f407d3b3…`): upstream
  removed the packet-size probe it fixed and now asks the packet size once by
  design. Its tests, ported to the new base, fail with a timeout, and a re-cut
  would break upstream's test that the size is asked only once. Its two drain
  tests (row 8) stay.

Rewritten, not picked as they were:
- `0f8666166` (watchpoints): upstream moved execution control out of
  `CoreInterface` into the crate trait `CoreDriver`. The watchpoint methods are
  on `CoreDriver` beside the breakpoint ones, and `Core` keeps its
  address-based set, clear and clear-all. `Core` no longer forwards the
  unit-indexed trait methods, so the ARMv7-M test of that forwarding is gone.
- `68df3e128` (semihosting call after a run): upstream rewrote the Cortex-M
  status read; the forget step is in each core's `status()` read.
- `953f4aaa0` (erase keeping the core): upstream moved the cached core status
  into the common core state; the halt context reads and restores it there.
- `468815e79` (unwind past an interrupted leaf): upstream rebuilt the unwind
  test firmware; the commit carries the ELF its tests read
  (`nRF52833_xxAA_systick.elf`, the same blob as at `3c74ae57b…`).

Row 22 is new: the size-aware flash algorithm for the 256 KB STM32G47x parts.

Behaviour that changes under opi-hub with the base:
- A flash image that names its chip (a `.probe-rs.chip` section) is checked
  against the target the session was attached with, and refused as
  `flash_failed` when they differ; nothing is written.
- A probe on a Unix socket or a device path is never listed or selected: the
  hub selects USB probes only.

Each new commit and the old commit it replaces:

| New | Old |
|---|---|
| `efe900106` | `b932eb36` |
| `aa90a3053` | `ae177139` |
| `75f892e95` | `e63cc9fc` |
| `f29b8ed35` | `0f866616` |
| `43d3a5918` | `5e9e16a1` |
| `59740aa8b` | `6ce87ce6` |
| `9b3855a11` | `9f973bf5` |
| `9718a4222` | `297c4080` |
| `1e7d7aaf7` | `d81340ca` |
| `4a225b483` | `953f4aaa` |
| `2debe9781` | `75e30664` |
| `204be7539` | `91ff0578` |
| `fac3b7fd3` | `336f8f08` |
| `14f26d99d` | `71b04b3c` |
| `6b88e5a50` | `d6c00502` |
| `aaa6c2fb7` | `468815e7` |
| `40e62ad15` | `68df3e12` |
| `5e43ce947` | `482d0d72` |
| `46d92dbab` | `155ba566` |
| `8a4e37e19` | `1e921e74` |
| `c02258320` | `3c74ae57` |
| `890a279cf` | none |

### Cleaned series (2026-12-10)

The twenty-seven commits of `opi/master-92325c7a4ec8` were rewritten into
the seventeen commits listed below on the same base, with the same patches. The row numbers in the
moves below are those of the earlier stacks. What a reviewer should know:
- `CoreInterface::set_listed_hw_watchpoint` is gone, so `Core::set_hw_watchpoint`
  reads DEMCR once more per set.
- With the clock flag and `preverify` on, the verify before a download no longer
  resets the core.
- A keep-core erase with `restore`, or a sequence erase, is refused before any
  core fact is read.
- Two test files moved: `rtt/tests.rs` to `rtt/scan_tests.rs`, and
  `flashing/erase_state_tests.rs` to `flashing/keep_core/tests.rs`.
- Five fork unit tests were dropped: two `cmsisdap::tools` tests and
  three `usb_interface` tests. Commit `71b04b3cd` restores all five.

Each new commit and the old commits it replaces, by their row in
`92325c7a4..02a6b487` (old row 19, a `Cargo.lock` refresh, has no
successor):

| New | Old rows (commits) |
|---|---|
| `b932eb366` | 1 `a51bbfe6`, 3 `de015026`, 4 `06141ff2` |
| `ae1771398` | 2 `79fd4553`, 3 `de015026`, 4 `06141ff2`, 8 `fbb480c6`, 12 `c7c869a1` |
| `e63cc9fcf` | 5 `d0eb536e` |
| `0f8666166` | 6 `68d13815`, 9 `4f820586`, 14 `2f7ad093` |
| `5e9e16a13` | 14 `2f7ad093`, 16 `a2d612df` |
| `1f407d3b3` | 7 `5b2b3107` |
| `6ce87ce6d` | 10 `56603e66`, 11 `a735785a` |
| `9f973bf57` | 13 `98476432` |
| `b6b463a28` | 13 `98476432`, 15 `0509363f`, 16 `a2d612df` |
| `297c40805` | 17 `da77b027` |
| `d81340cae` | 18 `92e117f6` |
| `953f4aaa0` | 20 `89424667`, 24 `26efbb8a` |
| `75e306640` | 21 `a49dff96` |
| `f8bce8ab6` | 22 `db76c62d` |
| `095918510` | 25 `4565f2e9` |
| `91ff05787` | 23 `423eb552` |
| `336f8f08d` | 26 `e1c9465d`, 27 `02a6b487` |

### Move to upstream `92325c7a4` (2026-11-26)

The stack on `0da5ec5c…` was replayed onto `92325c7a4…` by hand: the updater stops
at the first conflict, which was the clock-preservation commit's flash loader.
Each resolution is inside its own commit. OPI-CORTEXM-DFSR-CLEAR dropped because
upstream `e7d4ffca6…` carries it (see "Patch history" below);
`git merge-base --is-ancestor e7d4ffca6 92325c7a4` exits 0. Three commits are new:
the open-time stale reply tests the move to `0da5ec5c…` lost (row 17), the two
DFSR test paths upstream's test lacks (row 18), and the `Cargo.lock` refresh (row 19).

Behaviour that changes under opi-hub with the base:
- A probe set to cJTAG is refused as unsupported: OPI drives SWD and JTAG only.
- A TCP probe is never listed or selected: the hub selects USB probes only.

### Move to upstream `0da5ec5c` (2026-11-09)

The stack on v0.32.0 was replayed onto `0da5ec5c…` by hand: the updater stops
at the first conflict, which was the workspace member list of the GDB library
commit. Each resolution is inside its own commit, with a closing paragraph in
its message that names it. Five patches dropped because upstream carries them
(see "Patch history" below); `git merge-base --is-ancestor` of each named upstream
commit against `0da5ec5c…` exits 0. Commit 4 no longer touches the CMSIS-DAP
probe (upstream already words those test comments neutrally), so it is tagged
OPI-CLOCK-PRESERVE and OPI-GDB-LIB only. Commit 8 is new.

Behaviour that changes under opi-hub with the base:
- An RTT buffer outside the core's RAM now ends in `RttCorrupted`: upstream
  refuses a control block whose channel buffer lies outside the core's RAM.
- BlackMagic reports no wire protocol and falls back to the requested
  transport (not proven on hardware).

### Legacy vendored core (historical input only)

The tree at `<legacy>/vendor/probe-rs-0.32.0-opi` is the
legacy vendored probe-rs core crate, kept only as a historical input:
`.cargo_vcs_info` sha1 `48f5e4d5…`, the upstream v0.32.0 commit. It holds the
core crate only, not `probe-rs-tools` or its GDB stub, so it can prove the
`Session` API and the clock-preservation delta but never the GDB library. It is
not the production fork; the published `origin` fork above is the controlled
production engine source.

## Clock-preservation delta vs matching upstream core

The OPI-CLOCK-PRESERVE change (`ed25e7af…`) is four differing files, all under
`src/flashing/`, and one logical change:

- `download.rs` — adds `pub preserve_prepared_target_clock: bool` to
  `DownloadOptions`.
- `error.rs` — adds `FlashError::PreparedTargetNotHalted`.
- `flasher.rs` — adds the field to `Flasher`; when set, skips the
  `reset_and_halt` during flash setup and instead requires the core already
  halted (else `PreparedTargetNotHalted`).
- `loader.rs` — propagates the option to each flasher it builds into the
  flash plan (`verify()` passes `false`).

No other core file differs for this change; it is additive and defaults to
`false`, preserving stock behavior.

## Patch inventory

### OPI-CLOCK-PRESERVE — preserve a prepared target clock

| Field | Value |
| --- | --- |
| Fork commit | `f8e26175…` |
| Purpose | Let a flash flow that has reset+halted the target, set a safe elevated target clock, and raised SWD speed keep that prepared state while the flash algorithm loads into RAM. |
| Files | `src/flashing/{download.rs, error.rs, flasher.rs, loader.rs}`; at base `27677f283…` the loader sets the flag where its flash plan builds a `Flasher` |
| Shape | additive `DownloadOptions.preserve_prepared_target_clock` + `FlashError::PreparedTargetNotHalted`; default `false` preserves stock behavior |
| Tests | published fork tests: the `probe-rs/src/flashing/flasher.rs` unit tests `preserve_off_calls_reset_and_halt`, `preserve_on_halted_core_skips_reset` and `failed_core_status_read_maps_to_flash_error_core`; `probe-rs/tests/clock_preserve_propagation.rs` holds the integration tests `preserve_on_propagates_from_download_options` (the flag propagates through the loader to the flasher) and `preverify_keeps_the_flag` (a verify before the download does not reset the core); it needs `--features test` (a `[[test]]` entry with `required-features = ["test"]`, as upstream's fake probe is behind that feature) |
| Upstream issue/PR | none — propose upstream as an opt-in `DownloadOptions` flag |
| Removal condition | remove when an equivalent flag ships in an upstream release or an exact master commit the maintainers approve, and the production pin adopts it |
| Kind | A need of OPI's own: an opt-in flag for OPI's prepared flash flow, not a probe-rs defect (Purpose and Upstream issue/PR rows above) |
| opi-hub workaround avoided | none: it adds a capability the hub could not build outside probe-rs's flash loader (Purpose row) |

### OPI-GDB-LIB — the GDB target description as a fork library

| Field | Value |
| --- | --- |
| Fork commit | `bda9fca1…` |
| Purpose | One owner of the GDB target description and memory map: the OPI worker builds both with the fork's library, so no copy of probe-rs's GDB description code lives in opi-hub. |
| Location | the `probe-rs-gdb` workspace crate in the fork on branch `opi/main`, `src/description.rs`. |
| Shape | the crate holds the description module only (target XML, the registers in GDB order with their probe-rs source, and the memory map); it holds no GDB server engine. The deltas from upstream are listed in the fork's `probe-rs-gdb/EXTRACTION.md`. |
| Licensing | the production fork root is licensed `MIT OR Apache-2.0` (`Copyright (c) 2019 probe-rs`). |
| Spike proof | the worker's golden test (`crates/opi-probe-rs-worker/src/gdb_description_tests.rs`, `gdb_description_golden.txt`) holds the description and memory-map bytes of every probe-rs register set and builtin target; it passed with the worker's own copy before the switch and passes with the fork crate after it. |
| Maintenance | rebased with the fork. The code is hand-maintained: no test compares it with upstream, and upstream fixes to the described files reach the crate only by hand. The golden test fails on any change of the description or memory-map bytes of every probe-rs register set and builtin target. |
| Upstream issue/PR | none — propose upstream a GDB target description builder |
| Removal condition | drop the crate when an upstream release or an exact master commit the maintainers approve exposes a GDB target description builder the production pin can depend on directly. |
| Kind | A need of OPI's own: the worker builds the GDB target description itself, which upstream keeps inside its CLI-only GDB server (Purpose and Upstream issue/PR rows above) |
| opi-hub workaround avoided | a copy of probe-rs's GDB description code in the worker (Purpose row) |

### OPI-CMSISDAP-CLAIM-ERROR — report a failed CMSIS-DAP v2 interface claim

| Field | Value |
| --- | --- |
| Fork commit | `f06dc8f7…`; tests `a93ccc43…` |
| Purpose | A CMSIS-DAP v2 probe whose interface cannot be claimed (held by another program) reports the USB error with its OS cause instead of "could not be opened"; HID v1 is still tried first, as before. |
| Files | `probe-rs/src/probe/cmsisdap/tools.rs`, `changelog/fixed-cmsisdap-claim-error-hidden.md` |
| Tests | `a_kept_claim_error_is_reported_and_none_means_not_found`, `the_os_cause_of_a_failed_claim_is_the_error_source` |
| Upstream issue/PR | none (not offered upstream; the hiding code is unchanged on upstream master `89186be5`, `tools.rs:374-380`, and at `0da5ec5c`, where the v1 HID path moved to `tools/v1.rs`) |
| Removal condition | remove when the production base reports a failed v2 interface claim |
| Kind | probe-rs bug (found by OPI): triaged on hardware before the fork fix |

### OPI-ARMV6M-WATCHPOINTS — hardware data watchpoints on ARMv6-M cores

| Field | Value |
| --- | --- |
| Fork commit | `82347daa…` |
| Purpose | `Core` sets and clears word-sized hardware data watchpoints (read, write or access) through the DWT comparators on ARMv6-M cores, and a dropped session clears them. The comparator count sets DEMCR.DWTENA first, as a set does; a set through `Core` reads DEMCR in the listing and again before the comparator write; clearing all disables every comparator with no listing. |
| Files | `probe-rs/src/{core.rs, session.rs, error.rs, lib.rs}`, `probe-rs/src/architecture/arm/core/{armv6m.rs, mod.rs}`, `probe-rs/src/architecture/arm/core/dwt_watchpoint.rs` (the DWT code shared with ARMv7-M), `probe-rs/src/architecture/arm/component/mod.rs` (the DWT module made crate-visible) and `changelog/added-armv6m-armv7m-hw-watchpoints.md` |
| Tests | the four `armv6m` unit tests: `a_watchpoint_watches_one_aligned_word_for_its_access`, `watchpoint_set_through_core_lists_then_sets_a_free_unit`, `watchpoint_clear_all_through_core_sets_dwtena_and_disables_every_unit`, `watchpoint_set_with_dwtena_clear_enables_the_dwt_first` |
| Register values | the ARMv6-M Architecture Reference Manual DWT values (C1.8); unit count read on a Cortex-M0 target |
| Upstream issue/PR | none |
| Removal condition | remove when the production base sets ARMv6-M data watchpoints |
| Kind | missing probe-rs feature (generic): the pinned base has no hardware data watchpoint API on any core |
| opi-hub workaround avoided | the worker programming the DWT registers by memory writes |

### OPI-ARMV7M-WATCHPOINTS — hardware data watchpoints on ARMv7-M cores

| Field | Value |
| --- | --- |
| Fork commit | `82347daa…` |
| Purpose | `Core` sets and clears word-sized hardware data watchpoints (read, write or access on one aligned word) through the DWT comparators on ARMv7-M cores (Cortex-M3, M4, M7); a dropped session clears every comparator in use, trace ones included. A watchpoint count read or set sets DEMCR.TRCENA and leaves it set, also after the session (see OPI-DETACH-KEEP-TRCENA); a set through `Core` reads DEMCR in the listing and again before the comparator write; clearing all disables every comparator with no listing and one flush. |
| Files | `probe-rs/src/core.rs`, `probe-rs/src/architecture/arm/core/{armv7m.rs, armv6m.rs, dwt_watchpoint.rs, mod.rs}`, `probe-rs/src/architecture/arm/component/mod.rs` and `changelog/added-armv6m-armv7m-hw-watchpoints.md` |
| Tests | the twelve `armv7m` unit tests: `watchpoint_count_is_numcomp_with_trcena_set`, `watchpoint_count_sets_trcena_first_when_clear`, `watchpoint_set_writes_function_0_comp_mask_then_the_access_code`, `watchpoint_clear_writes_function_0`, `watchpoint_unit_is_in_use_by_function_bits_3_to_0`, `watchpoint_unaligned_is_refused_before_any_register_access`, `watchpoint_all_four_units_in_use_are_reported`, `watchpoint_fifth_address_through_core_has_no_free_unit`, `watchpoint_on_a_watched_address_through_core_reuses_its_unit`, `watchpoint_set_through_core_with_trcena_clear_enables_the_dwt`, `watchpoint_clear_all_through_core_disables_every_unit_unread`, `core_forwards_the_set_and_the_clear_all`; the four `armv6m` ones above run the shared DWT code |
| Register values | FUNCTION 0b0101 (read), 0b0110 (write), 0b0111 (access), MASK 2, DATAVSIZE zero, TRCENA: ARMv7-M Architecture Reference Manual (DDI 0403E.e) C1.8.1 Table C1-14, C1.8.16, C1.8.17, C1.6.5; no DWT unlock from the DAP (D1.1); read on a Cortex-M7 target |
| Upstream issue/PR | none |
| Removal condition | remove when the production base sets ARMv7-M data watchpoints |
| Kind | missing probe-rs feature (generic): the pinned base has no hardware data watchpoint API on ARMv7-M cores |
| opi-hub workaround avoided | the worker programming the DWT registers by memory writes |

### OPI-HWBP-CLEAR-ONCE — hardware breakpoint clear-all lists the units once

| Field | Value |
| --- | --- |
| Fork commit | `69e8f78b…` |
| Purpose | Clearing all hardware breakpoints lists the units once and clears each by index; the ARMv7-M listing and a set read FP_CTRL once, and the FPB revision is kept per core handle. |
| Files | `probe-rs/src/core.rs`, `probe-rs/src/architecture/arm/core/armv7m.rs` (no changelog fragment) |
| Tests | the four `armv7m` unit tests: `breakpoint_clear_all_through_core_lists_once`, `breakpoint_set_through_core_reuses_the_unit_with_one_fp_ctrl_read`, `breakpoint_set_on_a_fresh_handle_reads_fp_ctrl_for_the_revision`, `breakpoint_units_are_the_code_count_of_one_fp_ctrl_read` |
| Upstream issue/PR | none |
| Removal condition | remove when the production base clears breakpoints with one listing |
| Kind | probe-rs inefficiency (found by OPI): the breakpoint clear-all read the unit listing more than once |
| opi-hub workaround avoided | none |

### OPI-STLINK-CLAIM-ONCE — ST-LINK claims each USB endpoint once

| Field | Value |
| --- | --- |
| Fork commit | `27bfcc5d…`; tests `a93ccc43…` |
| Purpose | ST-LINK claims each USB endpoint once per open. The send path checks its two endpoints for a transfer left pending by an earlier timeout before it writes the command, the drain checks once before its loop and the SWO read once; if one is still out it refuses at once with an error that says to reopen the probe. A late reply on a reused endpoint no longer faults the next transfer ("endpoint already in use"), and no late reply is taken as the answer to a newer request. |
| Files | `probe-rs/src/probe/stlink/usb_interface.rs`, `changelog/fixed-stlink-claim-endpoints-once.md` |
| Tests | `a_pending_transfer_refuses_the_next_one_for_its_endpoint`, `nothing_pending_goes_ahead_at_once`, `stale_transfer_text_names_the_endpoint_and_the_reopen`; a hardware check on a Cortex-M0 target through an ST-LINK |
| Upstream issue/PR | none |
| Removal condition | remove when the production base takes an equivalent fix |
| Kind | probe-rs bug (found by OPI): a late ST-LINK reply on a reused endpoint faulted the next transfer |
| opi-hub workaround avoided | none |

### OPI-CORTEXM-DFSR-TESTS — two more reset step paths in the DFSR clear test

| Field | Value |
| --- | --- |
| Fork commit | `008ef8be…` |
| Purpose | Upstream's DFSR clear test before a reset covers the step-and-mask path; the step-only and mask-only paths each clear DFSR too, and these two cases prove it. |
| Files | `probe-rs/src/architecture/arm/core/cortex_m.rs` (its inline `mod tests`) |
| Tests | the two cases "Step only" and "Mask only" of the `cortex_m` unit test `clear_step_before_reset_leaves_dfsr_clear_on_every_path` |
| Upstream issue/PR | none |
| Removal condition | remove when the production base tests both paths |
| Kind | A need of OPI's own (no probe-rs defect): test cases only |
| opi-hub workaround avoided | none |

### OPI-PUB-TIMING-CONSTS — public probe and flash timing constants

| Field | Value |
| --- | --- |
| Fork commit | `0c52bf50…` |
| Purpose | OPI's deadline math copies these values. Named public constants let the worker build compare its copies at compile time, in place of a regex scraper. |
| Files | `probe-rs/src/probe/cmsisdap/commands/mod.rs`, `probe-rs/src/probe/cmsisdap/mod.rs`, `probe-rs/src/probe/stlink/usb_interface.rs`, `probe-rs/src/probe/stlink/mod.rs`, `probe-rs/src/probe/jlink/mod.rs`, `probe-rs/src/flashing/flasher.rs`, `probe-rs/src/flashing/mod.rs`, `changelog/changed-public-probe-and-flash-timeouts.md` |
| Tests | none in the fork (the `stlink` WAIT retry tests sit with OPI-STLINK-WAIT-NO-LAST-SLEEP); the worker build's compile-time asserts (`crates/opi-probe-rs-worker/src/pin.rs`) |
| Upstream issue/PR | none |
| Removal condition | remove when upstream exposes the same values as public constants |
| Kind | A need of OPI's own (no probe-rs defect) |
| opi-hub workaround avoided | scraping probe-rs source with regexes at each pin move |

### OPI-ERASE-KEEP-CORE — an erase that leaves the core as it was

| Field | Value |
| --- | --- |
| Fork commit | `93c921f9…` |
| Purpose | probe-rs resets and halts the core before it loads the flash routine, so an erase leaves the core halted inside the routine. With `EraseOptions::keep_core` the erase saves the core's registers, halt reason, run state and the RAM the routine uses, and writes them back after it; a target that cannot be kept is refused before anything is erased (`FlashError::KeepCoreRefused`). OPI's erase asks for it and falls back to the plain erase on a refusal. Changed since by OPI-ERASE-KEEP-CORE-CATCH and OPI-ERASE-KEEP-CORE-WATCHPOINT-MATCHES. |
| Files | `probe-rs/src/flashing/{keep_core.rs, keep_core/tests.rs, erase.rs, error.rs, flasher.rs, mod.rs, compare/context.rs}`, `probe-rs/src/architecture/arm/core/{cortex_m.rs, mod.rs}`, `probe-rs/src/session.rs`, `smoke-tester/src/tests.rs`, `smoke-tester/src/tests/erase_state.rs` and `changelog/added-erase-keep-core.md` |
| Tests | the `keep_core::tests` unit tests (`refuses_each_reason`, `options_refuse_restore_and_sequence_erase`, `restore_error_typed`, `reset_found_inside_routine_errors` and the rest); the smoke-tester `erase_state` bench tests |
| Upstream issue/PR | none |
| Removal condition | remove when upstream can erase without resetting the core |
| Kind | A need of OPI's own (follow OpenOCD: an erase keeps the core) |
| opi-hub workaround avoided | none (the hub cannot restore a core the erase reset) |

### OPI-VERIFY-CHUNK-PROGRESS — verify read-back progress per chunk

| Field | Value |
| --- | --- |
| Fork commit | `13fc7bbb…` |
| Purpose | The sector read-back verify read each sector whole and reported progress only after it, so a slow probe clock left gaps of seconds with no progress. It now reads in chunks and reports progress after each read. |
| Files | `probe-rs/src/flashing/compare/{mod.rs, context.rs, read_back.rs, blank_check.rs}`, `smoke-tester/src/{bench.rs, tests.rs}` and `changelog/changed-verify-progress-per-read.md` |
| Tests | the `compare` unit tests `read_progress_reports_each_size_once`, `read_back_reports_after_each_read`, `read_back_shares_round_to_the_progress_size`, `read_back_outcome_is_unchanged_by_chunks` and `batch_rest_adds_what_the_reads_did_not_report` |
| Upstream issue/PR | none |
| Removal condition | remove when upstream reports read-back progress within a sector |
| Kind | probe-rs limit (found by OPI): no progress inside a sector read-back |
| opi-hub workaround avoided | a longer flash idle deadline |

### OPI-RESET-HALT-TIMEOUT — Cortex-M reset and halt waits its caller's timeout

| Field | Value |
| --- | --- |
| Fork commit | `9da327af…` |
| Purpose | Cortex-M `reset_and_halt` waited a fixed 100 ms for the halt whatever timeout its caller passed, so a core that halts late after a reset timed out early. It now waits the caller's timeout. |
| Files | `probe-rs/src/architecture/arm/core/{armv6m.rs, armv7m.rs, armv8m.rs, cortex_m.rs, mod.rs, reset_halt_tests.rs}` and `changelog/fixed-cortex-m-reset-halt-timeout.md` |
| Tests | the `reset_halt_tests` unit tests |
| Upstream issue/PR | none |
| Removal condition | remove when upstream reset and halt waits the timeout it is given |
| Kind | probe-rs defect (found by OPI): the caller's timeout was ignored |
| opi-hub workaround avoided | a hub retry of a reset whose halt came late |

### OPI-STATUS-KEEPS-PC-WRITE — a status read keeps a PC write on RISC-V and Xtensa

| Field | Value |
| --- | --- |
| Fork commit | `4e8289a2…` |
| Purpose | On RISC-V and Xtensa a core status read cleared the flag that marks a PC write made while halted on a software breakpoint, so `run` and `step` stepped over the instruction at the written PC. The status read keeps it now, and both architectures clear it when the core resumes (on RISC-V a backport of upstream #4801); RISC-V also clears it on reset and halt. |
| Files | `probe-rs/src/architecture/riscv/mod.rs`, `probe-rs/src/architecture/xtensa/mod.rs` and `changelog/fixed-riscv-xtensa-status-keeps-pc-write.md` |
| Tests | none in the fork (the change removes a clear and adds two); no OPI test runs the RISC-V or Xtensa path |
| Upstream issue/PR | upstream #4801 (the RISC-V resume clear only) |
| Removal condition | remove when upstream keeps a PC write across a status read on both architectures |
| Kind | probe-rs defect (found by OPI): a status read undid a PC write |
| opi-hub workaround avoided | none |

### OPI-GDB-MAP-GAPS — the GDB memory map lists unlisted addresses as RAM

| Field | Value |
| --- | --- |
| Fork commit | `05ea3b4e…` |
| Purpose | The memory map listed only the target's memory regions and flash sectors, so GDB, which refuses any address outside the map by default, could not read the Cortex-M system area or the peripherals: a backtrace through an FPU exception frame stopped, and a peripheral register read was refused. The map now adds one `ram` entry for each address range no listed entry covers, from 0 to the end of the core's address space (the last byte of that space stays out). Cortex-A cores and targets with no regions keep their one whole-space entry. |
| Files | `probe-rs-gdb/src/description.rs`, `probe-rs-gdb/EXTRACTION.md`, `probe-rs-gdb/tests/description.rs` and `changelog/fixed-gdb-memory-map-gaps.md` |
| Tests | the `probe-rs-gdb` memory-map tests in `tests/description.rs`; in opi-hub the worker's golden test (`crates/opi-probe-rs-worker/src/gdb_description_tests.rs`, `gdb_description_golden.txt`) |
| Upstream issue/PR | none |
| Removal condition | remove when upstream's GDB memory map covers the addresses the target data leaves out |
| Kind | probe-rs defect (found by OPI): GDB refused reads outside the listed regions |
| opi-hub workaround avoided | a hub-side rewrite of the memory map the fork crate builds |

### OPI-UNWIND-EXCEPTION-LEAF — unwind past a leaf function an exception interrupted

| Field | Value |
| --- | --- |
| Fork commit | `827c3f99…` |
| Purpose | A leaf function keeps its return address in LR and its unwind info has no rule for it. The unwinder read a missing rule as "no caller" for every frame but the first, so a backtrace that reached an exception handler from a function the handler called ended at the interrupted leaf. The exception frame holds the live LR of the interrupted function, so that function is now unwound like the first frame. A later frame without a return address rule still ends the backtrace. If the interrupted function has no caller and its LR is stale, wrong frames can follow it, as when the core is halted in such a function. |
| Files | `probe-rs-debug/src/debug_info/unwind.rs`, `probe-rs-debug/src/debug_info.rs` (tests) and `changelog/fixed-unwind-interrupted-leaf.md` |
| Tests | the `probe-rs-debug` unit tests `an_interrupted_leaf_unwinds_to_its_caller`, `a_caller_without_a_return_address_rule_ends_the_unwind`, `only_the_interrupted_frame_may_lack_a_return_address_rule` and `a_leaf_interrupted_by_a_handler_without_debug_info_unwinds_to_its_caller`; on an STM32H743, walks through an interrupt and a fault that stopped a leaf function |
| Upstream issue/PR | none |
| Removal condition | remove when upstream unwinds a leaf function that an exception interrupted |
| Kind | probe-rs defect (found by OPI): the callers of an interrupted leaf function were missing from the backtrace |
| opi-hub workaround avoided | a limit in the `debug.stack_trace` contract text |

### OPI-SEMIHOSTING-CALL-AFTER-RUN — forget a semihosting call once the core runs

| Field | Value |
| --- | --- |
| Fork commit | `add633cb…` |
| Purpose | A decoded semihosting call was kept until the core's own `step()` or `reset()`. When the core ran on without them, for example through a target reset, or after a write to the program counter and a run, the next halt reported the old call again: the debugger saw a call or an exit that the target never made. The status of a running core now forgets the call, and a halt reuses a kept call only at the program counter it was decoded at; at another address the call is decoded again. A step's own status polls do not forget the call, because the step can halt at the same `BKPT` again. ARMv7-A/R and RISC-V cores follow the same rule. A core that restarts and halts at the same program counter within one status poll is still not told apart. |
| Files | `probe-rs/src/architecture/arm/core/{armv6m.rs, armv7m.rs, armv8m.rs, armv7ar.rs, cortex_m.rs, mod.rs}`, `probe-rs/src/architecture/riscv/mod.rs`, `probe-rs/src/architecture/arm/core/cortex_m/tests/{semihosting_cache.rs, simulated_core.rs}` (tests) and `changelog/fixed-semihosting-call-after-run.md` |
| Tests | the `probe-rs` unit tests `a_call_is_forgotten_once_the_core_is_seen_not_halted`, `a_breakpoint_at_another_address_is_not_the_kept_call`, `a_call_still_halted_on_is_decoded_once`, `a_step_past_a_call_does_not_decode_it_again` and `armv7a_running_core_forgets_the_halt`; on an STM32H743, a reproduction of a GDB load and continue after a semihosting exit no longer reports the old exit |
| Upstream issue/PR | port of upstream commit `8dac9151…` of the open upstream PR #4886 (cache part only) |
| Removal condition | remove when upstream merges PR #4886 or an equal fix and the fork rebases onto it |
| Kind | probe-rs defect (also fixed upstream, not merged): a stale semihosting call was reported after the core ran on |
| opi-hub workaround avoided | a limit in the text of the semihosting console that OPI is adding (a GDB load and continue could report the old exit) |

### OPI-STLINK-ALIGNMENT-ERROR — an unaligned ST-LINK access fails as not aligned

| Field | Value |
| --- | --- |
| Fork commit | `8966d393…` |
| Purpose | The `MemoryInterface` docs say an unaligned 16-bit or 32-bit access fails with `Error::MemoryNotAligned`. The ST-LINK probe returned its own `UnalignedAddress` error instead, so callers that match on `MemoryNotAligned` missed it. The four ST-LINK memory calls now refuse an unaligned address with the alignment error before any USB traffic. `StlinkError::UnalignedAddress` stays for the public API. |
| Files | `probe-rs/src/probe/stlink/mod.rs` (fix and tests) and `changelog/fixed-stlink-unaligned-access-error.md` |
| Tests | the `probe-rs` unit test `an_unaligned_access_is_refused_as_not_aligned_before_any_command` |
| Upstream issue/PR | none (a fix is drafted for upstream, not sent) |
| Removal condition | remove when upstream's ST-LINK probe returns `MemoryNotAligned` for an unaligned access |
| Kind | probe-rs defect (found by OPI): an unaligned ST-LINK access failed with a probe-specific error, not the one the trait names |
| opi-hub workaround avoided | none |

### OPI-SEMIHOSTING-UNALIGNED-BLOCK — a refused unaligned block pointer decodes as unknown

| Field | Value |
| --- | --- |
| Fork commit | `9d5c408b…` |
| Purpose | A semihosting call whose parameter block pointer the memory layer refuses as unaligned made the status read fail, so a host could not read the core state at that call, such as a program that ended with an exit call. On Cortex-M through the shared debug port interface or ST-LINK, such a call now decodes as an unknown call, writes -1 to r0 and logs a warning. A failed read of an aligned block is still an error. Armv7-A, Armv7-R and RISC-V still fail. |
| Files | `probe-rs/src/semihosting.rs` (fix and tests), `probe-rs/src/architecture/arm/core/mock.rs` (tests) and `changelog/fixed-semihosting-unaligned-block-pointer.md` |
| Tests | the `probe-rs` unit tests `an_unaligned_word_block_refused_as_not_aligned_is_unknown_with_r0_failed`, `status_at_an_exit_call_whose_block_is_refused_is_an_unknown_call` and `a_failed_read_of_an_aligned_block_is_an_error` |
| Upstream issue/PR | none (a fix is drafted for upstream, not sent) |
| Removal condition | remove when upstream decodes a semihosting call with a refused unaligned block pointer without failing the status read |
| Kind | probe-rs defect (found by OPI): a status read at such a call failed, so a detach after a semihosting exit reported an uncertain target state |
| opi-hub workaround avoided | none |

### OPI-STLINK-HALFWORD-CHUNK-ADDRESS — 16-bit ST-LINK chunks at the right address

| Field | Value |
| --- | --- |
| Fork commit | `5d29b62b…` |
| Purpose | A 16-bit ST-LINK read longer than one chunk read its second chunk at half the right offset, because the step counted halfwords where the address counts bytes, so it returned part of the first chunk again. A 16-bit write longer than one chunk stepped by the maximum write length instead of the chunk length, so it wrote past the range asked for. The read now steps by the bytes of a full chunk and the write by the full chunk size, as the 8-bit and 32-bit paths do. |
| Files | `probe-rs/src/probe/stlink/mod.rs` (fix), `smoke-tester/src/tests.rs` (a 200-halfword read and write case in `test_memory_access`) and `changelog/fixed-stlink-16bit-chunk-address.md` |
| Tests | the smoke-tester case in `test_memory_access` (200 halfwords, more than one chunk on ST-LINK V2 and V3), run on an ST-LINK V2-1 with an STM32L432: it fails before the fix and passes after |
| Upstream issue/PR | none (a fix is drafted for upstream, not sent) |
| Removal condition | remove when upstream's ST-LINK 16-bit read and write step their chunk addresses by the chunk size in bytes |
| Kind | probe-rs defect (found by OPI): 16-bit ST-LINK reads and writes longer than one chunk used the wrong address for every chunk after the first |
| opi-hub workaround avoided | none |

### OPI-ARMV6M-BKPT-TYPED-REFUSAL — ARMv6-M refuses a breakpoint address as typed

| Field | Value |
| --- | --- |
| Fork commit | `03fd028b…` |
| Purpose | An ARMv6-M core refused a hardware breakpoint at or above 0x2000_0000 with an untyped `ArmError::Other`, while ARMv7-M refuses the same address with `ArmError::UnsupportedBreakpointAddress`. A caller could not tell this refusal from any other failure without matching its text. ARMv6-M now returns the typed error too; the check and the moment it refuses, before any register write, are unchanged. |
| Files | `probe-rs/src/architecture/arm/core/armv6m.rs` (fix) and `changelog/fixed-armv6m-breakpoint-address-typed.md` |
| Tests | none in the fork; the opi-hub worker's breakpoint refusal path covers it on a Cortex-M0 board |
| Upstream issue/PR | none; fork-only hook, keep on every sync: the opi-hub worker classifies this error as a refused breakpoint that keeps the session |
| Removal condition | remove when upstream's ARMv6-M breakpoint check returns `ArmError::UnsupportedBreakpointAddress` |
| Kind | OPI hook: the worker needs a typed error to keep the session after a refused breakpoint |
| opi-hub workaround avoided | matching the refusal by its message text |

### OPI-CMSISDAP-LATE-STALE-INFO — replies from an earlier session are drained at open

| Field | Value |
| --- | --- |
| Fork commit | tests `32296e76…`; the fix `1f407d3b…` was dropped when the base moved to `27677f283…` (2026-12-25) |
| Purpose | Tests only on this base: replies an earlier session left queued are not read as the open's answers, and a stale packet size reply of another size is not taken as this probe's packet size. The fix for a stale `DAP_Info` reply that arrives after the first drain is gone: upstream removed the packet-size probe it fixed and asks the packet size once by design. |
| Files | `probe-rs/src/probe/cmsisdap/mod.rs` (tests) |
| Tests | the two `cmsisdap` unit tests `stale_replies_from_an_earlier_session_are_drained_when_the_probe_opens` and `a_stale_packet_size_reply_is_not_taken_as_the_packet_size` |
| Upstream issue/PR | none |
| Removal condition | remove when upstream carries tests for the drain at open |
| Kind | tests for a probe-rs path OPI depends on: reopening a probe after a killed session |
| opi-hub workaround avoided | none |

### OPI-STM32G47X-256K-ALGORITHM — 256 KB STM32G47x parts use the size-aware algorithm

| Field | Value |
| --- | --- |
| Fork commit | `d2aa459d…` |
| Purpose | The 256 KB STM32G471, G473 and G474 variants used the `stm32g47x-8x_256` algorithm, which erases the wrong pages in single-bank mode, cannot reach bank 2 in dual-bank mode and hides program errors. The 17 variants now use `stm32g47x-8x_512`, which reads the flash size and bank mode from the chip. Fork commit `e2ac54238…` (row 37) removes the then unused `stm32g47x-8x_256` block. |
| Files | `probe-rs/targets/STM32G4_Series.yaml`, `changelog/fixed-stm32g47x-256kb-algorithm.md` |
| Tests | the `probe-rs` config tests; a flash with verify on an STM32G474RE board |
| Upstream issue/PR | none |
| Removal condition | remove when the production base points these variants at an algorithm that handles both bank modes |
| Kind | probe-rs target data defect (found by OPI) |
| opi-hub workaround avoided | none |
| Known limit | in dual-bank mode these parts have no flash at 0x08020000-0x0803FFFF while the variant memory map is one piece: a program there fails, but an erase there erases the matching bank 2 pages and reports success |

### OPI-USB-BUSY-PROBE-CLAIM — a held USB probe is reported as busy

| Field | Value |
| --- | --- |
| Fork commit | `94940a63…` |
| Purpose | When another program held a probe's USB interface, the open error did not say so, and on Windows two drivers added advice to change the USB driver. `DebugProbeError::is_busy` now returns true when a USB interface claim was refused because another program, a kernel driver or a handle holds it, or because Windows denies access to it; the driver advice stays for every other error. A CMSIS-DAP probe held over v2 no longer falls back to HID: the HID open skips the serial numbers of the held probes. With a selector that names no interface and no location, a free probe that matches it still opens. |
| Files | `probe-rs/src/probe.rs`, `probe-rs/src/probe/usb_util.rs`, `probe-rs/src/probe/cmsisdap/{tools.rs, tools/v1.rs}`, `probe-rs/src/probe/ftdi/ftdaye/mod.rs`, `probe-rs/src/probe/jlink/mod.rs`, `changelog/changed-busy-usb-probe-claim.md` |
| Tests | `usb_util::tests::only_a_held_interface_is_busy`, `usb_util::tests::a_claim_error_that_is_not_busy_gets_the_driver_advice`, `cmsisdap::tools::v1::tests::only_a_probe_with_the_serial_number_of_a_held_one_is_held`; a held probe refused as busy and opened once released, on Linux and Windows 11 boards |
| Upstream issue/PR | none |
| Removal condition | remove when the production base reports a refused USB interface claim as busy and keeps a held CMSIS-DAP v2 probe from opening over HID |
| Kind | missing probe-rs feature (generic) and a probe-rs bug (found by OPI): a CMSIS-DAP probe held over v2 could be opened a second time over HID |
| opi-hub workaround avoided | the hub and worker digging the USB library's error out of the open error and knowing that Windows reports a held interface as access denied |
| Known limit | a probe held over HID can still be opened over v2; when one selector matches several probes, the error is that of the last failed claim |

### OPI-DWT-SESSION-TABLE — watchpoints from one table per core

| Field | Value |
| --- | --- |
| Fork commit | `f7b4a092…` |
| Purpose | The Armv6-M and Armv7-M cores keep a table of the watchpoints the session set (unit, address, length, access). A set takes only a unit with no row whose FUNCTION reads 0, never lists the units, and refuses a different watchpoint at an address already watched. An equal set answers Ok with no access only when the earlier write reached the unit. A failed write turns the unit off and drops the row; if that fails too, the row stays marked not taken, so an equal set writes again and a clear still turns the unit off. Lengths are powers of two up to the largest the unit takes (read at the wipe, at most 32768). A failed read keeps a length read before; with none, lengths above 4 are refused as unread. Before a wipe read it, lengths above 4 are refused with the new `WatchpointLengthUnread`. Clear all clears only the session's rows. Every attach turns off all watchpoint units of core 0 in the halted pass that clears the breakpoints. Each unit count sets TRCENA if it is clear and reads NUMCOMP once. `WatchpointError::NotWordAligned` is removed. |
| Files | `probe-rs/src/{core.rs, session.rs, error.rs}`, `probe-rs/src/architecture/arm/core/{armv6m.rs, armv7m.rs, dwt_watchpoint.rs, mod.rs}`, `changelog/fixed-watchpoint-units-owned-by-session.md` |
| Tests | unit tests in `armv7m.rs`: `watchpoint_count_is_read_once`; `dwt_watchpoint.rs`: `the_mask_is_the_number_of_low_address_bits_the_length_covers`, `with_no_wipe_a_word_is_the_largest_length`, `a_wipe_disables_only_the_units_without_a_row_unread_and_reads_the_largest_length`, `the_largest_length_is_2_to_the_mask_read_back_and_at_most_32768`, `a_failed_first_mask_read_refuses_more_than_a_word`, `a_failed_mask_read_keeps_the_length_read_before`, `a_failed_set_whose_unit_is_turned_off_forgets_its_row_so_the_same_set_takes_a_unit_again`, `a_failed_set_whose_turn_off_fails_keeps_its_row_not_taken_and_the_same_set_writes_it_whole` |
| Upstream issue/PR | none |
| Removal condition | remove when the production base keeps per-session watchpoint ownership with lengths |
| Kind | probe-rs bug (found by OPI): a set took or cleared units the session did not own, and one word was the only length |
| opi-hub workaround avoided | the worker tracking units and lengths itself |

### OPI-DWT-MATCHED — the watchpoints that matched at a halt

| Field | Value |
| --- | --- |
| Fork commit | `79698ce0…` |
| Purpose | On a halt with DFSR.DWTTRAP the core reads FUNCTION of each row once, before the DFSR clear, and keeps the addresses whose MATCHED is set, in the order they were set; `Core::matched_hw_watchpoints` returns them. A failed read is logged and leaves no match; the halt is still reported. DWTTRAP with any other cause but BKPT decodes as `Watchpoint` (Armv8-M too), as OpenOCD reads it. |
| Files | `probe-rs/src/core.rs`, `probe-rs/src/architecture/arm/core/{armv6m.rs, armv7m.rs, dwt_watchpoint.rs, mod.rs}`, `changelog/added-matched-watchpoints.md` |
| Tests | unit tests in `armv7m.rs`: `a_step_that_hits_a_watchpoint_halts_for_the_watchpoint_with_its_address`, `a_halt_with_no_dwt_trap_reads_no_watchpoint_unit`, `the_matched_watchpoints_are_forgotten_when_the_core_runs`; `watchpoint_halt.rs`: `a_breakpoint_halt_that_also_matched_a_watchpoint_stays_a_breakpoint_and_keeps_the_match`; `dwt_watchpoint.rs`: `a_halt_keeps_the_rows_whose_function_reads_matched`, `a_halt_forgets_its_matches_when_the_core_runs` |
| Upstream issue/PR | none |
| Removal condition | remove when the production base reports which watchpoint halted the core |
| Kind | missing probe-rs feature (generic) and a decode bug: a step that hit a watchpoint decoded as `Multiple` |
| opi-hub workaround avoided | the worker reading FUNCTION.MATCHED by memory reads |

### OPI-DWT-RESET-WRITE-BACK — watchpoints written back after a reset

| Field | Value |
| --- | --- |
| Fork commit | `46fd9583…` |
| Purpose | After `reset`, `reset_and_halt` and a status read that finds the debug logic reset, the Armv6-M and Armv7-M cores write every row back to its unit, then restore the vector catches. A failed write-back is logged and does not fail the reset; an equal set writes it again. Halting debug counts as needed while any watchpoint is set, as for a halt or a vector catch. |
| Files | `probe-rs/src/architecture/arm/core/{armv6m.rs, armv7m.rs, armv8m.rs, cortex_m.rs, dwt_watchpoint.rs, mod.rs}`, `changelog/fixed-watchpoints-kept-over-reset.md` |
| Tests | unit tests in `armv7m.rs`: `a_reset_of_the_debug_logic_writes_the_watchpoints_back_with_no_vector_catch`; `dwt_watchpoint.rs`: `a_write_back_sets_trcena_again_and_writes_every_row`, `a_row_the_write_back_cannot_write_does_not_stop_the_next`, `a_failed_demcr_read_writes_no_row_back`, `a_row_the_write_back_cannot_write_is_not_taken_and_the_same_set_writes_it`, `a_failed_trcena_read_in_the_write_back_leaves_every_row_not_taken`; `reset_halt_tests.rs`: `reset_and_reset_and_halt_write_every_watchpoint_back`, `a_watchpoint_the_reset_cannot_write_back_does_not_fail_the_reset` |
| Upstream issue/PR | none |
| Removal condition | remove when the production base keeps watchpoints over a reset |
| Kind | probe-rs bug (found by OPI): a reset that cleared the DWT left the watchpoints off while they still counted as set |
| opi-hub workaround avoided | the hub setting every watchpoint again after each reset |

### OPI-CORTEXM-RUN-STEP-BREAKPOINT — run steps first only over a breakpoint at the PC

| Field | Value |
| --- | --- |
| Fork commit | `b557198c…` |
| Purpose | Before a run the Cortex-M cores step first over a breakpoint the core halted on, when the PC was not written since, or over an enabled breakpoint unit at the PC; the step turns the units off for that one instruction, as does a plain step from such a PC. A halt the step raised, such as a watchpoint, stays for the caller. A step moves the PC past a BKPT only after a breakpoint halt with no PC write recorded since. A step that passes a BKPT reports `Halted(Step)`; a semihosting call is kept only when the step's own halt decoded it. |
| Files | `probe-rs/src/architecture/arm/core/{armv6m.rs, armv7m.rs, armv8m.rs, cortex_m.rs}`, `probe-rs/src/core.rs`, `probe-rs-tools/src/bin/probe-rs/rpc/utils/run_loop.rs` (one doc line), `changelog/fixed-run-keeps-a-halt-its-step-raised.md` |
| Tests | unit tests in `run_after_halt.rs`: `run_steps_over_a_breakpoint_and_releases_the_core`, `run_releases_any_other_halt_with_no_step`, `a_watchpoint_hit_by_the_step_over_a_breakpoint_keeps_the_core_halted`, `run_takes_no_step_after_the_pc_was_written`, `run_steps_over_a_breakpoint_unit_the_step_landed_on`, `a_step_and_a_run_pass_a_breakpoint_unit_at_the_pc_whatever_the_halt`, `run_steps_over_a_breakpoint_unit_at_a_written_pc`, `run_takes_no_step_on_a_watchpoint_halt_with_no_breakpoint_unit_at_the_pc`, `run_fails_with_no_write_when_the_pc_or_a_breakpoint_unit_cannot_be_read`, `a_bkpt_that_did_not_run_yet_halts_the_run_and_the_step_over_its_breakpoint_unit`, `a_breakpoint_halt_on_a_bkpt_under_a_breakpoint_unit_is_passed_and_reported_once`, `a_bkpt_at_a_written_pc_halts_the_step_and_the_run_over_its_breakpoint_unit`, `a_flash_patch_unit_fails_no_run_and_hides_no_breakpoint_unit_at_the_pc` |
| Upstream issue/PR | none |
| Removal condition | remove when the production base keeps a halt its hidden step raised |
| Kind | probe-rs bug (found by OPI): the step before a run hid a watchpoint it hit |
| opi-hub workaround avoided | none |

### OPI-DWT-FLASH-OFF — watchpoints off while a flash routine runs

| Field | Value |
| --- | --- |
| Fork commit | `43cbbfd2…` |
| Purpose | `ActiveFlasher` turns the session's watchpoints off (FUNCTION 0) after the routine is loaded and writes them back when it drops on a halted core. On a core that still runs, or whose status cannot be read, the rows are cleared and logged. |
| Files | `probe-rs/src/flashing/flasher.rs`, `probe-rs/src/core.rs`, `probe-rs/src/architecture/arm/core/{armv6m.rs, armv7m.rs, dwt_watchpoint.rs}`, its changelog fragment |
| Tests | unit tests in `dwt_watchpoint.rs`: `a_turned_off_row_is_kept_and_written_back_whole_at_each_write_back`, `with_no_row_turn_off_and_write_back_make_no_access`, `the_same_watchpoint_on_a_turned_off_row_answers_ok_with_no_access`, `a_failed_turn_off_write_does_not_stop_the_next_row`; `flasher.rs`: `a_flash_turns_the_watchpoints_off_and_writes_them_back_on_a_halted_core`, `after_a_flash_that_ends_on_a_running_core_the_same_set_writes_again_and_matches`, `a_flash_with_no_watchpoint_makes_no_access_for_them` |
| Upstream issue/PR | none |
| Removal condition | remove when the production base keeps watchpoints off during flash routines |
| Kind | probe-rs bug (found by OPI): a watchpoint could halt the flash routine |
| opi-hub workaround avoided | the hub clearing and setting every watchpoint around a flash |
| Known limit | if the status read at the drop fails after routines that all succeeded, the rows are cleared while the flash returns Ok |

### OPI-CHIP-ERASE-LATER-ALGORITHMS — a chip erase download erases every algorithm's flash

| Field | Value |
| --- | --- |
| Fork commit | `1825d5a4…` |
| Purpose | When a download asked for a chip erase and its image spanned more than one flash algorithm, only the first algorithm's chip erase ran and the flash of the later ones was programmed with no erase. The first algorithm runs the chip erase, unless one of them cannot, in which case every algorithm erases its sectors as before. Each later algorithm now erases the sectors it writes. With the chip's own erase sequence or a host-side flash sequence, that one erase is taken to cover every algorithm's flash. |
| Files | `probe-rs/src/flashing/loader.rs`, `changelog/fixed-chip-erase-later-flash-algorithms.md` |
| Tests | unit tests in `loader.rs`, added by the next commit: `a_chip_erase_with_two_algorithms_at_one_address_runs_each_routine_in_its_own_code`, `a_later_algorithm_whose_chip_erase_fails_is_not_asked_to_erase_the_chip`, `a_sequence_that_cannot_erase_sectors_erases_the_chip_once_unasked` |
| Upstream issue/PR | none |
| Removal condition | remove when the production base erases the flash of every algorithm a chip erase download writes |
| Kind | probe-rs bug (found by OPI): flash of a later algorithm was programmed without an erase |
| opi-hub workaround avoided | the hub erasing the later algorithms' sectors itself |
| Known limit | a chip erase stays partial: flash of a later algorithm the image does not write keeps its content; that a chip's own erase sequence covers every algorithm is assumed, not checked; an image that writes both addresses of one physical flash listed twice (for example LPC55S69, MIMXRT595S) loses the earlier write and still reports verified |

### OPI-FLASH-TARGET-EFFECTS — program, verify and erase report what they did to the target

| Field | Value |
| --- | --- |
| Fork commit | `1f4bef23…` |
| Purpose | The new `FlashLoader::commit_reporting` and `verify_reporting`, and the new `erase_reporting` and `erase_all_reporting`, return `TargetEffects`, also for a `keep_core` erase; the existing functions keep their signatures. Per core: probe-rs loaded a flash algorithm, reset the core (counted once the reset and halt returned Ok, else marked as possibly reset), ran code or a host flash sequence on it after that reset, ran a step that may reset it unseen, or started a step that may change flash. For the target: a host-side flash sequence or the chip's own erase code ran, and which algorithms started a chip erase. A fact that a step may have done something is set when the step starts. |
| Files | `probe-rs/src/flashing/{effects.rs, erase.rs, flasher.rs, host_flasher.rs, loader.rs, mod.rs}`, `changelog/added-flash-target-effects.md` |
| Tests | unit tests in `effects.rs`: `a_later_reset_on_the_same_core_replaces_what_ran_before`, `a_later_step_without_a_reset_keeps_what_ran_before`, `cores_stay_apart_and_an_unused_core_has_no_entry`, `session_flags_or_and_erased_algorithms_append_in_order`, `an_unrecorded_reset_is_replaced_by_a_later_reset_and_ored_otherwise`; `flasher.rs`: `a_first_load_whose_reset_fails_reports_a_possible_reset_and_no_reset`, `a_load_that_keeps_the_halted_core_reports_no_reset`, `a_load_whose_reset_fails_keeps_an_unrecorded_reset`, `a_load_refused_before_the_write_reports_no_algorithm`, `a_routine_after_the_reset_is_reported_even_when_it_fails`, `a_chip_erase_whose_load_or_init_fails_reports_no_chip_erase`, `a_reset_seen_during_an_erase_is_reported_as_possible_on_its_core`, `a_reset_seen_by_the_init_routine_is_reported_as_possible_on_its_core`, `a_reset_seen_by_the_uninit_after_an_erase_is_reported_as_possible_on_its_core`, `a_reset_seen_by_the_uninit_after_a_failed_erase_is_reported_as_possible_on_its_core`; `host_flasher.rs`: `a_sequence_that_fails_to_prepare_is_reported_as_run`, `a_sequence_whose_step_fails_is_reported_as_run`, `a_host_chip_erase_that_fails_is_reported_with_its_algorithm`, `effects_are_taken_once`; `loader.rs`: `a_ram_boot_image_whose_reset_fails_reports_a_possible_reset_of_each_core_of_its_region`, `a_ram_boot_image_whose_reset_works_reports_the_reset_of_each_core_of_its_region`, `a_ram_boot_image_that_skips_the_reset_reports_none`, `a_loaded_flasher_runs_its_routine_without_a_new_load`, `a_failed_init_routine_reports_no_possible_flash_change`, `a_first_erase_that_fails_still_reports_a_possible_flash_change`, `a_flash_change_on_a_second_core_marks_that_core_only_and_outlives_its_reset`, `a_chip_erase_with_two_algorithms_erases_the_chip_with_the_first_and_the_sectors_of_the_later`, `a_good_download_with_two_algorithms_reports_the_reset_core_in_full`, `a_chip_with_a_debug_erase_sequence_is_erased_once`, `a_host_sequence_download_erases_the_chip_once`, `a_chip_erase_that_one_algorithm_cannot_run_falls_back_to_sector_erase`, `a_failing_chip_erase_stops_the_download_before_any_program`, `a_verify_reports_an_algorithm_only_when_it_ran_one`, `an_erase_of_all_flash_names_each_algorithm_that_erased_its_part`, `an_erase_of_all_flash_by_the_debug_sequence_runs_it_once_and_says_so`, `a_preverified_download_of_an_image_the_flash_holds_changes_no_flash`, `a_preverified_download_by_a_chip_only_sequence_skips_the_erase_only_when_the_image_is_held`, `a_sequence_that_supports_no_erase_gets_no_chip_erase`, `a_range_erase_with_restore_programs_the_kept_bytes_after_the_erase`, `a_first_flash_routine_that_fails_is_reported_as_a_possible_flash_change` |
| Upstream issue/PR | none |
| Removal condition | remove when the production base reports what a flash operation did to the target |
| Kind | missing probe-rs feature (generic) |
| opi-hub workaround avoided | the worker assuming the worst about the core after every flash |
| Known limit | a system reset may also reset other cores, whose entries do not say so; with a debug erase or host-side sequence the report names only the algorithm that started it; halting a core and writing an image to RAM are not reported; a reset the chip makes during an algorithm routine (a watchdog) is not marked as possible, only `ran_after_reset` |

### OPI-ELF-WRITTEN-SKIPPED-SECTIONS — skipped ELF sections that are written anyway

| Field | Value |
| --- | --- |
| Fork commit | `66919c59…` |
| Purpose | A load segment is written whole, so a section `skip_sections` names is still written when it shares a segment with one it does not name. The ELF loader logs a warning for such a segment, and `FlashLoader::written_skipped_sections` returns those section names. |
| Files | `probe-rs/src/flashing/loader.rs`, `changelog/added-written-skipped-sections.md` |
| Tests | unit tests in `loader.rs`: `a_skipped_section_sharing_a_segment_is_listed_and_the_segment_still_written`, `a_segment_whose_sections_were_all_skipped_adds_no_data_and_is_not_listed`, `a_section_in_no_load_segment_is_in_no_list`, `a_later_bin_or_hex_load_lists_no_written_skipped_section`, `a_bin_or_hex_load_alone_lists_no_written_skipped_section` |
| Upstream issue/PR | none |
| Removal condition | remove when the production base tells its caller which skipped sections it wrote |
| Kind | missing probe-rs feature (generic) |
| opi-hub workaround avoided | the worker repeating the ELF segment rule |

### OPI-SEMIHOSTING-CONSOLE-RAW-BYTES — the raw bytes of a semihosting console write

| Field | Value |
| --- | --- |
| Fork commit | `20c2e6e1…` |
| Purpose | `WriteConsoleRequest::read_bytes` returns the bytes of a semihosting console write without a UTF-8 conversion, so a caller can pass on bytes that are not UTF-8 as the target wrote them. |
| Files | `probe-rs/src/semihosting.rs`, `changelog/added-write-console-request-read-bytes.md` |
| Tests | unit tests in `semihosting.rs`: `console_bytes_come_back_raw_and_read_still_converts` |
| Upstream issue/PR | none |
| Removal condition | remove when the production base returns console write bytes unconverted |
| Kind | missing probe-rs feature (generic) |
| opi-hub workaround avoided | the worker reading the console string from target memory itself |

### OPI-SEMIHOSTING-STRING-NEAR-UNREADABLE — a semihosting string that ends near unreadable memory

| Field | Value |
| --- | --- |
| Fork commit | `a9fa792e…` |
| Purpose | A zero-terminated semihosting string is read in blocks, and a block read past its end failed the whole request when the string ended close to memory the probe cannot read. After a failed block read the block is read again in bytes up to the first word boundary, then in words, stopping at the zero. |
| Files | `probe-rs/src/semihosting.rs`, `changelog/fixed-semihosting-string-near-unreadable-memory.md` |
| Tests | unit tests in `semihosting.rs`: `a_string_ending_near_the_end_of_readable_memory_is_read_in_full`, `an_unreadable_byte_before_the_zero_fails_with_the_error_of_its_small_read`, `a_readable_string_longer_than_a_block_is_read_in_blocks`, `an_unaligned_string_is_read_in_bytes_to_the_word_boundary_then_in_words` |
| Upstream issue/PR | none |
| Removal condition | remove when the production base reads such a string |
| Kind | probe-rs bug (found by OPI): a valid string near unreadable memory failed the request |
| opi-hub workaround avoided | none |
| Known limit | on Armv7-A/R a read that is not whole aligned words also reads the word after an aligned end, so a byte read just before unreadable memory can still fail; a string near the end of readable memory costs one failed read first |

### OPI-ERASE-KEEP-CORE-CATCH — the reset catch of an erase that kept the core stays out of the recorded catches

| Field | Value |
| --- | --- |
| Fork commit | `43338174…` |
| Purpose | An erase with `EraseOptions::keep_core` turned the reset catch on for its run through the client's vector catch call, which also records it. The write-back wrote DEMCR back but left the record, so each later reset turned the catch on again and the reset after it halted at the reset handler. The catch is now written straight to DEMCR and never recorded. When writing the core back fails, DEMCR is still written back. A catch that was on before the erase stays on. |
| Files | `probe-rs/src/flashing/keep_core.rs`; tests in `probe-rs/src/flashing/keep_core/tests.rs` with `probe-rs/src/probe/fake_probe.rs` |
| Tests | unit tests in `keep_core/tests.rs`: `a_reset_after_an_erase_sets_only_the_catches_of_the_client`, `a_failed_write_back_leaves_only_the_catches_of_the_client` |
| Upstream issue/PR | none |
| Removal condition | remove with OPI-ERASE-KEEP-CORE |
| Kind | bug in an OPI fork feature, shown on two boards |
| opi-hub workaround avoided | none |

### OPI-ERASE-KEEP-CORE-WATCHPOINT-MATCHES — an erase that kept the core keeps the matched watchpoints

| Field | Value |
| --- | --- |
| Fork commit | `11237df3…` |
| Purpose | A core halted on a watchpoint got its halt reason back after an erase that kept the core, but the addresses that matched were cleared when the flash routine ran. The halt context now holds them, so they come back with the halt reason. |
| Files | `probe-rs/src/flashing/keep_core.rs`, `probe-rs/src/architecture/arm/core/mod.rs`, `probe-rs/src/architecture/arm/core/dwt_watchpoint.rs`; tests in `probe-rs/src/flashing/keep_core/tests.rs` |
| Tests | unit test in `keep_core/tests.rs`: `an_erase_keeps_the_watchpoint_that_halted_the_core` |
| Upstream issue/PR | none |
| Removal condition | remove with OPI-ERASE-KEEP-CORE |
| Kind | bug in an OPI fork feature |
| opi-hub workaround avoided | none |

### OPI-ELF-SEGMENT-64BIT-ADDRESS — an ELF segment keeps its full address

| Field | Value |
| --- | --- |
| Fork commit | `87de16f8…` |
| Purpose | The loader cut a segment's physical address to 32 bits, so a segment above 4 GiB went to a low address, which can be flash. The address is kept as 64 bits, so the memory map check sees it and refuses a segment in no region. A chunk that runs past the end of the 64-bit address space is refused too; before, its end wrapped around. |
| Files | `probe-rs/src/flashing/loader.rs` |
| Tests | integration tests in `tests/elf_segment_address.rs`: `a_segment_above_4_gib_is_refused_at_its_true_address`, `a_segment_that_ends_at_4_gib_is_staged_at_its_address`, `a_segment_above_4_gib_is_staged_at_its_address`, `a_segment_that_wraps_past_the_end_of_the_address_space_is_refused` |
| Upstream issue/PR | none |
| Removal condition | remove when the production base keeps 64-bit segment addresses |
| Kind | probe-rs bug (found by OPI): a segment above 4 GiB could be written to low flash |
| opi-hub workaround avoided | none |

### OPI-DETACH-KEEP-TRCENA — a core release keeps TRCENA in DEMCR

| Field | Value |
| --- | --- |
| Fork commit | `12dffc93…` |
| Purpose | When a session ended, the Cortex-M core stop wrote 0 to DEMCR. That also cleared TRCENA, so firmware that turned on the DWT cycle counter itself waited on a stopped counter until the next reset. The core stop now clears only the vector catch bits, and only when one is set. |
| Files | `probe-rs/src/architecture/arm/sequences.rs`, `probe-rs/src/architecture/arm/core/cortex_m.rs`, `probe-rs/src/architecture/arm/core/dwt_watchpoint.rs`, `changelog/fixed-cortex-m-trace-enable-on-detach.md` |
| Tests | unit test in `cortex_m.rs`, upstream's: `debug_core_stop_clears_only_the_vector_catches_in_demcr` |
| Upstream issue/PR | probe-rs PR 5013, commit `d33c90597e9295eab2ac39d27a173a1208d5abdb`; only its core stop part is taken |
| Removal condition | remove when the production base contains `d33c90597…` |
| Kind | probe-rs bug, fixed upstream: a detach stopped the firmware's cycle counter |
| opi-hub workaround avoided | none |

## Patch history

Patches the fork carried on an earlier base and dropped, because the new base
carries the same change upstream or by the maintainers' decision (each says
which). Each keeps its record.

### OPI-STLINK-WAIT-NO-LAST-SLEEP — ST-LINK WAIT retry ends without a last sleep

Dropped when the base moved to `27677f283…` (2026-12-25), by the maintainers' decision; upstream does not carry it.

| Field | Value |
| --- | --- |
| Fork commit | `b6b463a2…` |
| Purpose | The WAIT retry sleeps only between attempts, so a transfer that stays in WAIT fails about 410 ms sooner. |
| Files | `probe-rs/src/probe/stlink/mod.rs`, `changelog/fixed-stlink-wait-retry-no-last-sleep.md` |
| Tests | the `stlink` unit tests `the_wait_backoff_doubles_and_ends_before_the_last_attempt` (the sleep schedule, none after the last attempt), `a_wait_on_every_attempt_retries_the_attempt_count_then_fails` (the attempt count) and `a_wait_then_ok_calls_twice_and_returns_the_ok` |
| Upstream issue/PR | none |
| Removal condition | remove when the production base drops the last sleep |
| Kind | probe-rs inefficiency (found by OPI): the WAIT retry slept once more after its last attempt |
| opi-hub workaround avoided | none |

### OPI-RTT-SCAN-VALIDATE — an RTT scan validates every ID it finds

Dropped when the base moved to `27677f283…` (2026-12-25), by the maintainers' decision; the upstream pull request was closed unmerged.

| Field | Value |
| --- | --- |
| Fork commit | `f8bce8ab…`, `09591851…` |
| Purpose | An RTT attach over a scanned range took the first RTT ID and gave up on it, so a stale ID before the live block hid it, and a failed range read looked like no block. It now validates each ID, skips one that fails (keeping the first error), answers two valid blocks as ambiguous and returns a failed range read as a probe error. An ID whose control block would end past its RAM region is skipped too, not a probe error. |
| Files | `probe-rs/src/rtt.rs`, `probe-rs/src/rtt/scan_tests.rs`, `changelog/fixed-rtt-scan-validates-every-control-block.md` and `changelog/fixed-rtt-scan-control-block-past-ram-end.md` |
| Tests | the `rtt::scan_tests` unit tests (`a_stale_id_before_the_live_block_is_skipped`, `two_valid_blocks_in_one_range_are_ambiguous`, `a_stale_id_whose_channel_table_passes_ram_end_is_skipped`, `a_block_ending_at_ram_end_validates` and the rest) |
| Upstream issue/PR | none |
| Removal condition | remove when upstream validates every ID a range scan finds |
| Kind | probe-rs defect (found by OPI): a stale ID or a failed read hid the live block |
| opi-hub workaround avoided | hub-side validation of each block a scan step answers |

### OPI-UNWIND-STACK-REALIGN — skip the realignment word of an exception frame

Dropped when the base moved to `27677f283…` (2026-12-25): upstream `d0896a327…` is an ancestor of the base.

| Field | Value |
| --- | --- |
| Fork commit | `6f3946df…` |
| Purpose | On exception entry the core pushes one padding word when the stack pointer is not 8-byte aligned, and sets bit 9 of the stacked xPSR. The ARMv6-M and ARMv7-M unwinder ignored that bit: the stack pointer of the interrupted function came out 4 bytes too low, and its callers could be wrong. The padding word is now counted for standard and FPU exception frames, as the ARMv8-M code already does. |
| Files | `probe-rs-debug/src/exception_handling/armv6m_armv7m_shared.rs`, `probe-rs-debug/src/exception_handling/{armv6m.rs, armv7m.rs}` (tests) and `changelog/fixed-unwind-realigned-exception-frame.md` |
| Tests | the `probe-rs-debug` unit tests `the_interrupted_stack_pointer_skips_the_realign_word` of ARMv6-M and ARMv7-M; no hardware run had a realigned frame |
| Upstream issue/PR | none |
| Removal condition | remove when upstream's ARMv6-M and ARMv7-M unwinder counts the padding word |
| Kind | probe-rs defect (found by OPI): wrong stack pointer after a realigned exception frame |
| opi-hub workaround avoided | none |

### OPI-MEMMANAGE-CAUSE — name the cause of a MemManage fault

Dropped when the base moved to `27677f283…` (2026-12-25): upstream `8963cb8a7…` is an ancestor of the base.

| Field | Value |
| --- | --- |
| Fork commit | `fd59b356…` |
| Purpose | The exception handler frame of a MemManage fault looked up a UsageFault cause in CFSR. It read "Unknown", or named a UsageFault cause when a UsageFault bit was also set. It now reads the MemManage bits, which name the cause, such as a data access violation, with the faulting address when MMFAR holds a valid one. ARMv7-M and ARMv8-M had the same mistake. |
| Files | `probe-rs-debug/src/exception_handling/{armv7m.rs, armv8m.rs}` (fix and tests) and `changelog/fixed-memmanage-fault-cause.md` |
| Tests | the `probe-rs-debug` unit tests `a_mem_manage_fault_names_its_own_cause` and `a_mem_manage_fault_without_a_valid_address_names_no_address` of ARMv7-M and ARMv8-M |
| Upstream issue/PR | none (a fix is drafted for upstream, not sent) |
| Removal condition | remove when upstream reads the MemManage bits for a MemManage fault |
| Kind | probe-rs defect (found by OPI): a MemManage fault named no cause or the wrong one |
| opi-hub workaround avoided | none |

### OPI-UNWIND-PROCESS-STACK — read an exception frame on the process stack from PSP

Dropped when the base moved to `27677f283…` (2026-12-25): upstream `3163adc12…` is an ancestor of the base.

| Field | Value |
| --- | --- |
| Fork commit | `82c61739…` |
| Purpose | When an exception interrupts a thread that runs on the process stack (PSP), the core pushes the exception frame on PSP and runs the handler on MSP. The ARMv6-M and ARMv7-M unwinder always read the frame at SP, the main stack, so the interrupted function, such as an RTOS task, and its callers were wrong. The unwinder now picks the stack from bit 2 of EXC_RETURN, and the caller's stack pointer starts at the frame it read, as the ARMv8-M code already does. A frame on PSP with no PSP value is an error. |
| Files | `probe-rs-debug/src/exception_handling/armv6m_armv7m_shared.rs` (fix and tests), `probe-rs-debug/src/debug_info.rs`, its snapshot `stm32h743_psp_exception` and the fixture files `probe-rs-debug/tests/debug-unwind-tests/stm32h743_psp_exception.{coredump, elf}` (tests) and `changelog/fixed-unwind-exception-on-process-stack.md` |
| Tests | the `probe-rs-debug` unit tests `an_interrupted_process_stack_thread_is_read_from_its_own_stack`, `code_interrupted_on_the_main_stack_is_read_from_the_main_stack` and `a_process_stack_frame_without_a_psp_value_is_an_error`, and the `full_unwind` case `stm32h743_psp_exception`, made from an STM32H743 capture |
| Upstream issue/PR | none for ARMv6-M and ARMv7-M; upstream PR #3546 fixed the same for ARMv8-M, and this commit takes its approach |
| Removal condition | remove when upstream's ARMv6-M and ARMv7-M unwinder reads a PSP frame from PSP |
| Kind | probe-rs defect (found by OPI): wrong interrupted function and callers for an exception taken from a PSP thread |
| opi-hub workaround avoided | none |

### OPI-CORTEXM-DFSR-CLEAR — Cortex-M clears DFSR at every halt release

Dropped when the base moved to `92325c7a4…` (2026-11-26): upstream `e7d4ffca6…` is an ancestor of the base.

| Field | Value |
| --- | --- |
| Fork commit | `b49e46d38…`, `7b7ba105c…` |
| Purpose | Cortex-M clears DFSR (one write of all its write-one-to-clear bits) directly before every write that releases a halt, once before the reset on the step-bit clear's paths (on the was-running path the release's own clear is the one), and before the detach's DHCSR write. A watchpoint, fault or external halt after any resume read HALTED left over from the earlier halt as well, so its halt reason was Multiple and opi-hub reported stop reason `unknown`. |
| Files | `probe-rs/src/architecture/arm/core/cortex_m.rs` (its inline `mod tests` holds the tests), `probe-rs/src/architecture/arm/sequences.rs`, `changelog/fixed-cortex-m-stale-dfsr-halted.md` |
| Tests | the three `cortex_m` unit tests: `exit_halt_clears_dfsr_directly_before_the_release`, `clear_step_before_reset_leaves_dfsr_clear_on_every_path`, `debug_core_stop_clears_dfsr_directly_before_the_dhcsr_write`; a hardware check on a Cortex-M7 target |
| Upstream issue/PR | none |
| Removal condition | remove when the production base clears DFSR on resume |
| Kind | probe-rs bug (found by OPI): a stale DFSR HALTED bit turned every later watchpoint, fault or external halt reason into Multiple |
| opi-hub workaround avoided | none |

### OPI-STEP-BKPT — step or resume off a cleared breakpoint without skipping an instruction

Dropped when the base moved to `0da5ec5c…` (2026-11-09): upstream `6db9db99…` is an ancestor of the base.

| Field | Value |
| --- | --- |
| Fork commit | `c8393f35…` (fork branch `fix-step-cleared-bkpt`) |
| Purpose | Stepping or resuming from an address whose hardware breakpoint was just cleared, on a branch to itself, no longer skips an instruction on ARMv6-M, ARMv7-M and ARMv8-M cores. |
| Files | `probe-rs/src/architecture/arm/core/{armv6m.rs, armv7m.rs, armv8m.rs, cortex_m.rs}` and `changelog/fixed-step-over-branch-to-self.md` |
| Tests | `cortex_m.rs` unit tests |
| Upstream issue/PR | upstream PR #4447, squash-merged as `6db9db996dca29bb03f7239ee06c0acc6b82f61b` (same `git patch-id --stable`; production lines identical, changelog wording and unit-test shape differ) |
| Removal condition | remove when the production base contains `6db9db99…` |
| Kind | probe-rs bug (found by OPI): seen on a Cortex-M0 target; the fix was offered upstream as PR #4447 and merged as `6db9db99…` (Upstream issue/PR row) |
| opi-hub workaround avoided | a worker-side guard against the PC skip after a cleared breakpoint, which was rated fragile |

### OPI-CMSISDAP-RESYNC — CMSIS-DAP resynchronisation backport

Dropped when the base moved to `0da5ec5c…` (2026-11-09): upstream `444e2ad7…` and `e5552cf3…` are ancestors of the base.

| Field | Value |
| --- | --- |
| Fork commit | `f6f4bb60…` |
| Purpose | A CMSIS-DAP probe resynchronises after a failed command or a reply left over from an earlier session, instead of reading later replies out of step; opening the probe keeps the USB timeout. |
| Files | `probe-rs/src/probe/cmsisdap/{mod.rs, commands/mod.rs, commands/fake.rs, commands/general/info.rs, commands/transfer/mod.rs}`, `probe-rs/src/probe/usb_util.rs` and six `changelog/` fragments |
| Tests | `cmsisdap` unit tests over the fake CMSIS-DAP device (`commands/fake.rs`) |
| Upstream issue/PR | backport of upstream PRs #4171 (`3c30a9ba…`, the `usb_util` change the others build on), #4331 (`a7d8e749…`), #4343 (`e5552cf3…`) and the CMSIS-DAP part of #4404 (`444e2ad7…`, which contains the other two) |
| Removal condition | remove when the production base contains `444e2ad75ad8c74b612ad5a49651431b5008a402` and `e5552cf37eccaca37c6454c13293d75bce6a9651` |
| Kind | upstream fix backport: upstream PRs #4171, #4331, #4343 and #4404 (Upstream issue/PR row); the bug was seen in OPI's soak |

### OPI-RESET-STEP — clear the step bits on reset

Dropped when the base moved to `0da5ec5c…` (2026-11-09): upstream `1045a6c1…` (#4635) clears the step bits before both resets on ARMv6-M, ARMv7-M and ARMv8-M and is an ancestor of the base. The host unit test left with the patch (upstream adds a hardware smoke test only); a hardware reset-after-step check is the proof.

| Field | Value |
| --- | --- |
| Fork commit | `0804286c…` |
| Purpose | `step()` leaves `C_STEP` and `C_MASKINTS` set in DHCSR and a system reset clears neither; `reset()` and `reset_and_halt()` now clear both (keeping `C_DEBUGEN`) so the core does not come out of reset single-stepping with interrupts masked. |
| Files | `probe-rs/src/architecture/arm/core/{armv6m.rs, armv7m.rs, armv8m.rs}`, `probe-rs/src/probe/fake_probe.rs` and `changelog/fixed-reset-after-step.md` |
| Tests | `fake_probe.rs` unit test `reset_after_a_step_clears_the_step_and_mask_bits` (both resets, ARMv6-M, ARMv7-M, ARMv8-M). It replaces the worker's reset-run workaround and that workaround's proof `hub.worker.reset-runs-after-step` (retired); on a Cortex-M0 target a reset after a halt, and after a step, leaves the core running (seen on hardware, in hil runs and a soak) |
| Upstream issue/PR | none; fixed in this fork first |
| Removal condition | remove when the production base contains an upstream fix that clears both bits on reset |
| Kind | probe-rs bug (found by OPI): `debug.reset` after a step left the core single-stepping on hardware; still present upstream there |
| opi-hub workaround avoided | the worker's reset-run workaround and its proof `hub.worker.reset-runs-after-step`, both retired by this patch (Tests row) |

### OPI-STLINK-WINUSB-DRAIN — drain an ST-LINK whose USB reset is unsupported

Dropped when the base moved to `0da5ec5c…` (2026-11-09): upstream `bd0a0e0e…` is an ancestor of the base.

| Field | Value |
| --- | --- |
| Fork commit | `acc935cc…` |
| Purpose | When an ST-LINK's USB device reset returns `Unsupported` (nusb on Windows WinUSB), the stale replies are read and dropped until the pipe is quiet for 100 ms or 64 KiB is read, and the open goes on; before, every later open failed until a replug. Other reset errors are returned as before. |
| Files | `probe-rs/src/probe/stlink/usb_interface.rs` and `changelog/fixed-stlink-winusb-recovery.md` |
| Tests | none on the host: the ST-LINK mock sits above `StLinkUsbDevice`; the two timing values are measured on hardware |
| Upstream issue/PR | upstream #4428, commit `bd0a0e0e1960df779a453fb5e2c9921743395479`, picked unchanged (equal patch-id) |
| Removal condition | remove when an upstream release the pin adopts contains `bd0a0e0e1` |
| Kind | probe-rs bug (upstream fix taken early): a killed session wedged an ST-LINK on Windows |
| opi-hub workaround avoided | none (the hub half stops a worker instead of killing it) |

### OPI-CMSISDAP-FULL-PACKET — CMSIS-DAP v2 transfers that end on a full USB packet

Dropped when the base moved to `0da5ec5c…` (2026-11-09): upstream `9504696b…` is an ancestor of the base.

| Field | Value |
| --- | --- |
| Fork commit | `14a5e11d…` |
| Purpose | A CMSIS-DAP v2 read asks for one packet at a time and skips a zero-length packet after a full reply; a command shorter than the packet size that ends on a full USB packet gets a zero-length packet after it. |
| Files | `probe-rs/src/probe/cmsisdap/commands/mod.rs` and `changelog/fixed-cmsisdap-full-packet-reply.md` |
| Tests | none on the host (the fake probe sits beside `V2`); a packet-boundary hardware case |
| Upstream issue/PR | upstream #4577, commit `9504696ba6b618ac7872855a427e49a5a7dd46e5`, picked without its two `CmsisDapDevice::Tcp` arms (this base has no TCP transport) |
| Removal condition | remove when an upstream release the pin adopts contains `9504696ba` |
| Kind | probe-rs bug (upstream fix taken early) |
| opi-hub workaround avoided | none |

## Upstream base verification

The pinned base `c4171da1021f144ff385643a7b9e30ec452f31b4` is an exact upstream master commit.
It was fetched by full URL from the official upstream repository, where it was the
tip of `master` (`git ls-remote https://github.com/probe-rs/probe-rs
refs/heads/master`, 2026-12-28). The previous base `27677f28349a7795c54a647a6d9f043bbfeced74` is
its ancestor (`git merge-base --is-ancestor` exits 0). The base before it,
`92325c7a4ec8a9141ba00a03438b055608628135`, was checked reachable from that
remote's `master` (the updater's `--approved-rev` run, verdict `on_master`).

The previous base was the annotated, SSH-signed upstream tag `v0.32.0`:

| Field | Value |
| --- | --- |
| Tag object | `52a5afdc0fede0770bb78775ea0038706572bda9` -> commit `48f5e4d53c690a1d40c2454033c6f785b4f4f95c` |
| Signer | `probe-rs <bot@probe.rs>` |
| Key | `ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGr8+OZiQ6EHlhZcsPbnbkiW0wBtgNYGR2J5SI+QOw9Q` (fingerprint `SHA256:Fr2SYtM099WG/AeQD96o4+KCTSwmFtoJKsa6Rnb7u50`) |
| Trust source | probe-rs's own release workflows set this key as the signing key in clear text (`.github/workflows/release_crates.yml:55` and `start-release.yml:47` at `v0.32.0`); GitHub reports the tag object `verified: true`, `reason: valid` |
| Verify | in an upstream clone: `git -c gpg.format=ssh -c gpg.ssh.allowedSignersFile=<opi-hub>/provenance/probe-rs-allowed-signers verify-tag v0.32.0`, expected `Good "git" signature for bot@probe.rs` |

A later release is verified the same way before the base moves; a different key
stops the update and goes to the maintainers. An exact master commit the maintainers
approve is fetched by full hash, checked reachable from upstream `master`, and
its approval recorded, before the base moves.

## Fork rules (from the target-data reference)

- Base is an upstream release tag and commit or an exact master commit the maintainers
  approve; `upstream` names the official repo, `origin` the fork OPI controls.
  The fork branch is `opi/vX.Y.Z` for a release base,
  `opi/master-<first 12 hex>` for a master-commit base, or `opi/main` for the
  cleaned series on the approved base.
- OPI changes are individual reviewable commits on top of the upstream base;
  each records purpose, upstream issue/PR, affected modules, tests, and removal
  condition (above).
- No unrelated formatting/target/feature churn in the patch stack.
- Production Cargo manifests pin the exact fork revision; `Cargo.lock` is
  committed. Generated vendoring may support offline packaging but never
  replaces the fork/tag/lock as provenance.
- The patch-stack updater is `py -3 tools/probe_rs_update.py update --release
  vX.Y.Z` / `--approved-rev <commit> --approval <where it is recorded>` /
  `--rev <commit>`: it replays this stack onto the upstream target in a
  disposable repository and reports each commit as applied, already upstream,
  or conflicted. A `--rev` run is never a production candidate. It is Python
  because the xtask spawn guard keeps process spawning out of the Rust
  workspace tools. Moving the pin and reviewing the target changes follow the
  maintainers' maintenance steps; the moves to `0da5ec5c…` and `92325c7a4…` ran
  them by hand, and the moves to `27677f283…` and `c4171da10…` were cherry-picked on new branches.
- No synthetic update rehearsal is claimed.
