# Contributing to opi-hub

Thanks for helping with opi-hub. This page covers how to build and test a change, what a pull request should look like, and how to write the commit message.

## Build and test

You need:

- Rust with clippy and rustfmt, at the version `rust-toolchain.toml` pins; rustup installs it on first use.
- Git, so Cargo can fetch the debug engine's fork.
- `cargo-deny`. The `static` tests run `cargo deny check bans`, `cargo deny check licenses` and `cargo deny check advisories`. The advisories check fetches the RustSec database from github.com; offline it checks the last kept database and prints its date.
- Python 3.11 or newer for `tools/` (`py -3` on Windows, `python3` on Linux).
- Linux: the probe needs the udev rule `packaging/linux/60-opi.rules`. When a probe cannot be opened, `opi doctor` prints that rule and the commands that install it.

From the repository root:

```console
$ cargo fetch --locked      # once; the checks below run offline
$ cargo build --frozen      # the default members: not opi-scripted-worker, opi-crash-resolve or opi-test-dial
$ cargo fmt --all -- --check
$ cargo clippy --workspace --all-targets --frozen -- -D warnings
$ cargo run -p xtask -- check-boundaries
```

Tests are registered by type and product area in `tools/hub_tests/registry.py` and run through one entry point:

```console
$ python3 tools/hub_test.py static                        # types: static, build, mock, mutation
$ python3 tools/hub_test.py mock --area catalog           # one area
$ python3 tools/hub_test.py mock --assertion <hub.area.behavior>
$ python3 tools/hub_test.py mock --list                   # print the selection, run nothing
```

A plain cargo run builds the scripted worker the tests start, then runs the tests:

```console
$ cargo build -p opi-scripted-worker --frozen
$ cargo test --workspace --frozen
```

`OPI_SCRIPTED_WORKER` names another scripted worker executable in its place.

`tools/build_contract.py` generates `contracts/openrpc.json`; do not edit that file by hand. Change the builder, run it, then run `python3 tools/validate_contract.py`.

The static, build and mock suites need no hardware.

## Release build with symbol files

On Linux (GNU binutils), this leaves `<bin>.debug` beside each binary and strips the binary:

```console
$ python3 tools/release_resolve_check.py build
$ cargo run -p opi-crash-resolve -- <record.json> <target>/release
```

The build id comes from the system linker's default. The tool refuses a binary without one, as when a custom `RUSTFLAGS` or linker setting drops it.

The Windows steps are under [Windows](#windows).

## Workspace crates

Read this table before you change code or add a dependency.

| Crate | Role |
| --- | --- |
| `opi-protocol` | JSON-RPC and line-delimited worker IPC types, checked against the generated OpenRPC document. |
| `opi-hub` | The hub binary: lifecycle, WebSocket, lease, probe coordination, worker supervision and target-ingest primitives. |
| `opi-target-catalog` | Offline target catalog and identity resolution. |
| `opi-spawn` | The only crate that creates child processes. |
| `opi-symbols` | ELF symbol table lookup, the same list `nm` prints. No DWARF, no probe, no hub. |
| `opi-crash` | Panic hook that writes a crash record under the log folder, and the private atomic file write. |
| `opi-os-security` | Windows owner, access-list and relative-open calls. The one crate with unsafe code, in its Windows module. |
| `opi-identity` | The hub's identity key, its certificate and fingerprint, key rotation, the state lock and the hub's run and state folder rule. |
| `opi-crash-resolve` | Maintainer tool that prints a crash record's frames as `file:line` from release symbol files. Never shipped. |
| `opi-worker-runtime` | Shared worker-adapter interface and line-delimited IPC runtime used by production and scripted adapters. |
| `opi-probe-rs-worker` | The mandatory production worker and sole owner of its debug engine `Session`. |
| `opi-client` | The hub client used by opi-cli and `opi-mcp`: one connection, negotiation, typed calls, a session handle with the debug and flash calls, typed session events, and `call_with_events` for one call's own events and an overflow before its result. |
| `opi-client-test` | Host-only contract and process-supervision tests. |
| `opi-scripted-worker` | Cross-platform child process used by those tests. |
| `opi-test-dial` | Pinned TLS test dial and call-reply helpers for opi-hub tests (test-only). |
| `xtask` | Workspace boundary checks (`cargo run -p xtask -- check-boundaries`). |

## Windows

Linux on x86_64 is the supported platform. These notes are for contributors who build on Windows; there is no Windows release.

On Windows use `py -3` in place of `python3`.

On Windows, a CMSIS-DAP probe needs WinUSB bound to its bulk interface unless its own descriptors (MS OS 2.0) bind it. An ST-LINK needs ST's ST-LINK USB driver, which already uses WinUSB. J-Link and other probes are not claimed at listing, so they are listed `available` even with a wrong driver.

When a probe claim fails, `probe.list` shows on Windows:

| Situation | Windows |
| --- | --- |
| Claim refused, no access | `busy`. Windows gives the same error to a user without access to the device. The hub assumes Windows grants USB probes to every user, so its advice names both causes. |
| Claim refused, another process holds the interface | `busy` |
| Any other claim failure, such as no WinUSB driver bound or no ST-LINK driver installed | `error` |

On Windows, build with `cargo build --release --locked` instead. Cargo leaves `<crate>.pdb` (`opi_hub.pdb`) beside each exe, and the `opi-crash-resolve` command is the same.

A Windows crash record resolves with the same command against the release folder holding `<crate>.pdb`, matched by the record's debug id. A function read from a `.pdb` prints without its return type and argument list.

## For maintainers

- [Provenance](provenance/PROVENANCE.md): where the pinned debug engine comes from.

## Pull requests

- Make one change per pull request.
- Run `cargo fmt` and `cargo clippy` before you push.
- If users can see the change, add a changelog fragment under `changelog/`. `changelog/README.md` describes the form.

## Commit messages

- Write the subject in the imperative, in 72 characters or fewer, with no type prefix.
- Leave a blank line, then a body that says why the change is needed.
- Add no trailers.
- We squash pull requests, and the squash subject is the PR title, so write the title like a commit subject.

## AI-assisted contributions

AI-assisted changes are welcome. The author reviews and tests the change first and answers for it, as for any other change. Keep to one change per pull request.

## Licence

A pull request is a contribution intentionally submitted for inclusion in this project, so it is licensed under the Apache License 2.0, as Section 5 of that license says.
