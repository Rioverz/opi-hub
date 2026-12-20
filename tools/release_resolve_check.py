#!/usr/bin/env python3
"""Release build with split symbol files, and the offline crash resolve check.

  release_resolve_check.py build
  release_resolve_check.py check
  release_resolve_check.py windows-guard RELEASE_FOLDER ZIP

`build` runs `cargo build --release --locked`. On Linux it then moves each
release binary's line tables into `<bin>.debug` beside it and strips the
binary (GNU objcopy), and requires the same GNU build id on both. The release
binaries are the binary targets of the workspace's default members, read from
`cargo metadata`, as `cargo build --release` builds them. On Windows
the linker writes `<bin>.pdb` itself. Run it from anywhere in the checkout;
the target folder is cargo's, so CARGO_TARGET_DIR is honoured.

`check` (Linux) runs `build`, builds and splits the scripted worker, then
checks the release binaries hold no line tables and carry a build id, that a
debug build keeps its line tables, and that a scripted worker panic record
resolves to the panicking line of its `main.rs` named exactly `main` (the
release build keeps line tables only, so the DWARF name is not a path). One
PASS or FAIL line per check; exit 0 only when all pass.

The function name is exact per OS rather than one looser `main` or `::main`
rule, so a Windows return type or argument list cannot pass.

`check` (Windows) requires the host to be the release target, builds the
scripted worker, and checks that its panic record resolves to the panicking
line of its `main.rs`, named exactly `opi_scripted_worker::main`, through
`<crate>.pdb` in the release folder. It prints
the record's debug id beside the `.pdb`'s GUID, PDB info age and DBI age, read
here from the MSF file, and requires the record's id to be the GUID with the
DBI age.

`windows-guard` checks, for each exe in the package zip that is a release
binary of this workspace, that its `.pdb` is
in the release folder, that the exe holds one CodeView record naming the
linker's `.pdb` and that this `.pdb` holds the record's GUID, and that the
zip holds no `.pdb`. The record is found by its RSDS signature. Cargo names
the `.pdb` by crate name (hyphens become underscores): the linker writes
`deps/<crate>-<hash>.pdb`, which the exe names, and cargo copies it to
`<crate>.pdb` beside the exe; the GUID ties the copy to the exe. Other exes
in the zip (opi.exe, built by opi-cli) print a SKIP line
"""
from __future__ import annotations

import argparse
import json
import os
import re
import struct
import subprocess
import sys
import tempfile
import uuid
import zipfile
from pathlib import Path, PureWindowsPath

REPO = Path(__file__).resolve().parents[1]
SCRIPTED_WORKER = "opi-scripted-worker"
RESOLVER = "opi-crash-resolve"
SPLIT_SUFFIX = ".debug"
LINE_SECTIONS = (".debug_line", ".debug_info")
CRASH_DIR_ENV = "OPI_CRASH_DIR"
PANIC_ARGUMENT = "--panic-at-start"
PANIC_EXIT = 101
WORKER_MAIN = "crates/opi-scripted-worker/src/main.rs"
# Linux release DWARF keeps line tables only, so names are bare
LINUX_WORKER_FUNCTION = "main"
WINDOWS_WORKER_FUNCTION = "opi_scripted_worker::main"
# CodeView record holds signature, GUID, age, then the PDB name
CODEVIEW_SIGNATURE = b"RSDS"
CODEVIEW_GUID_AT = 4
CODEVIEW_GUID_SIZE = 16
CODEVIEW_NAME_AT = CODEVIEW_GUID_AT + CODEVIEW_GUID_SIZE + 4
WINDOWS_TARGET = "x86_64-pc-windows-msvc"
# MSF 7.00 header fields follow the magic, then directory page list
MSF_MAGIC = b"Microsoft C/C++ MSF 7.00\r\n\x1a\x44\x53\x00\x00\x00"
MSF_HEADER_AT = len(MSF_MAGIC)
MSF_DIRECTORY_LIST_AT = MSF_HEADER_AT + 5 * 4
MSF_NIL_STREAM = 0xFFFFFFFF
PDB_INFO_STREAM = 1
DBI_STREAM = 3


class ToolError(Exception):
    pass


def run(argv: list[str], **kwargs) -> subprocess.CompletedProcess:
    print("+ " + " ".join(argv), flush=True)
    kwargs.setdefault("check", True)
    return subprocess.run(argv, cwd=REPO, **kwargs)


def metadata() -> dict:
    listing = subprocess.run(["cargo", "metadata", "--format-version", "1", "--no-deps", "--locked"],
                             cwd=REPO, check=True, capture_output=True, text=True).stdout
    return json.loads(listing)


def target_dir() -> Path:
    return Path(metadata()["target_directory"])


def release_binaries() -> list[str]:
    """Binary targets of the workspace's default members

    The ones cargo build --release builds"""
    workspace = metadata()
    members = set(workspace["workspace_default_members"])
    return [target["name"] for package in workspace["packages"] if package["id"] in members
            for target in package["targets"] if "bin" in target["kind"]]


def sections(path: Path) -> set[str]:
    listing = subprocess.run(["readelf", "-S", "--wide", str(path)], check=True, capture_output=True,
                             text=True).stdout
    return set(re.findall(r"\]\s+(\S+)", listing))


def build_id(path: Path) -> str | None:
    # readelf warns of no interpreter for a .debug file, notes still print
    notes = subprocess.run(["readelf", "-n", str(path)], capture_output=True, text=True).stdout
    found = re.search(r"Build ID: ([0-9a-f]+)", notes)
    return found.group(1) if found else None


def split(binary: Path) -> Path:
    """Move the binary's line tables into <binary>.debug and strip it"""
    debug = binary.with_name(binary.name + SPLIT_SUFFIX)
    if ".debug_line" not in sections(binary):
        # Cargo left an already split binary in place
        if debug.is_file() and (debug_id := build_id(debug)) is not None and debug_id == build_id(binary):
            return debug
        raise ToolError(f"{binary} has no line tables and no matching {debug.name}; "
                        f"rebuild it after `cargo clean --release -p <its package>`")
    run(["objcopy", "--only-keep-debug", str(binary), str(debug)])
    run(["objcopy", "--strip-debug", f"--add-gnu-debuglink={debug}", str(binary)])
    return debug


def split_checked(binary: Path) -> None:
    debug = split(binary)
    binary_id = build_id(binary)
    if binary_id is None:
        raise ToolError(f"{binary} has no GNU build id (a RUSTFLAGS or linker setting may drop it)")
    if build_id(debug) != binary_id:
        raise ToolError(f"{debug} build id differs from {binary.name}")


def build(packages: tuple[str, ...] = ()) -> Path:
    argv = ["cargo", "build", "--release", "--locked"]
    for package in packages:
        argv += ["-p", package]
    run(argv)
    release = target_dir() / "release"
    if sys.platform.startswith("linux"):
        for name in packages or release_binaries():
            split_checked(release / name)
    return release


def results_line(name: str, passed: bool, detail: str) -> bool:
    print(f"{'PASS' if passed else 'FAIL'} {name}: {detail}", flush=True)
    return passed


def check_stripped(release: Path) -> list[bool]:
    results = []
    for name in release_binaries():
        binary = release / name
        debug = binary.with_name(name + SPLIT_SUFFIX)
        kept = sorted(set(LINE_SECTIONS) & sections(binary))
        results.append(results_line(f"{name} stripped", not kept, f"line-table sections {kept or 'none'}"))
        binary_id = build_id(binary)
        results.append(results_line(f"{name} build id", binary_id is not None, f"{binary_id}"))
        split_ok = debug.is_file() and build_id(debug) == binary_id and ".debug_line" in sections(debug)
        results.append(results_line(f"{name} split file", split_ok, f"{debug.name} same id, has .debug_line"))
    run(["cargo", "build", "--locked", "-p", "opi-hub"])
    debug_build = target_dir() / "debug" / "opi-hub"
    kept = ".debug_line" in sections(debug_build)
    results.append(results_line("debug build unchanged", kept, f"{debug_build.name} has .debug_line"))
    return results


def check_resolve(release: Path, function: str, program: str = SCRIPTED_WORKER) -> tuple[bool, dict | None]:
    """The resolve line, and the worker's record when it wrote one"""
    with tempfile.TemporaryDirectory() as folder:
        crash_dir = Path(folder)
        environment = dict(os.environ, **{CRASH_DIR_ENV: str(crash_dir)})
        worker = run([str(release / program), PANIC_ARGUMENT], env=environment, capture_output=True,
                     check=False)
        records = sorted(crash_dir.glob("*.json"))
        if worker.returncode != PANIC_EXIT or len(records) != 1:
            return results_line("record", False, f"exit {worker.returncode}, {len(records)} record(s)"), None
        record = json.loads(records[0].read_text(encoding="utf-8"))
        site_line = record["site"]["line"]
        resolved = run(["cargo", "run", "--locked", "-q", "-p", RESOLVER, "--", str(records[0]), str(release)],
                       capture_output=True, text=True).stdout
    print(resolved, end="")
    places = (re.search(r"^#\d+ \S+ (.+) at (\S+):(\S+)$", line) for line in resolved.splitlines())
    first = next((place for place in places if place and place.group(2) == WORKER_MAIN), None)
    printed = f"{first.group(1)} at {first.group(2)}:{first.group(3)}" if first else "no main.rs frame"
    passed = first is not None and first.group(3) == str(site_line) and first.group(1) == function
    return results_line("resolve", passed, f"{printed}, panic site line {site_line}"), record


def read_pdb_ids(pdb: Path) -> tuple[bytes, int, int]:
    """GUID and age of the PDB info stream, and the DBI header's age"""
    data = pdb.read_bytes()
    if not data.startswith(MSF_MAGIC):
        raise ToolError(f"{pdb} is not an MSF 7.00 file")
    page, _, _, directory_bytes = struct.unpack_from("<4I", data, MSF_HEADER_AT)

    def pages(numbers: tuple[int, ...]) -> bytes:
        return b"".join(data[number * page:(number + 1) * page] for number in numbers)

    def page_count(size: int) -> int:
        return 0 if size == MSF_NIL_STREAM else -(-size // page)

    directory_pages = page_count(directory_bytes)
    list_pages = struct.unpack_from(f"<{page_count(directory_pages * 4)}I", data, MSF_DIRECTORY_LIST_AT)
    directory = pages(struct.unpack_from(f"<{directory_pages}I", pages(list_pages)))
    count = struct.unpack_from("<I", directory)[0]
    sizes = struct.unpack_from(f"<{count}I", directory, 4)

    def first_page(stream: int) -> bytes:
        at = 4 + 4 * count + 4 * sum(page_count(size) for size in sizes[:stream])
        return pages(struct.unpack_from("<I", directory, at))

    _, _, info_age = struct.unpack_from("<3I", first_page(PDB_INFO_STREAM))
    guid = first_page(PDB_INFO_STREAM)[12:28]
    _, _, dbi_age = struct.unpack_from("<iII", first_page(DBI_STREAM))
    return guid, info_age, dbi_age


def pdb_debug_id(guid: bytes, age: int) -> str:
    """The record's debug id text, by the standard library's GUID text"""
    return f"{uuid.UUID(bytes_le=guid)}-{age:x}"


def crate_pdb(release: Path, program: str) -> Path:
    """The .pdb cargo copies beside a program: its crate name, `-` as _"""
    return release / f"{program.replace('-', '_')}.pdb"


def check_debug_id(release: Path, record: dict) -> bool:
    exe = SCRIPTED_WORKER + ".exe"
    module = next((module for module in record["modules"] if module["name"] == exe), {})
    pdb = crate_pdb(release, SCRIPTED_WORKER)
    guid, info_age, dbi_age = read_pdb_ids(pdb)
    recorded = module.get("debug_id")
    return results_line("debug id", recorded == pdb_debug_id(guid, dbi_age),
                        f"record {recorded} ({module.get('debug_file')}), {pdb.name} GUID "
                        f"{uuid.UUID(bytes_le=guid)} info age {info_age:x} DBI age {dbi_age:x}")


def host_triple() -> str:
    version = subprocess.run(["rustc", "-vV"], check=True, capture_output=True, text=True).stdout
    found = re.search(r"^host: (\S+)$", version, re.MULTILINE)
    return found.group(1) if found else "unknown"


def check_windows() -> bool:
    host = host_triple()
    if not results_line("host", host == WINDOWS_TARGET, f"{host}, release target {WINDOWS_TARGET}"):
        return False
    release = build((SCRIPTED_WORKER,))
    resolved, record = check_resolve(release, WINDOWS_WORKER_FUNCTION, SCRIPTED_WORKER + ".exe")
    if record is None:
        return False
    paired = check_debug_id(release, record)
    return resolved and paired


def check() -> bool:
    if sys.platform == "win32":
        return check_windows()
    if not sys.platform.startswith("linux"):
        raise ToolError("check runs on Linux or Windows")
    release = build()
    build((SCRIPTED_WORKER,))
    results = check_stripped(release)
    results.append(check_resolve(release, LINUX_WORKER_FUNCTION)[0])
    return all(results)


def codeview_records(image: bytes) -> list[tuple[bytes, str]]:
    """(GUID, PDB name) of each RSDS record in the image that names a .pdb"""
    records = []
    found = image.find(CODEVIEW_SIGNATURE)
    while found != -1:
        guid = image[found + CODEVIEW_GUID_AT:found + CODEVIEW_GUID_AT + CODEVIEW_GUID_SIZE]
        start = found + CODEVIEW_NAME_AT
        end = image.find(b"\0", start)
        name = image[start:end].decode("utf-8", "replace") if end != -1 else ""
        if name.lower().endswith(".pdb"):
            records.append((guid, name))
        found = image.find(CODEVIEW_SIGNATURE, found + 1)
    return records


def windows_guard(release: Path, package: Path) -> bool:
    with zipfile.ZipFile(package) as archive:
        entries = archive.namelist()
    binaries = release_binaries()
    exes = []
    for exe in (Path(entry).name for entry in entries if entry.lower().endswith(".exe")):
        if Path(exe).stem in binaries:
            exes.append(exe)
        else:
            print(f"SKIP {exe}: not a release binary of this workspace, its pdb is its own build's", flush=True)
    results = [results_line("exes in zip", bool(exes), ", ".join(exes) or "none")]
    for exe in exes:
        pdb = crate_pdb(release, Path(exe).stem)
        crate = pdb.stem
        results.append(results_line(f"{pdb.name} written", pdb.is_file(), str(pdb)))
        records = codeview_records((release / exe).read_bytes()) if (release / exe).is_file() else []
        names = [name for _, name in records]
        linker_name = re.compile(rf"{re.escape(crate)}(-[0-9a-f]+)?\.pdb", re.IGNORECASE)
        # The linker records the .pdb by its full path
        named = len(records) == 1 and linker_name.fullmatch(PureWindowsPath(names[0]).name) is not None
        results.append(results_line(f"{exe} names its pdb", named, f"CodeView names {names}"))
        paired = named and pdb.is_file() and records[0][0] in pdb.read_bytes()
        results.append(results_line(f"{pdb.name} holds the {exe} GUID", paired,
                                    records[0][0].hex() if records else "no record"))
    shipped_pdbs = [entry for entry in entries if entry.lower().endswith(".pdb")]
    results.append(results_line("zip holds no pdb", not shipped_pdbs, f"{shipped_pdbs or 'none'}"))
    return all(results)


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("build")
    commands.add_parser("check")
    guard = commands.add_parser("windows-guard")
    guard.add_argument("release", type=Path)
    guard.add_argument("package", type=Path)
    return parser.parse_args(argv)


def main(argv: list[str]) -> int:
    args = parse_args(argv)
    try:
        if args.command == "build":
            build()
            return 0
        if args.command == "check":
            return 0 if check() else 1
        return 0 if windows_guard(args.release, args.package) else 1
    except (ToolError, subprocess.CalledProcessError, OSError) as error:
        print(f"release_resolve_check: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
