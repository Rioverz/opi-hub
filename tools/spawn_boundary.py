#!/usr/bin/env python3
"""Controlled Cargo runs for the compiler-backed subprocess boundary

Nothing here parses Rust. The compiler (Clippy disallowed_methods and
disallowed_types at forbid) decides what is a process launch, and this module
only makes sure those lints run with the repository configuration and nothing
else, then checks the Rust fixtures in tools/spawn-fixtures against them
"""
from __future__ import annotations

import contextlib
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import threading
import tomllib
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

import process_tree


ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tools" / "spawn-fixtures"
PLATFORM = "windows" if os.name == "nt" else "unix"
DISALLOWED = {"clippy::disallowed_methods", "clippy::disallowed_types"}
UNCODED = "<uncoded error>"

# Inherited env that can change rustc, clippy, flags or Cargo config
CLEARED_PREFIXES = ("CARGO", "__CARGO", "RUSTC", "CLIPPY")
CLEARED_NAMES = {"RUSTFLAGS", "RUSTDOCFLAGS", "RUSTUP_TOOLCHAIN"}
CONFIG_NAMES = ("config", "config.toml")
FORBIDDEN_BUILD_KEYS = {"rustflags", "rustc", "rustc-wrapper", "rustc-workspace-wrapper"}


def target_dir(root: Path = ROOT) -> Path:
    """Cargo target folder, CARGO_TARGET_DIR else root/target"""
    return Path(os.environ.get("CARGO_TARGET_DIR") or root / "target")


def built_binary(target: Path, name: str) -> Path:
    """Binary of this name that cargo builds under target"""
    return target / "debug" / (f"{name}.exe" if os.name == "nt" else name)


STATE = target_dir() / "spawn-boundary"
TARGET = STATE / "target"
CONTROLLED_HOME = STATE / "cargo-home"
VENDOR_ROOT = STATE / "vendor"
# The crate the allowlist self-check drops from deny.toml
DENY_PROBE_CRATE = "tokio"
# cargo-deny bans diagnostic, one line per crate not allowed
DENY_BAN_PREFIX = "error[not-allowed]: crate '{crate} = "
# The reviewed advisory ignore the advisory self-check drops
ADVISORY_PROBE_ID = "RUSTSEC-2025-0141"
# Bound for one advisory database fetch (measured near 1 s)
ADVISORY_FETCH_TIMEOUT_S = 60


class BoundaryError(RuntimeError):
    def __init__(self, message: str, output: str = "") -> None:
        super().__init__(message)
        # Failed command merged output (empty when no command failed)
        self.output = output


def pinned_channel() -> str:
    toolchain = tomllib.loads((ROOT / "rust-toolchain.toml").read_text(encoding="utf-8"))
    return toolchain["toolchain"]["channel"]


def sanitized(environ: dict[str, str] | os._Environ[str]) -> dict[str, str]:
    return {
        key: value
        for key, value in environ.items()
        if key.upper() not in CLEARED_NAMES
        and not key.upper().startswith(CLEARED_PREFIXES)
    }


def controlled_env(
    target: Path, environ: dict[str, str] | os._Environ[str] | None = None
) -> dict[str, str]:
    env = sanitized(os.environ if environ is None else environ)
    env["CARGO_HOME"] = str(CONTROLLED_HOME)
    env["CARGO_TARGET_DIR"] = str(target)
    env["RUSTUP_TOOLCHAIN"] = pinned_channel()
    env["CARGO_TERM_COLOR"] = "never"
    return env


def cargo_config_errors(start: Path) -> list[str]:
    """Reject ancestor Cargo config that could change rustc or its flags"""
    errors = []
    for directory in [start, *start.parents]:
        for name in CONFIG_NAMES:
            path = directory / ".cargo" / name
            if not path.is_file():
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
            try:
                config = tomllib.loads(text)
            except tomllib.TOMLDecodeError as error:
                errors.append(f"unparseable Cargo config {path}: {error}")
                continue
            build = config.get("build", {})
            problems = sorted(FORBIDDEN_BUILD_KEYS & set(build))
            problems += [
                f"target.{triple}.rustflags"
                for triple, table in config.get("target", {}).items()
                if isinstance(table, dict) and "rustflags" in table
            ]
            if "env" in config:
                problems.append("env")
            if "cap-lints" in text:
                problems.append("--cap-lints")
            if problems:
                errors.append(f"Cargo config {path} sets {', '.join(problems)}")
    return errors


def _streamed(argv: list[str], *, env: dict[str, str], cwd: Path) -> subprocess.CompletedProcess[str]:
    """Run with stderr merged and each line printed as it arrives

    Returns the captured run text"""
    read_fd, write_fd = os.pipe()
    lines: list[str] = []
    errors: list[BaseException] = []

    def relay() -> None:
        try:
            with open(read_fd, encoding="utf-8", errors="replace") as output:
                for line in output:
                    lines.append(line)
                    print(line, end="", flush=True)
        except BaseException as error:  # raised again once the run ends
            errors.append(error)

    # Not Popen: cargo stays in the calling process group, as captured
    reader = threading.Thread(target=relay, daemon=True)
    reader.start()
    try:
        completed = subprocess.run(argv, cwd=cwd, env=env, stdout=write_fd, stderr=subprocess.STDOUT, check=False)
    finally:
        os.close(write_fd)
        reader.join()
    if errors:
        raise errors[0]
    return subprocess.CompletedProcess(argv, completed.returncode, "".join(lines))


def _run(
    argv: list[str], *, env: dict[str, str], cwd: Path, timeout: float | None = None, stream: bool = False
) -> subprocess.CompletedProcess[str]:
    if stream:
        if timeout is not None:
            raise ValueError("a streamed run has no timeout")
        return _streamed(argv, env=env, cwd=cwd)
    if timeout is None:
        return subprocess.run(
            argv,
            cwd=cwd,
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
    # Started as a tree so a timeout ends all of it
    process = process_tree.start_tree(
        argv,
        cwd=cwd,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    try:
        stdout, _ = process.communicate(timeout=timeout)
    except BaseException as error:
        process_tree.kill_tree(process)
        stdout = ""
        with contextlib.suppress(subprocess.TimeoutExpired):
            stdout, _ = process.communicate(timeout=process_tree.DRAIN_JOIN_BOUND_S)
        if isinstance(error, subprocess.TimeoutExpired):
            raise subprocess.TimeoutExpired(argv, timeout, output=stdout) from error
        raise
    return subprocess.CompletedProcess(argv, process.returncode, stdout)


def _make_read_only(directory: Path) -> None:
    for path in directory.rglob("*"):
        if path.is_file():
            path.chmod(stat.S_IREAD)


def _remove_tree(path: Path) -> None:
    def writable_retry(function, target, _info):
        os.chmod(target, stat.S_IWRITE)
        function(target)

    if not path.exists():
        return
    # Debian bookworm Python 3.11 predates onexc
    if sys.version_info >= (3, 12):
        shutil.rmtree(path, onexc=writable_retry)
    else:
        shutil.rmtree(path, onerror=writable_retry)


def _toml_string(value: str) -> str:
    return json.dumps(value)


def _vendor() -> tuple[Path, dict]:
    """Copy the locked dependency sources out of the incoming Cargo cache

    Runs offline with --frozen, so it can neither touch the network nor change
    Cargo.lock. The copy is keyed by the Cargo.lock digest and made read-only,
    and controlled runs then use it through source replacement
    """
    digest = hashlib.sha256((ROOT / "Cargo.lock").read_bytes()).hexdigest()[:16]
    destination = VENDOR_ROOT / digest
    marker = destination / "source-replacement.json"
    if not marker.is_file():
        if VENDOR_ROOT.exists():
            for stale in VENDOR_ROOT.iterdir():
                _remove_tree(stale)
        env = sanitized(os.environ)
        if "CARGO_HOME" in os.environ:
            env["CARGO_HOME"] = os.environ["CARGO_HOME"]
        env["RUSTUP_TOOLCHAIN"] = pinned_channel()
        completed = _run(
            ["cargo", "vendor", "--frozen", "--versioned-dirs", str(destination / "crates")],
            env=env,
            cwd=ROOT,
        )
        if completed.returncode:
            raise BoundaryError(
                "offline vendoring of locked dependencies failed; fetch them first with "
                f"`cargo fetch --locked`:\n{completed.stdout[-4000:]}"
            )
        snippet = completed.stdout[completed.stdout.find("[source"):]
        sources = tomllib.loads(snippet)["source"]
        _make_read_only(destination / "crates")
        marker.write_text(json.dumps(sources, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return destination / "crates", json.loads(marker.read_text(encoding="utf-8"))


def _write_controlled_home(crates: Path, sources: dict) -> None:
    lines = ["# Written by tools/spawn_boundary.py; only it and the kept advisory database are read from here.",
             "[net]", "offline = true", ""]
    for name, table in sorted(sources.items()):
        lines.append(f"[source.{_toml_string(name)}]")
        for key, value in sorted(table.items()):
            if key == "directory":
                value = crates.as_posix()
            lines.append(f"{key} = {_toml_string(value)}")
        lines.append("")
    CONTROLLED_HOME.mkdir(parents=True, exist_ok=True)
    for entry in CONTROLLED_HOME.iterdir():
        if entry.name not in {"config.toml", ".package-cache", ".package-cache-mutate", ".global-cache",
                              "advisory-dbs"}:
            _remove_tree(entry) if entry.is_dir() else entry.unlink()
    (CONTROLLED_HOME / "config.toml").write_bytes("\n".join(lines).encode("utf-8"))


@dataclass(frozen=True)
class Toolchain:
    rustc: str
    clippy: str


_PREPARED: Toolchain | None = None


def prepare() -> Toolchain:
    """Build the controlled CARGO_HOME, prove the pinned toolchain is in use"""
    global _PREPARED
    if _PREPARED is not None:
        return _PREPARED
    errors = cargo_config_errors(ROOT)
    if errors:
        raise BoundaryError("; ".join(errors))
    crates, sources = _vendor()
    _write_controlled_home(crates, sources)
    env = controlled_env(TARGET)
    rustc = _run(["rustc", "-Vv"], env=env, cwd=ROOT)
    clippy = _run(["cargo", "clippy", "-V"], env=env, cwd=ROOT)
    channel = pinned_channel()
    minor = channel.split(".")[1]
    if rustc.returncode or f"release: {channel}\n" not in rustc.stdout:
        raise BoundaryError(f"rustc is not the pinned {channel}:\n{rustc.stdout}")
    if clippy.returncode or not clippy.stdout.startswith(f"clippy 0.1.{minor} "):
        raise BoundaryError(f"cargo clippy is not the pinned {channel}:\n{clippy.stdout}")
    _PREPARED = Toolchain(rustc=rustc.stdout.strip(), clippy=clippy.stdout.strip())
    return _PREPARED


def print_toolchain() -> None:
    toolchain = prepare()
    for line in toolchain.rustc.splitlines():
        print(f"TOOLCHAIN rustc {line}")
    print(f"TOOLCHAIN {toolchain.clippy}")
    print(f"TOOLCHAIN CARGO_HOME {CONTROLLED_HOME} (offline, vendored from Cargo.lock)")


def cargo(*args: str, extra_env: dict[str, str] | None = None) -> str:
    """Run one cargo command in the controlled environment, output streamed

    Raises on failure"""
    prepare()
    env = controlled_env(TARGET) | (extra_env or {})
    completed = _run(["cargo", *args], env=env, cwd=ROOT, stream=True)
    if completed.returncode:
        raise BoundaryError(f"cargo {' '.join(args)} exited {completed.returncode}", completed.stdout)
    return completed.stdout


def workspace_errors(timeout: float | None = None) -> list[str]:
    """Compiler-backed sole-route check for the real workspace"""
    prepare()
    env = controlled_env(TARGET)
    errors = []
    xtask = _run(["cargo", "run", "--frozen", "-q", "-p", "xtask", "--", "check-boundaries"], env=env, cwd=ROOT,
                 timeout=timeout)
    errors += [line.removeprefix("BOUNDARY ERROR: ") for line in xtask.stdout.splitlines()
               if line.startswith("BOUNDARY ERROR: ")]
    if xtask.returncode and not errors:
        errors.append(f"boundary xtask failed:\n{xtask.stdout[-4000:]}")
    clippy = _run(
        ["cargo", "clippy", "--workspace", "--all-targets", "--frozen", "--", "-D", "warnings"],
        env=env,
        cwd=ROOT,
        timeout=timeout,
    )
    if clippy.returncode:
        errors.append(f"workspace Clippy boundary failed:\n{clippy.stdout[-6000:]}")
    return errors


def deny_errors() -> list[str]:
    """Run cargo-deny bans and licences, prove an unlisted crate is rejected"""
    prepare()
    env = controlled_env(TARGET)
    errors = []
    for check in ("bans", "licenses"):
        real = _run(["cargo", "deny", "--frozen", "check", check], env=env, cwd=ROOT)
        if real.returncode:
            errors.append(f"cargo-deny {check} failed:\n{real.stdout[-4000:]}")
    ban = DENY_BAN_PREFIX.format(crate=DENY_PROBE_CRATE)
    errors += _deny_probe_errors(
        env,
        probe="deny-probe.toml",
        drop=f'    "{DENY_PROBE_CRATE}",\n',
        gone=f"deny.toml no longer lists {DENY_PROBE_CRATE}; update the allowlist self-check",
        check="bans",
        reported=lambda line: line.startswith(ban),
        accepted="cargo-deny accepted a graph containing an unlisted crate",
        missed=f"cargo-deny probe exited {{code}} without banning {DENY_PROBE_CRATE}",
    )
    return errors


def advisory_errors() -> list[str]:
    """Check the locked crates against the RustSec database offline

    Fetches the database into the controlled home first and proves a dropped ignore is reported. A failed
    fetch checks a kept database and prints its date, and with none kept it is an error carrying the
    fetch output"""
    prepare()
    env = controlled_env(TARGET)
    try:
        fetch = _run(["cargo", "deny", "--locked", "fetch", "db"], env=env, cwd=ROOT,
                     timeout=ADVISORY_FETCH_TIMEOUT_S)
        failed, text = fetch.returncode != 0, fetch.stdout
    except subprocess.TimeoutExpired as error:
        failed, text = True, f"timed out after {ADVISORY_FETCH_TIMEOUT_S} s\n{error.output or ''}"
    db = _advisory_db()
    if failed and db is None:
        return [f"advisory database fetch failed and none is kept:\n{text[-4000:]}"]
    date = _advisory_date(db) if db else "date unknown"
    if failed:
        print(f"ADVISORIES OFFLINE: fetch failed, checking the kept database of {date}")
    else:
        print(f"ADVISORIES database of {date}")
    errors = []
    real = _run(["cargo", "deny", "--frozen", "check", "advisories"], env=env, cwd=ROOT)
    if real.returncode:
        errors.append(f"cargo-deny advisories failed:\n{real.stdout[-4000:]}")
    prefix = f'    {{ id = "{ADVISORY_PROBE_ID}"'
    allow = (ROOT / "deny.toml").read_text(encoding="utf-8")
    ignored = re.search(f"^{re.escape(prefix)}.*\n", allow, re.MULTILINE)
    errors += _deny_probe_errors(
        env,
        probe="advisory-probe.toml",
        drop=ignored.group(0) if ignored else prefix,
        gone=f"deny.toml no longer ignores {ADVISORY_PROBE_ID}; update the advisory self-check",
        check="advisories",
        reported=lambda line: f"ID: {ADVISORY_PROBE_ID}" in line,
        accepted="cargo-deny accepted a graph with an advisory no longer ignored",
        missed=f"cargo-deny advisory probe exited {{code}} without reporting {ADVISORY_PROBE_ID}; "
        "the ignore list needs an update",
    )
    return errors


def _deny_probe_errors(env, *, probe: str, drop: str, gone: str, check: str, reported: Callable[[str], bool],
                       accepted: str, missed: str) -> list[str]:
    """Prove cargo-deny check fails on deny.toml without the text drop

    Writes that config to STATE / probe. Returns gone when drop is not there once, accepted on exit 0, and
    missed (with the exit code and output tail) when no output line satisfies reported"""
    allow = (ROOT / "deny.toml").read_text(encoding="utf-8")
    if allow.count(drop) != 1:
        return [gone]
    config = STATE / probe
    config.write_text(allow.replace(drop, "", 1), encoding="utf-8")
    dropped = _run(["cargo", "deny", "--frozen", "--config", str(config), "check", check], env=env, cwd=ROOT)
    if dropped.returncode == 0:
        return [accepted]
    if not any(reported(line) for line in dropped.stdout.splitlines()):
        return [f"{missed.format(code=dropped.returncode)}:\n{dropped.stdout[-4000:]}"]
    return []


def _advisory_db() -> Path | None:
    """Kept advisory database, None without one

    The database is a folder with a .git under the controlled home"""
    kept = sorted(entry for entry in (CONTROLLED_HOME / "advisory-dbs").glob("*") if (entry / ".git").exists())
    return kept[0] if kept else None


def _advisory_date(db: Path) -> str:
    """Commit date of the database HEAD, or date unknown when git cannot tell"""
    shown = _run(["git", "-C", str(db), "show", "-s", "--format=%cI", "HEAD"], env=dict(os.environ), cwd=ROOT)
    return shown.stdout.strip() if shown.returncode == 0 and shown.stdout.strip() else "date unknown"


# Fixture workspace generation


def _lint_tables() -> str:
    lints = tomllib.loads((ROOT / "Cargo.toml").read_text(encoding="utf-8"))["workspace"]["lints"]
    lines = []
    for group, table in lints.items():
        lines.append(f"[workspace.lints.{group}]")
        for lint, value in table.items():
            if isinstance(value, dict):
                fields = ", ".join(
                    f"{key} = {_toml_string(item) if isinstance(item, str) else item}"
                    for key, item in value.items()
                )
                lines.append(f"{lint} = {{ {fields} }}")
            else:
                lines.append(f"{lint} = {_toml_string(value)}")
        lines.append("")
    return "\n".join(lines)


def _write_workspace(directory: Path, members: list[str]) -> None:
    """Workspace using the real workspace lints and the real root clippy.toml"""
    directory.mkdir(parents=True, exist_ok=True)
    manifest = ["[workspace]", 'resolver = "3"',
                "members = [" + ", ".join(_toml_string(member) for member in members) + "]", "",
                _lint_tables()]
    (directory / "Cargo.toml").write_bytes("\n".join(manifest).encode("utf-8"))
    shutil.copyfile(ROOT / "clippy.toml", directory / "clippy.toml")


def _write_case(directory: Path, slug: str, files: Path, deps: list[str], helpers: Path) -> None:
    shutil.copytree(files, directory)
    manifest = ["[package]", f'name = "fx-{slug}"', 'version = "0.0.0"', 'edition = "2024"',
                "publish = false", "", "[lints]", "workspace = true", "", "[dependencies]"]
    for dependency in deps:
        workspace_crate = ROOT / "crates" / dependency
        path = workspace_crate if workspace_crate.is_dir() else helpers / dependency
        manifest.append(f"{dependency} = {{ path = {_toml_string(path.as_posix())} }}")
    for bench in sorted((directory / "benches").glob("*.rs")):
        manifest += ["", "[[bench]]", f"name = {_toml_string(bench.stem)}", "harness = false"]
    (directory / "Cargo.toml").write_bytes(("\n".join(manifest) + "\n").encode("utf-8"))


def _copy_helpers(destination: Path, fixtures: Path = FIXTURES) -> None:
    _remove_tree(destination)
    if not (fixtures / "helpers").is_dir():
        destination.mkdir(parents=True)
        return
    shutil.copytree(fixtures / "helpers", destination)
    # Each helper is own workspace root (as unlinted third-party crate)
    for manifest in destination.glob("*/Cargo.toml"):
        manifest.write_bytes(manifest.read_bytes() + b"\n[workspace]\n")


def _diagnostics(output: str) -> dict[str, set[str]]:
    """Error codes per fixture package from the cargo JSON message stream"""
    found: dict[str, set[str]] = {}
    for line in output.splitlines():
        if not line.startswith("{"):
            continue
        message = json.loads(line)
        if message.get("reason") != "compiler-message":
            continue
        package = _package_name(message["package_id"])
        diagnostic = message["message"]
        if diagnostic["level"] not in {"error", "error: internal compiler error"}:
            continue
        code = (diagnostic.get("code") or {}).get("code")
        if code is None and diagnostic["message"].startswith("aborting due to"):
            continue
        found.setdefault(package, set()).add(code or f"{UNCODED}: {diagnostic['message']}")
    return found


def _package_name(package_id: str) -> str:
    location, _, fragment = package_id.partition("#")
    if "@" in fragment:
        return fragment.split("@", 1)[0]
    return location.rstrip("/").rsplit("/", 1)[-1]


def _lint(
    workspace: Path, target: Path, env: dict[str, str], *, seed_lock: bool = False,
    timeout: float | None = None,
) -> subprocess.CompletedProcess[str]:
    if seed_lock:
        # Start from real lock and add fixture crates
        # Vendored git sources like probe-rs need an existing lock entry
        shutil.copyfile(ROOT / "Cargo.lock", workspace / "Cargo.lock")
        lock_command = ["cargo", "update", "--offline", "--workspace"]
    else:
        lock_command = ["cargo", "generate-lockfile", "--offline"]
    locked = _run(lock_command, env=env, cwd=workspace, timeout=timeout)
    if locked.returncode:
        raise BoundaryError(f"fixture lockfile generation failed:\n{locked.stdout[-4000:]}")
    return _run(
        ["cargo", "clippy", "--workspace", "--all-targets", "--keep-going", "--frozen",
         "--message-format=json"],
        env=env | {"CARGO_TARGET_DIR": str(target)},
        cwd=workspace,
        timeout=timeout,
    )


@dataclass(frozen=True)
class CaseResult:
    name: str
    expect: str
    outcome: str
    passed: bool
    detail: str


def _judge(expect: str, codes: set[str], expected: set[str], applicable: bool,
           messages: frozenset[str] = frozenset()) -> tuple[str, bool]:
    # messages: exact uncoded diagnostics a reject case requires
    # Any other uncoded diagnostic still fails it
    if not applicable:
        return ("N/A on " + PLATFORM, not codes)
    if expect == "accept":
        return ("accepted" if not codes else "rejected", not codes)
    required = {f"{UNCODED}: {message}" for message in messages}
    matched = bool(codes & expected) and required <= codes \
        and codes <= expected | DISALLOWED | required
    return ("rejected" if codes else "accepted", matched)


def judge_self_test() -> int:
    """Reject case with a required uncoded message needs that exact message

    It passes only with that message beside its code. Returns the number of
    cases checked"""
    message = "type `opi_target_catalog::CatalogLayers` is private"
    allowed = frozenset({message})
    exact = f"{UNCODED}: {message}"
    cases = [
        ({"E0451", exact}, True),
        ({"E0451"}, False),
        ({exact}, False),
        ({"E0451", f"{UNCODED}: type `opi_target_catalog::CatalogLayer` is private"}, False),
        ({"E0451", exact, f"{UNCODED}: cannot find type `Missing`"}, False),
        ({"E0451", exact, "E0560"}, False),
    ]
    for codes, expected in cases:
        if _judge("reject", codes, {"E0451"}, True, allowed)[1] != expected:
            raise BoundaryError(f"fixture judge self-test failed for {sorted(codes)}")
    if _judge("reject", {"E0451", exact}, {"E0451"}, True)[1]:
        raise BoundaryError("fixture judge accepted an uncoded diagnostic it was not given")
    return len(cases) + 1


def fixture_results(
    fixtures: Path = FIXTURES,
    state: str = "fixtures",
    target: Path | None = None,
    *,
    seed_lock: bool = False,
    timeout: float | None = None,
) -> list[CaseResult]:
    prepare()
    cases = tomllib.loads((fixtures / "cases.toml").read_text(encoding="utf-8"))["case"]
    base = STATE / state
    workspace = base / "workspace"
    helpers = base / "helpers"
    target = target or base / "target"
    _remove_tree(workspace)
    _copy_helpers(helpers, fixtures)
    _write_workspace(workspace, [f"cases/{case['slug']}" for case in cases])
    for case in cases:
        _write_case(workspace / "cases" / case["slug"], case["slug"],
                    fixtures / "cases" / case["slug"], case.get("deps", []), helpers)
    errors = cargo_config_errors(workspace)
    if errors:
        raise BoundaryError("; ".join(errors))
    output = _lint(workspace, target, controlled_env(target), seed_lock=seed_lock, timeout=timeout).stdout
    found = _diagnostics(output)
    results = []
    for case in cases:
        codes = found.get(f"fx-{case['slug']}", set())
        expected = set(case.get("codes", DISALLOWED))
        applicable = case.get("platform", PLATFORM) == PLATFORM
        outcome, passed = _judge(case["expect"], codes, expected, applicable,
                                 frozenset(case.get("messages", [])))
        results.append(CaseResult(case["name"], case["expect"], outcome, passed,
                                  ", ".join(sorted(codes)) or "no errors"))
    return results


# Hostile-environment scenarios

SCENARIO_SOURCE = FIXTURES / "cases" / "unrelated-subprocess"


def _scenario_workspace(directory: Path) -> Path:
    _remove_tree(directory)
    _write_workspace(directory, ["case"])
    _write_case(directory / "case", "scenario", SCENARIO_SOURCE, [], directory)
    return directory


def _scenario_codes(workspace: Path, env: dict[str, str]) -> set[str]:
    target = workspace.parent / "target"
    _remove_tree(target)
    found = _diagnostics(_lint(workspace, target, env).stdout)
    return found.get("fx-scenario", set())


def scenario_results() -> list[CaseResult]:
    """Each hostile input must be neutralised, the control run proves it live"""
    prepare()
    base = STATE / "scenarios"
    results = []

    def record(name: str, controlled: set[str], control: set[str]) -> None:
        neutralised = bool(controlled & DISALLOWED)
        live = not control
        results.append(CaseResult(
            name, "reject", "rejected" if neutralised else "accepted", neutralised and live,
            f"controlled: {', '.join(sorted(controlled)) or 'no errors'}; "
            f"uncontrolled control: {', '.join(sorted(control)) or 'no errors'}",
        ))

    hostile_conf = base / "hostile-clippy-conf"
    hostile_conf.mkdir(parents=True, exist_ok=True)
    (hostile_conf / "clippy.toml").write_text("disallowed-methods = []\ndisallowed-types = []\n", encoding="utf-8")
    hostile_home = base / "hostile-cargo-home"
    hostile_home.mkdir(parents=True, exist_ok=True)
    (hostile_home / "config.toml").write_text('[build]\nrustflags = ["--cap-lints", "allow"]\n', encoding="utf-8")
    hostile_variables = {
        "hostile CLIPPY_CONF_DIR": {"CLIPPY_CONF_DIR": str(hostile_conf)},
        "hostile RUSTFLAGS --cap-lints": {"RUSTFLAGS": "--cap-lints=allow"},
        "hostile CARGO_ENCODED_RUSTFLAGS --cap-lints": {"CARGO_ENCODED_RUSTFLAGS": "--cap-lints=allow"},
        "hostile user-level Cargo config": {"CARGO_HOME": str(hostile_home)},
    }
    for index, (name, variables) in enumerate(hostile_variables.items()):
        workspace = _scenario_workspace(base / f"variable-{index}" / "workspace")
        incoming = dict(os.environ) | variables
        record(name,
               _scenario_codes(workspace, controlled_env(workspace.parent / "target", incoming)),
               _scenario_codes(workspace, controlled_env(workspace.parent / "target") | variables))

    ancestor = base / "hostile-ancestor"
    workspace = _scenario_workspace(ancestor / "workspace")
    (ancestor / ".cargo").mkdir(parents=True, exist_ok=True)
    (ancestor / ".cargo" / "config.toml").write_text('[build]\nrustflags = ["--cap-lints", "allow"]\n', encoding="utf-8")
    refused = any(str(ancestor / ".cargo") in error for error in cargo_config_errors(workspace))
    control = _scenario_codes(workspace, controlled_env(ancestor / "target"))
    results.append(CaseResult(
        "hostile ancestor Cargo config", "reject", "refused" if refused else "not refused",
        refused and not control,
        f"uncontrolled control: {', '.join(sorted(control)) or 'no errors'}",
    ))

    hostile = {
        "RUSTFLAGS": "x", "CARGO_ENCODED_RUSTFLAGS": "x", "CARGO_BUILD_RUSTFLAGS": "x",
        "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS": "x",
        "CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUSTFLAGS": "x", "RUSTC_WRAPPER": "x",
        "RUSTC_WORKSPACE_WRAPPER": "x", "CARGO_BUILD_RUSTC_WRAPPER": "x",
        "CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER": "x", "CLIPPY_CONF_DIR": "x", "RUSTC": "x",
        "RUSTUP_TOOLCHAIN": "x", "CARGO_HOME": "x", "CARGO_TARGET_DIR": "x",
    }
    env = controlled_env(TARGET, dict(os.environ) | hostile)
    leaked = sorted(key for key, value in hostile.items() if env.get(key) == value)
    results.append(CaseResult(
        "rustc, wrapper, flag and config variables are cleared", "reject",
        "cleared" if not leaked else "leaked", not leaked, ", ".join(leaked) or "none leaked",
    ))
    return results


def report(results: list[CaseResult], label: str) -> list[str]:
    failures = []
    for result in results:
        print(f"{label} {'OK' if result.passed else 'FAIL'}: {result.name}: "
              f"expected {result.expect}, {result.outcome} ({result.detail})")
        if not result.passed:
            failures.append(result.name)
    return failures
