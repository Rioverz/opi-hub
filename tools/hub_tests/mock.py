"""The one opi-hub workspace host-test run per platform, parsed per test

workspace-suite runs the validators as a precondition, builds the workspace
in the controlled environment, runs the readiness smoke, the start order of a
running hub and the catalog startup-failure cases, the adapter identity, and
one cargo test --workspace
Its result carries every `test ... ok|FAILED` line, so each mock assertion is
decided from the tests it names

linux-inner is the Linux run itself: the same sequence plus
the spawn-boundary proof, printed as a protocol linux_suite parses:
`HUB CASE <name>: PASS|FAIL <count>`, `HUB IDENTITY: <line>`, and
`HUB MOCK LINUX INNER TESTS: <n>`

windows-inner is one CI group of the Windows run, printed the same way with
WINDOWS in place of LINUX
"""
from __future__ import annotations

import json
import os
import queue
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

from . import evaluators as ev
from .evaluators import Case, ExecutionResult, host_os
from .guards import rust_source

TOOLS = Path(__file__).resolve().parents[1]
ROOT = TOOLS.parent
sys.path.insert(0, str(TOOLS))
sys.path.insert(0, str(ROOT / "ci"))

import hub_ws  # noqa: E402
import spawn_boundary  # noqa: E402
import windows_skips  # noqa: E402

CASE_LINE = re.compile(r"^HUB CASE ([a-z0-9-]+): (PASS|FAIL) ([0-9]+)(?: (.*))?$")
IDENTITY_LINE = re.compile(r"^HUB IDENTITY: (.*)$")
LISTED_TEST = re.compile(r"(?m)^(\S+): test$")
# Refusal of a Linux suite asked for on a Windows host
LINUX_SUITE_HOSTS = "the Linux suite runs on a Linux host or in CI (linux-suite workflow); nothing ran"
# Whole-suite run extras besides cargo test
# Focused run runs only what its assertions name (case:name, identity)
SUITE_STEPS = frozenset({"readiness-smoke", "discovery-before-ready", "startup-failures", "identity",
                         "sigint-stop", "sigterm-stop", "state-lock", "two-shutdowns",
                         "ctrl-break-stop"})
# Steps a Windows run leaves out
POSIX_STEPS = frozenset({"sigint-stop", "sigterm-stop", "state-lock"})
# Steps only a Windows run takes
WINDOWS_STEPS = frozenset({"ctrl-break-stop"})
# Running hub start order (READY wait, stop wait once asked)
READY_TIMEOUT_S = 30
STOP_TIMEOUT_S = 10
ORDER_RULE = "endpoint.json must be published before READY is printed"
PUBLISH_CALL = "guard.publish("
READY_PRINT = 'println!("READY'
# CI test jobs: one group of test programs each, so every program runs once
# rest takes every program not named here, plus the cases and features
NAMED_GROUPS = {"shell": ("test:hub_shell",), "gdb": ("test:gdb", "test:soak", "test:rtt_load")}
GROUPS = ("shell", "libs", "gdb", "rest")


def run(argv: list[str], *, env: dict[str, str] | None = None) -> str:
    completed = subprocess.run(
        argv,
        cwd=ROOT,
        env=env,
        text=True,
        encoding="utf-8",
        errors="replace",
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        check=False,
    )
    sys.stdout.write(completed.stdout)
    if completed.returncode:
        raise spawn_boundary.BoundaryError(f"{' '.join(argv)} exited {completed.returncode}", completed.stdout)
    return completed.stdout


def worker_path(target: Path) -> Path:
    """The scripted worker cargo builds under target"""
    return spawn_boundary.built_binary(target, "opi-scripted-worker")


def catalog_startup_failures(hub: str, smoke_env: dict[str, str], smoke_dir: Path) -> int:
    """Catalog startup refusals and skipped user family files

    A refused start (the removed root flag, a relative or unfindable
    user target directory) must exit 1 before it locks, publishes
    discovery, or prints READY. A bad user family file is skipped with a
    warning naming the file, on stderr and in hub.log, and the hub starts
    Returns the number of cases run"""
    bad_targets = smoke_dir / "bad-user-targets"
    bad_targets.mkdir(parents=True)
    (bad_targets / "malformed.yaml").write_bytes(b"name: [unterminated\n")
    # Two families claiming one target (both files skipped, one warning)
    family = (ROOT / "crates/opi-target-catalog/tests/fixtures/catalog/user-debug-only.yaml").read_bytes()
    conflicting_targets = smoke_dir / "conflicting-user-targets"
    conflicting_targets.mkdir(parents=True)
    (conflicting_targets / "a-family.yaml").write_bytes(family)
    (conflicting_targets / "b-family.yaml").write_bytes(
        family.replace(b"OPI User Debug Family", b"OPI Other Family"))
    # Each skip (environment changes, texts the warning must carry)
    skips: dict[str, tuple[dict[str, str], tuple[str, ...]]] = {}
    skips["malformed user yaml"] = ({"OPI_HUB_USER_TARGET_DIR": str(bad_targets)},
                                    ("malformed.yaml", "is not valid YAML"))
    skips["conflicting user families"] = ({"OPI_HUB_USER_TARGET_DIR": str(conflicting_targets)},
                                          ("a-family.yaml", "b-family.yaml", "these files share target OPI-USER-DEBUG"))
    # Each refusal (environment changes, extra args, texts it must print)
    cases: dict[str, tuple[dict[str, str | None], list[str], tuple[str, ...]]] = {
        "removed root flag": ({}, ["--target-data", str(smoke_dir)],
                              ("opi-hub: unknown argument: --target-data",)),
        "relative user targets": ({"OPI_HUB_USER_TARGET_DIR": "relative-user-targets"}, [],
                                  ("must be an absolute path",)),
        "no user target home": (dict.fromkeys(("OPI_HUB_USER_TARGET_DIR", "LOCALAPPDATA", "XDG_DATA_HOME", "HOME")),
                                [], ("cannot find the user target directory", "--user-target-dir")),
    }
    for label, (changes, args, expected) in cases.items():
        data_dir = smoke_dir / f"failed-{label.replace(' ', '-')}"
        env = {**smoke_env, "OPI_HUB_DATA_DIR": str(data_dir)}
        for name, value in changes.items():
            if value is None:
                env.pop(name, None)
            else:
                env[name] = value
        completed = subprocess.run(
            [hub, "--listen", "127.0.0.1:0", *args], cwd=ROOT, env=env, text=True,
            encoding="utf-8", errors="replace", stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, check=False,
        )
        leftovers = sorted(path.name for path in data_dir.glob("*")) if data_dir.exists() else []
        missing = [text for text in expected if text not in completed.stdout]
        if completed.returncode != 1 or "READY" in completed.stdout or missing or leftovers:
            sys.stdout.write(completed.stdout)
            raise RuntimeError(f"catalog startup failure '{label}' was not rejected before readiness "
                               f"(exit {completed.returncode}, missing {missing}, leftovers {leftovers})")
    for label, (changes, expected) in skips.items():
        data_dir = smoke_dir / f"skipped-{label.replace(' ', '-')}"
        env = {**smoke_env, "OPI_HUB_DATA_DIR": str(data_dir), **changes}
        completed = subprocess.run(
            [hub, "--listen", "127.0.0.1:0"], cwd=ROOT, env=env, text=True,
            encoding="utf-8", errors="replace", stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, check=False,
        )
        log = data_dir / "logs" / "hub.log"
        logged = log.read_text(encoding="utf-8") if log.exists() else ""
        missing = [f"stderr: {text}" for text in expected if text not in completed.stdout] \
            + [f"hub.log: {text}" for text in expected if text not in logged]
        if completed.returncode != 0 or "READY" not in completed.stdout or missing:
            sys.stdout.write(completed.stdout)
            raise RuntimeError(f"catalog startup case '{label}' was not skipped with a warning "
                               f"(exit {completed.returncode}, missing {missing})")
    # Refused start prints error message after program name
    # Never the runtime Error Debug form
    usage = subprocess.run(
        [hub, "--bogus"], cwd=ROOT, env={**smoke_env, "OPI_HUB_DATA_DIR": str(smoke_dir / "failed-usage")},
        text=True, encoding="utf-8", errors="replace", stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        check=False,
    )
    if usage.returncode != 1 or "opi-hub: unknown argument: --bogus" not in usage.stdout \
            or "Error:" in usage.stdout or "READY" in usage.stdout:
        sys.stdout.write(usage.stdout)
        raise RuntimeError(f"start error '--bogus' did not print 'opi-hub: unknown argument: --bogus' "
                           f"and exit 1 (exit {usage.returncode})")
    print(f"HUB CATALOG STARTUP FAILURES: {len(cases)} rejected before readiness, "
          f"{len(skips)} skipped with a warning, 1 start error printed as its message")
    return len(cases) + len(skips) + 1


def _hub_log(data_dir: Path) -> tuple[Path, list[str]]:
    """Hub log path and its lines, none when it is missing"""
    log = data_dir / "logs" / "hub.log"
    return log, log.read_text(encoding="utf-8").splitlines() if log.exists() else []


def clean_exit_errors(data_dir: Path) -> list[str]:
    """What a hub that exited cleanly left wrong in its data directory: its
    discovery file and lock are gone, and its log holds its start and stop"""
    errors = [f"{name} left after a clean exit" for name in ("endpoint.json", "hub.lock")
              if (data_dir / name).exists()]
    log, lines = _hub_log(data_dir)
    if not any(re.fullmatch(r"\d+ opi-hub: started \S+ pid \d+ wss://\S+", line) for line in lines):
        errors.append(f"no start line in {log}")
    if not any(re.fullmatch(r"\d+ opi-hub: stopped", line) for line in lines):
        errors.append(f"no stop line in {log}")
    return errors


def order_errors(source: str) -> list[str]:
    """Start order as main.rs writes it: one publish, then one READY print

    A hub that printed READY first would publish within microseconds, too
    soon for a reader of the running hub to tell"""
    code = rust_source.strip_comments(source)
    errors = [f"{ORDER_RULE}: main.rs has {code.count(call)} `{call}`, expected 1"
              for call in (PUBLISH_CALL, READY_PRINT) if code.count(call) != 1]
    if not errors and code.index(PUBLISH_CALL) > code.index(READY_PRINT):
        errors.append(f"{ORDER_RULE}: main.rs prints READY before it publishes")
    return errors


def record_errors(path: Path, endpoint: str, pid: int) -> list[str]:
    """What is wrong with the discovery record found when READY arrived"""
    if not path.is_file():
        return [f"{ORDER_RULE}: no {path.name} when READY arrived"]
    try:
        record = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as failure:
        return [f"{path.name} at READY does not parse: {failure}"]
    errors = [f"{path.name} {key} is {record.get(key)!r}, READY gave {expected!r}"
              for key, expected in (("endpoint", endpoint), ("pid", pid)) if record.get(key) != expected]
    errors += [f"{path.name} has no {key}" for key in ("api_version", "started_at_ms") if key not in record]
    return errors


def _forward_lines(stream, lines: queue.Queue) -> None:
    for line in stream:
        lines.put(line.rstrip("\n"))
    lines.put(None)


def _shutdown_reply(client, timeout: float, deadline: float | None = None) -> dict:
    """First frame after hub.stop that is not the hub.stopping notice
    (the hub sends the notice before the reply)"""
    while True:
        frame = client.next_text(timeout, deadline)
        if frame.get("method") != "hub.stopping":
            return frame


def shutdown_errors(endpoint: str, key_file: Path) -> list[str]:
    """Ask the hub at endpoint to stop with hub.stop and check its answer

    The request goes out as a raw frame, as the bench client's call sends
    read-only methods only"""
    try:
        client = hub_ws.connect(endpoint, key_file)
        try:
            client.send_text(json.dumps({"jsonrpc": "2.0", "id": 2, "method": "hub.stop"}))
            reply = _shutdown_reply(client, STOP_TIMEOUT_S)
        finally:
            client.close()
    except (OSError, ValueError, hub_ws.WsHilFailure) as failure:
        return [f"hub.stop failed: {failure}"]
    if reply.get("result") != {"sessions": 0}:
        return [f"hub.stop answered {reply}, expected sessions 0"]
    return []


def discovery_before_ready(hub: str, smoke_env: dict[str, str]) -> list[str]:
    """Run the hub until READY, read its discovery file at that moment, and
    stop it with hub.stop, then check what the clean exit leaves"""
    errors = order_errors((ROOT / "crates/opi-hub/src/main.rs").read_text(encoding="utf-8"))

    def shut_down(hub_process, endpoint: str, data_dir: Path) -> list[str]:
        return record_errors(data_dir / "endpoint.json", endpoint, hub_process.pid) + shutdown_errors(
            endpoint, data_dir / hub_ws.ACCESS_KEY_FILE)
    return errors + _stopped_case(hub, smoke_env, "order", shut_down)


# Private root of the hub-start folders, set while a suite runs
hub_case_root: Path | None = None


def _private_case_root(linux: bool) -> Path:
    """The hub-start folders' root in the temp folder: owner-only on
    Linux, on Windows a plain folder with the temp folder's rights"""
    if linux:
        return Path(tempfile.mkdtemp(prefix="opi-hub-cases-"))
    # mkdtemp's owner-only mode sets an access list of its own on Windows
    root = Path(tempfile.gettempdir(), f"opi-hub-cases-{os.getpid()}-{time.monotonic_ns()}")
    root.mkdir()
    return root


def _case_folder(name: str) -> Path:
    """A hub-start case's folder: in the private root while a suite runs,
    else beside the build"""
    return (hub_case_root or spawn_boundary.TARGET) / name


def _ready_hub(hub: str, smoke_env: dict[str, str], data_dir: Path):
    """Start the hub on its own data directory and wait for READY

    return: the process, its endpoint (None without READY), the lines it
    printed and the thread reading them"""
    shutil.rmtree(data_dir, ignore_errors=True)
    env = {name: value for name, value in smoke_env.items() if name != "OPI_HUB_EXIT_AFTER_READY"}
    env |= {"OPI_HUB_DATA_DIR": str(data_dir), "OPI_HUB_USER_TARGET_DIR": str(data_dir / "user-targets")}
    return _start_until_ready(hub, env)


def _start_until_ready(hub: str, env: dict[str, str]):
    """Start the hub with env and wait for READY

    return: the process, its endpoint (None without READY), the lines it
    printed and the thread reading them"""
    hub_process = subprocess.Popen([hub, "--listen", "127.0.0.1:0"], cwd=ROOT, env=env, text=True,
                                   encoding="utf-8", errors="replace", stdout=subprocess.PIPE,
                                   stderr=subprocess.STDOUT)
    lines: queue.Queue = queue.Queue()
    reader = threading.Thread(target=_forward_lines, args=(hub_process.stdout, lines), daemon=True)
    reader.start()
    output: list[str] = []
    deadline = time.monotonic() + READY_TIMEOUT_S
    while True:
        try:
            line = lines.get(timeout=max(0.0, deadline - time.monotonic()))
        except queue.Empty:
            return hub_process, None, output, reader
        if line is None:
            return hub_process, None, output, reader
        output.append(line)
        match = re.fullmatch(r"READY (wss://\S+)", line.strip())
        if match:
            return hub_process, match.group(1), output, reader


def _stopped_errors(hub_process, data_dir: Path, how: str, *logged: str) -> list[str]:
    """What is wrong once the hub was asked to stop: it must exit 0 within
    STOP_TIMEOUT_S and leave the clean-exit state with one stop line, and
    a line matching each of logged"""
    try:
        hub_process.wait(timeout=STOP_TIMEOUT_S)
    except subprocess.TimeoutExpired:
        return [f"the Hub did not stop within {STOP_TIMEOUT_S} s after {how}"]
    errors = [] if hub_process.returncode == 0 else [
        f"the Hub exited {hub_process.returncode} after {how}, expected 0"]
    errors += clean_exit_errors(data_dir)
    log, lines = _hub_log(data_dir)
    stops = sum(1 for line in lines if re.fullmatch(r"\d+ opi-hub: stopped", line))
    if stops > 1:
        errors.append(f"{stops} stop lines in {log}, expected one")
    errors += [f"no line matching {wanted} in {log}" for wanted in logged
               if not any(re.fullmatch(wanted, line) for line in lines)]
    return errors


def _stopped_case(hub: str, smoke_env: dict[str, str], name: str, stop,
                  *logged: str) -> list[str]:
    """Run a hub to READY, stop it with stop(process, endpoint, data_dir)
    (which returns its own errors) and check the clean exit and logged"""
    data_dir = _case_folder(f"hub-{name}")
    hub_process, endpoint, output, reader = _ready_hub(hub, smoke_env, data_dir)
    try:
        if endpoint is None:
            return [f"no READY within {READY_TIMEOUT_S} s: {' | '.join(output)[-300:]}"]
        errors = stop(hub_process, endpoint, data_dir) + _stopped_errors(hub_process, data_dir, name, *logged)
        # The log is deleted with the folder below
        if errors:
            print(f"hub.log of {name}:", *_hub_log(data_dir)[1], sep="\n")
        return errors
    finally:
        if hub_process.poll() is None:
            hub_process.kill()
            hub_process.wait()
        reader.join(timeout=STOP_TIMEOUT_S)
        shutil.rmtree(data_dir, ignore_errors=True)


def _signal_stop(signum):
    """A _stopped_case stop that sends the hub signal signum"""
    def send(hub_process, _endpoint: str, _data_dir: Path) -> list[str]:
        hub_process.send_signal(signum)
        return []
    return send


def sigint_stop(hub: str, smoke_env: dict[str, str]) -> list[str]:
    """Linux only: Ctrl-C (SIGINT) leaves the same end state as hub.stop

    Exit 0, no discovery file or lock, a start and a stop line"""
    return _stopped_case(hub, smoke_env, "sigint-stop", _signal_stop(signal.SIGINT))


def sigterm_stop(hub: str, smoke_env: dict[str, str]) -> list[str]:
    """Linux only: SIGTERM (a service manager stop) leaves the same end
    state as Ctrl-C, and the hub log names the signal"""
    return _stopped_case(hub, smoke_env, "sigterm-stop", _signal_stop(signal.SIGTERM),
                         r"\d+ opi-hub: stop signal: SIGTERM")


# Runs break_with_worker on its arguments, errors on the last line
BREAK_CASE = ("import json, sys; from hub_tests import mock; "
              "print(json.dumps(mock.break_with_worker(*sys.argv[1:])))")


def ctrl_break_stop(hub: str, smoke_env: dict[str, str]) -> list[str]:
    """Windows only: Ctrl-Break in the console of a hub with a running worker
    stops the hub, and the hub stops the worker

    Every process of a console gets its Ctrl-Break, so the case runs in a
    Python with a hidden console of its own"""
    folder = Path(os.path.abspath(_case_folder("hub-ctrl-break")))
    shutil.rmtree(folder, ignore_errors=True)
    try:
        ran = subprocess.run(
            [sys.executable, "-c", BREAK_CASE, hub, str(worker_path(spawn_boundary.TARGET)), str(folder)],
            cwd=TOOLS, env=smoke_env, text=True, encoding="utf-8", errors="replace", stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, check=False, timeout=READY_TIMEOUT_S + 3 * STOP_TIMEOUT_S,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        *said, last = ran.stdout.splitlines() or [""]
        print(*said, sep="\n")
        return json.loads(last) if ran.returncode == 0 else [f"the case exited {ran.returncode}: {last}"]
    finally:
        shutil.rmtree(folder, ignore_errors=True)


def break_with_worker(hub: str, worker: str, folder: str) -> list[str]:
    """ctrl_break_stop inside its own console

    The hub starts only the worker beside it, so a copy of the hub gets the
    scripted worker under that name. slow-exit ends 1.5 s after the hub's
    shutdown command and then writes the exit marker, which a worker ended by
    the Ctrl-Break never does"""
    global hub_case_root
    hub_case_root = Path(folder)
    signal.signal(signal.SIGBREAK, signal.SIG_IGN)
    programs_dir = hub_case_root / "programs"
    programs_dir.mkdir(parents=True)
    marker = hub_case_root / "worker-exit"
    hub_copy = shutil.copy2(hub, programs_dir)
    shutil.copy2(worker, programs_dir / Path(worker).name.replace("scripted", "probe-rs"))
    (programs_dir / "opi-scripted-worker.args").write_text(f"slow-exit\n--exit-marker\n{marker}\n", encoding="utf-8")
    clients = []

    def stop(_hub_process, endpoint: str, data_dir: Path) -> list[str]:
        client = hub_ws.connect(endpoint, data_dir / hub_ws.ACCESS_KEY_FILE)
        clients.append(client)
        attached = client.call("session.attach", {"probe": "scripted-probe"})
        if "result" not in attached:
            return [f"session.attach answered {attached}"]
        os.kill(0, signal.CTRL_BREAK_EVENT)
        return []
    try:
        errors = _stopped_case(str(hub_copy), dict(os.environ), "ctrl-break-stop", stop,
                               r"\d+ opi-hub: stop signal: Ctrl-Break",
                               r"\d+ stop: worker generation 1 released after .*")
    finally:
        for client in clients:
            client.close()
    if not marker.exists():
        errors.append("the worker ended before the hub stopped it")
    return errors


def state_lock(hub: str, smoke_env: dict[str, str]) -> list[str]:
    """Linux only: two Hubs with one state folder and two runtime folders

    No data dir is set. The second is refused before it sweeps the image
    folder: no READY, a non-zero exit, the state folder error naming --data-dir"""
    base = Path(os.path.abspath(_case_folder("hub-state-lock")))
    shutil.rmtree(base, ignore_errors=True)
    state_dir = base / "state" / "opi-hub"
    env = {name: value for name, value in smoke_env.items()
           if name not in ("OPI_HUB_DATA_DIR", "OPI_HUB_EXIT_AFTER_READY")}
    env |= {"XDG_STATE_HOME": str(base / "state"), "OPI_HUB_USER_TARGET_DIR": str(base / "user-targets")}
    started = []
    try:
        started.append(_start_until_ready(hub, env | {"XDG_RUNTIME_DIR": str(base / "run-1")}))
        if started[0][1] is None:
            return [f"first Hub: no READY within {READY_TIMEOUT_S} s: {' | '.join(started[0][2])[-300:]}"]
        kept = state_dir / "images" / "kept.bin"
        kept.write_bytes(b"kept")
        started.append(_start_until_ready(hub, env | {"XDG_RUNTIME_DIR": str(base / "run-2")}))
        second, endpoint, output, _reader = started[1]
        errors = []
        if endpoint is not None:
            errors.append("the second Hub on the same state folder reached READY")
        else:
            try:
                second.wait(timeout=READY_TIMEOUT_S)
            except subprocess.TimeoutExpired:
                errors.append(f"the second Hub did not exit within {READY_TIMEOUT_S} s")
            if second.returncode == 0:
                errors.append("the second Hub exited 0, expected a refusal")
        text = "\n".join(output)
        for needed in ("uses the state folder", str(state_dir), "--data-dir"):
            if needed not in text:
                errors.append(f"second Hub output lacks {needed!r}: {text[-300:]}")
        if not kept.exists():
            errors.append(f"{kept} was swept")
        return errors
    finally:
        for hub_process, _endpoint, _output, reader in started:
            if hub_process.poll() is None:
                hub_process.send_signal(signal.SIGINT)
                try:
                    hub_process.wait(timeout=STOP_TIMEOUT_S)
                except subprocess.TimeoutExpired:
                    hub_process.kill()
                    hub_process.wait()
            reader.join(timeout=STOP_TIMEOUT_S)
        shutil.rmtree(base, ignore_errors=True)


def _shutdown_outcome(client, deadline: float) -> str | None:
    """The error in one hub.stop call's outcome: its reply with a
    session count, or a closed connection, before the deadline"""
    try:
        reply = _shutdown_reply(client, STOP_TIMEOUT_S, deadline)
    except TimeoutError:
        return f"no reply and no close within {STOP_TIMEOUT_S} s"
    except (OSError, hub_ws.WsHilFailure):
        if time.monotonic() >= deadline:
            return f"no reply and no close within {STOP_TIMEOUT_S} s"
        return None
    if not isinstance(reply.get("result"), dict) or not isinstance(reply["result"].get("sessions"), int):
        return f"hub.stop answered {reply}"
    return None


def two_shutdowns(hub: str, smoke_env: dict[str, str]) -> list[str]:
    """Two connections each send hub.stop back to back

    Each gets the reply or a closed connection within STOP_TIMEOUT_S, and the
    hub stops once: exit 0, the clean-exit state, one stop line"""
    def both(_hub_process, endpoint: str, data_dir: Path) -> list[str]:
        key_file = data_dir / hub_ws.ACCESS_KEY_FILE
        clients = []
        try:
            clients = [hub_ws.connect(endpoint, key_file), hub_ws.connect(endpoint, key_file)]
            for client in clients:
                client.send_text(json.dumps({"jsonrpc": "2.0", "id": 2, "method": "hub.stop"}))
            deadline = time.monotonic() + STOP_TIMEOUT_S
            outcomes = [_shutdown_outcome(client, deadline) for client in clients]
            return [f"connection {n}: {error}" for n, error in enumerate(outcomes, 1) if error]
        except (OSError, ValueError, hub_ws.WsHilFailure) as failure:
            return [f"two hub.stop calls could not be sent: {failure}"]
        finally:
            for client in clients:
                client.close()
    return _stopped_case(hub, smoke_env, "two-shutdowns", both)


def spawn_boundary_proof() -> tuple[int, int, int, int]:
    """Workspace Clippy boundary plus every fixture and hostile-env scenario"""
    errors = spawn_boundary.workspace_errors()
    fixtures = spawn_boundary.fixture_results()
    scenarios = spawn_boundary.scenario_results()
    failures = spawn_boundary.report(fixtures, "SPAWN FIXTURE") + spawn_boundary.report(scenarios, "SPAWN SCENARIO")
    if errors or failures:
        raise RuntimeError("spawn boundary failed: " + "; ".join(errors + failures))
    applicable = [result for result in fixtures if not result.outcome.startswith("N/A")]
    rejected = sum(result.expect == "reject" for result in applicable)
    accepted = len(applicable) - rejected
    return rejected, accepted, len(scenarios), len(fixtures) - len(applicable)


def describe(proof: tuple[int, int, int, int]) -> str:
    rejected, accepted, scenarios, not_applicable = proof
    return (
        f"{rejected} fixtures rejected + {accepted} accepted + {scenarios} scenarios "
        f"({not_applicable} not applicable on {spawn_boundary.PLATFORM})"
    )


def _steps(focus: list | None) -> frozenset[str]:
    if focus is None:
        return SUITE_STEPS
    steps = set()
    for assertion in focus:
        for req in assertion.requires:
            if req.startswith("case:"):
                steps.add(req[len("case:"):].split(">=", 1)[0])
            elif req.startswith("identity:"):
                steps.add("identity")
    return frozenset(steps)


def _unit_targets(env: dict[str, str]) -> dict[str, list[str]]:
    """Per package, the cargo flags that select its unit-test binaries"""
    completed = spawn_boundary._run(["cargo", "metadata", "--no-deps", "--format-version", "1", "--frozen"],
                                    env=env, cwd=ROOT)
    if completed.returncode:
        raise RuntimeError(f"cargo metadata exited {completed.returncode}")
    out = {}
    for package in json.loads(completed.stdout)["packages"]:
        kinds = {kind for target in package["targets"] for kind in target["kind"]}
        out[package["name"]] = ((["--lib"] if kinds & {"lib", "rlib"} else [])
                                + (["--bins"] if "bin" in kinds else []))
    return out


def programs(env: dict[str, str]) -> list[str]:
    """Every test program of the workspace: lib:, bin:, test:<name>, and doc"""
    completed = spawn_boundary._run(["cargo", "metadata", "--no-deps", "--format-version", "1", "--frozen"],
                                    env=env, cwd=ROOT)
    if completed.returncode:
        raise RuntimeError(f"cargo metadata exited {completed.returncode}")
    found = {"doc"}
    for package in json.loads(completed.stdout)["packages"]:
        for target in package["targets"]:
            kind = next((k for k in ("lib", "bin", "test") if k in target["kind"]), None)
            if kind and target["test"]:
                found.add(f"{kind}:{target['name']}")
    return sorted(found)


def group_programs(group: str, every: list[str]) -> list[str]:
    """The programs of one CI group; rest is every program no other group takes"""
    if group in NAMED_GROUPS:
        return [program for program in every if program in NAMED_GROUPS[group]]
    if group == "libs":
        return [program for program in every if program.startswith("lib:")]
    named = {program for chosen in NAMED_GROUPS.values() for program in chosen}
    return [program for program in every if program not in named and not program.startswith("lib:")]


def group_cargo_args(chosen: list[str]) -> list[list[str]]:
    """cargo test target flags for a group, used with --workspace

    --workspace keeps the whole run's feature set, so the carried build is
    fresh. A group takes all libs or none and all bins or none (group_programs)
    and --doc cannot join other target flags"""
    flags = (["--lib"] if any(p.startswith("lib:") for p in chosen) else []) \
        + (["--bins"] if any(p.startswith("bin:") for p in chosen) else []) \
        + [flag for p in chosen if p.startswith("test:") for flag in ("--test", p[len("test:"):])]
    return ([flags] if flags else []) + ([["--doc"]] if "doc" in chosen else [])


def feature_target(feature: str) -> Path:
    """Target dir of the builds with one cargo feature, beside TARGET"""
    return spawn_boundary.TARGET.parent / f"target-{feature}"


EXACT_BATCH_CHARS = 24_000  # Exact paths per run, under Windows 32,767 command line


def exact_batches(paths: list[str]) -> list[list[str]]:
    """Consecutive runs of paths, each within EXACT_BATCH_CHARS"""
    batches: list[list[str]] = []
    total = 0
    for path in paths:
        # A quote pair and a separator per path
        cost = len(path) + 3
        if batches and total + cost <= EXACT_BATCH_CHARS:
            batches[-1].append(path)
            total += cost
        else:
            batches.append([path])
            total = cost
    return batches


def focused_tests(focus: list, worker: dict[str, str], *, ignored: bool = False,
                  drop_feature_targets: bool = False,
                  build_only: bool = False) -> tuple[int, str, list[ev.TestOutcome]]:
    """Only the tests the focused assertions name

    Per package and test target, the named tests are found in the target's
    --list by their full path and run with --exact, and a name that lists
    nothing, or a run that executes nothing, fails. With ignored, only
    ignored tests are listed and run. A group with a feature builds the
    crate's library with it when it has one, else its own binary, in that
    feature's target dir. With drop_feature_targets, a feature's target dir
    is removed after the last group that builds with it. With build_only,
    each group is only built (--no-run), as the CI build job carries it"""
    groups: dict[tuple[str, str, str], set[str]] = {}
    for assertion in focus:
        for req in assertion.requires:
            if "::" in req:
                package = req.split("::", 1)[0]
                crate, _, test_binary = package.partition("/")
                groups.setdefault((crate, test_binary, assertion.feature), set()).add(
                    ev.split_reference(req)[1])
    env = spawn_boundary.controlled_env(spawn_boundary.TARGET) | worker
    units = _unit_targets(env)
    outputs: list[str] = []
    tests: list[ev.TestOutcome] = []
    failed = False
    ordered = sorted(groups.items())
    last_of_feature = {feature: at for at, ((_, _, feature), _) in enumerate(ordered) if feature}
    for at, ((crate, test_binary, feature), names) in enumerate(ordered):
        if test_binary:
            target = ["--test", test_binary]
        elif feature:
            target = ["--lib"] if "--lib" in units.get(crate, []) else ["--bin", crate]
        else:
            target = units.get(crate, [])
        if not target:
            raise RuntimeError(f"package {crate} has no unit-test target")
        features = ["--features", feature] if feature else []
        group_env = spawn_boundary.controlled_env(feature_target(feature)) | worker if feature else env
        base = ["cargo", "test", "-p", crate, *target, *features, "--frozen", "--"]
        if build_only:
            built = spawn_boundary._run([*base[:-1], "--no-run"], env=group_env, cwd=ROOT, stream=True)
            failed |= built.returncode != 0
            outputs.append(built.stdout)
            continue
        only_ignored = ["--ignored"] if ignored else []
        listing = spawn_boundary._run([*base, "--list", *only_ignored], env=group_env, cwd=ROOT)
        if listing.returncode:
            sys.stdout.write(listing.stdout)
            raise RuntimeError(f"listing the tests of {crate} {' '.join(target)} failed")
        paths = sorted({path for path in LISTED_TEST.findall(listing.stdout.replace("\r", ""))
                        if path.rsplit("::", 1)[-1] in names})
        unmatched = sorted(names - {path.rsplit("::", 1)[-1] for path in paths})
        if unmatched:
            raise RuntimeError(f"no test of {crate} {' '.join(target)} is named {', '.join(unmatched)}")
        batches = exact_batches(paths)
        for number, batch in enumerate(batches, 1):
            of = f", batch {number}/{len(batches)}" if len(batches) > 1 else ""
            print(f"HUB FOCUS RUN: -p {crate} {' '.join(target)}: {len(batch)} tests --exact{of}")
            completed = spawn_boundary._run([*base, *only_ignored, "--test-threads=1", "--exact", *batch],
                                            env=group_env, cwd=ROOT, stream=True)
            ran = ev.parse_cargo_tests(completed.stdout)
            if not ran:
                raise RuntimeError(f"cargo test -p {crate} {' '.join(target)} ran no test{of}")
            failed |= completed.returncode != 0
            outputs.append(completed.stdout)
            tests += ran
        if drop_feature_targets and feature and last_of_feature[feature] == at:
            # A feature dir is a whole dependency build, so free it now
            spawn_boundary._remove_tree(feature_target(feature))
    return (1 if failed else 0), "".join(outputs), tests


def feature_focus(platform: str) -> list:
    """The suite rows of this platform that need a cargo feature"""
    from . import registry
    return [assertion for assertion in registry.ASSERTIONS
            if assertion.feature and assertion.execution == "workspace-suite" and platform in assertion.platforms]


def feature_suite(result: ExecutionResult, worker: dict[str, str], *, linux: bool) -> None:
    """After the workspace suite, the named tests of the suite rows that
    need a cargo feature: their outcomes join the result, and a red run
    reds it"""
    focus = feature_focus("linux" if linux else "windows")
    if not focus:
        return
    if linux:
        # The main dir is not built again here, so drop its cache
        spawn_boundary._remove_tree(spawn_boundary.TARGET / "debug" / "incremental")
    returncode, output, tests = focused_tests(focus, worker, drop_feature_targets=linux)
    result.output += output
    result.tests += tests
    if returncode:
        result.returncode = 1


def _print(line: str) -> None:
    print(line)
    sys.stdout.flush()


# Test threads of the Linux workspace suite (at most 4); Windows and focused runs stay at 1
LINUX_SUITE_THREADS = 4


def workspace_suite(*, linux: bool, focus: list | None = None, group: str | None = None,
                    chosen: list[str] | None = None, serial: bool = False) -> ExecutionResult:
    """The whole suite, or with focus only the named tests of those
    assertions and the suite steps they require, or with group only the
    chosen test programs (rest also takes the cases and feature tests; the
    validators run in the CI checks job instead). Linux runs its tests on
    LINUX_SUITE_THREADS threads, or one with serial. A Windows group lists
    its tests first, leaves out the ones in ci/windows-skips.txt and goes on
    after a failed program"""
    global hub_case_root
    result = ExecutionResult()
    steps = _steps(focus) if group in (None, "rest") else frozenset()
    # The hub-start folders share one private temp root on every platform
    # The hub refuses a folder below one another account may change, as a CI checkout can be
    hub_case_root = _private_case_root(linux)
    try:
        if group is None:
            run([sys.executable, "tools/validate_contract.py"])
        if linux:
            spawn_boundary.print_toolchain()
        spawn_boundary.cargo("build", "--workspace", "--frozen")
        worker = {"OPI_SCRIPTED_WORKER": str(worker_path(spawn_boundary.TARGET))}
        smoke_dir = _case_folder("hub-smoke")
        shutil.rmtree(smoke_dir, ignore_errors=True)
        smoke_env = os.environ | worker | {
            "OPI_HUB_DATA_DIR": str(smoke_dir),
            "OPI_HUB_EXIT_AFTER_READY": "1",
            "OPI_HUB_USER_TARGET_DIR": str(smoke_dir / "user-targets"),
        }
        hub = str(spawn_boundary.built_binary(spawn_boundary.TARGET, "opi-hub"))
        if "readiness-smoke" in steps:
            try:
                smoke = run([hub, "--listen", "127.0.0.1:0"], env=smoke_env)
                errors = ([] if "READY" in smoke else ["hub exited without READY"]) \
                    + clean_exit_errors(smoke_dir)
                result.cases["readiness-smoke"] = Case(not errors, "; ".join(errors))
            except RuntimeError as failure:
                result.cases["readiness-smoke"] = Case(False, str(failure)[:300])
        if "discovery-before-ready" in steps:
            try:
                errors = discovery_before_ready(hub, smoke_env)
                result.cases["discovery-before-ready"] = Case(not errors, "; ".join(errors))
            except (OSError, subprocess.SubprocessError) as failure:
                result.cases["discovery-before-ready"] = Case(False, str(failure)[:300])
        if "sigint-stop" in steps and host_os() != "windows":
            try:
                errors = sigint_stop(hub, smoke_env)
                result.cases["sigint-stop"] = Case(not errors, "; ".join(errors))
            except (OSError, subprocess.SubprocessError) as failure:
                result.cases["sigint-stop"] = Case(False, str(failure)[:300])
        if "sigterm-stop" in steps and host_os() != "windows":
            try:
                errors = sigterm_stop(hub, smoke_env)
                result.cases["sigterm-stop"] = Case(not errors, "; ".join(errors))
            except (OSError, subprocess.SubprocessError) as failure:
                result.cases["sigterm-stop"] = Case(False, str(failure)[:300])
        if "ctrl-break-stop" in steps and host_os() == "windows":
            try:
                errors = ctrl_break_stop(hub, smoke_env)
                result.cases["ctrl-break-stop"] = Case(not errors, "; ".join(errors))
            except (OSError, ValueError, subprocess.SubprocessError) as failure:
                result.cases["ctrl-break-stop"] = Case(False, str(failure)[:300])
        if "state-lock" in steps and host_os() != "windows":
            try:
                errors = state_lock(hub, smoke_env)
                result.cases["state-lock"] = Case(not errors, "; ".join(errors))
            except (OSError, subprocess.SubprocessError) as failure:
                result.cases["state-lock"] = Case(False, str(failure)[:300])
        if "two-shutdowns" in steps:
            try:
                errors = two_shutdowns(hub, smoke_env)
                result.cases["two-shutdowns"] = Case(not errors, "; ".join(errors))
            except (OSError, subprocess.SubprocessError) as failure:
                result.cases["two-shutdowns"] = Case(False, str(failure)[:300])
        if "startup-failures" in steps:
            try:
                count = catalog_startup_failures(hub, smoke_env, smoke_dir)
                result.cases["startup-failures"] = Case(True, "", count)
            except RuntimeError as failure:
                result.cases["startup-failures"] = Case(False, str(failure)[:300], 0)
        if "identity" in steps:
            adapter = spawn_boundary.built_binary(spawn_boundary.TARGET, "opi-probe-rs-worker")
            try:
                result.identity = run([str(adapter), "--identity"])
            except RuntimeError as failure:
                result.identity = ""
                result.cases["adapter-identity"] = Case(False, str(failure)[:300])
        if focus is not None:
            result.returncode, result.output, result.tests = focused_tests(focus, worker)
            return result
        selections = [[]] if group is None else group_cargo_args(chosen or [])
        threads = 1 if serial or not linux else LINUX_SUITE_THREADS
        windows_group = group is not None and not linux
        keep_going = ["--no-fail-fast"] if windows_group else []
        skips = windows_skips.cargo_args(windows_skips.read()) if windows_group else []
        outputs = []
        result.returncode = 0
        for selection in selections:
            try:
                if windows_group:
                    spawn_boundary.cargo("test", "--workspace", *selection, "--frozen", "--", "--list",
                                         extra_env=worker)
                outputs.append(spawn_boundary.cargo("test", "--workspace", *selection, *keep_going, "--frozen", "--",
                                                    f"--test-threads={threads}", *skips, extra_env=worker))
            except spawn_boundary.BoundaryError as failure:
                outputs.append(failure.output)
                result.returncode = 1
        result.output = "".join(outputs)
        result.tests = ev.parse_cargo_tests(result.output)
        if group in (None, "rest"):
            feature_suite(result, worker, linux=linux)
    except Exception as failure:  # noqa: BLE001 - reported on every assertion
        result.error = f"workspace suite did not complete: {failure}"
    finally:
        if hub_case_root is not None:
            shutil.rmtree(hub_case_root, ignore_errors=True)
        hub_case_root = None
    return result


def _start_group(group: str) -> list[str]:
    """The test programs of a CI group, named on a HUB PROGRAMS line"""
    spawn_boundary.prepare()
    chosen = group_programs(group, programs(spawn_boundary.controlled_env(spawn_boundary.TARGET)))
    _print(f"HUB PROGRAMS {group}: {' '.join(chosen)}")
    return chosen


def windows_inner(group: str) -> int:
    """On Windows: one CI group's test programs, on one thread"""
    spawn_boundary.print_toolchain()
    return _print_inner("WINDOWS", workspace_suite(linux=False, group=group, chosen=_start_group(group)))


def linux_inner(focus: list | None = None, group: str | None = None, serial: bool = False) -> int:
    """In the container (or natively on Linux): print the parity protocol,
    or with focus only the named tests of those assertions, or with group
    only that CI group's test programs, named on a HUB PROGRAMS line; with
    serial the suite's tests run on one thread"""
    if focus is not None:
        _print(f"HUB MOCK LINUX INNER FOCUSED: {', '.join(a.id for a in focus)}")
    # With no group the call is the whole run's, unchanged
    grouped = {} if group is None else {"group": group, "chosen": _start_group(group)}
    if serial:
        grouped["serial"] = True
    result = workspace_suite(linux=True, focus=focus, **grouped)
    # Spawn-boundary proof belongs to Linux parity assertion
    # Focused run never decides it, a group run leaves it to the CI checks job
    if focus is None and group is None and not result.error:
        try:
            proof = spawn_boundary_proof()
            result.cases["spawn-boundary"] = Case(True, describe(proof), sum(proof[:3]))
        except RuntimeError as failure:
            result.cases["spawn-boundary"] = Case(False, str(failure)[:300], 0)
    return _print_inner("LINUX", result, focus)


def _print_inner(host: str, result: ExecutionResult, focus: list | None = None) -> int:
    """The cases, identity, tests and verdict of an inner run; its exit code"""
    if result.error:
        _print(f"HUB MOCK {host} INNER FAILED: {result.error}")
        return 1
    for name, case in result.cases.items():
        _print(f"HUB CASE {name}: {'PASS' if case.passed else 'FAIL'} {case.count} {case.detail}".rstrip())
    for line in result.identity.replace("\r", "").split("\n"):
        if line.strip():
            _print(f"HUB IDENTITY: {line.strip()}")
    for test in sorted(result.tests, key=lambda t: (t.binary, t.path)):
        _print(f"HUB TEST {test.outcome} {test.binary} {test.path}")
    passed = ev.passed_count(result.tests)
    failed = ev.failed_tests(result.tests)
    _print(f"HUB MOCK {host} INNER TESTS: {passed}")
    # Focused run passes only when each named assertion holds
    # Its named tests, startup cases and identity it requires
    verdicts = [(assertion.id, ev.evaluate(assertion, result)) for assertion in focus or []]
    for assertion_id, verdict in verdicts:
        _print(f"HUB PROOF {assertion_id}: {'PASS' if verdict.ok else 'FAIL ' + verdict.detail}")
    ok = (result.returncode == 0 and not failed and passed > 0 and all(c.passed for c in result.cases.values())
          and all(verdict.ok for _, verdict in verdicts))
    _print(f"HUB MOCK {host} INNER PASS" if ok else f"HUB MOCK {host} INNER FAILED: exit {result.returncode}, failed {failed}")
    return 0 if ok else 1


def build_carried() -> int:
    """CI build job: build every unit the group runs use, in the controlled
    target dirs the test jobs receive, and list the programs for the check"""
    try:
        spawn_boundary.print_toolchain()
        spawn_boundary.cargo("build", "--workspace", "--frozen")
        worker = {"OPI_SCRIPTED_WORKER": str(worker_path(spawn_boundary.TARGET))}
        spawn_boundary.cargo("test", "--workspace", "--frozen", "--no-run", extra_env=worker)
        failed, _, _ = focused_tests(feature_focus("linux"), worker, build_only=True)
        if failed:
            raise RuntimeError("a feature group did not build")
        every = programs(spawn_boundary.controlled_env(spawn_boundary.TARGET))
        (spawn_boundary.STATE / "programs.txt").write_text("\n".join(every) + "\n", encoding="utf-8")
    except Exception as failure:  # noqa: BLE001 - reported as the build's failure
        _print(f"HUB BUILD FAILED: {failure}")
        return 1
    _print(f"HUB BUILD PASS: {len(every)} programs")
    return 0


def parse_inner(output: str) -> ExecutionResult:
    """What the Windows side learns from one Linux run's log"""
    result = ExecutionResult(output=output)
    text = output.replace("\r", "")
    result.tests = ev.parse_cargo_tests(text)
    identity = []
    for line in text.split("\n"):
        case = CASE_LINE.match(line)
        if case:
            result.cases[case.group(1)] = Case(case.group(2) == "PASS", case.group(4) or "", int(case.group(3)))
            continue
        ident = IDENTITY_LINE.match(line)
        if ident:
            identity.append(ident.group(1))
    result.identity = "\n".join(identity)
    return result


def linux_suite(focus: list | None = None) -> ExecutionResult:
    """The Linux suite, run natively, or with focus only the named tests
    of those assertions. A Windows host is refused and runs nothing"""
    if host_os() == "windows":
        return ExecutionResult(error=LINUX_SUITE_HOSTS)
    argv = [sys.executable, "tools/hub_test.py", "mock", "--platform", "linux-inner",
            *(arg for assertion in focus or () for arg in ("--assertion", assertion.id))]
    try:
        output = run(argv)
        returncode = 0
    except spawn_boundary.BoundaryError as failure:
        output = failure.output
        returncode = 1
    result = parse_inner(output)
    result.returncode = returncode
    return result


# Variable naming the GDB real-GDB tests drive (dev box only)
# Only real-gdb execution runs them, suites ignore them
REAL_GDB = "OPI_TEST_GDB"


def real_gdb_suite() -> ExecutionResult:
    """Ignored tests of the rows mock-real-gdb owns, run by name

    They use the GDB that OPI_TEST_GDB names. Without that file the run fails
    before cargo starts"""
    from . import registry
    result = ExecutionResult()
    gdb = os.environ.get(REAL_GDB)
    if not gdb or not Path(gdb).is_file():
        result.error = f"{REAL_GDB} must name a GDB executable, not {gdb!r}"
        return result
    focus = registry.select("mock", owner="mock-real-gdb")
    if not focus:
        result.error = "no assertion is owned by mock-real-gdb"
        return result
    try:
        spawn_boundary.cargo("build", "--workspace", "--frozen")
        worker = {"OPI_SCRIPTED_WORKER": str(worker_path(spawn_boundary.TARGET))}
        result.returncode, result.output, result.tests = focused_tests(focus, worker, ignored=True)
    except Exception as failure:  # noqa: BLE001 - reported on every assertion
        result.error = f"real-gdb suite did not complete: {failure}"
    return result


def execute(key: str, context) -> ExecutionResult:
    if key == "workspace-suite":
        return workspace_suite(linux=False, focus=getattr(context, "focus", None))
    if key == "linux-suite":
        return linux_suite(focus=getattr(context, "focus", None))
    if key == "real-gdb":
        return real_gdb_suite()
    return ExecutionResult(error=f"no mock execution named {key!r}")
