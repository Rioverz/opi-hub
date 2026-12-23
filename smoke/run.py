#!/usr/bin/env python3
"""Hub smoke test: flashes the smoke image onto a test board, runs the cases through one hub, prints one record

  run.py --board NAME --hub PATH [--case NAME ...] [--out DIR] [--port N]

This overwrites the firmware on the board: use a test board. The chip id is checked before the first write.

The board file smoke/boards/NAME.toml gives the chip facts, and smoke/local.toml (git-ignored) names the probe. The
test image is built from fw/ with arm-none-eabi-gcc and flashed before the first case, so every case runs on known
firmware; its load is the first entry of the record, "load-image". The hub given by --hub is started in its own
process group, with its own home, run and data folders under the output folder. A stop of the runner (Ctrl-C,
SIGTERM, SIGHUP) sends the hub SIGTERM at once, so the hub can finish a flash first, and kills it after 180 s.

Each case gets a new session and ends with none. Its result is "pass", "fail" (a check failed, the hub refused a call,
left one unanswered or ended, or a session would not detach) or "not run" (the board did not give the shape the case
judges, with the reason). A case is never run again. The last line of standard
output is the record {board, hub_sha256, worker_sha256, hub_version, image_sha256, cases, stopped}; the exit status
is 0 only when every case asked for passed. Probe serials and selectors are masked in what the runner prints and
in the record; the output folder also holds the hub's access key and action log, which names the probe, so it stays
on this PC.
"""
from __future__ import annotations

import argparse
import base64
import functools
import hashlib
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import time
import tomllib
from pathlib import Path

SMOKE = Path(__file__).resolve().parent
sys.path.insert(0, str(SMOKE.parent / "tools"))
from hub_ws import WsHilFailure, connect  # noqa: E402 (needs tools/ on sys.path)

import cases  # noqa: E402 (below the tools/ sys.path line)

HUB_START_S = 10
HUB_STOP_S = 180        # a stopping hub that has not ended by then is killed
CALL_S = 150            # a call with no answer by then is a hub fault; the hub's idle budgets are at most 146 s
EVENT_S = 5
READ_CHUNK = 4096
DEV_ID_MASK = 0xFFF
WORKER = "opi-probe-rs-worker"  # the hub runs the one beside it
METHODS = frozenset({
    "probe.list", "session.attach", "session.detach", "session.list", "session.status", "session.subscribe",
    "session.acquire_control", "session.release_control", "debug.halt", "debug.run", "debug.step",
    "debug.reset_halt", "debug.read_memory", "debug.write_memory", "debug.read_register", "debug.write_register",
    "debug.set_breakpoint", "debug.clear_breakpoint", "debug.set_watchpoint", "debug.clear_watchpoint",
    "debug.load_debug_info", "debug.stack_trace", "semihosting.read",
    "flash.program", "upload.create", "upload.append",
})
# -fno-jump-tables: a switch on Armv6-M would call libgcc's case helper, and the image links no library
CC_FLAGS = ["-mcpu=cortex-m0", "-mthumb", "-Os", "-g", "-ffreestanding", "-fno-builtin", "-fno-jump-tables", "-Wall",
            "-Wextra", "-Werror", "-std=c11", "-ffunction-sections", "-nostdlib", "-nostartfiles", "-Wl,--gc-sections",
            "-Wl,--build-id=none"]


class NotRun(Exception):
    """The case cannot be judged; the text says what was seen"""


class Refused(NotRun):
    """The hub refused a call; in a case or the image load that is a fail"""


class Hub:
    """One opi-hub process on 127.0.0.1:port in its own process group, with its folders under folder"""

    def __init__(self, binary: Path, port: int, folder: Path) -> None:
        self.folder, self.endpoint, self.key = folder, f"wss://127.0.0.1:{port}", None
        env = {k: v for k, v in os.environ.items() if not k.startswith("OPI_")}
        for name in ("home", "run", "data"):
            (folder / name).mkdir(parents=True, mode=0o700, exist_ok=True)
        env.update(HOME=str(folder / "home"), XDG_RUNTIME_DIR=str(folder / "run"),
                   OPI_HUB_DATA_DIR=str(folder / "data"), OPI_HUB_LISTEN=f"127.0.0.1:{port}")
        self.log = open(folder / "hub.log", "wb")
        # Its own session: a Ctrl-C in the terminal reaches the runner only, which then stops the hub itself
        self.proc = subprocess.Popen([str(binary)], env=env, stdout=self.log, stderr=subprocess.STDOUT,
                                     start_new_session=True)

    def wait_ready(self) -> None:
        deadline = time.monotonic() + HUB_START_S
        while time.monotonic() < deadline and self.proc.poll() is None:
            keys = list(self.folder.rglob("access.key"))
            if keys:
                try:
                    connect(self.endpoint, keys[0]).close()
                    self.key = keys[0]
                    return
                except (OSError, WsHilFailure):
                    pass
            time.sleep(0.25)
        raise NotRun(self.ended() or f"the hub did not start in {HUB_START_S} s (hub.log)")

    def connect(self):
        return connect(self.endpoint, self.key)

    def ended(self) -> str:
        """Why the hub is gone, or "" while it runs"""
        status = self.proc.poll()
        return "" if status is None else f"the hub ended early with status {status} (hub.log)"

    def stop(self) -> str:
        """SIGTERM and wait; the hub waits for a running flash to reach its safe point. Killed past HUB_STOP_S.
        What went wrong, or "" for a clean stop"""
        early = self.ended()
        if not early:
            self.proc.terminate()
            try:
                self.proc.wait(HUB_STOP_S)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()
                early = f"the hub did not stop in {HUB_STOP_S} s and was killed"
            if not early and self.proc.returncode:
                early = f"the hub stopped with status {self.proc.returncode} (hub.log)"
        self.log.close()
        return early


def shown(value) -> str:
    """value for the log; bytes as their length and hash"""
    if isinstance(value, bytes):
        return f"{len(value)} bytes, sha256 {hashlib.sha256(value).hexdigest()[:12]}"
    return repr(value)


def refusal(error: dict) -> str:
    """The error's codes and action only: its message and members can name the probe"""
    data = error.get("data") or {}
    return f"{error.get('code')} {data.get('code')}, action {data.get('action')}"


class Bench:
    """What a case works with: the hub, the probe, the board file, the image and the checks of the case running"""

    def __init__(self, hub: Hub, board: dict, probe: str, hidden: list[str], image: Path) -> None:
        self.hub, self.board, self.probe, self.hidden, self.image = hub, board, probe, hidden, image
        self.bad: list[str] = []

    @functools.cached_property
    def symbols(self) -> dict[str, int]:
        """Address of each named function and variable of the image, Thumb bit cleared, from the list build_image made
        beside it"""
        fields = (line.split() for line in self.image.with_suffix(".nm").read_text().splitlines())
        return {f[2]: int(f[0], 16) & ~1 for f in fields if len(f) == 3}

    def say(self, *parts) -> None:
        line = masked(" ".join(str(p) for p in parts), self.hidden)
        print(time.strftime("%H:%M:%S", time.gmtime()), line, flush=True)

    def check(self, name: str, got, want) -> None:
        ok = got == want
        self.say(f"{'ok ' if ok else 'BAD'} {name}: {shown(got)}" + ("" if ok else f", expected {shown(want)}"))
        if not ok:
            self.bad.append(name)

    def ask_raw(self, conn, method: str, **params) -> dict:
        return conn.call(method, params or None, allowed=METHODS, deadline=time.monotonic() + CALL_S)

    def ask(self, conn, method: str, **params):
        reply = self.ask_raw(conn, method, **params)
        if "result" not in reply:
            raise Refused(f"{method} refused: {refusal(reply.get('error') or {})}")
        return reply["result"]

    def attach(self, conn, **params) -> str:
        """A new session on the board's probe, chip checked; its id"""
        link = {k: self.board[k] for k in ("transport", "speed_khz") if k in self.board}
        result = self.ask(conn, "session.attach", probe=self.probe, target=self.board["target"], **link, **params)
        sid = result["status"]["session_id"]
        dev = self.words(conn, sid, self.board["idcode_address"], 1)[0] & DEV_ID_MASK
        if dev != self.board["dev_id"]:
            raise NotRun(f"chip {dev:#x} is not DEV_ID {self.board['dev_id']:#x}; nothing written")
        return sid

    def read(self, conn, sid: str, address: int, length: int) -> bytes:
        return b"".join(base64.b64decode(self.ask(conn, "debug.read_memory", session_id=sid, address=address + o,
                                                  length=min(READ_CHUNK, length - o), access_width=32)["data"])
                        for o in range(0, length, READ_CHUNK))

    def words(self, conn, sid: str, address: int, count: int) -> list[int]:
        data = self.read(conn, sid, address, 4 * count)
        return [int.from_bytes(data[i:i + 4], "little") for i in range(0, len(data), 4)]

    def until(self, conn, done, seconds: float = EVENT_S) -> list[dict]:
        """The notifications on conn until done(those seen) is true, or all of seconds' worth"""
        seen, deadline = [], time.monotonic() + seconds
        while not done(seen):
            try:
                seen.append(conn.next_notification(deadline=deadline))
            except (WsHilFailure, TimeoutError):
                break
        return seen

    def detach_all(self) -> None:
        """Every live session of the probe ends, so the next case starts with none; a lease a closed connection
        still holds may refuse the detach for a few seconds"""
        conn = self.hub.connect()
        try:
            deadline = time.monotonic() + cases.LEASE_END_S
            while True:
                live = [s["session_id"] for s in self.ask(conn, "session.list")["sessions"]
                        if (s.get("probe") or {}).get("selector") == self.probe and s["run_state"] != "detached"]
                refused = [sid for sid in live if "result" not in self.ask_raw(conn, "session.detach", session_id=sid)]
                if not refused:
                    return
                if time.monotonic() > deadline:
                    raise NotRun(f"{len(refused)} session(s) refuse session.detach after {cases.LEASE_END_S} s")
                time.sleep(0.2)
        finally:
            conn.close()


def build_image(folder: Path) -> Path:
    """smoke.elf, its flash bytes smoke.bin and its symbol list smoke.nm from fw/, with the GNU Arm toolchain on
    PATH"""
    folder.mkdir(parents=True, exist_ok=True)
    elf = folder / "smoke.elf"
    gcc = shutil.which("arm-none-eabi-gcc")
    if gcc is None:
        raise NotRun("arm-none-eabi-gcc is not on PATH")
    # The debug info names no folder of this PC, so the image's sha256 is the same on every PC with this gcc
    prefixes = [f"-fdebug-prefix-map={SMOKE / 'fw'}=/smoke/fw",
                f"-fdebug-prefix-map={Path(gcc).resolve().parent.parent}=/gcc-arm-none-eabi"]
    built = subprocess.run([gcc, *CC_FLAGS, *prefixes, "-Wl,-T," + str(SMOKE / "fw" / "smoke.ld"), "-o", str(elf),
                            str(SMOKE / "fw" / "smoke.c")], capture_output=True, text=True, cwd=SMOKE / "fw")
    if not built.returncode:
        built = subprocess.run(["arm-none-eabi-objcopy", "-O", "binary", str(elf), str(elf.with_suffix(".bin"))],
                               capture_output=True, text=True)
    if not built.returncode:
        built = subprocess.run(["arm-none-eabi-nm", str(elf)], capture_output=True, text=True)
        elf.with_suffix(".nm").write_text(built.stdout)
    if built.returncode:
        raise NotRun(f"the image did not build: {built.stderr.strip()[-300:]}")
    return elf


def load_image(bench: Bench) -> None:
    """The smoke image flashed and verified; flash.program leaves the core running it"""
    conn = bench.hub.connect()
    try:
        sid = bench.attach(conn)
        result = bench.ask(conn, "flash.program", session_id=sid, format="elf",
                           image=base64.b64encode(bench.image.read_bytes()).decode(), verify=True)
        bench.check("the smoke image is flashed and verified", result["outcome"], "verified")
    finally:
        conn.close()


def run_case(bench: Bench, name: str, case) -> dict:
    bench.bad, not_run = [], ""
    bench.say("== case", name)
    try:
        case(bench)
    except (Refused, OSError, WsHilFailure) as why:  # a refusal, a lost connection or no answer: the hub's fault
        bench.bad.append(str(why) or type(why).__name__)
    except NotRun as why:
        not_run = str(why)
    except Exception as error:  # a hub answer without what the case reads is a wrong answer
        bench.bad.append(f"{type(error).__name__}: {error}")
    # Not on a stop: the hub refuses a detach while a flash runs, detach_all retries it, and a stop must not wait
    try:
        bench.detach_all()
    except Exception as error:  # a wrong session.list answer too
        bench.bad.append(f"detach after the case: {error}")
    if bench.hub.ended():
        bench.bad.append(bench.hub.ended())
    result = ({"case": name, "result": "fail", "detail": ", ".join(bench.bad)} if bench.bad
              else {"case": name, "result": "not run", "detail": not_run} if not_run
              else {"case": name, "result": "pass", "detail": ""})
    bench.say("== case", name, result["result"], result["detail"])
    return result


def entries(value) -> list[dict]:
    """The probe entries of a probe.list answer, at any depth"""
    if isinstance(value, dict) and "selector" in value:
        return [value]
    inner = value.values() if isinstance(value, dict) else value if isinstance(value, list) else ()
    return [entry for item in inner for entry in entries(item)]


def pick_probe(hub: Hub, local: dict) -> dict:
    """The probe.list entry of the one probe local.toml names, by selector or by serial"""
    conn = hub.connect()
    try:
        reply = conn.call("probe.list", None, allowed=METHODS, deadline=time.monotonic() + CALL_S)
        listed = entries(reply.get("result"))
    finally:
        conn.close()
    found = [e for e in listed if (local.get("selector") and e["selector"] == local["selector"])
             or (local.get("serial") and e.get("serial") == local["serial"])]
    if len(found) != 1:
        raise NotRun(f"{len(found)} probes match the board's entry in local.toml")
    return found[0]


def masked(text: str, hidden: list[str]) -> str:
    """text with every probe selector and serial in hidden replaced"""
    for secret in sorted(hidden, key=len, reverse=True):
        text = re.sub(re.escape(secret), "<probe>", text, flags=re.IGNORECASE)
    return text


def stopped(signum, _frame):
    raise KeyboardInterrupt(f"signal {signum}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0],
                                     epilog="This overwrites the firmware on the board: use a test board.")
    parser.add_argument("--board", required=True)
    parser.add_argument("--hub", required=True, type=Path, help="opi-hub binary, its worker beside it")
    parser.add_argument("--case", action="append", choices=list(cases.CASES), help="default: every case")
    parser.add_argument("--out", type=Path, default=SMOKE.parent / "smoke-out")
    parser.add_argument("--port", type=int, default=8497)
    args = parser.parse_args()
    board = tomllib.loads((SMOKE / "boards" / f"{args.board}.toml").read_text())
    if not (SMOKE / "local.toml").exists():
        parser.error("no smoke/local.toml: copy local.example.toml and name the board's probe")
    local = tomllib.loads((SMOKE / "local.toml").read_text()).get(args.board, {})
    board.update({k: local[k] for k in ("transport", "speed_khz") if k in local})
    names = ["load-image", *(args.case or cases.CASES)]
    hidden = [local[k] for k in ("serial", "selector") if local.get(k)]
    record = {"board": args.board, "cases": []}
    out = args.out / time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    for signum in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        signal.signal(signum, stopped)
    hub = bench = running = None
    try:
        # The hub reports versions but no commit; the binaries are named by their sha256 and the hub's version text
        record["hub_sha256"] = hashlib.sha256(args.hub.read_bytes()).hexdigest()
        record["worker_sha256"] = hashlib.sha256(args.hub.with_name(WORKER).read_bytes()).hexdigest()
        version = subprocess.run([str(args.hub), "--version"], capture_output=True, text=True).stdout
        record["hub_version"] = "; ".join(line for line in version.splitlines() if line)
        image = build_image(out / "fw")
        record["image_sha256"] = hashlib.sha256(image.read_bytes()).hexdigest()
        hub = Hub(args.hub, args.port, out / "hub")
        hub.wait_ready()
        probe = pick_probe(hub, local)
        hidden += [v for v in (probe["selector"], probe.get("serial")) if v]
        bench = Bench(hub, board, probe["selector"], hidden, image)
        steps = {"load-image": load_image, **cases.CASES}
        for name in names:
            bench.bad = []
            running = name
            record["cases"].append(run_case(bench, name, steps[name]))
            if name == "load-image" and record["cases"][-1]["result"] != "pass":
                raise NotRun("the smoke image did not load")
    except (NotRun, OSError, WsHilFailure, KeyboardInterrupt) as why:
        record["stopped"] = str(why) or "stopped"
    except Exception as error:  # still a record and a stopped hub
        record["stopped"] = f"{type(error).__name__}: {error}"
    finally:
        # A second stop must not cut the hub's own stop
        for signum in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
            signal.signal(signum, signal.SIG_IGN)
        trouble = hub.stop() if hub else ""
        if trouble and trouble != record.get("stopped"):
            record["stopped"] = "; ".join(filter(None, [record.get("stopped"), trouble]))
    done = {c["case"] for c in record["cases"]}
    # A check that failed before the stop keeps the case a fail
    record["cases"] += [{"case": n, "result": "fail", "detail": ", ".join(bench.bad + ["the run stopped during it"])}
                        if n == running and bench and bench.bad else
                        {"case": n, "result": "not run",
                         "detail": "the run stopped during it" if n == running else "the run stopped first"}
                        for n in names if n not in done]
    out.mkdir(parents=True, exist_ok=True)
    (out / "record.json").write_text(masked(json.dumps(record, indent=1), hidden) + "\n")
    print(masked(json.dumps(record, separators=(",", ":")), hidden))
    passed = all(c["result"] == "pass" for c in record["cases"])
    return 0 if passed and "stopped" not in record else 1


if __name__ == "__main__":
    sys.exit(main())
