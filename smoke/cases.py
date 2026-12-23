"""Hub smoke cases: each judges what opi-hub adds on a real probe, never what probe-rs's own smoke tester covers

A case takes the run's Bench, starts its own sessions and connections, and records its checks with bench.check.
It raises run.NotRun when the board or the image did not give the shape it judges. A call the hub refuses or leaves
unanswered, and a lost connection, end the case as a fail.
"""
from __future__ import annotations

import base64
import secrets
import struct
import time

NO_CONTROLLER = -32011
CAPABILITY_UNAVAILABLE = -32021
PIECE = 1024            # upload.append bytes per call; a page takes at least two
LEASE_END_S = 5         # the hub ends a closed connection's lease when it sees the close, not at once
KEPT_TAIL = 32          # bytes the small image writes at the end of the page: one H7 flash word, four L4 double words
HALT_S = 5              # a run reaches its stop well within this
QUIET_S = 0.5           # after a stop, the time a doubled event sent at once has to show
RESET_QUIET_S = 1.5     # past the hub's first poll of a halted core, 1.0 to 1.1 s after the halt

# smoke.c: the mode block, its modes and stages, and the BKPT instructions
MODE_MAGIC = 0x314B4D53
MODE_STOPS, MODE_EXIT, MODE_STACK, MODE_CONSOLE = 1, 2, 3, 4
# The console mode's text, one read a stream (a read ends where the stream changes), and its exit status
CONSOLE_READS = [("stdout", "smoke stdout 1 WRITE0\nsmoke stdout 2 WRITEC\nsmoke stdout 3 WRITE\n"),
                 ("stderr", "smoke stderr 1 WRITE\n"),
                 ("stdout", "smoke stdout 4 WRITE\n")]
ADP_APPLICATION_EXIT = 0x20026
CONSOLE_EXIT = {"success": False, "reason": ADP_APPLICATION_EXIT, "exit_status": 3}  # no subcode with this reason
CONSOLE_READ_BYTES = 4096
STAGE_DONE = 2
STAGE_OFFSET = 8
BKPT = 0xBE00



def marker() -> int:
    """A value no earlier run left in RAM or a register"""
    return secrets.randbits(32)


def attach_held(bench) -> None:
    """Attach, close the connection, attach again: the session is held, and the join gets it with the same core state.
    Catches lease or held-session bookkeeping, and a worker not reused."""
    scratch, ram_mark, r0_mark = bench.board["scratch"], marker(), marker()
    a = bench.hub.connect()
    sid = bench.attach(a)
    bench.ask(a, "debug.halt", session_id=sid)
    bench.ask(a, "debug.write_memory", session_id=sid, address=scratch,
              data=base64.b64encode(ram_mark.to_bytes(4, "little")).decode(), access_width=32)
    bench.ask(a, "debug.write_register", session_id=sid, name="r0", value=r0_mark)
    before = bench.ask(a, "session.status", session_id=sid)
    pc = bench.ask(a, "debug.read_register", session_id=sid, name="pc")["value"]
    a.close()

    b = bench.hub.connect()
    try:
        again = bench.ask_raw(b, "session.attach", probe=bench.probe, target=bench.board["target"])
        # probe_in_session is the hub's word (docs/ERRORS.md); already_attached is the worker's
        bench.check("a second holding attach is refused probe_in_session",
                    ((again.get("error") or {}).get("data") or {}).get("code"), "probe_in_session")
        status = bench.ask(b, "session.attach", probe=bench.probe, hold=False)["status"]
        deadline = time.monotonic() + LEASE_END_S
        while status["controller"] is not None and time.monotonic() < deadline:
            time.sleep(0.1)
            status = bench.ask(b, "session.status", session_id=sid)
        bench.check("the join gets the same session", status["session_id"], sid)
        bench.check("the session stayed halted", status["run_state"], "halted")
        bench.check("no rebuild and no reset the hub did not command (target_epoch)",
                    status["target_epoch"], before["target_epoch"])
        bench.check(f"the closed connection's lease ended within {LEASE_END_S} s", status["controller"], None)
        bench.check("pc kept", bench.ask(b, "debug.read_register", session_id=sid, name="pc")["value"], pc)
        bench.check("r0 kept", bench.ask(b, "debug.read_register", session_id=sid, name="r0")["value"], r0_mark)
        bench.check("RAM kept", bench.words(b, sid, scratch, 1), [ram_mark])
        owner = bench.ask_raw(b, "session.acquire_control", session_id=sid)
        bench.check("the join can take the lease", (owner.get("result") or {}).get("role"), "controller")
        bench.ask(b, "debug.write_register", session_id=sid, name="r0", value=r0_mark ^ 1)
        bench.check("the new controller's write lands",
                    bench.ask(b, "debug.read_register", session_id=sid, name="r0")["value"], r0_mark ^ 1)
    finally:
        b.close()


def params(seen: list[dict], method: str) -> list[dict]:
    return [n["params"] for n in seen if n.get("method") == method]


def two_clients(bench) -> None:
    """A controls and B watches: B's write is refused, B sees A's run and halt and the stop reason, then B takes over.
    Catches control rules, events not fanned out, and a wrong session id on events."""
    a, b = bench.hub.connect(), bench.hub.connect()
    try:
        sid = bench.attach(a)
        bench.ask(a, "debug.halt", session_id=sid)
        controller = bench.ask(a, "session.status", session_id=sid)["controller"]["connection_id"]
        bench.ask(b, "session.subscribe")
        bench.ask(b, "session.attach", probe=bench.probe, hold=False)
        error = bench.ask_raw(b, "debug.write_register", session_id=sid, name="r0", value=marker()).get("error") or {}
        bench.check("an observer's write is refused no_controller",
                    (error.get("code"), (error.get("data") or {}).get("code")), (NO_CONTROLLER, "no_controller"))
        for method, state in (("debug.run", "running"), ("debug.halt", "halted")):
            bench.ask(a, method, session_id=sid)

            def done(seen):
                return (any(o["phase"] == "result" for o in operations(seen))
                        and any(s["status"]["run_state"] == state for s in params(seen, "session.state_changed")))

            def operations(seen):
                return [o for o in params(seen, "session.operation") if o["operation"]["kind"] == method]

            seen = bench.until(b, done)
            ops = operations(seen)
            bench.check(f"B sees A's {method} issued, then its result", [o["phase"] for o in ops], ["issued", "result"])
            bench.check("B sees it come from A's connection", {o["origin"]["connection_id"] for o in ops}, {controller})
            states = [s["status"] for s in params(seen, "session.state_changed")]
            bench.check(f"B sees the session {state}", state in [s["run_state"] for s in states], True)
            bench.check("every event B sees names the session", {n["params"].get("session_id") for n in seen}, {sid})
        bench.check("the stop reason B sees is user_halt", states[-1]["stop_reason"] if states else None, "user_halt")
        bench.ask(a, "session.release_control", session_id=sid)
        owner = bench.ask_raw(b, "session.acquire_control", session_id=sid)
        bench.check("after A releases, B takes the lease", (owner.get("result") or {}).get("role"), "controller")
        value = marker()
        bench.ask(b, "debug.write_register", session_id=sid, name="r0", value=value)
        bench.check("B's write lands", bench.ask(b, "debug.read_register", session_id=sid, name="r0")["value"], value)
    finally:
        a.close()
        b.close()


def flash_path(bench) -> None:
    """The page uploaded in pieces and flashed, progress in order and a verify; then a small image that keeps the
    bytes of the page it does not write. The page is the smoke image and random bytes up to the small image, so it
    differs from what the load wrote and the kept bytes are not erased flash. Catches piece order, lost progress, a
    skipped verify and a kept-bytes regression. Not judged: the flash algorithm and its speed."""
    start, size = bench.board["flash_start"], bench.board["first_page_bytes"]
    flat = bench.image.with_suffix(".bin").read_bytes()
    flat += secrets.token_bytes(size - KEPT_TAIL - len(flat))
    a = bench.hub.connect()
    try:
        sid = bench.attach(a)
        bench.ask(a, "session.subscribe")
        upload = bench.ask(a, "upload.create")["upload_id"]
        for offset in range(0, len(flat), PIECE):
            piece = base64.b64encode(flat[offset:offset + PIECE]).decode()
            if offset == PIECE:
                wrong = bench.ask_raw(a, "upload.append", upload_id=upload, offset=offset + 1, data=piece)
                bench.check("a piece at the wrong offset is refused", "error" in wrong, True)
            length = bench.ask(a, "upload.append", upload_id=upload, offset=offset, data=piece)["length"]
        bench.check("the upload holds the whole page", length, len(flat))
        result = bench.ask(a, "flash.program", session_id=sid, upload=upload, format="raw", base_address=start,
                           verify=True)
        bench.check("the image is flashed and verified", result["outcome"], "verified")
        seen = bench.until(a, lambda seen: False, seconds=1)  # the events kept while flash.program ran, and any after
        progress = [p for p in params(seen, "flash.progress") if p["operation_id"] == result["operation_id"]]
        stages = [p["stage"] for p in progress]
        bench.check("progress runs erase, program, verify, in order",
                    [s for i, s in enumerate(stages) if i == 0 or s != stages[i - 1]], ["erase", "program", "verify"])
        bench.check("progress never goes back within a stage",
                    all(q["bytes_done"] >= p["bytes_done"] for p, q in zip(progress, progress[1:])
                        if p["stage"] == q["stage"]), True)
        bench.check("the program stage reaches its total",
                    any(p["stage"] == "program" and 0 < p["total_bytes"] == p["bytes_done"] for p in progress), True)
        bench.check("the page reads back as uploaded", bench.read(a, sid, start, len(flat)), flat)

        before, end = bench.read(a, sid, start, size), marker().to_bytes(4, "little") * (KEPT_TAIL // 4)
        result = bench.ask(a, "flash.program", session_id=sid, format="raw", base_address=start + size - KEPT_TAIL,
                           image=base64.b64encode(end).decode(), verify=True, restore_unwritten=True)
        bench.check("the small image is flashed and verified", result["outcome"], "verified")
        after = bench.read(a, sid, start, size)
        bench.check("the small image's bytes read back", after[-KEPT_TAIL:], end)
        bench.check("the rest of the page is kept", after[:-KEPT_TAIL] == before[:-KEPT_TAIL], True)
    finally:
        a.close()


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


def start(bench, conn, sid: str, mode: int) -> None:
    """The image from a reset, halted, with the mode written to its mode block"""
    bench.ask(conn, "debug.reset_halt", session_id=sid)
    block = bench.symbols["mode_block"]
    bench.ask(conn, "debug.write_memory", session_id=sid, address=block,
              data=b64(struct.pack("<3I", MODE_MAGIC, mode, 0)), access_width=32)
    bench.check("the mode block takes the mode", bench.words(conn, sid, block, 2), [MODE_MAGIC, mode])


def halts(seen: list[dict], sid: str) -> list[dict]:
    return [p["status"] for p in params(seen, "session.state_changed")
            if p["session_id"] == sid and p["status"]["run_state"] == "halted"]


def stop(bench, conn, sid: str, method: str = "debug.run", quiet: float = QUIET_S) -> list[str]:
    """The stop reasons of the halts conn sees after method, then for quiet seconds more; conn is subscribed"""
    bench.ask(conn, method, session_id=sid)
    seen = bench.until(conn, lambda seen: bool(halts(seen, sid)), seconds=HALT_S)
    seen += bench.until(conn, lambda seen: False, seconds=quiet)
    return [s["stop_reason"] for s in halts(seen, sid)]


def pc(bench, conn, sid: str) -> int:
    return bench.ask(conn, "debug.read_register", session_id=sid, name="pc")["value"]


def bkpt_at(bench, conn, sid: str) -> int | None:
    """The immediate of the BKPT the core stands on (None if another instruction)"""
    here = pc(bench, conn, sid)
    half = bench.words(conn, sid, here & ~3, 1)[0] >> (8 * (here & 2)) & 0xFFFF
    return half & 0xFF if half & 0xFF00 == BKPT else None


def watchpoint_refused(bench, conn, sid: str, address: int) -> None:
    """A core without watchpoints: the hub refuses one as unavailable, and any other answer is a fail"""
    reply = bench.ask_raw(conn, "debug.set_watchpoint", session_id=sid, address=address, access="write")
    error = reply.get("error") or {}
    reason = (error.get("data") or {}).get("code")
    bench.check("a data watchpoint is refused as unavailable", (error.get("code"), reason),
                (CAPABILITY_UNAVAILABLE, "watchpoints"))


def stop_reasons(bench) -> None:
    """A firmware BKPT, a hardware breakpoint, a data watchpoint, a halt, a step, a reset-halt and a semihosting exit:
    each halts with its stop reason, and a run from the firmware BKPT goes on past it; a cleared breakpoint no longer
    stops. Catches the worker's mapping, a missed event, and a doubled one sent at once (after the reset-halt, also one
    from the hub's next poll). A board whose file says watchpoints = false must refuse the watchpoint as unavailable
    instead. Not covered: the fault stop reason."""
    target, watched = bench.symbols["stop_target"], bench.symbols["stop_watched"]
    a = bench.hub.connect()
    try:
        sid = bench.attach(a, semihosting=True)
        start(bench, a, sid, MODE_STOPS)
        bench.ask(a, "session.subscribe")
        bench.ask(a, "debug.set_breakpoint", session_id=sid, address=target, kind="hardware")
        bench.check("a firmware BKPT halts once as breakpoint", stop(bench, a, sid), ["breakpoint"])
        bench.check("the core stands on BKPT #4", bkpt_at(bench, a, sid), 4)
        bench.check("a hardware breakpoint halts once as breakpoint", stop(bench, a, sid), ["breakpoint"])
        bench.check("the core stands at the breakpoint", pc(bench, a, sid), target)
        bench.ask(a, "debug.clear_breakpoint", session_id=sid, address=target)
        if bench.board.get("watchpoints", True):
            bench.ask(a, "debug.set_watchpoint", session_id=sid, address=watched, access="write")
            bench.check("a data watchpoint halts once as watchpoint", stop(bench, a, sid), ["watchpoint"])
            bench.check("the watched word was written", bench.words(a, sid, watched, 1), [1])
            bench.ask(a, "debug.clear_watchpoint", session_id=sid, address=watched)
        else:
            watchpoint_refused(bench, a, sid, watched)
        bench.ask(a, "debug.run", session_id=sid)
        bench.check("the cleared breakpoint does not stop the core",
                    halts(bench.until(a, lambda seen: False, seconds=QUIET_S), sid), [])
        bench.check("a halt halts once as user_halt", stop(bench, a, sid, "debug.halt"), ["user_halt"])
        bench.check("the core ran past the cleared breakpoint to the end",
                    bench.words(a, sid, bench.symbols["mode_block"] + STAGE_OFFSET, 1), [STAGE_DONE])
        before = pc(bench, a, sid)
        bench.check("a step halts once as step", stop(bench, a, sid, "debug.step"), ["step"])
        bench.check("the step moved pc", pc(bench, a, sid) != before, True)
        bench.check("a reset-halt halts once as reset", stop(bench, a, sid, "debug.reset_halt", RESET_QUIET_S),
                    ["reset"])
        bench.ask(a, "debug.write_memory", session_id=sid, address=bench.symbols["mode_block"],
                  data=b64(struct.pack("<2I", MODE_MAGIC, MODE_EXIT)), access_width=32)
        bench.check("a semihosting exit halts once as semihosting_exit", stop(bench, a, sid), ["semihosting_exit"])
    finally:
        a.close()


def console(bench, conn, sid: str, start: int) -> tuple[list[tuple[str, str]], dict]:
    """The console text from start as (stream, text), one entry a read, until a read gives none; and that last read"""
    pieces = []
    while True:
        read = bench.ask(conn, "semihosting.read", session_id=sid, max_bytes=CONSOLE_READ_BYTES, **{"from": start})
        if not read["text"]:
            return pieces, read
        pieces.append((read["stream"], read["text"]))
        start = read["next"]


def semihosting_once(bench) -> None:
    """Every console output call the hub serves (WRITE0, WRITEC, the two :tt opens, WRITE on both streams, the two
    closes; not SYS_TIME or the features file), then SYS_EXIT_EXTENDED with status 3, run twice from a reset-halt: each
    run's text once, in order, on its stream, the whole exit, and no exit left over after the reset. Catches lost,
    doubled or misrouted text, a wrong or kept exit, and calls not served. A doubled reset halt, however late, fails the
    second run's count: the core stays halted until that run, and conn keeps the event until that count reads it."""
    block = bench.symbols["mode_block"]
    a = bench.hub.connect()
    try:
        sid = bench.attach(a, semihosting=True)
        start(bench, a, sid, MODE_CONSOLE)
        bench.ask(a, "session.subscribe")
        at = 0
        for run in (1, 2):
            if run == 2:
                bench.check("a reset-halt halts once as reset", stop(bench, a, sid, "debug.reset_halt", RESET_QUIET_S),
                            ["reset"])
                bench.check("the reset leaves no exit", console(bench, a, sid, at)[1].get("exit"), None)
                bench.ask(a, "debug.write_memory", session_id=sid, address=block,
                          data=b64(struct.pack("<2I", MODE_MAGIC, MODE_CONSOLE)), access_width=32)
            bench.check(f"run {run}: the exit halts once as semihosting_exit", stop(bench, a, sid),
                        ["semihosting_exit"])
            pieces, last = console(bench, a, sid, at)
            bench.check(f"run {run}: each stream's text once, in order", pieces, CONSOLE_READS)
            bench.check(f"run {run}: the exit is the application's, failed, status 3", last.get("exit"), CONSOLE_EXIT)
            bench.check(f"run {run}: no call unsupported", last["unsupported"], 0)
            at = last["next"]
    finally:
        a.close()


def frame_names(frames: list[dict]) -> list[str]:
    return [f["function"] for f in frames]


def stack_through_hub(bench) -> None:
    """The image's debug info loaded, then the stack at a BKPT three calls deep. Catches the debug info upload and the
    worker's walk wiring; the walk itself is the debug engine's, with its own tests."""
    elf = bench.image.read_bytes()
    a = bench.hub.connect()
    try:
        sid = bench.attach(a)
        start(bench, a, sid, MODE_STACK)
        bench.ask(a, "session.subscribe")
        bench.check("the debug info is loaded", bench.ask(a, "debug.load_debug_info", session_id=sid,
                                                          elf=b64(elf))["elf_bytes"], len(elf))
        bench.check("the run halts once as breakpoint", stop(bench, a, sid), ["breakpoint"])
        bench.check("the core stands on BKPT #1", bkpt_at(bench, a, sid), 1)
        frames = bench.ask(a, "debug.stack_trace", session_id=sid, max_frames=32)["frames"]
        bench.check("the frames start with the calls", frame_names(frames)[:4],
                    ["plain_c", "plain_b", "plain_a", "main"])
    finally:
        a.close()


CASES = {
    "attach-held": attach_held,
    "two-clients": two_clients,
    "flash-path": flash_path,
    "stop-reasons": stop_reasons,
    "stack-through-hub": stack_through_hub,
    "semihosting-once": semihosting_once,
}
