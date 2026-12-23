"""Hub smoke cases: each judges what opi-hub adds on a real probe, never what probe-rs's own smoke tester covers

A case takes the run's Bench, starts its own sessions and connections, and records its checks with bench.check.
It raises run.NotRun when the board or the image did not give the shape it judges. A call the hub refuses or leaves
unanswered, and a lost connection, end the case as a fail.
"""
from __future__ import annotations

import base64
import secrets
import time

NO_CONTROLLER = -32011
PIECE = 1024            # upload.append bytes per call; a page takes at least two
LEASE_END_S = 5         # the hub ends a closed connection's lease when it sees the close, not at once
KEPT_TAIL = 32          # bytes the small image writes at the end of the page: one H7 flash word, four L4 double words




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


CASES = {
    "attach-held": attach_held,
    "two-clients": two_clients,
    "flash-path": flash_path,
}
