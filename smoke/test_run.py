"""The runner's own rules, with a fake hub and no board: python3 -m unittest discover -s smoke -p 'test_*.py'

The fake hub is a real process, so the stop is real; its connection is a stand-in in this process.
"""
import base64
import contextlib
import io
import json
import os
import signal
import sys
import tempfile
import textwrap
import time
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cases  # noqa: E402 (needs smoke/ on sys.path)
import run  # noqa: E402 (needs smoke/ on sys.path)

SERIAL, SELECTOR = "FAKE0SERIAL7", "probe-rs:fake0serial7"
DEV_ID = 0x435
SLOW_STOP_S = 2
FAKE_HUB = textwrap.dedent("""\
    #!/usr/bin/env python3
    import os, pathlib, signal, sys, time
    if sys.argv[1:] == ["--version"]:
        print("opi-hub fake")
        sys.exit(0)
    mode = os.environ.get("FAKE_HUB_MODE", "")
    def stop(*_):
        if mode == "slow":
            time.sleep(%d)
        sys.exit(3 if mode == "exit3" else 0)
    signal.signal(signal.SIGTERM, stop)
    pathlib.Path(os.environ["OPI_HUB_DATA_DIR"], "access.key").write_text("{}")
    while True:
        time.sleep(0.1)
""" % SLOW_STOP_S)


class FakeConnection:
    """Answers each call as a hub with one probe and one board would"""
    methods = []  # every method asked, over all connections

    def call(self, method, params, allowed=None, deadline=None):
        self.methods.append(method)
        answers = {
            "probe.list": {"probes": [{"selector": SELECTOR, "serial": SERIAL}]},
            "session.attach": {"status": {"session_id": "s1"}},
            "debug.read_memory": {"data": base64.b64encode(DEV_ID.to_bytes(4, "little")).decode()},
            "flash.program": {"outcome": "verified"},
            "session.list": {"sessions": []},
        }
        return {"result": answers.get(method, {})}

    def close(self):
        pass


class RunnerTest(unittest.TestCase):
    def setUp(self):
        self.folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        for name in ("boards", "bin"):
            (self.folder / name).mkdir()
        (self.folder / "boards" / "fake.toml").write_text(f'target = "FAKE"\nidcode_address = 0\ndev_id = {DEV_ID}\n')
        (self.folder / "local.toml").write_text(f'[fake]\nserial = "{SERIAL}"\n')
        self.hub = self.folder / "bin" / "opi-hub"
        self.hub.write_text(FAKE_HUB)
        self.hub.chmod(0o700)
        (self.folder / "bin" / run.WORKER).write_bytes(b"")
        self.hubs = []
        FakeConnection.methods = []
        hubs = self.hubs
        self.addCleanup(lambda: [h.proc.kill() for h in hubs if h.proc.poll() is None])  # even when a test fails

        class SeenHub(run.Hub):
            def __init__(self, *args):
                super().__init__(*args)
                hubs.append(self)

        image = self.folder / "smoke.elf"
        image.write_bytes(b"image")
        for name, value in (("SMOKE", self.folder), ("Hub", SeenHub), ("connect", lambda *_: FakeConnection()),
                            ("build_image", lambda _folder: image)):
            self.enterContext(mock.patch.object(run, name, value))
        handlers = {s: signal.getsignal(s) for s in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)}
        self.addCleanup(lambda: [signal.signal(s, h) for s, h in handlers.items()])

    def run_with(self, case, mode=""):
        """exit status, record, standard output of one run with the case "only" """
        self.enterContext(mock.patch.dict(cases.CASES, {"only": case}, clear=True))
        self.enterContext(mock.patch.dict(os.environ, {"FAKE_HUB_MODE": mode}))
        argv = ["run.py", "--board", "fake", "--hub", str(self.hub), "--out", str(self.folder / "out"), "--port", "1"]
        printed = io.StringIO()
        with mock.patch.object(sys, "argv", argv), contextlib.redirect_stdout(printed):
            status = run.main()
        record = json.loads(next((self.folder / "out").glob("*/record.json")).read_text())
        self.assertIsNotNone(self.hubs[0].proc.poll(), "the hub is left running")
        return status, record, printed.getvalue()

    def result_of(self, record, name="only"):
        return next(c for c in record["cases"] if c["case"] == name)

    def test_a_hub_that_ends_in_a_case_fails_it(self):
        def case(bench):
            bench.hub.proc.kill()
            bench.hub.proc.wait()
            raise run.NotRun("the board gave no shape to judge")
        status, record, _ = self.run_with(case)
        self.assertEqual(self.result_of(record)["result"], "fail")
        self.assertIn("ended early", self.result_of(record)["detail"])
        self.assertNotEqual(status, 0)

    def test_a_hub_slow_to_stop_is_waited_for_not_killed(self):
        start = time.monotonic()
        status, record, _ = self.run_with(lambda bench: None, mode="slow")
        self.assertGreaterEqual(time.monotonic() - start, SLOW_STOP_S)
        self.assertEqual(self.hubs[0].proc.returncode, 0)
        self.assertEqual((status, record.get("stopped")), (0, None))

    def test_a_hub_that_stops_with_a_nonzero_status_fails_the_run(self):
        status, record, _ = self.run_with(lambda bench: None, mode="exit3")
        self.assertEqual(self.result_of(record)["result"], "pass")
        self.assertIn("status 3", record["stopped"])
        self.assertNotEqual(status, 0)

    def test_probe_serials_are_masked_in_the_output_and_the_record(self):
        def case(bench):
            bench.say("probe", SERIAL.lower(), SELECTOR)
            raise run.Refused(f"session.attach refused for {SERIAL}")
        status, record, printed = self.run_with(case)
        text = printed + json.dumps(record)
        self.assertNotIn(SERIAL.lower(), text.lower())
        self.assertEqual(self.result_of(record)["result"], "fail")  # a refusal in a case is the hub's fault
        self.assertIn("<probe>", self.result_of(record)["detail"])
        self.assertNotEqual(status, 0)

    def test_a_stop_during_a_case_still_writes_the_record_and_stops_the_hub(self):
        status, record, _ = self.run_with(lambda bench: signal.raise_signal(signal.SIGINT))
        self.assertEqual(record["stopped"], f"signal {int(signal.SIGINT)}")
        self.assertEqual(self.result_of(record), {"case": "only", "result": "not run",
                                                  "detail": "the run stopped during it"})
        self.assertEqual(self.result_of(record, "load-image")["result"], "pass")
        self.assertNotEqual(status, 0)

    def test_another_chip_stops_the_run_before_any_write(self):
        (self.folder / "boards" / "fake.toml").write_text(f'target = "FAKE"\nidcode_address = 0\ndev_id = {DEV_ID + 1}\n')
        status, record, _ = self.run_with(lambda bench: None)
        self.assertNotIn("flash.program", FakeConnection.methods)
        self.assertEqual(self.result_of(record, "load-image")["result"], "not run")
        self.assertEqual(self.result_of(record)["result"], "not run")
        self.assertNotEqual(status, 0)


class WatchpointRefusedTest(unittest.TestCase):
    """A board whose file says its core has no watchpoints passes only on the refusal -32021 watchpoints"""

    class Bench:
        check, say = run.Bench.check, lambda self, *parts: None

        def __init__(self, reply):
            self.reply, self.bad = reply, []

        def ask_raw(self, conn, method, **params):
            return self.reply

    def judged(self, reply):
        bench = self.Bench(reply)
        cases.watchpoint_refused(bench, None, "s1", 0x2000_0000)
        return bench.bad

    def test_the_refusal_as_unavailable_passes(self):
        self.assertEqual(self.judged({"error": {"code": -32021, "data": {"code": "watchpoints"}}}), [])

    def test_a_set_watchpoint_fails(self):
        self.assertEqual(self.judged({"result": {}}), ["a data watchpoint is refused as unavailable"])

    def test_another_refusal_fails(self):
        for error in ({"code": -32021, "data": {"code": "software_breakpoints"}}, {"code": -32031, "data": {}}):
            self.assertEqual(self.judged({"error": error}), ["a data watchpoint is refused as unavailable"])


if __name__ == "__main__":
    unittest.main()
