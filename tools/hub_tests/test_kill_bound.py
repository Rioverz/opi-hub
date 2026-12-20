"""Self-tests for the bounded cargo kills

spawn_boundary._run's timeout and streamed paths and process_tree.kill_tree

Run from opi-hub/tools: py -3 -m unittest hub_tests.test_kill_bound -v
The process cases start real Python children and grandchildren, no cargo, and
run on both hosts but the own-group one. The job start cases fake kernel32
"""
from __future__ import annotations

import ast
import contextlib
import ctypes
import gc
import io
import os
import signal
import subprocess
import sys
import tempfile
import threading
import time
import types
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import process_tree  # noqa: E402 - needs tools/ on sys.path (insert above)
import spawn_boundary  # noqa: E402 - needs tools/ on sys.path (insert above)

try:
    import psutil
except ImportError:
    psutil = None


POSIX_ONLY = "the own-group shape names a POSIX session"
# Short bounds so a case ends in seconds, both patched into the modules
RUN_TIMEOUT_S = 1
DRAIN_S = 1
# Longer than every bound below, so an unbounded path is visibly late
SLEEP_S = 8
DEADLINE_S = RUN_TIMEOUT_S + 2 * DRAIN_S
# How long a killed grandchild may take to disappear
GONE_WAIT_S = 2.0
MARKER = "child-started"

# Child args pid file then shape, grandchild holds the inherited stdout
CHILD = f"""
import subprocess, sys, time
shape = sys.argv[2]
grandchild = subprocess.Popen([sys.executable, "-c", "import time; time.sleep({SLEEP_S})"],
                              start_new_session=shape == "own-group")
open(sys.argv[1], "w").write(str(grandchild.pid))
print("{MARKER}", flush=True)
if shape != "exits":
    time.sleep({SLEEP_S})
"""
QUICK_ARGV = [sys.executable, "-c", "pass"]
STREAM_MARKER = "streamed-line"
# How long a streamed case waits for the line, under SLEEP_S
LINE_WAIT_S = 4
# Set only in the env a streamed case passes
STREAM_ENV_VAR = "OPI_H_STREAM_PROBE"
# argv[1] = release file: the child prints, then waits for it
STREAM_CHILD = f"""
import os, sys, time
print("{STREAM_MARKER}", flush=True)
deadline = time.monotonic() + {SLEEP_S}
while not os.path.exists(sys.argv[1]) and time.monotonic() < deadline:
    time.sleep(0.05)
"""


# Probe results that mean the process is gone
GONE = ("ESRCH", "EPERM", "Z", "read-failed ESRCH", "read-failed EPERM", "no-process", "access-denied",
        "exited")
# Windows access to wait on a process without other rights
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
SYNCHRONIZE = 0x00100000
# OpenProcess errors (invalid parameter and access denied)
WINDOWS_OPEN_ERRORS = {87: "no-process", 5: "access-denied"}
# WaitForSingleObject results (signaled and timeout)
WINDOWS_WAITS = {0: "exited", 258: "running"}


def _probe_windows(pid: int) -> str:
    """Windows answer for pid: no-process, access-denied, exited or running"""
    from ctypes import wintypes

    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.OpenProcess.argtypes = (wintypes.DWORD, wintypes.BOOL, wintypes.DWORD)
    kernel.OpenProcess.restype = wintypes.HANDLE
    kernel.WaitForSingleObject.argtypes = (wintypes.HANDLE, wintypes.DWORD)
    kernel.WaitForSingleObject.restype = wintypes.DWORD
    kernel.CloseHandle.argtypes = (wintypes.HANDLE,)
    handle = kernel.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, False, pid)
    if not handle:
        error = ctypes.get_last_error()
        return WINDOWS_OPEN_ERRORS.get(error, f"open-failed {error}")
    try:
        result = kernel.WaitForSingleObject(handle, 0)
        return WINDOWS_WAITS.get(result, f"wait-failed {result}")
    finally:
        kernel.CloseHandle(handle)


def _probe(pid: int) -> str:
    """What the kernel says about pid: ESRCH, EPERM or a /proc state letter

    After a failed read it answers with a second probe, and on Windows
    _probe_windows answers"""
    if os.name == "nt":
        return _probe_windows(pid)
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return "ESRCH"
    except PermissionError:
        # The pid was reused by a process of another user
        return "EPERM"
    stat = Path(f"/proc/{pid}/stat")
    with contextlib.suppress(OSError):
        # Z: a killed process waiting for its new parent to reap it, so gone
        return stat.read_text().rsplit(")", 1)[1].split()[0]
    # Read failed (reaped after the probe or no /proc), ask the kernel again
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return "read-failed ESRCH"
    except PermissionError:
        return "read-failed EPERM"
    return "read-failed alive"


class TreeKillTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory(prefix="opi-kill-bound-")
        self.addCleanup(temporary.cleanup)
        self.dir = Path(temporary.name)
        self.pidfile = self.dir / "grandchild.pid"
        self.addCleanup(self._kill_leftover)
        patcher = mock.patch.object(process_tree, "DRAIN_JOIN_BOUND_S", DRAIN_S)
        patcher.start()
        self.addCleanup(patcher.stop)

    def _kill_leftover(self) -> None:
        if self.pidfile.exists():
            # SIGTERM is TerminateProcess on Windows
            with contextlib.suppress(OSError, ValueError):
                os.kill(int(self.pidfile.read_text()), getattr(signal, "SIGKILL", signal.SIGTERM))

    def _run_shape(self, shape: str) -> tuple[subprocess.TimeoutExpired, float]:
        started = time.monotonic()
        with self.assertRaises(subprocess.TimeoutExpired) as raised:
            spawn_boundary._run([sys.executable, "-c", CHILD, str(self.pidfile), shape],
                                env=os.environ.copy(), cwd=self.dir, timeout=RUN_TIMEOUT_S)
        return raised.exception, time.monotonic() - started

    def _assert_grandchild_gone(self) -> None:
        pid = int(self.pidfile.read_text())
        started = time.monotonic()
        # Wait time and probe result per poll, so a failure names its cause
        trace = [(0.0, _probe(pid))]
        while trace[-1][1] not in GONE and time.monotonic() - started < GONE_WAIT_S:
            time.sleep(0.05)
            trace.append((time.monotonic() - started, _probe(pid)))
        polls = ", ".join(f"{seconds:.2f}s {state}" for seconds, state in trace)
        self.assertIn(trace[-1][1], GONE, f"grandchild {pid} outlived the kill; polls: {polls}")

    def _assert_bounded_and_gone(self, shape: str) -> subprocess.TimeoutExpired:
        timeout, elapsed = self._run_shape(shape)
        self.assertLess(elapsed, DEADLINE_S, f"{shape}: {elapsed:.2f} s, bound {DEADLINE_S} s")
        self._assert_grandchild_gone()
        return timeout

    def test_live_child_with_grandchild_holding_stdout_is_ended_whole(self) -> None:
        self._assert_bounded_and_gone("alive")

    def test_grandchild_of_an_exited_child_is_ended(self) -> None:
        self._assert_bounded_and_gone("exits")

    @unittest.skipIf(os.name == "nt", POSIX_ONLY)
    def test_grandchild_in_its_own_group_is_ended_through_the_listing(self) -> None:
        # A failure, not a skip: without psutil this shape is not ended
        self.assertIsNotNone(psutil, "psutil is not importable; only its listing reaches an own-group grandchild")
        self._assert_bounded_and_gone("own-group")

    def test_timeout_carries_the_output_read_before_the_kill(self) -> None:
        timeout = self._assert_bounded_and_gone("alive")
        self.assertIn(MARKER, timeout.output or "")
        self.assertEqual(timeout.timeout, RUN_TIMEOUT_S)

    def test_other_exception_in_the_wait_kills_the_tree_and_is_re_raised(self) -> None:
        real = subprocess.Popen.communicate
        raised = []

        def communicate(process, *args, **kwargs):
            if not raised:
                raised.append(True)
                time.sleep(RUN_TIMEOUT_S)
                raise KeyboardInterrupt
            return real(process, *args, **kwargs)

        with mock.patch.object(subprocess.Popen, "communicate", communicate):
            with self.assertRaises(KeyboardInterrupt):
                spawn_boundary._run([sys.executable, "-c", CHILD, str(self.pidfile), "alive"],
                                    env=os.environ.copy(), cwd=self.dir, timeout=RUN_TIMEOUT_S)
        self._assert_grandchild_gone()

    def test_no_timeout_run_merges_stderr_and_keeps_the_exit_code(self) -> None:
        script = "import sys; print('to-out', flush=True); print('to-err', file=sys.stderr); sys.exit(3)"
        completed = spawn_boundary._run([sys.executable, "-c", script], env=os.environ.copy(), cwd=self.dir)
        self.assertEqual(completed.returncode, 3)
        self.assertIn("to-out", completed.stdout)
        self.assertIn("to-err", completed.stdout)

    def test_kill_tree_of_a_reaped_process_does_not_raise(self) -> None:
        process = subprocess.Popen([sys.executable, "-c", "pass"])
        process.wait()
        process_tree.kill_tree(process)

    def test_the_probe_tells_a_live_process_from_a_reaped_one(self) -> None:
        self.assertNotIn(_probe(os.getpid()), GONE)
        process = subprocess.Popen(QUICK_ARGV)
        process.wait()
        self.assertIn(_probe(process.pid), GONE)


class FakePopen:
    """A Popen stand-in that keeps its options and starts nothing"""
    pid = 4242

    def __init__(self, argv, **options):
        self.argv, self.options, self.events = argv, options, []

    def kill(self):
        self.events.append("kill")

    def wait(self, timeout=None):
        self.events.append("wait")
        return 0


class FakeKernel:
    """A kernel32 stand-in that logs each call with its plain arguments,
    never the Popen, and fails the call named fail"""
    JOB, PROCESS, SNAPSHOT, THREAD = 101, 102, 103, 104
    OTHER_PID, OTHER_THREAD, OWN_THREAD = 7, 70, 71

    def __init__(self, fail: str = "") -> None:
        self.calls, self.fail, self.limit = [], fail, None

    def _log(self, name, *args) -> bool:
        self.calls.append((name, *args))
        return name != self.fail

    def CreateJobObjectW(self, attributes, name):
        return self.JOB if self._log("CreateJobObjectW", attributes, name) else None

    def SetInformationJobObject(self, job, info_class, info, size):
        self.limit = info.contents.BasicLimitInformation.LimitFlags
        return self._log("SetInformationJobObject", job, info_class, size == ctypes.sizeof(info.contents))

    def OpenProcess(self, access, inherit, pid):
        return self.PROCESS if self._log("OpenProcess", access, inherit, pid) else None

    def AssignProcessToJobObject(self, job, process):
        return self._log("AssignProcessToJobObject", job, process)

    def CreateToolhelp32Snapshot(self, flags, pid):
        return self.SNAPSHOT if self._log("CreateToolhelp32Snapshot", flags, pid) else None

    def Thread32First(self, snapshot, entry):
        sized = entry.contents.dwSize == ctypes.sizeof(entry.contents)
        entry.contents.th32OwnerProcessID, entry.contents.th32ThreadID = self.OTHER_PID, self.OTHER_THREAD
        return self._log("Thread32First", snapshot, sized)

    def Thread32Next(self, snapshot, entry):
        entry.contents.th32OwnerProcessID, entry.contents.th32ThreadID = FakePopen.pid, self.OWN_THREAD
        return self._log("Thread32Next", snapshot)

    def OpenThread(self, access, inherit, thread_id):
        return self.THREAD if self._log("OpenThread", access, inherit, thread_id) else None

    def ResumeThread(self, thread):
        return 1 if self._log("ResumeThread", thread) else 0xFFFFFFFF

    def TerminateJobObject(self, job, exit_code):
        return self._log("TerminateJobObject", job, exit_code)

    def CloseHandle(self, handle):
        return self._log("CloseHandle", handle)


# Error code the failed job step test reads back
FAKE_ERROR = 5
# The handle value -1 that CreateToolhelp32Snapshot returns on failure
INVALID_HANDLE_VALUE = 2**64 - 1 if ctypes.sizeof(ctypes.c_void_p) == 8 else 2**32 - 1
START_OPTIONS = {"cwd": "/planted", "env": {"PLANTED": "1"}, "stdout": subprocess.PIPE}
# The Windows start as the documented values spell it
WINDOWS_START_CALLS = [
    ("CreateJobObjectW", None, None),
    ("SetInformationJobObject", FakeKernel.JOB, 9, True),
    ("OpenProcess", 0x0101, False, FakePopen.pid),
    ("AssignProcessToJobObject", FakeKernel.JOB, FakeKernel.PROCESS),
    ("CloseHandle", FakeKernel.PROCESS),
    ("CreateToolhelp32Snapshot", 0x4, 0),
    ("Thread32First", FakeKernel.SNAPSHOT, True),
    ("Thread32Next", FakeKernel.SNAPSHOT),
    ("CloseHandle", FakeKernel.SNAPSHOT),
    ("OpenThread", 0x0002, False, FakeKernel.OWN_THREAD),
    ("ResumeThread", FakeKernel.THREAD),
    ("CloseHandle", FakeKernel.THREAD),
]


class JobStartTests(unittest.TestCase):
    def _patched(self, host: str, kernel, popen=FakePopen) -> contextlib.ExitStack:
        stack = contextlib.ExitStack()
        stack.enter_context(mock.patch.object(process_tree.subprocess, "Popen", popen))
        stack.enter_context(mock.patch.object(process_tree, "os", types.SimpleNamespace(name=host)))
        stack.enter_context(mock.patch.object(process_tree, "_kernel32", lambda: kernel))
        stack.enter_context(mock.patch.object(process_tree, "_last_error", lambda: FAKE_ERROR))
        return stack

    def _windows_start(self, kernel) -> FakePopen:
        with self._patched("nt", kernel):
            return process_tree.start_tree(["cargo"], **START_OPTIONS)

    def _windows_kill(self, process, kernel) -> mock.Mock:
        with self._patched("nt", kernel), mock.patch.object(process_tree.subprocess, "run") as run:
            process_tree.kill_tree(process)
        return run

    def test_the_windows_start_holds_the_run_in_a_job_before_it_runs(self) -> None:
        kernel = FakeKernel()
        process = self._windows_start(kernel)
        self.assertEqual(process.options, {"creationflags": 0x4, **START_OPTIONS})
        self.assertEqual(kernel.calls, WINDOWS_START_CALLS)
        self.assertEqual(kernel.limit, 0x2000)
        self.assertIsNotNone(process.tree_job)
        self.assertEqual(process.events, [])

    def test_the_posix_start_runs_in_a_new_session_with_the_callers_options(self) -> None:
        kernel = mock.Mock()
        with self._patched("posix", kernel):
            process = process_tree.start_tree(["cargo"], **START_OPTIONS)
        self.assertEqual(process.options, {"start_new_session": True, **START_OPTIONS})
        self.assertEqual(kernel.mock_calls, [])
        self.assertFalse(hasattr(process, "tree_job"))

    def test_the_kill_of_a_job_started_run_ends_the_job(self) -> None:
        kernel = FakeKernel()
        process = self._windows_start(kernel)
        kernel.calls.clear()
        run = self._windows_kill(process, kernel)
        self.assertEqual(kernel.calls, [("TerminateJobObject", FakeKernel.JOB, 1),
                                        ("CloseHandle", FakeKernel.JOB)])
        run.assert_not_called()
        self.assertEqual(process.events, ["wait"])

    def _failed_start(self, kernel, error, pattern: str) -> FakePopen:
        started = []

        class Recorded(FakePopen):
            def __init__(self, argv, **options):
                super().__init__(argv, **options)
                started.append(self)

        with self._patched("nt", kernel, Recorded), self.assertRaisesRegex(error, pattern):
            process_tree.start_tree(["cargo"], **START_OPTIONS)
        self.assertEqual(started[0].events, ["kill", "wait"])
        self.assertFalse(hasattr(started[0], "tree_job"))
        return started[0]

    def test_a_failed_job_step_ends_the_suspended_run_and_raises(self) -> None:
        kernel = FakeKernel(fail="AssignProcessToJobObject")
        self._failed_start(kernel, OSError, rf"^job start: assign failed \(error {FAKE_ERROR}\)$")
        self.assertEqual(kernel.calls[-2:], [("CloseHandle", FakeKernel.PROCESS), ("CloseHandle", FakeKernel.JOB)])
        self.assertNotIn("ResumeThread", [call[0] for call in kernel.calls])

    def test_a_failed_resume_ends_the_suspended_run_and_raises(self) -> None:
        kernel = FakeKernel(fail="ResumeThread")
        self._failed_start(kernel, OSError, rf"^job start: resume failed \(error {FAKE_ERROR}\)$")
        self.assertEqual(kernel.calls[-3:], [("ResumeThread", FakeKernel.THREAD), ("CloseHandle", FakeKernel.THREAD),
                                             ("CloseHandle", FakeKernel.JOB)])

    def test_an_invalid_snapshot_handle_ends_the_suspended_run_and_raises(self) -> None:
        class NoSnapshot(FakeKernel):
            def CreateToolhelp32Snapshot(self, flags, pid):
                self._log("CreateToolhelp32Snapshot", flags, pid)
                return INVALID_HANDLE_VALUE

        kernel = NoSnapshot()
        self._failed_start(kernel, OSError, rf"^job start: thread snapshot failed \(error {FAKE_ERROR}\)$")
        self.assertEqual(kernel.calls[-2:], [("CreateToolhelp32Snapshot", 0x4, 0), ("CloseHandle", FakeKernel.JOB)])

    def test_a_non_os_error_in_the_start_ends_the_suspended_run_and_is_re_raised(self) -> None:
        class Mistyped(FakeKernel):
            def OpenThread(self, access, inherit, thread_id):
                raise ctypes.ArgumentError("planted")

        kernel = Mistyped()
        self._failed_start(kernel, ctypes.ArgumentError, "^planted$")
        self.assertEqual(kernel.calls[-1], ("CloseHandle", FakeKernel.JOB))
        self.assertNotIn("ResumeThread", [call[0] for call in kernel.calls])

    def test_a_dropped_job_started_run_closes_its_job(self) -> None:
        job_closed = ("CloseHandle", FakeKernel.JOB)
        kernel = FakeKernel()
        process = self._windows_start(kernel)
        self.assertNotIn(job_closed, kernel.calls)
        del process
        gc.collect()
        self.assertEqual(kernel.calls.count(job_closed), 1, kernel.calls)
        # Killed first then dropped still closes the job once
        kernel = FakeKernel()
        process = self._windows_start(kernel)
        self._windows_kill(process, kernel)
        del process
        gc.collect()
        self.assertEqual(kernel.calls.count(job_closed), 1, kernel.calls)


# The runners whose timeout ends the run with kill_tree
TREE_KILL_RUNNERS = ("spawn_boundary.py",)


def _called_names(source: str) -> list[str]:
    """The name of every call in source, a bare name or the last attribute"""
    calls = [node.func for node in ast.walk(ast.parse(source)) if isinstance(node, ast.Call)]
    return [func.id if isinstance(func, ast.Name) else getattr(func, "attr", "") for func in calls]


class SharedKillTests(unittest.TestCase):
    def test_every_tree_kill_runner_starts_through_the_shared_start(self) -> None:
        tools = Path(__file__).resolve().parents[1]
        for name in TREE_KILL_RUNNERS:
            called = _called_names((tools / name).read_text(encoding="utf-8"))
            with self.subTest(runner=name):
                self.assertIn("start_tree", called)
                self.assertNotIn("Popen", called)


def no_toolchain() -> tuple:
    """Stubs for spawn_boundary's toolchain setup, so a case runs no cargo"""
    return ((spawn_boundary, "prepare", mock.MagicMock()),
            (spawn_boundary, "controlled_env", lambda *args, **kwargs: os.environ.copy()))


def patch_all(case: unittest.TestCase, patches) -> None:
    """Applies each (target, name, value) patch until the case ends"""
    for target, name, value in patches:
        patcher = mock.patch.object(target, name, value)
        patcher.start()
        case.addCleanup(patcher.stop)


class FailingStdout(io.StringIO):
    """Stdout that cannot take a line, as a console code page may refuse text"""

    def write(self, text: str) -> int:
        raise UnicodeEncodeError("cp1252", text, 0, len(text) or 1, "planted")


class SeenStdout(io.StringIO):
    """Captured stdout that notes when the streamed line is written"""

    def __init__(self) -> None:
        super().__init__()
        self.seen = threading.Event()

    def write(self, text: str) -> int:
        written = super().write(text)
        if STREAM_MARKER in self.getvalue():
            self.seen.set()
        return written


class StreamTests(unittest.TestCase):
    """`_run(..., stream=True)` and cargo() print each line as it arrives"""

    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory(prefix="opi-stream-")
        self.addCleanup(temporary.cleanup)
        self.dir = Path(temporary.name)
        self.release = self.dir / "release"
        self.child = [sys.executable, "-c", STREAM_CHILD, str(self.release)]

    def _streamed_before_release(self, call) -> tuple[bool, str, object]:
        out = SeenStdout()
        result: list = []
        worker = threading.Thread(target=lambda: result.append(call()), daemon=True)
        with contextlib.redirect_stdout(out):
            worker.start()
            seen = out.seen.wait(LINE_WAIT_S)
            self.release.write_text("go", encoding="utf-8")
            worker.join(SLEEP_S + LINE_WAIT_S)
        self.assertFalse(worker.is_alive(), "the streamed run did not end")
        self.assertEqual(len(result), 1, "the streamed run raised")
        return seen, out.getvalue(), result[0]

    def test_a_streamed_run_prints_a_line_before_the_child_ends(self) -> None:
        seen, printed, completed = self._streamed_before_release(
            lambda: spawn_boundary._run(self.child, env=os.environ.copy(), cwd=self.dir, stream=True))
        self.assertTrue(seen, "the line was printed only after the child ended")
        self.assertEqual(printed, completed.stdout)
        self.assertEqual(completed.returncode, 0)

    def test_a_streamed_line_reaches_a_piped_stdout_before_the_child_ends(self) -> None:
        # A gate reads a pipe, which Python block-buffers unless told not to
        parent = ("import os, sys; sys.path.insert(0, sys.argv[1]); import spawn_boundary; "
                  "spawn_boundary._run(sys.argv[2:], env=dict(os.environ), cwd=os.getcwd(), stream=True)")
        tools = Path(spawn_boundary.__file__).resolve().parent
        env = {name: value for name, value in os.environ.items() if name != "PYTHONUNBUFFERED"}
        seen = threading.Event()
        with subprocess.Popen([sys.executable, "-c", parent, str(tools), *self.child], stdout=subprocess.PIPE,
                              text=True, env=env, cwd=self.dir) as process:
            def read() -> None:
                for line in process.stdout:
                    if STREAM_MARKER in line:
                        seen.set()

            reader = threading.Thread(target=read, daemon=True)
            reader.start()
            line_seen = seen.wait(LINE_WAIT_S)
            self.release.write_text("go", encoding="utf-8")
            process.wait(SLEEP_S + LINE_WAIT_S)
            reader.join(LINE_WAIT_S)
        self.assertTrue(line_seen, "the line reached the pipe only after the child ended")
        self.assertEqual(process.returncode, 0)

    def test_a_streamed_run_returns_what_a_captured_run_returns(self) -> None:
        script = ("import sys; print('to-out', flush=True); print('to-err', file=sys.stderr, flush=True); "
                  "sys.exit(3)")
        argv = [sys.executable, "-c", script]
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            streamed = spawn_boundary._run(argv, env=os.environ.copy(), cwd=self.dir, stream=True)
        captured = spawn_boundary._run(argv, env=os.environ.copy(), cwd=self.dir)
        self.assertEqual((streamed.returncode, streamed.stdout), (captured.returncode, captured.stdout))
        self.assertEqual(streamed.returncode, 3)
        self.assertIn("to-err", streamed.stdout)
        self.assertEqual(out.getvalue(), streamed.stdout)

    def test_cargo_streams_its_output_and_prints_it_once(self) -> None:
        real_run = spawn_boundary._run

        def child_run(argv, **kwargs):
            return real_run(self.child, **kwargs)

        patch_all(self, ((spawn_boundary, "_run", child_run), *no_toolchain()))
        seen, printed, returned = self._streamed_before_release(lambda: spawn_boundary.cargo("test"))
        self.assertTrue(seen, "cargo printed the line only after the run ended")
        self.assertEqual(printed.count(STREAM_MARKER), 1, printed)
        self.assertEqual(returned, printed)

    def test_an_error_printing_a_streamed_line_is_raised(self) -> None:
        with contextlib.redirect_stdout(FailingStdout()), self.assertRaises(UnicodeEncodeError):
            spawn_boundary._run([sys.executable, "-c", f"print('{STREAM_MARKER}')"], env=os.environ.copy(),
                                cwd=self.dir, stream=True)

    def test_a_streamed_run_with_a_timeout_is_refused(self) -> None:
        with mock.patch.object(subprocess, "run") as run, self.assertRaises(ValueError):
            spawn_boundary._run(QUICK_ARGV, env=os.environ.copy(), cwd=self.dir, timeout=1, stream=True)
        run.assert_not_called()

    def test_a_streamed_run_uses_the_given_env_and_cwd(self) -> None:
        self.assertNotIn(STREAM_ENV_VAR, os.environ)
        script = f"import os; print(os.environ.get('{STREAM_ENV_VAR}')); print(os.getcwd())"
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            completed = spawn_boundary._run([sys.executable, "-c", script], env=os.environ | {STREAM_ENV_VAR: "set"},
                                            cwd=self.dir, stream=True)
        value, cwd = completed.stdout.splitlines()
        self.assertEqual(value, "set")
        self.assertTrue(os.path.samefile(cwd, self.dir), cwd)
        self.assertEqual(out.getvalue(), completed.stdout)


if __name__ == "__main__":
    unittest.main()
