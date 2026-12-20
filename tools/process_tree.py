"""Start and end a child process together with every process it starts

Killing cargo alone leaves the test binary and its workers running and holding
the output pipes, and the soak runners and the mutation engine need the whole
tree gone before they read what is left. The start lets the end reach the
whole tree: a new session on POSIX, a job object on Windows
"""
from __future__ import annotations

import contextlib
import ctypes
import functools
import os
import signal
import subprocess
import weakref
from ctypes import wintypes

# Max wait for exit or pipe end after a kill
DRAIN_JOIN_BOUND_S = 10
# Windows process creation flag (not in subprocess)
CREATE_SUSPENDED = 0x4
# Job limit that ends all its processes when its last handle closes
JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x2000

# Windows information class of the extended job limits
_EXTENDED_LIMIT_INFORMATION = 9
_PROCESS_TERMINATE = 0x0001
_PROCESS_SET_QUOTA = 0x0100
_THREAD_SUSPEND_RESUME = 0x0002
_TH32CS_SNAPTHREAD = 0x4
# ResumeThread result on failure
_RESUME_FAILED = 0xFFFFFFFF
_INVALID_HANDLE = ctypes.c_void_p(-1).value
# Exit code of the processes a job kill ends
_KILLED_EXIT_CODE = 1


class _BasicLimit(ctypes.Structure):
    _fields_ = [("PerProcessUserTimeLimit", ctypes.c_int64), ("PerJobUserTimeLimit", ctypes.c_int64),
                ("LimitFlags", wintypes.DWORD), ("MinimumWorkingSetSize", ctypes.c_size_t),
                ("MaximumWorkingSetSize", ctypes.c_size_t), ("ActiveProcessLimit", wintypes.DWORD),
                ("Affinity", ctypes.c_size_t), ("PriorityClass", wintypes.DWORD),
                ("SchedulingClass", wintypes.DWORD)]


class _IoCounters(ctypes.Structure):
    _fields_ = [(name, ctypes.c_uint64) for name in ("ReadOperationCount", "WriteOperationCount",
                "OtherOperationCount", "ReadTransferCount", "WriteTransferCount", "OtherTransferCount")]


class _ExtendedLimit(ctypes.Structure):
    _fields_ = [("BasicLimitInformation", _BasicLimit), ("IoInfo", _IoCounters),
                ("ProcessMemoryLimit", ctypes.c_size_t), ("JobMemoryLimit", ctypes.c_size_t),
                ("PeakProcessMemoryUsed", ctypes.c_size_t), ("PeakJobMemoryUsed", ctypes.c_size_t)]


class _ThreadEntry(ctypes.Structure):
    _fields_ = [("dwSize", wintypes.DWORD), ("cntUsage", wintypes.DWORD), ("th32ThreadID", wintypes.DWORD),
                ("th32OwnerProcessID", wintypes.DWORD), ("tpBasePri", wintypes.LONG),
                ("tpDeltaPri", wintypes.LONG), ("dwFlags", wintypes.DWORD)]


@functools.cache
def _kernel32():
    """Typed Windows kernel32 calls of the job start and kill"""
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    handle, dword, boolean = wintypes.HANDLE, wintypes.DWORD, wintypes.BOOL
    signatures = {
        "CreateJobObjectW": ((ctypes.c_void_p, wintypes.LPCWSTR), handle),
        "SetInformationJobObject": ((handle, ctypes.c_int, ctypes.POINTER(_ExtendedLimit), dword), boolean),
        "OpenProcess": ((dword, boolean, dword), handle),
        "AssignProcessToJobObject": ((handle, handle), boolean),
        "CreateToolhelp32Snapshot": ((dword, dword), handle),
        "Thread32First": ((handle, ctypes.POINTER(_ThreadEntry)), boolean),
        "Thread32Next": ((handle, ctypes.POINTER(_ThreadEntry)), boolean),
        "OpenThread": ((dword, boolean, dword), handle),
        "ResumeThread": ((handle,), dword),
        "TerminateJobObject": ((handle, wintypes.UINT), boolean),
        "CloseHandle": ((handle,), boolean),
    }
    for name, (argtypes, restype) in signatures.items():
        function = getattr(kernel, name)
        function.argtypes, function.restype = argtypes, restype
    return kernel


def _last_error() -> int:
    """Windows error code of the last kernel32 call"""
    return ctypes.get_last_error()


class _Job:
    """Job object handle (closing it ends what is left in the job)"""

    def __init__(self, kernel, handle: int) -> None:
        self._kernel, self._handle = kernel, handle

    def end(self) -> None:
        if self._handle:
            self._kernel.TerminateJobObject(self._handle, _KILLED_EXIT_CODE)

    def close(self) -> None:
        handle, self._handle = self._handle, None
        if handle:
            self._kernel.CloseHandle(handle)


def _step(result, step: str):
    """Return result, or raise naming step when the call failed"""
    if not result or result == _INVALID_HANDLE:
        raise OSError(f"job start: {step} failed (error {_last_error()})")
    return result


def _resume(kernel, pid: int) -> None:
    """Resume the one thread of the suspended process pid"""
    snapshot = _step(kernel.CreateToolhelp32Snapshot(_TH32CS_SNAPTHREAD, 0), "thread snapshot")
    try:
        entry = _ThreadEntry(dwSize=ctypes.sizeof(_ThreadEntry))
        found = kernel.Thread32First(snapshot, ctypes.pointer(entry))
        while found and entry.th32OwnerProcessID != pid:
            found = kernel.Thread32Next(snapshot, ctypes.pointer(entry))
        thread_id = _step(found and entry.th32ThreadID, "thread walk")
    finally:
        kernel.CloseHandle(snapshot)
    thread = _step(kernel.OpenThread(_THREAD_SUSPEND_RESUME, False, thread_id), "open thread")
    try:
        _step(kernel.ResumeThread(thread) != _RESUME_FAILED, "resume")
    finally:
        kernel.CloseHandle(thread)


def _job_start(process: subprocess.Popen) -> None:
    """Put the suspended process in a kill-on-close job, then resume it

    On any error the process is ended and the job closed before the raise"""
    job = None
    try:
        kernel = _kernel32()
        job = _step(kernel.CreateJobObjectW(None, None), "create job")
        limit = _ExtendedLimit()
        limit.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        _step(kernel.SetInformationJobObject(job, _EXTENDED_LIMIT_INFORMATION, ctypes.pointer(limit),
                                             ctypes.sizeof(limit)), "set limit")
        handle = _step(kernel.OpenProcess(_PROCESS_SET_QUOTA | _PROCESS_TERMINATE, False, process.pid),
                       "open process")
        try:
            _step(kernel.AssignProcessToJobObject(job, handle), "assign")
        finally:
            kernel.CloseHandle(handle)
        _resume(kernel, process.pid)
    except BaseException:
        with contextlib.suppress(OSError):
            process.kill()
        with contextlib.suppress(subprocess.TimeoutExpired):
            process.wait(timeout=DRAIN_JOIN_BOUND_S)
        if job:
            kernel.CloseHandle(job)
        raise
    process.tree_job = _Job(kernel, job)
    # A run that ends normally releases its job when the Popen is dropped
    weakref.finalize(process, process.tree_job.close)


def start_tree(argv: list[str], **options) -> subprocess.Popen:
    """Start argv so kill_tree ends it with every process it starts

    POSIX: in a new session. Windows: in a job object that holds it before
    its first instruction. options go to subprocess.Popen unchanged"""
    if os.name != "nt":
        return subprocess.Popen(argv, start_new_session=True, **options)
    process = subprocess.Popen(argv, creationflags=CREATE_SUSPENDED, **options)
    _job_start(process)
    return process


def kill_tree(process: subprocess.Popen) -> None:
    """End process and every process under it, then wait for it at most
    DRAIN_JOIN_BOUND_S

    A Windows run started by start_tree is ended through its job, any other
    Windows run by a tree kill from the pid. On POSIX the children are listed
    before the group kill, as once the leader is gone its children are
    reparented and no longer listed. A worker in a group of its own whose
    parent exited before the listing is not reached and ends when its stdin
    closes"""
    job = getattr(process, "tree_job", None)
    if job is not None:
        job.end()
        job.close()
    elif os.name == "nt":
        subprocess.run(["taskkill", "/T", "/F", "/PID", str(process.pid)], capture_output=True, check=False)
    else:
        children = []
        try:
            import psutil
        except ImportError:
            psutil = None
        if psutil is not None:
            with contextlib.suppress(psutil.NoSuchProcess):
                children = psutil.Process(process.pid).children(recursive=True)
        with contextlib.suppress(ProcessLookupError):
            if os.getpgid(process.pid) == process.pid:
                os.killpg(process.pid, signal.SIGKILL)
        for child in reversed(children):
            with contextlib.suppress(psutil.NoSuchProcess):
                child.kill()
        with contextlib.suppress(ProcessLookupError):
            process.kill()
    with contextlib.suppress(subprocess.TimeoutExpired):
        process.wait(timeout=DRAIN_JOIN_BOUND_S)
