"""Whether a folder is the top of its own git repo"""
from __future__ import annotations

import subprocess
from collections.abc import Callable
from pathlib import Path


def _git(folder: Path, *argv: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["git", "-C", str(folder), *argv],
        capture_output=True, text=True, encoding="utf-8", errors="replace", check=False,
    )


def own_top(folder: Path, git: Callable[..., subprocess.CompletedProcess] = _git) -> tuple[bool, str]:
    """Tell whether git names folder itself as its repo top

    Returns (True, top), or (False, found) with the top git found or git's error
    Paths are resolved and in posix form"""
    found = git(folder, "rev-parse", "--show-toplevel")
    if found.returncode:
        return False, found.stderr.strip() or f"git exit {found.returncode}"
    top = Path(found.stdout.strip()).resolve()
    return top == folder.resolve(), top.as_posix()
