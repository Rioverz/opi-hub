#!/usr/bin/env python3
"""The tests CI leaves out on Windows, listed in windows-skips.txt

  windows_skips.py args            print the test arguments that skip them, one per line
  windows_skips.py check LOG...    compare the list with what cargo listed and ran

A line of the list is `<program>::<test path>: <reason>`, and # starts a
comment. Program is the test file's name, the crate's name with underscores
for unit tests, or doc. The logs hold cargo's output of a `-- --list` run
and of the test run. The check fails when a line has no reason, when it
names a test cargo did not list, or when a listed test did not run and has
no line
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

SKIPS = Path(__file__).with_name("windows-skips.txt")
SKIP_LINE = re.compile(r"(\w+)::(.+?): +(\S.*)")
PROGRAM = re.compile(r"Running .*[\\/]([^\\/]+)-[0-9a-f]{16}(?:\.exe)?\)")
DOC_TESTS = re.compile(r" Doc-tests ")
LISTED = re.compile(r"(.+): test")
# A lookahead, so a "test " in a message before the result hides nothing
RAN = re.compile(r"(?=test (.+?)(?: - should panic| - compile fail| - compile)? \.\.\.(?! ignored))")


def read(path: Path = SKIPS) -> dict[str, str]:
    """Reason per skipped test; ValueError names a line that is not one"""
    skips = {}
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip() or line.startswith("#"):
            continue
        match = SKIP_LINE.fullmatch(line.rstrip())
        if match is None:
            raise ValueError(f"{path.name}:{number} is not `<program>::<test path>: <reason>`: {line}")
        skips[f"{match.group(1)}::{match.group(2)}"] = match.group(3)
    return skips


def cargo_args(skips: dict[str, str]) -> list[str]:
    """Arguments after cargo test's -- that skip these tests by full path"""
    paths = sorted({test.split("::", 1)[1] for test in skips})
    return ["--exact", *(arg for path in paths for arg in ("--skip", path))] if paths else []


def tests(log: str) -> tuple[set[str], set[str]]:
    """The tests cargo listed and the tests it ran, as program::path

    A program under test writes to the same log, so its message can stand
    before a header or a result on one line
    """
    listed: set[str] = set()
    ran: set[str] = set()
    program = "?"
    for line in log.splitlines():
        running = PROGRAM.search(line)
        if running or DOC_TESTS.search(line):
            program = running.group(1) if running else "doc"
        elif match := LISTED.fullmatch(line):
            listed.add(f"{program}::{match.group(1)}")
        else:
            ran.update(f"{program}::{match.group(1)}" for match in RAN.finditer(line))
    return listed, ran


def problems(skips: dict[str, str], logs: list[str]) -> list[str]:
    """Every way the list and the run disagree, empty when they agree"""
    listed: set[str] = set()
    ran: set[str] = set()
    for log in logs:
        log_listed, log_ran = tests(log)
        listed |= log_listed
        ran |= log_ran
    if not listed:
        return ["the logs list no test"]
    return [f"{test} is on the list but does not exist" for test in sorted(set(skips) - listed)] \
        + [f"{test} did not run and is not on the list" for test in sorted(listed - ran - set(skips))]


def main(argv: list[str]) -> int:
    if argv != ["args"] and (argv[:1] != ["check"] or not argv[1:]):
        print(__doc__, file=sys.stderr)
        return 2
    try:
        skips = read()
        logs = [Path(name).read_text(encoding="utf-8", errors="replace") for name in argv[1:]]
    except (OSError, ValueError) as failure:
        print(f"WINDOWS SKIPS FAIL: {failure}", file=sys.stderr)
        return 1
    if argv == ["args"]:
        # bash reads these lines, and a CR would end up in the test path
        sys.stdout.reconfigure(newline="\n")
        for arg in cargo_args(skips):
            print(arg)
        return 0
    found = problems(skips, logs)
    for problem in found:
        print(f"WINDOWS SKIPS FAIL: {problem}")
    print("WINDOWS SKIPS FAILED" if found else f"WINDOWS SKIPS PASS: {len(skips)} skipped")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
