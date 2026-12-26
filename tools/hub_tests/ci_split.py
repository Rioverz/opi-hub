"""The hub-contracts check of the split linux-suite workflow

Run from opi-hub/tools after the build, tests and checks jobs:
python3 -m hub_tests.ci_split --needs "$NEEDS" --programs programs.txt hub-*.log

Red unless every needed job succeeded, every test program of the build ran
in exactly one test job, every job's run passed, every hub-start case passed
exactly once and the rest job printed the adapter identity. Prints
`CI SPLIT FAIL: <reason>` per problem, `CI SPLIT TESTS: <distinct HUB TEST
lines> <summed passed>`, then `CI SPLIT PASS` or `CI SPLIT FAILED`

--platform windows reads the logs of the Windows jobs, which have no
POSIX_STEPS case and the only WINDOWS_STEPS ones
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

from .mock import CASE_LINE, IDENTITY_LINE, POSIX_STEPS, SUITE_STEPS, WINDOWS_STEPS

PROGRAMS_LINE = re.compile(r"^HUB PROGRAMS ([a-z]+): ?(.*)$")
PASSED_LINE = re.compile(r"^HUB MOCK (?:LINUX|WINDOWS) INNER TESTS: ([0-9]+)$")
RUN_PASS = "HUB MOCK LINUX INNER PASS"
WINDOWS_RUN_PASS = "HUB MOCK WINDOWS INNER PASS"
# The identity is printed, not a case; the spawn-boundary proof runs in checks
EXPECTED_CASES = sorted(SUITE_STEPS - {"identity"} - WINDOWS_STEPS)
WINDOWS_CASES = sorted(SUITE_STEPS - {"identity"} - POSIX_STEPS)
IDENTITY_GROUP = "rest"


def problems(needs: dict, every: list[str], logs: dict[str, str], *, windows: bool = False) -> list[str]:
    """Every reason the split run is red, empty when it is green"""
    run_pass, expected_cases = (WINDOWS_RUN_PASS, WINDOWS_CASES) if windows else (RUN_PASS, EXPECTED_CASES)
    found = [f"job {name} ended {job.get('result')}" for name, job in sorted(needs.items())
             if job.get("result") != "success"]
    if not needs:
        found.append("no needed job results")
    if not every:
        found.append("the build listed no test program")
    ran: dict[str, list[str]] = {}
    cases: dict[str, list[str]] = {}
    identity_groups = []
    for name, text in sorted(logs.items()):
        lines = text.replace("\r", "").split("\n")
        groups = [match for match in map(PROGRAMS_LINE.match, lines) if match]
        if len(groups) != 1:
            found.append(f"{name} has {len(groups)} HUB PROGRAMS lines, not 1")
            continue
        group = groups[0].group(1)
        for program in groups[0].group(2).split():
            ran.setdefault(program, []).append(group)
        if run_pass not in lines:
            found.append(f"{name} ({group}) has no {run_pass} line")
        for match in filter(None, map(CASE_LINE.match, lines)):
            cases.setdefault(match.group(1), []).append(f"{group} {match.group(2)}")
        if any(IDENTITY_LINE.match(line) for line in lines):
            identity_groups.append(group)
    for program in every:
        groups = ran.get(program, [])
        if len(groups) != 1:
            found.append(f"program {program} ran in {len(groups)} jobs {groups}, not 1")
    found += [f"program {program} is not in the build's list" for program in sorted(set(ran) - set(every))]
    for case in expected_cases:
        outcomes = cases.get(case, [])
        if len(outcomes) != 1 or not outcomes[0].endswith(" PASS"):
            found.append(f"case {case} printed {outcomes}, not one PASS")
    found += [f"case {case} is not expected from a test job: {outcomes}"
              for case, outcomes in sorted(cases.items()) if case not in expected_cases]
    if identity_groups != [IDENTITY_GROUP]:
        found.append(f"HUB IDENTITY printed by {identity_groups}, not by {IDENTITY_GROUP} alone")
    return found


def counts(logs: dict[str, str]) -> tuple[int, int]:
    """Distinct HUB TEST lines over the logs, and the summed passed counts"""
    tests = set()
    passed = 0
    for text in logs.values():
        for line in text.replace("\r", "").split("\n"):
            if line.startswith("HUB TEST "):
                tests.add(line)
            match = PASSED_LINE.match(line)
            if match:
                passed += int(match.group(1))
    return len(tests), passed


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--needs", required=True, help="toJSON(needs) of the hub-contracts job")
    parser.add_argument("--programs", type=Path, required=True, help="programs.txt of the build job")
    parser.add_argument("--platform", choices=("linux", "windows"), default="linux", help="the jobs' host")
    parser.add_argument("logs", nargs="*", type=Path)
    args = parser.parse_args(argv)
    every = args.programs.read_text(encoding="utf-8").split() if args.programs.is_file() else []
    logs = {path.name: path.read_text(encoding="utf-8", errors="replace") for path in args.logs if path.is_file()}
    found = problems(json.loads(args.needs), every, logs, windows=args.platform == "windows")
    for problem in found:
        print(f"CI SPLIT FAIL: {problem}")
    tests, passed = counts(logs)
    print(f"CI SPLIT TESTS: {tests} {passed}")
    print("CI SPLIT FAILED" if found else "CI SPLIT PASS")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
