#!/usr/bin/env python3
"""The one entry point for opi-hub tests, organized by type, area, and check.

  hub_test.py <type> [--area A] [--check C] [--platform P] [--list] [--json FILE]
  hub_test.py <type> --assertion ID [--assertion ID ...] [--platform P]
  hub_test.py run hub <type> ...          (the same; `run hub` is accepted)

Types: static, build, mock, mutation. The registry selects the
assertions; each selected execution runs once; every assertion is decided by
its own evaluator and printed as `PROOF <id>: PASS` or `PROOF <id>: FAIL`.
The final line is `HUB RUN PASS` only when every selected assertion passed.
An assertion this host cannot run prints `PROOF <id>: INVALID host <os>` and
is not judged; when no selected assertion can be judged the run exits 3.

`--assertion` runs only the executions the named assertions need. A Windows
`mock` run narrowed by `--area` or `--assertion`, and a Linux host's `mock`
run narrowed by `--area` or `--assertion` to Linux-suite assertions with
named tests, run only the named tests of the selected assertions; a Linux
`--area` with no such assertion is refused. The unfiltered `mock` and every
`--check` run the whole suite
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import time
from pathlib import Path

TOOLS = Path(__file__).resolve().parent
ROOT = TOOLS.parent
sys.path.insert(0, str(TOOLS))

from hub_tests import evaluators as ev  # noqa: E402
from hub_tests import registry  # noqa: E402
from hub_tests.evaluators import host_os  # noqa: E402

MODULES = {"static": "static", "build": "static", "mock": "mock", "mutation": "mutation"}
TEST_FN = re.compile(r"#\[(?:tokio::)?test[^\]]*\]\s*(?:#\[[^\]]*\]\s*)*(?:async )?fn ([a-z0-9_]+)")
MOCK_EXECUTIONS = {"windows": "workspace-suite", **{os_: key for key, os_ in registry.EXECUTION_OS.items()}}


class SelectionError(Exception):
    """The command line names a selection the runner refuses"""


def host_split(chosen: list[registry.Assertion]) -> tuple[str, list[registry.Assertion], list[registry.Assertion]]:
    """This host, the assertions it can judge and the ones it cannot run"""
    host = host_os()
    judged: list[registry.Assertion] = []
    excluded: list[registry.Assertion] = []
    for assertion in chosen:
        where = registry.runs_on(assertion, host)
        (judged if where is None or where in assertion.platforms else excluded).append(assertion)
    return host, judged, excluded


def parse_args(argv: list[str]) -> argparse.Namespace:
    while argv[:1] in (["run"], ["hub"]):
        argv = argv[1:]
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("type", choices=sorted(MODULES))
    parser.add_argument("--area", choices=registry.AREAS)
    parser.add_argument("--check",
                        help="run exactly the assertions this check owns, or the owned assertions of this execution")
    parser.add_argument("--assertion", action="append", dest="assertions", metavar="ID",
                        help="run only what these assertions need (repeatable)")
    parser.add_argument("--platform", choices=("windows", "linux", "linux-inner", "windows-inner", "hardware"), default=None)
    parser.add_argument("--list", action="store_true", help="print the selection and exit")
    parser.add_argument("--json", type=Path, help="write per-assertion verdicts to this file")
    parser.add_argument("--group", help="linux-inner or windows-inner: run only this CI group's test programs")
    parser.add_argument("--build-only", action="store_true", help="linux-inner: the CI build job's build")
    parser.add_argument("--serial", action="store_true",
                        help="linux-inner: run the suite's tests on one thread (CI push runs)")
    args = parser.parse_args(argv)
    if args.group or args.build_only:
        from hub_tests import mock
        inner = ("linux-inner", "windows-inner") if args.group else ("linux-inner",)
        if args.type != "mock" or args.platform not in inner or args.assertions or (args.group and args.build_only):
            parser.error("--group goes alone with mock --platform linux-inner or windows-inner, "
                         "--build-only with linux-inner")
        if args.group and args.group not in mock.GROUPS:
            parser.error(f"--group is one of {', '.join(mock.GROUPS)}")
    if args.serial and (args.type != "mock" or args.platform != "linux-inner" or args.assertions or args.build_only):
        parser.error("--serial goes with mock --platform linux-inner, alone or with --group")
    narrowing = [name for name, value in (("--area", args.area), ("--check", args.check),
                                          ("--assertion", args.assertions)) if value]
    if len(narrowing) > 1:
        parser.error(f"{' and '.join(narrowing)} cannot be combined")
    if args.platform == "linux-inner" and (args.area or args.check):
        parser.error("linux-inner runs named assertions only; pass --assertion")
    if args.platform == "windows-inner" and (not args.group or args.area or args.check):
        parser.error("windows-inner runs one CI group; pass --group alone")
    return args


def workspace_wide(assertion: registry.Assertion) -> bool:
    """Mock assertion needing the whole suite or its startup cases

    Named tests alone do not cover it, so an area filter never selects it"""
    return assertion.evaluator != "named-tests-ok" or any(
        req.startswith(("case:", "identity:")) for req in assertion.requires)


def named(args: argparse.Namespace) -> list[registry.Assertion]:
    """The assertions --assertion names, after every refusal rule"""
    chosen: list[registry.Assertion] = []
    for assertion_id in dict.fromkeys(args.assertions):
        assertion = registry.BY_ID.get(assertion_id)
        if assertion is None:
            raise SelectionError(f"unknown assertion {assertion_id}")
        if assertion.type != args.type:
            raise SelectionError(f"{assertion_id} is a {assertion.type} assertion, not {args.type}")
        hardware = assertion.platforms == ("hardware",)
        if hardware and args.platform != "hardware":
            raise SelectionError(f"{assertion_id} runs only on hardware; pass --platform hardware")
        if args.platform == "hardware" and not hardware:
            raise SelectionError(f"{assertion_id} is not a hardware assertion")
        if args.type == "mock" and not hardware:
            platform = args.platform or host_os()
            # Only a default other than the old windows one names the host
            host = f"; this host is {platform}" if args.platform is None and platform != "windows" else ""
            if platform == "linux-inner":
                # Focused Linux run (named tests of a Linux assertion, either suite)
                # Whole suite for suite-level assertions
                # Whole suite for a Linux-suite entry needing startup cases or identity
                if (assertion.evaluator != "named-tests-ok" or "linux" not in assertion.platforms
                        or assertion.execution not in MOCK_EXECUTIONS.values()
                        or (assertion.execution == MOCK_EXECUTIONS["linux"] and workspace_wide(assertion))):
                    raise SelectionError(f"{assertion_id} has no named tests that run on Linux; "
                                         "the Linux suite decides it")
            elif MOCK_EXECUTIONS.get(platform) != assertion.execution:
                needed = next((p for p, key in MOCK_EXECUTIONS.items() if key == assertion.execution), None)
                if needed is None:
                    route = f"run it with --check {assertion.owner}" if assertion.owner else "no check owns it"
                    where = "" if platform in assertion.platforms else f"; it runs only on {', '.join(assertion.platforms)}"
                    raise SelectionError(f"{assertion_id} is decided by no suite; {route}{where}{host}")
                raise SelectionError(f"{assertion_id} is decided by the {needed} suite; pass --platform {needed}{host}")
        elif args.platform in ("windows", "linux") and args.platform not in assertion.platforms:
            raise SelectionError(f"{assertion_id} does not run on {args.platform}")
        chosen.append(assertion)
    return chosen


def check_selection(type_: str, name: str) -> list[registry.Assertion]:
    """Rows of type_ owned by check name, else owned rows of execution name

    A name that is neither raises SelectionError"""
    owned = [a for a in registry.select(type_) if a.owner is not None]
    chosen = registry.select(type_, owner=name) or [a for a in owned if a.execution == name]
    if not chosen:
        checks = ", ".join(sorted({a.owner for a in owned}))
        executions = ", ".join(sorted({a.execution for a in owned}))
        raise SelectionError(f"unknown check or execution {name} for {type_}; checks: {checks}; "
                             f"executions: {executions}")
    return chosen


def selection(args: argparse.Namespace) -> list[registry.Assertion]:
    if args.assertions:
        return named(args)
    platform = args.platform
    if args.type == "mock" and platform is None:
        platform = host_os()
    if args.check is not None:
        chosen = check_selection(args.type, args.check)
    else:
        chosen = registry.select(args.type, area=args.area)
    if args.check is None:
        chosen = [a for a in chosen if a.owner is not None]  # Hardware entries need the hil lane
        if platform:
            chosen = [a for a in chosen if platform in a.platforms]
            if args.type == "mock":
                chosen = [a for a in chosen if a.owner == f"mock-host-{platform}"]
        if args.type == "mock" and args.area:
            chosen = [a for a in chosen if not workspace_wide(a)]
            if platform == "linux" and not chosen:
                raise SelectionError(f"area {args.area} has no Linux-suite assertion with named tests to focus; "
                                     "pass --platform windows on a Windows host for its "
                                     "Windows-suite rows, or run mock with no --area for the whole Linux suite")
    return chosen


def mock_focus(args: argparse.Namespace, chosen: list[registry.Assertion]) -> list[registry.Assertion] | None:
    """Assertions a narrowed mock run keeps, or None for the whole suite

    Windows: --area or --assertion over Windows-suite assertions with
    named tests. A Linux host: --area or --assertion over Linux-suite
    assertions with named tests and no startup case or identity, as
    --platform linux-inner runs them, and selection refuses a Linux --area
    with none. Unfiltered runs, checks and suite-wide assertions run the
    whole suite"""
    if args.type != "mock" or not (args.area or args.assertions):
        return None
    if host_os() != "windows" and all(
            a.execution == MOCK_EXECUTIONS["linux"] and not workspace_wide(a) for a in chosen):
        return chosen
    if any(a.execution != "workspace-suite" or a.evaluator != "named-tests-ok" for a in chosen):
        return None
    return chosen


def rust_test_names() -> set[str]:
    names: set[str] = set()
    for path in (ROOT / "crates").rglob("*.rs"):
        names |= set(TEST_FN.findall(path.read_text(encoding="utf-8", errors="replace")))
    return names


def unowned_tests(tests: list[ev.TestOutcome]) -> list[str]:
    owned = set()
    for assertion in registry.ASSERTIONS:
        if assertion.evaluator in ("named-tests-ok",):
            for req in assertion.requires:
                if "::" in req:
                    owned.add(ev.split_reference(req)[1])
    return sorted({t.name for t in tests if t.binary != "?" and not t.binary.startswith("doc:")} - owned)


def main(argv: list[str]) -> int:
    args = parse_args(argv)
    if args.type == "mock" and args.platform == "linux-inner" and not args.assertions:
        from hub_tests import mock
        return mock.build_carried() if args.build_only else mock.linux_inner(group=args.group, serial=args.serial)
    if args.platform == "windows-inner":
        from hub_tests import mock
        return mock.windows_inner(args.group)
    try:
        chosen = selection(args)
    except (SelectionError, RuntimeError) as failure:
        print(f"HUB RUN FAILED: {failure}")
        return 2
    if not chosen:
        print("HUB RUN FAILED: the selection is empty")
        return 1
    host, chosen, excluded = host_split(chosen)
    args.focus = mock_focus(args, chosen)
    executions: list[str] = []
    for assertion in chosen:
        if assertion.execution not in executions:
            executions.append(assertion.execution)
    label = f"{args.type}" + (f" --area {args.area}" if args.area else "") + (f" --check {args.check}" if args.check else "")
    label += "".join(f" --assertion {a}" for a in dict.fromkeys(args.assertions or []))
    print(f"HUB RUN {label}: {len(chosen)} assertions, {len(executions)} executions")
    for assertion in excluded:
        print(f"PROOF {assertion.id}: INVALID host {host}")
    if not chosen:
        print(f"HUB RUN INVALID: no selected assertion can be judged on this {host} host")
        return 3
    if args.focus is not None:
        refs = {req for a in args.focus for req in a.requires if "::" in req}
        print(f"HUB FOCUS: {len(refs)} named tests; the rest of the suite is not run")
    if args.list:
        for assertion in chosen:
            print(f"  {assertion.id}  [{assertion.area}/{assertion.execution}/{assertion.evaluator}] <- {', '.join(assertion.requires)}")
        return 0
    if args.platform == "linux-inner":
        from hub_tests import mock
        return mock.linux_inner(focus=chosen)
    module = __import__(f"hub_tests.{MODULES[args.type]}", fromlist=["execute"])
    results: dict[str, ev.ExecutionResult] = {}
    timings: dict[str, float] = {}
    for key in executions:
        print(f"HUB EXECUTION {key}: start")
        sys.stdout.flush()
        started = time.monotonic()
        try:
            results[key] = module.execute(key, args)
        except Exception as failure:  # noqa: BLE001 - every dependent assertion fails
            results[key] = ev.ExecutionResult(error=f"{type(failure).__name__}: {failure}")
        timings[key] = time.monotonic() - started
        print(f"HUB EXECUTION {key}: done in {timings[key]:.0f}s" + (f" ERROR {results[key].error}" if results[key].error else ""))
        sys.stdout.flush()
    verdicts: dict[str, ev.Verdict] = {}
    parity_pool = registry.select("mock", owner="mock-host-windows")
    for assertion in chosen:
        verdict = ev.evaluate(assertion, results[assertion.execution], parity=parity_pool)
        verdicts[assertion.id] = verdict
        print(f"PROOF {assertion.id}: {'PASS' if verdict.ok else 'FAIL ' + verdict.detail}")
        if verdict.ok and verdict.detail and verdict.detail != "PASS":
            print(f"PROOF-DETAIL {assertion.id}: {verdict.detail}")
    tests_passed = sum(ev.passed_count(r.tests) + sum(c.passed for c in r.unittests.values())
                       for r in results.values())
    killed = sum(r.killed for r in results.values())
    cases = sum(v.count for v in verdicts.values() if v.ok)
    if args.type in ("mock", "build", "hil") or any(r.tests for r in results.values()):
        print(f"HUB TESTS PASSED: {tests_passed}")
        all_tests = [t for r in results.values() for t in r.tests]
        if args.type == "mock" and all_tests and args.focus is None:
            unowned = unowned_tests(all_tests)
            print(f"UNOWNED TESTS: {len(unowned)}" + (" " + ", ".join(unowned) if unowned else ""))
    if args.type == "mutation":
        print(f"HUB MUTANTS KILLED: {killed}")
    print(f"HUB CASES: {cases}")
    passed = sum(v.ok for v in verdicts.values())
    print(f"HUB ASSERTIONS PASSED: {passed}/{len(chosen)}")
    if excluded:
        print(f"HUB ASSERTIONS INVALID: {len(excluded)} on this {host} host")
    if args.json:
        args.json.write_bytes(json.dumps({
            "selection": label,
            "assertions": {k: {"ok": v.ok, "detail": v.detail, "count": v.count} for k, v in verdicts.items()},
            "executions": {k: {"seconds": round(t, 1), "error": results[k].error, "tests": len(results[k].tests),
                               "cases": {n: [c.passed, c.count, c.detail] for n, c in results[k].cases.items()}}
                           for k, t in timings.items()},
            "tests": [[t.binary, t.path, t.outcome] for r in results.values() for t in r.tests],
            **({"invalid": [a.id for a in excluded]} if excluded else {}),
        }, indent=1).encode("utf-8"))
    if passed == len(chosen):
        print("HUB RUN PASS")
        return 0
    print(f"HUB RUN FAILED: {len(chosen) - passed} assertions")
    return 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
