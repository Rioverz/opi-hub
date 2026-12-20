"""Decide each assertion on its own rule

An evaluator reads only the parts of one ExecutionResult its assertion
names in requires and returns a Verdict. The entry point prints the PROOF
line, once per assertion, from the verdict
"""
from __future__ import annotations

import os
import re
import sys
import unittest
from dataclasses import dataclass, field

from . import registry


# Mode libtest prints after the name of a should_panic test
SHOULD_PANIC = r"(?: - should panic(?: with message)?)?"
TEST_LINE = re.compile(rf"^test (\S+){SHOULD_PANIC} \.\.\. (ok|FAILED|ignored)$")
# Result line cut by child stderr (test path ... stderr text)
# Outcome then alone on a later line
TEST_START = re.compile(rf"^test (\S+){SHOULD_PANIC} \.\.\.(?: |$)")
OUTCOMES = ("ok", "FAILED", "ignored")
# Running unittests or tests line naming source and binary
# Path separators vary by host
RUNNING = re.compile(r"^\s*Running (?:unittests )?(\S+) \(.*?([A-Za-z0-9_]+)-[0-9a-f]{6,}(?:\.exe)?\)\s*$")
DOCTEST = re.compile(r"^\s*Doc-tests (\S+)\s*$")
FLOOR = re.compile(r"^([^>]+)>=([0-9]+)$")
# Prefix of a command-exit-zero output rule that must not match
ABSENT = "absent:"


@dataclass(frozen=True)
class TestOutcome:
    binary: str
    path: str
    outcome: str

    @property
    def name(self) -> str:
        return self.path.rsplit("::", 1)[-1]


@dataclass
class Case:
    passed: bool
    detail: str = ""
    count: int = 1


@dataclass
class ExecutionResult:
    output: str = ""
    returncode: int | None = None
    error: str | None = None
    tests: list[TestOutcome] = field(default_factory=list)
    cases: dict[str, Case] = field(default_factory=dict)
    groups: dict[str, list[str]] = field(default_factory=dict)
    identity: str = ""
    killed: int = 0
    survived: list[str] = field(default_factory=list)
    unittests: dict[str, Case] = field(default_factory=dict)


@dataclass(frozen=True)
class Verdict:
    ok: bool
    detail: str
    count: int = 0


def parse_cargo_tests(output: str) -> list[TestOutcome]:
    """Every test <path> ... <outcome> line, tagged with its printing binary"""
    outcomes: list[TestOutcome] = []
    binary = "?"
    # Test line cut before its outcome (next outcome-only line completes)
    pending: str | None = None
    for raw in output.replace("\r", "").split("\n"):
        running = RUNNING.match(raw)
        if running:
            binary, pending = running.group(2), None
            continue
        doctest = DOCTEST.match(raw)
        if doctest:
            binary, pending = "doc:" + doctest.group(1), None
            continue
        line = TEST_LINE.match(raw.strip())
        if line:
            outcomes.append(TestOutcome(binary, line.group(1), line.group(2)))
            pending = None
            continue
        start = TEST_START.match(raw.strip())
        if start:
            pending = start.group(1)
        elif pending is not None and raw.strip() in OUTCOMES:
            outcomes.append(TestOutcome(binary, pending, raw.strip()))
            pending = None
    return outcomes


def parse_cargo_tests_self_test() -> int:
    """Split-line cases (result line cut by stderr still counts, nothing
    else is taken as a result). Returns the number of cases checked"""
    running = "     Running tests\\hub_shell.rs (target\\debug\\deps\\hub_shell-0123456789abcdef.exe)"
    cases = [
        ("whole line", [running, "test a ... ok"], [("hub_shell", "a", "ok")]),
        ("stderr between the dots and ok (a real log)",
         [running, 'test a ... Error: Os { code: 5, kind: PermissionDenied, message: "Access is denied." }', "ok"],
         [("hub_shell", "a", "ok")]),
        ("several stderr lines before the outcome", [running, "test a ... first", "second", "FAILED"],
         [("hub_shell", "a", "FAILED")]),
        ("a cut line with no outcome is not a result", [running, "test a ... Error: lost", "test b ... ok"],
         [("hub_shell", "b", "ok")]),
        ("an outcome alone with nothing cut is not a result", [running, "ok", "test a ... ok"],
         [("hub_shell", "a", "ok")]),
        ("a new binary drops a cut line", [running, "test a ... Error: lost",
                                           running.replace("hub_shell", "soak"), "ok"], []),
        ("an outcome inside text is not one", [running, "test a ... Error: not ok"], []),
        ("stderr starting on a new line", [running, "test a ...", "Error: lost", "ok"], [("hub_shell", "a", "ok")]),
        ("a should panic test", [running, "test a - should panic ... ok", "test b - should panic ... FAILED"],
         [("hub_shell", "a", "ok"), ("hub_shell", "b", "FAILED")]),
        ("a should panic test cut by stderr", [running, "test a - should panic ... thread panicked", "ok"],
         [("hub_shell", "a", "ok")]),
    ]
    for name, lines, expected in cases:
        got = [(t.binary, t.path, t.outcome) for t in parse_cargo_tests("\n".join(lines))]
        if got != expected:
            raise AssertionError(f"test-line parser self-test {name!r}: {got} != {expected}")
    return len(cases)


def passed_count(tests: list[TestOutcome]) -> int:
    return len({(t.binary, t.path) for t in tests if t.outcome == "ok"})


def failed_tests(tests: list[TestOutcome]) -> list[str]:
    return sorted({f"{t.binary}::{t.path}" for t in tests if t.outcome == "FAILED"})


def split_reference(reference: str) -> tuple[str, str]:
    """Binary and test name of a registry test reference

    opi-hub::rpc::tests::name gives binary opi_hub and name, and
    opi-client-test/hub_shell::name gives binary hub_shell and name"""
    package, path = reference.split("::", 1)
    binary = package.split("/", 1)[1] if "/" in package else package.replace("-", "_")
    return binary, path.rsplit("::", 1)[-1]


def find_test(tests: list[TestOutcome], reference: str) -> list[TestOutcome]:
    binary, name = split_reference(reference)
    return [t for t in tests if t.name == name and t.binary == binary]


def _floor(spec: str) -> tuple[str, int]:
    match = FLOOR.match(spec)
    return (match.group(1), int(match.group(2))) if match else (spec, 1)


def _check_cases(result: ExecutionResult, specs: list[str]) -> tuple[list[str], int]:
    problems: list[str] = []
    total = 0
    for spec in specs:
        name, floor = _floor(spec)
        case = result.cases.get(name)
        if case is None:
            problems.append(f"case {name!r} was not executed")
        elif not case.passed:
            problems.append(f"case {name!r} failed: {case.detail}"[:400])
        elif case.count < floor:
            problems.append(f"case {name!r} ran {case.count} < {floor}")
        else:
            total += case.count
    return problems, total


def _named_tests(result: ExecutionResult, assertion: registry.Assertion) -> Verdict:
    problems: list[str] = []
    count = 0
    cases = []
    for req in assertion.requires:
        if req.startswith("case:"):
            cases.append(req[len("case:"):])
        elif req.startswith("identity:"):
            needle = req[len("identity:"):]
            if needle not in result.identity:
                problems.append(f"identity does not report {needle!r}")
            else:
                count += 1
        else:
            found = find_test(result.tests, req)
            if not found:
                problems.append(f"test {req} did not run (missing or renamed)")
            elif any(t.outcome != "ok" for t in found):
                problems.append(f"test {req} {found[0].outcome}")
            else:
                count += 1
    case_problems, case_count = _check_cases(result, cases)
    problems += case_problems
    count += case_count
    if not problems and count == 0:
        problems.append("nothing required")
    return Verdict(not problems, "; ".join(problems) if problems else f"{count} requirements held", count)


def _unittests(assertion: registry.Assertion, result: ExecutionResult) -> Verdict:
    if assertion.evaluator == "unittests-ran":
        _, floor = _floor(assertion.requires[0])
        ran = len(result.unittests)
        if ran < floor:
            return Verdict(False, f"{assertion.execution.split(':', 1)[-1]} ran {ran} tests, floor {floor}", ran)
        return Verdict(True, f"{ran} tests ran", ran)
    problems = []
    if result.returncode != 0:
        problems.append("the harness suite did not pass as a whole")
    named = {m for a in registry.ASSERTIONS if a.execution == assertion.execution for m in a.requires}
    unnamed = sorted(set(result.unittests) - named)
    if unnamed:
        problems.append(f"methods no assertion names: {unnamed}")
    for method in assertion.requires:
        case = result.unittests.get(method)
        if case is None:
            problems.append(f"{method} did not run")
        elif not case.passed:
            problems.append(f"{method}: {case.detail}"[:300])
    return Verdict(not problems, "; ".join(problems) if problems else f"{len(assertion.requires)} tests ok",
                   len(assertion.requires))


def host_os() -> str:
    """This host as a registry platform name"""
    if os.name == "nt":
        return "windows"
    return "linux" if sys.platform.startswith("linux") else sys.platform


# Longest failed-command reason kept in a verdict
REASON_CHARS = 200


def _last_line(output: str) -> str:
    lines = [line.strip() for line in output.splitlines() if line.strip()]
    return lines[-1][:REASON_CHARS] if lines else ""


def evaluate(assertion: registry.Assertion, result: ExecutionResult,
             parity: list[registry.Assertion] | None = None) -> Verdict:
    if result.error:
        return Verdict(False, f"execution failed: {result.error}"[:600])
    kind = assertion.evaluator
    if kind == "named-tests-ok":
        return _named_tests(result, assertion)
    if kind == "all-tests-ok":
        failed = failed_tests(result.tests)
        passed = passed_count(result.tests)
        if failed or passed < 1 or result.returncode:
            return Verdict(False, f"{passed} ok, failed: {failed}, exit {result.returncode}")
        return Verdict(True, f"{passed} tests ok", passed)
    if kind == "suite-ran":
        _, floor = _floor(assertion.requires[0])
        passed = passed_count(result.tests)
        failed = failed_tests(result.tests)
        if result.returncode not in (0, None) or failed or passed < floor:
            return Verdict(False, f"exit {result.returncode}, {passed} ok, failed {failed}")
        return Verdict(True, f"{passed} tests ok", passed)
    if kind == "linux-parity":
        owner = assertion.requires[0]
        missing: list[str] = []
        held = 0
        for other in parity or []:
            if other.owner != owner or other.evaluator != "named-tests-ok":
                continue
            verdict = _named_tests(result, other)
            if verdict.ok:
                held += 1
            else:
                missing.append(f"{other.id}: {verdict.detail}")
        if missing:
            return Verdict(False, f"{held} held; " + " | ".join(missing)[:1500], held)
        return Verdict(held > 0, f"{held} windows assertions re-evaluated PASS on linux", held)
    if kind == "proof-line":
        match = re.search(assertion.requires[0], result.output.replace("\r", ""))
        if match is None or result.returncode not in (0, None):
            return Verdict(False, f"proof line absent or exit {result.returncode}")
        content = match.group(1) if match.groups() else "PASS"
        return Verdict(True, content, 1)
    if kind == "guard-zero-violations":
        problems = []
        for group in assertion.requires:
            if group not in result.groups:
                problems.append(f"guard group {group!r} did not run")
            elif result.groups[group]:
                problems.append(f"{group}: " + "; ".join(result.groups[group])[:400])
        return Verdict(not problems, "; ".join(problems) if problems else "zero violations", len(assertion.requires))
    if kind == "cases-pass":
        problems, total = _check_cases(result, list(assertion.requires))
        return Verdict(not problems, "; ".join(problems) if problems else f"{total} cases", total)
    if kind == "command-exit-zero":
        # Optional output rules (regex must match, absent:regex must not)
        output = result.output.replace("\r", "")
        problems = []
        if result.returncode != 0:
            reason = _last_line(output)
            problems.append(f"exit {result.returncode}: {reason}" if reason else f"exit {result.returncode}")
        for rule in assertion.requires:
            if rule.startswith(ABSENT):
                if re.search(rule[len(ABSENT):], output):
                    problems.append(f"output matches {rule[len(ABSENT):]!r}")
            elif not re.search(rule, output):
                problems.append(f"output lacks {rule!r}")
        return Verdict(not problems, "; ".join(problems) if problems else f"exit 0, {len(assertion.requires)} output rules held",
                       0 if problems else 1)
    if kind == "mutants-all-killed":
        _, floor = _floor(assertion.requires[0])
        if result.survived:
            return Verdict(False, f"{len(result.survived)} survived: " + "; ".join(result.survived)[:800], result.killed)
        if result.killed < floor:
            return Verdict(False, f"{result.killed} killed < {floor}", result.killed)
        return Verdict(True, f"{result.killed} mutants killed", result.killed)
    if kind in ("unittests-ok", "unittests-ran"):
        return _unittests(assertion, result)
    if kind == "procedure-pass":
        present = re.search(rf"(?m)^{re.escape(assertion.requires[0])}", result.output) is not None
        return Verdict(present and result.returncode == 0, "procedure line present" if present else "procedure did not pass")
    if kind == "soak-invariant-held":
        _, floor = _floor(assertion.requires[0])
        output = result.output.replace("\r", "")
        held = re.search(r"(?m)^PROOF soak\.(mock|hardware)-invariants-hold: PASS$", output) is not None
        iterations = re.findall(r"(?m)^SOAK (?:MOCK|HARDWARE) ITERATIONS: ([0-9]+)$", output)
        total = int(iterations[-1]) if iterations else 0
        if not held or result.returncode != 0 or total < floor:
            return Verdict(False, f"held={held}, exit={result.returncode}, iterations={total} (floor {floor})", total)
        return Verdict(True, f"invariants held over {total} iterations", total)
    return Verdict(False, f"unknown evaluator {kind!r}")


class _Collector(unittest.TestResult):
    def __init__(self) -> None:
        super().__init__()
        self.cases: dict[str, Case] = {}

    def addSuccess(self, test) -> None:  # noqa: N802
        super().addSuccess(test)
        self.cases[test._testMethodName] = Case(True)

    def _fail(self, test, err) -> None:
        self.cases[test._testMethodName] = Case(False, self._exc_info_to_string(err, test)[-300:])

    def addFailure(self, test, err) -> None:  # noqa: N802
        super().addFailure(test, err)
        self._fail(test, err)

    def addError(self, test, err) -> None:  # noqa: N802
        super().addError(test, err)
        self._fail(test, err)

    def addSkip(self, test, reason) -> None:  # noqa: N802
        super().addSkip(test, reason)
        # A subtest skip goes to its test unless the test already has a case
        parent = getattr(test, "test_case", None)
        if parent is not None and parent._testMethodName in self.cases:
            return
        name = test._testMethodName if parent is None else parent._testMethodName
        self.cases[name] = Case(False, f"skipped: {reason}")

    def addSubTest(self, test, subtest, err) -> None:  # noqa: N802 - unittest callback name
        super().addSubTest(test, subtest, err)
        # First failing subtest fails its test and passing ones record nothing
        if err is not None and test._testMethodName not in self.cases:
            self._fail(test, err)

    def addExpectedFailure(self, test, err) -> None:  # noqa: N802 - unittest callback name
        super().addExpectedFailure(test, err)
        self.cases[test._testMethodName] = Case(True)

    def addUnexpectedSuccess(self, test) -> None:  # noqa: N802 - unittest callback name
        super().addUnexpectedSuccess(test)
        self.cases[test._testMethodName] = Case(False, "unexpected success")
