"""Self-tests for the hub-contracts check of the split linux-suite workflow:
a green split passes, and each way a split can lose or double a program,
a case, the identity or a job result reds it. Also of ci/windows_skips.py,
which holds the Windows run to its list of skipped tests

Run from `opi-hub/tools`: `python3 -m unittest hub_tests.test_ci_split -v`
"""
from __future__ import annotations

import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock as patch

from . import ci_split, mock

EVERY = ["bin:opi-hub", "doc", "lib:opi_hub", "test:gdb", "test:hub_shell", "test:real_hub", "test:rtt_load",
         "test:soak"]
NEEDS = {"build": {"result": "success"}, "tests": {"result": "success"}, "checks": {"result": "success"}}


def log(group: str, programs: list[str], *, cases: dict[str, str] | None = None, identity: bool = False,
        passed: bool = True, host: str = "LINUX") -> str:
    lines = [f"HUB PROGRAMS {group}: {' '.join(programs)}"]
    lines += [f"HUB CASE {name}: {outcome} 1" for name, outcome in (cases or {}).items()]
    lines += ["HUB IDENTITY: worker 1"] if identity else []
    lines += [f"HUB TEST ok {program.rsplit(':', 1)[-1]} t" for program in programs]
    lines += [f"HUB MOCK {host} INNER TESTS: {len(programs)}"]
    lines += [f"HUB MOCK {host} INNER PASS" if passed else f"HUB MOCK {host} INNER FAILED: exit 1, failed []"]
    return "\n".join(lines) + "\n"


def green(*, windows: bool = False) -> dict[str, str]:
    """One log per group, as the four test jobs print them"""
    expected = ci_split.WINDOWS_CASES if windows else ci_split.EXPECTED_CASES
    logs = {}
    for group in mock.GROUPS:
        chosen = mock.group_programs(group, EVERY)
        rest = group == "rest"
        cases = {case: "PASS" for case in expected} if rest else None
        logs[f"hub-{group}.log"] = log(group, chosen, cases=cases, identity=rest,
                                     host="WINDOWS" if windows else "LINUX")
    return logs


class CiSplitTests(unittest.TestCase):
    def assertRed(self, logs: dict[str, str], needs: dict | None = None, every: list[str] | None = None,
                  reason: str = "", windows: bool = False) -> None:
        found = ci_split.problems(NEEDS if needs is None else needs, EVERY if every is None else every, logs,
                                  windows=windows)
        self.assertTrue(any(reason in problem for problem in found), found)

    def test_a_green_split_passes(self) -> None:
        self.assertEqual(ci_split.problems(NEEDS, EVERY, green()), [])

    def test_every_program_lands_in_one_group_and_a_new_one_in_rest(self) -> None:
        every = [*EVERY, "test:new_program", "lib:new_lib", "bin:new_bin"]
        placed = [(program, group) for group in mock.GROUPS for program in mock.group_programs(group, every)]
        self.assertEqual(sorted(program for program, _ in placed), sorted(every))
        self.assertIn(("test:new_program", "rest"), placed)

    def test_a_program_in_no_job_or_a_missing_job_log_is_red(self) -> None:
        dropped = green()
        dropped["hub-gdb.log"] = dropped["hub-gdb.log"].replace(" test:soak", "")
        missing = green()
        del missing["hub-libs.log"]
        for logs, program in ((dropped, "test:soak"), (missing, "lib:opi_hub")):
            with self.subTest(program=program):
                self.assertRed(logs, reason=f"program {program} ran in 0 jobs")

    def test_a_program_in_two_jobs_is_red(self) -> None:
        logs = green()
        logs["hub-shell.log"] = logs["hub-shell.log"].replace("test:hub_shell", "test:hub_shell test:soak", 1)
        self.assertRed(logs, reason="program test:soak ran in 2 jobs")

    def test_a_program_outside_the_build_list_is_red(self) -> None:
        self.assertRed(green(), every=[p for p in EVERY if p != "test:real_hub"],
                       reason="program test:real_hub is not in the build's list")
        self.assertRed(green(), every=[], reason="the build listed no test program")

    def test_a_case_missing_failed_twice_or_unexpected_is_red(self) -> None:
        rows = (
            ("HUB CASE state-lock: PASS 1\n", "", "case state-lock printed []"),
            ("HUB CASE state-lock: PASS", "HUB CASE state-lock: FAIL", "case state-lock printed ['rest FAIL']"),
            ("HUB PROGRAMS gdb:", "HUB CASE state-lock: PASS 1\nHUB PROGRAMS gdb:",
             "case state-lock printed ['gdb PASS', 'rest PASS'], not one PASS"),
            ("HUB PROGRAMS gdb:", "HUB CASE spawn-boundary: PASS 1\nHUB PROGRAMS gdb:",
             "case spawn-boundary is not expected from a test job"),
        )
        for old, new, reason in rows:
            with self.subTest(reason=reason):
                logs = green()
                name = "hub-gdb.log" if old.startswith("HUB PROGRAMS") else "hub-rest.log"
                logs[name] = logs[name].replace(old, new)
                self.assertRed(logs, reason=reason)

    def test_a_job_log_without_its_pass_line_or_with_two_programs_lines_is_red(self) -> None:
        rows = (
            (ci_split.RUN_PASS, "HUB MOCK LINUX INNER FAILED: exit 1",
             "hub-gdb.log (gdb) has no HUB MOCK LINUX INNER PASS line"),
            (ci_split.RUN_PASS, f"HUB PROGRAMS gdb: test:soak\n{ci_split.RUN_PASS}", "hub-gdb.log has 2 HUB PROGRAMS lines"),
        )
        for old, new, reason in rows:
            with self.subTest(reason=reason):
                logs = green()
                logs["hub-gdb.log"] = logs["hub-gdb.log"].replace(old, new)
                self.assertRed(logs, reason=reason)

    def test_identity_not_from_rest_alone_is_red(self) -> None:
        none = green()
        none["hub-rest.log"] = none["hub-rest.log"].replace("HUB IDENTITY: worker 1\n", "")
        twice = green()
        twice["hub-gdb.log"] = twice["hub-gdb.log"].replace(ci_split.RUN_PASS, f"HUB IDENTITY: worker 1\n{ci_split.RUN_PASS}")
        for logs, printed in ((none, "[]"), (twice, "['gdb', 'rest']")):
            with self.subTest(printed=printed):
                self.assertRed(logs, reason=f"HUB IDENTITY printed by {printed}")

    def test_a_failed_cancelled_skipped_or_absent_job_result_is_red(self) -> None:
        for result in ("failure", "cancelled", "skipped"):
            with self.subTest(result=result):
                self.assertRed(green(), needs=NEEDS | {"tests": {"result": result}}, reason=f"job tests ended {result}")
        self.assertRed(green(), needs={}, reason="no needed job results")

    def test_the_counts_take_distinct_test_lines_and_sum_the_passed(self) -> None:
        self.assertEqual(ci_split.counts(green()), (len(EVERY), len(EVERY)))

    def test_a_green_windows_split_passes_without_the_posix_cases(self) -> None:
        self.assertEqual(ci_split.WINDOWS_CASES,
                         ["ctrl-break-stop", "discovery-before-ready", "readiness-smoke", "startup-failures",
                          "two-shutdowns"])
        self.assertEqual(ci_split.problems(NEEDS, EVERY, green(windows=True), windows=True), [])
        self.assertEqual(ci_split.counts(green(windows=True)), (len(EVERY), len(EVERY)))

    def test_a_windows_split_without_one_group_or_case_is_red(self) -> None:
        for group in mock.GROUPS:
            with self.subTest(group=group):
                logs = green(windows=True)
                del logs[f"hub-{group}.log"]
                for program in mock.group_programs(group, EVERY):
                    self.assertRed(logs, windows=True, reason=f"program {program} ran in 0 jobs")
        for case in ci_split.WINDOWS_CASES:
            with self.subTest(case=case):
                logs = green(windows=True)
                logs["hub-rest.log"] = logs["hub-rest.log"].replace(f"HUB CASE {case}: PASS 1\n", "")
                self.assertRed(logs, windows=True, reason=f"case {case} printed []")

    def test_logs_of_the_other_platform_are_red(self) -> None:
        self.assertRed(green(), windows=True, reason="case state-lock is not expected from a test job")
        self.assertRed(green(), windows=True, reason="has no HUB MOCK WINDOWS INNER PASS line")
        self.assertRed(green(windows=True), reason="case state-lock printed []")
        self.assertRed(green(windows=True), reason="has no HUB MOCK LINUX INNER PASS line")

    def test_the_platform_option_picks_the_expected_logs(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            programs = Path(temp, "programs.txt")
            programs.write_text("\n".join(EVERY), encoding="utf-8")
            for name, text in green(windows=True).items():
                Path(temp, name).write_text(text, encoding="utf-8")
            logs = [str(path) for path in sorted(Path(temp).glob("*.log"))]
            argv = ["--needs", json.dumps(NEEDS), "--programs", str(programs)]
            for platform, code, verdict in (("windows", 0, "CI SPLIT PASS"), ("linux", 1, "CI SPLIT FAILED")):
                with self.subTest(platform=platform), redirect_stdout(io.StringIO()) as out:
                    self.assertEqual(ci_split.main(["--platform", platform, *argv, *logs]), code)
                    self.assertEqual(out.getvalue().splitlines()[-1], verdict)


class WindowsSkipsTests(unittest.TestCase):
    """The list of skipped tests against cargo's output, as the Windows jobs print it"""

    LISTED = ("     Running unittests src\\lib.rs (D:\\a\\target\\debug\\deps\\opi_x-0123456789abcdef.exe)\n"
              "tests::a: test\ntests::b: test\n\n2 tests, 0 benchmarks\n"
              "     Running tests\\shell.rs (D:\\a\\target\\debug\\deps\\shell-0123456789abcdef.exe)\n"
              "tests::a: test\npanics: test\n\n2 tests, 0 benchmarks\n"
              "   Doc-tests opi_x\nsrc\\lib.rs - f (line 3): test\n\n1 test, 0 benchmarks\n")
    RAN = ("     Running unittests src\\lib.rs (D:\\a\\target\\debug\\deps\\opi_x-0123456789abcdef.exe)\n"
           "test tests::a ... ok\ntest tests::b ... FAILED\n"
           "     Running tests\\shell.rs (D:\\a\\target\\debug\\deps\\shell-0123456789abcdef.exe)\n"
           "test tests::a ... ok\ntest panics - should panic ... ok\n"
           "   Doc-tests opi_x\ntest src\\lib.rs - f (line 3) - compile ... ok\n")

    def skips(self, text: str, *argv: str, ran: str = RAN) -> tuple[int, str]:
        """Exit code and output of windows_skips.py with this list, on a list run and a test run"""
        with tempfile.TemporaryDirectory() as temp:
            listing, log = Path(temp, "windows-skips.txt"), Path(temp, "tests.log")
            listing.write_text(text, encoding="utf-8")
            log.write_bytes((self.LISTED + ran).replace("\n", "\r\n").encode())
            out = io.StringIO()
            with patch.patch.object(mock.windows_skips.read, "__defaults__", (listing,)), \
                    redirect_stdout(out), redirect_stderr(out):
                return mock.windows_skips.main(list(argv) or ["check", str(log)]), out.getvalue()

    def assertSkipsRed(self, reason: str, text: str, ran: str = RAN) -> None:
        code, output = self.skips(text, ran=ran)
        self.assertEqual(code, 1, output)
        self.assertIn(reason, output)

    def test_an_honest_skip_list_passes(self) -> None:
        self.assertEqual(self.skips("# none\n"), (0, "WINDOWS SKIPS PASS: 0 skipped\n"))
        without = self.RAN.replace("test panics - should panic ... ok\n", "")
        self.assertEqual(self.skips("shell::panics: needs a console\n", ran=without),
                         (0, "WINDOWS SKIPS PASS: 1 skipped\n"))

    def test_a_skip_line_without_a_reason_is_red(self) -> None:
        for line in ("shell::panics", "shell::panics:", "shell::panics:   ", "panics: needs a console"):
            with self.subTest(line=line):
                self.assertSkipsRed(f"windows-skips.txt:2 is not `<program>::<test path>: <reason>`: {line}",
                                    f"# list\n{line}\n")

    def test_a_skip_line_for_a_test_that_does_not_exist_is_red(self) -> None:
        for test in ("shell::gone", "shell::tests::b", "doc::tests::a"):
            with self.subTest(test=test):
                self.assertSkipsRed(f"{test} is on the list but does not exist", f"{test}: needs a console\n")

    def test_a_test_that_did_not_run_and_is_not_listed_is_red(self) -> None:
        for test, line, instead in (
                ("shell::panics", "test panics - should panic ... ok", ""),
                ("opi_x::tests::b", "test tests::b ... FAILED", "test tests::b ... ignored, needs a board"),
                ("doc::src\\lib.rs - f (line 3)", "test src\\lib.rs - f (line 3) - compile ... ok", "")):
            with self.subTest(test=test):
                self.assertSkipsRed(f"{test} did not run and is not on the list", "", self.RAN.replace(line, instead))
        # Skipped by path in both programs, listed for one
        self.assertSkipsRed("opi_x::tests::a did not run and is not on the list", "shell::tests::a: needs a console\n",
                            self.RAN.replace("test tests::a ... ok\n", ""))

    def test_logs_that_list_no_test_are_red(self) -> None:
        with patch.patch.object(self, "LISTED", ""):
            self.assertSkipsRed("the logs list no test", "")

    def test_the_skip_arguments_name_full_paths_and_have_no_carriage_return(self) -> None:
        rows = (("", b""),
                ("shell::tests::a: x\nopi_x::tests::a: x\nshell::panics: x\n",
                 b"--exact\n--skip\npanics\n--skip\ntests::a\n"))
        for text, expected in rows:
            with self.subTest(text=text), tempfile.TemporaryDirectory() as temp:
                listing, raw = Path(temp, "windows-skips.txt"), io.BytesIO()
                listing.write_text(text, encoding="utf-8")
                # Text output as Windows Python opens it
                out = io.TextIOWrapper(raw, encoding="utf-8", newline="\r\n")
                with patch.patch.object(mock.windows_skips.read, "__defaults__", (listing,)), \
                        patch.patch.object(sys, "stdout", out):
                    self.assertEqual(mock.windows_skips.main(["args"]), 0)
                    out.flush()
                self.assertEqual(raw.getvalue(), expected)


if __name__ == "__main__":
    unittest.main()
