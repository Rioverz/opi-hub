"""Self-tests for the hub-contracts check of the split linux-suite workflow:
a green split passes, and each way a split can lose or double a program,
a case, the identity or a job result reds it

Run from `opi-hub/tools`: `python3 -m unittest hub_tests.test_ci_split -v`
"""
from __future__ import annotations

import unittest

from . import ci_split, mock

EVERY = ["bin:opi-hub", "doc", "lib:opi_hub", "test:gdb", "test:hub_shell", "test:real_hub", "test:rtt_load",
         "test:soak"]
NEEDS = {"build": {"result": "success"}, "tests": {"result": "success"}, "checks": {"result": "success"}}


def log(group: str, programs: list[str], *, cases: dict[str, str] | None = None, identity: bool = False,
        passed: bool = True) -> str:
    lines = [f"HUB PROGRAMS {group}: {' '.join(programs)}"]
    lines += [f"HUB CASE {name}: {outcome} 1" for name, outcome in (cases or {}).items()]
    lines += ["HUB IDENTITY: worker 1"] if identity else []
    lines += [f"HUB TEST ok {program.rsplit(':', 1)[-1]} t" for program in programs]
    lines += [f"HUB MOCK LINUX INNER TESTS: {len(programs)}"]
    lines += ["HUB MOCK LINUX INNER PASS" if passed else "HUB MOCK LINUX INNER FAILED: exit 1, failed []"]
    return "\n".join(lines) + "\n"


def green() -> dict[str, str]:
    """One log per group, as the four test jobs print them"""
    logs = {}
    for group in mock.GROUPS:
        chosen = mock.group_programs(group, EVERY)
        rest = group == "rest"
        cases = {case: "PASS" for case in ci_split.EXPECTED_CASES} if rest else None
        logs[f"hub-{group}.log"] = log(group, chosen, cases=cases, identity=rest)
    return logs


class CiSplitTests(unittest.TestCase):
    def assertRed(self, logs: dict[str, str], needs: dict | None = None, every: list[str] | None = None,
                  reason: str = "") -> None:
        found = ci_split.problems(NEEDS if needs is None else needs, EVERY if every is None else every, logs)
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


if __name__ == "__main__":
    unittest.main()
