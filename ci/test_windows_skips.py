"""Tests of windows_skips.py"""
from __future__ import annotations

import unittest

from windows_skips import problems, tests

HEADER = r"     Running tests\flash_run.rs (D:\a\target\debug\deps\flash_run-88e2cd30fb1f8b66.exe)"
# Server message that a test result cut in two, from a Windows run
MESSAGE = "opi-mcp: opi_debug_run_to and opi_debug_stack_trace read files only inside: "
HELD = "a_held_status_gives_the_timeout_answer"


def log(*lines: str) -> str:
    return "\n".join((HEADER, f"{HELD}: test", *lines))


class Results(unittest.TestCase):
    def assert_ran(self, *lines: str) -> None:
        self.assertEqual(problems({}, [log(*lines)]), [])

    def assert_did_not_run(self, *lines: str) -> None:
        missing = f"flash_run::{HELD} did not run and is not on the list"
        self.assertEqual(problems({}, [log(*lines)]), [missing])

    def test_a_result_on_its_own_line_counts(self) -> None:
        self.assert_ran(f"test {HELD} ... ok")

    def test_a_result_inside_a_server_message_counts(self) -> None:
        self.assert_ran(MESSAGE + f"test {HELD} ... ok", r"\\?\C:\Temp\.tmpv4DCzI")

    def test_a_result_after_a_message_that_says_test_counts(self) -> None:
        self.assert_ran(f"opi-mcp: test board test {HELD} ... ok")

    def test_a_result_cut_by_a_server_message_counts(self) -> None:
        self.assert_ran(f"test {HELD} ... opi-mcp: no --allow-read folder", "ok")
        self.assert_ran(f"test {HELD} ... okopi-mcp: no --allow-read folder", "")

    def test_a_header_after_a_server_message_names_the_program(self) -> None:
        listed, ran = tests(MESSAGE + log(f"test {HELD} ... ok"))
        self.assertEqual(listed, {f"flash_run::{HELD}"})
        self.assertEqual(ran, listed)

    def test_a_test_with_no_result_did_not_run(self) -> None:
        self.assert_did_not_run()
        self.assert_did_not_run(MESSAGE + HELD, f"test {HELD}_again ... ok")

    def test_an_ignored_test_did_not_run(self) -> None:
        self.assert_did_not_run(f"test {HELD} ... ignored")
        self.assert_did_not_run(MESSAGE + f"test {HELD} ... ignored, needs a board")
