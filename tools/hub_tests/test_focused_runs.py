"""Self-tests for runner selection: focused assertion runs, mock filters

Run from opi-hub/tools: py -3 -m unittest hub_tests.test_focused_runs -v
Nothing here runs cargo or touches the tree, and every subprocess is stubbed
but one: the root-import check starts Python only to import this module
"""
from __future__ import annotations

import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from contextlib import ExitStack, redirect_stdout
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from unittest import mock as patch

# Import under hub_tests name only (else the stubbed modules load twice)
# Stubs would miss the hub_test.py copy and run the real tools
if __package__ != "hub_tests":
    raise ImportError("run from opi-hub/tools: py -3 -m unittest hub_tests.test_focused_runs")

from . import ci_split
from . import evaluators as ev
from . import mock
from . import registry
from . import static

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import hub_test  # noqa: E402


def _windows_only_check() -> ExitStack:
    """Check x-windows-mock, local to these tests: two proof-line rows that run only on Windows and no
    suite decides"""
    rows = tuple(registry.Assertion(f"hub.x.windows-proof-{n}", "x", "mock", ("windows",), "x-windows-proof",
                                    "proof-line", (), "minutes", "x-windows-mock") for n in (1, 2))
    stack = ExitStack()
    stack.enter_context(patch.patch.object(registry, "ASSERTIONS", (*registry.ASSERTIONS, *rows)))
    stack.enter_context(patch.patch.dict(registry.BY_ID, {row.id: row for row in rows}))
    stack.enter_context(patch.patch.dict(registry.CHECK_SPECS, {"x-windows-mock": ("mock", "adversarial", 900, "cases")}))
    return stack


def _select(*argv: str) -> list[registry.Assertion]:
    return hub_test.selection(hub_test.parse_args(list(argv)))


def _focus_on(host: str, *argv: str):
    with patch.patch.object(hub_test, "host_os", return_value=host):
        args = hub_test.parse_args(list(argv))
        return hub_test.mock_focus(args, hub_test.selection(args))


class AssertionSelectionTests(unittest.TestCase):
    def setUp(self) -> None:
        # These selections assume a Windows host
        host = patch.patch.object(hub_test, "host_os", return_value="windows")
        host.start()
        self.addCleanup(host.stop)

    def test_named_assertions_are_selected_alone(self) -> None:
        chosen = _select("mock", "--assertion", "hub.catalog.search", "--assertion", "hub.lifecycle.readiness")
        self.assertEqual([a.id for a in chosen], ["hub.catalog.search", "hub.lifecycle.readiness"])
        self.assertEqual([a.id for a in _select("static", "--assertion", "hub.workspace.format-clean")],
                         ["hub.workspace.format-clean"])

    def test_refusals(self) -> None:
        cases = {
            ("mock", "--assertion", "hub.catalog.invented"): "unknown assertion hub.catalog.invented",
            ("static", "--assertion", "hub.catalog.search"): "is a mock assertion, not static",
            ("mock", "--assertion", "hub.workspace.suite-linux"): "pass --platform linux",
            ("mock", "--assertion", "hub.catalog.search", "--platform", "linux"): "decided by the windows suite",
        }
        for argv, message in cases.items():
            with self.assertRaises(hub_test.SelectionError, msg=argv) as raised:
                _select(*argv)
            self.assertIn(message, str(raised.exception))

    def test_an_assertion_no_suite_decides_names_the_check_that_runs_it(self) -> None:
        with self.assertRaises(hub_test.SelectionError) as raised:
            _select("mock", "--assertion", "hub.gdb.real-gdb")
        message = str(raised.exception)
        self.assertIn("hub.gdb.real-gdb", message)
        self.assertIn("--check mock-real-gdb", message)
        self.assertNotIn("runs only on", message)
        self.assertNotIn("--platform", message)

    def test_an_assertion_no_suite_decides_names_its_platforms_when_asked_for_another(self) -> None:
        with _windows_only_check(), self.assertRaises(hub_test.SelectionError) as raised:
            _select("mock", "--assertion", "hub.x.windows-proof-1", "--platform", "linux")
        message = str(raised.exception)
        self.assertIn("hub.x.windows-proof-1", message)
        self.assertIn("--check x-windows-mock", message)
        self.assertIn("runs only on windows", message)

    def test_an_assertion_no_suite_decides_and_no_check_owns_is_refused(self) -> None:
        unowned = registry.Assertion("hub.catalog.unowned-runner", "catalog", "mock", ("windows",),
                                     "lone-runner", "named-tests-ok", ("opi-target-catalog::x",), "minutes", None)
        with patch.patch.dict(registry.BY_ID, {unowned.id: unowned}):
            with self.assertRaises(hub_test.SelectionError) as raised:
                _select("mock", "--assertion", unowned.id)
        message = str(raised.exception)
        self.assertIn(unowned.id, message)
        self.assertNotIn("--check", message)
        self.assertNotIn("--platform", message)

    def test_main_reports_an_assertion_no_suite_decides_in_one_line(self) -> None:
        output = io.StringIO()
        with redirect_stdout(output):
            code = hub_test.main(["mock", "--assertion", "hub.gdb.real-gdb"])
        self.assertEqual(code, 2)
        lines = output.getvalue().splitlines()
        self.assertEqual(len(lines), 1, output.getvalue())
        self.assertTrue(lines[0].startswith("HUB RUN FAILED: hub.gdb.real-gdb"), lines[0])
        self.assertIn("--check mock-real-gdb", lines[0])

    def test_linux_inner_takes_the_named_tests_of_assertions_that_run_on_linux(self) -> None:
        chosen = _select("mock", "--platform", "linux-inner", "--assertion", "hub.session.live-client-kept",
                         "--assertion", "hub.lifecycle.readiness", "--assertion", "hub.worker.own-process-group")
        self.assertEqual([a.id for a in chosen], ["hub.session.live-client-kept", "hub.lifecycle.readiness",
                                                  "hub.worker.own-process-group"])
        windows_only = registry.Assertion("hub.catalog.windows-only", "catalog", "mock", ("windows",),
                                          "workspace-suite", "named-tests-ok", ("opi-target-catalog::x",),
                                          "minutes", "mock-host-windows")
        # Linux-suite entry also needing identity proof stays whole-suite
        linux_identity = registry.Assertion("hub.catalog.linux-identity", "catalog", "mock", ("linux",),
                                            "linux-suite", "named-tests-ok", ("identity:x", "opi-target-catalog::x"),
                                            "minutes", "mock-host-linux")
        cases = {
            "hub.workspace.suite-linux": "has no named tests that run on Linux",
            "hub.workspace.suite-windows": "has no named tests that run on Linux",
            "hub.catalog.windows-only": "has no named tests that run on Linux",
            "hub.catalog.linux-identity": "has no named tests that run on Linux",
            "hub.catalog.invented": "unknown assertion hub.catalog.invented",
        }
        with patch.patch.dict(registry.BY_ID, {windows_only.id: windows_only, linux_identity.id: linux_identity}):
            for assertion_id, message in cases.items():
                with self.assertRaises(hub_test.SelectionError, msg=assertion_id) as raised:
                    _select("mock", "--platform", "linux-inner", "--assertion", assertion_id)
                self.assertIn(message, str(raised.exception))

    def test_linux_inner_refuses_a_linux_assertion_decided_by_the_whole_suite(self) -> None:
        # Runs on Linux, but evaluator judges whole suite
        # Focused run would fall back to whole suite, so refused
        suite_level = registry.Assertion("hub.catalog.suite-level", "catalog", "mock", ("windows", "linux"),
                                         "workspace-suite", "suite-ran", (), "minutes", "mock-host-windows")
        with patch.patch.dict(registry.BY_ID, {suite_level.id: suite_level}):
            with self.assertRaises(hub_test.SelectionError) as raised:
                _select("mock", "--platform", "linux-inner", "--assertion", suite_level.id)
        self.assertIn("has no named tests that run on Linux", str(raised.exception))

    def test_a_check_name_and_an_execution_name_both_select(self) -> None:
        contract = ["hub.contract.validator-pass", "hub.contract.control-seized-coverage",
                    "hub.contract.lease-model", "hub.contract.provenance-honest"]
        self.assertEqual([a.id for a in _select("static", "--check", "validate-contract")], contract)
        self.assertEqual(sorted(a.id for a in _select("static", "--check", "static-contract")),
                         sorted([*contract, "hub.contract.input-mutants-rejected"]))
        # A second owner of one execution, so the name selects across checks
        shared = registry.Assertion("hub.x.dependency-sources", "x", "static", ("windows", "linux"),
                                    "dependency-sources", "cases-pass", (), "seconds", "static-tooling")
        with patch.patch.object(registry, "ASSERTIONS", (*registry.ASSERTIONS, shared)), \
                patch.patch.dict(registry.BY_ID, {shared.id: shared}):
            self.assertEqual({a.owner for a in _select("static", "--check", "dependency-sources")},
                             {"static-workspace", "static-tooling"})
        self.assertEqual(_select("mock", "--check", "mock-real-gdb"), registry.select("mock", owner="mock-real-gdb"))

    def test_an_unknown_check_lists_the_checks_and_executions(self) -> None:
        with self.assertRaisesRegex(hub_test.SelectionError, "no-such-name.*static-contract.*validate-contract"):
            _select("static", "--check", "no-such-name")

    def test_a_check_name_wins_over_an_execution_of_that_name(self) -> None:
        check = registry.Assertion("hub.x.check", "x", "static", ("windows",), "other", "proof-line", (),
                                   "seconds", "shared")
        execution = registry.Assertion("hub.x.execution", "x", "static", ("windows",), "shared", "proof-line",
                                       (), "seconds", "other")
        with patch.patch.object(registry, "ASSERTIONS", (check, execution)):
            self.assertEqual(hub_test.check_selection("static", "shared"), [check])

    def test_narrowing_options_do_not_combine(self) -> None:
        for argv in (("mock", "--area", "catalog", "--assertion", "hub.catalog.search"),
                     ("mock", "--check", "mock-host-windows", "--assertion", "hub.catalog.search"),
                     ("mock", "--platform", "linux-inner", "--area", "session"),
                     ("mock", "--platform", "linux-inner", "--check", "mock-host-linux")):
            with self.assertRaises(SystemExit, msg=argv), patch.patch("sys.stderr"):
                hub_test.parse_args(list(argv))


class MockFocusTests(unittest.TestCase):
    def setUp(self) -> None:
        # These selections assume a Windows host
        host = patch.patch.object(hub_test, "host_os", return_value="windows")
        host.start()
        self.addCleanup(host.stop)

    def test_an_area_never_selects_workspace_wide_assertions(self) -> None:
        lifecycle = [a.id for a in _select("mock", "--area", "lifecycle")]
        self.assertNotIn("hub.lifecycle.readiness", lifecycle)
        self.assertNotIn("hub.lifecycle.startup-fails-closed", lifecycle)
        self.assertIn("hub.lifecycle.single-instance", lifecycle)
        self.assertNotIn("hub.worker.production-adapter-identity", [a.id for a in _select("mock", "--area", "worker")])
        self.assertEqual(_select("mock", "--area", "workspace"), [])

    def test_only_narrowed_windows_runs_are_focused(self) -> None:
        def focus(*argv: str):
            args = hub_test.parse_args(list(argv))
            return hub_test.mock_focus(args, hub_test.selection(args))

        self.assertIsNone(focus("mock"))
        self.assertIsNone(focus("mock", "--check", "mock-host-windows"))
        self.assertIsNone(focus("mock", "--assertion", "hub.workspace.suite-windows"))
        self.assertIsNone(focus("mock", "--assertion", "hub.workspace.linux-parity", "--platform", "linux"))
        self.assertEqual(len(focus("mock", "--area", "catalog")), 7)
        self.assertEqual([a.id for a in focus("mock", "--assertion", "hub.lifecycle.readiness")],
                         ["hub.lifecycle.readiness"])
        # Unfiltered suite and its check select the same assertions
        self.assertEqual(_select("mock"), registry.select("mock", owner="mock-host-windows"))

    def test_a_named_linux_row_is_focused_on_a_linux_host(self) -> None:
        links = "hub.worker.ipc-forwarder-links"
        for platform in ((), ("--platform", "linux")):
            with self.subTest(platform=platform):
                focus = _focus_on("linux", "mock", "--assertion", links, *platform)
                self.assertEqual([a.id for a in focus], [links])

    def test_a_linux_run_stays_whole_off_linux_and_for_suite_or_case_rows(self) -> None:
        links = "hub.worker.ipc-forwarder-links"
        for host, argv in (("windows", ("--platform", "linux", "--assertion", links)),
                           ("linux", ("--platform", "linux", "--assertion", "hub.workspace.suite-linux")),
                           ("linux", ("--assertion", "hub.lifecycle.sigint-stop")),
                           ("linux", ("--assertion", links, "--assertion", "hub.workspace.suite-linux"))):
            with self.subTest(host=host, argv=argv):
                self.assertIsNone(_focus_on(host, "mock", *argv))

    def test_a_linux_area_focuses_its_linux_rows(self) -> None:
        worker = _focus_on("linux", "mock", "--area", "worker")
        self.assertEqual([a.id for a in worker], ["hub.worker.own-process-group", "hub.worker.ipc-forwarder-links"])
        lifecycle = _focus_on("linux", "mock", "--area", "lifecycle")
        self.assertEqual(len(lifecycle), 8)
        self.assertFalse([a.id for a in lifecycle if hub_test.workspace_wide(a)])

    def test_a_linux_area_with_no_linux_rows_is_refused(self) -> None:
        for area in ("session", "workspace"):
            with self.subTest(area=area), patch.patch.object(hub_test, "host_os", return_value="linux"):
                with self.assertRaisesRegex(hub_test.SelectionError, f"area {area} .*--platform windows"):
                    _select("mock", "--area", area)
        self.assertTrue(_select("mock", "--area", "session"))

    def test_suite_steps_follow_the_named_cases(self) -> None:
        self.assertEqual(mock._steps(None), mock.SUITE_STEPS)
        self.assertEqual(mock._steps([registry.BY_ID["hub.catalog.search"]]), frozenset())
        self.assertEqual(mock._steps([registry.BY_ID["hub.lifecycle.startup-fails-closed"]]),
                         frozenset({"startup-failures"}))
        self.assertEqual(mock._steps([registry.BY_ID["hub.worker.production-adapter-identity"]]),
                         frozenset({"identity"}))


class FocusedCargoTests(unittest.TestCase):
    """mock.focused_tests with cargo replaced by a scripted stand-in"""

    LISTING = ("tests::search_matches_exact_target_in_any_case: test\n"
               "tests::search_matches_exact_target_in_any_case_twice: test\n"
               "tests::other: test\n")

    def setUp(self) -> None:
        self.calls: list[list[str]] = []
        self.envs: list[dict[str, str]] = []
        self.streams: list[bool] = []
        self.returncode = 0
        self.run_output = ("     Running unittests src/lib.rs (target/debug/deps/opi_target_catalog-0123456789abcdef)\n"
                           "test tests::search_matches_exact_target_in_any_case ... ok\n"
                           "test result: ok. 1 passed; 0 failed\n")
        for stub in (patch.patch.object(mock.spawn_boundary, "_run", self._run),
                     patch.patch.object(mock, "_unit_targets", lambda env: {"opi-target-catalog": ["--lib"]}),
                     patch.patch("builtins.print")):
            stub.start()
            self.addCleanup(stub.stop)
        self.focus = [registry.Assertion("hub.catalog.x", "catalog", "mock", ("windows",), "workspace-suite",
                                         "named-tests-ok",
                                         ("opi-target-catalog::search_matches_exact_target_in_any_case",),
                                         "minutes", "mock-host-windows")]

    def _run(self, argv, *, env, cwd, stream=False):
        self.calls.append(argv)
        self.envs.append(env)
        self.streams.append(stream)
        output = self.LISTING if "--list" in argv else self.run_output
        return subprocess.CompletedProcess(argv, 0 if "--list" in argv else self.returncode, output)

    def test_named_tests_run_by_full_path_and_exact(self) -> None:
        code, _, tests = mock.focused_tests(self.focus, {})
        self.assertEqual(code, 0)
        self.assertEqual(self.calls[1][-3:], ["--test-threads=1", "--exact",
                                              "tests::search_matches_exact_target_in_any_case"])
        self.assertEqual(self.calls[1][:6], ["cargo", "test", "-p", "opi-target-catalog", "--lib", "--frozen"])
        self.assertEqual([t.name for t in tests], ["search_matches_exact_target_in_any_case"])

    def test_a_linux_area_run_is_per_package_and_exact(self) -> None:
        focus = _focus_on("linux", "mock", "--area", "worker")
        self.assertIsNotNone(focus)
        self.LISTING = ("tests::workers_and_discovery_children_start_in_their_own_process_group: test\n"
                        "tests::a_process_group_child: test\n"
                        "tests::each_placed_program_is_a_link_of_its_original: test\n")
        with patch.patch.object(mock, "_unit_targets", lambda env: {"opi-spawn": ["--lib"]}):
            mock.focused_tests(focus, {})
        runs = [argv for argv in self.calls if "--list" not in argv]
        self.assertEqual([argv[3] for argv in runs], ["opi-client-test", "opi-spawn"])
        for argv in runs:
            self.assertIn("--exact", argv)
            self.assertNotIn("--workspace", argv)

    def test_the_named_test_run_streams_and_the_listing_does_not(self) -> None:
        with patch.patch("builtins.print") as printed:
            mock.focused_tests(self.focus, {})
        self.assertEqual(self.streams, [False, True])
        # The streamed run printed its lines, so a second print doubles them
        self.assertNotIn(self.run_output, [c.args[0] for c in printed.call_args_list if c.args])

    def test_a_name_that_lists_nothing_fails(self) -> None:
        self.focus = [registry.Assertion("hub.catalog.x", "catalog", "mock", ("windows",), "workspace-suite",
                                         "named-tests-ok", ("opi-target-catalog::renamed_away",), "minutes", None)]
        with self.assertRaisesRegex(RuntimeError, "is named renamed_away"):
            mock.focused_tests(self.focus, {})
        self.assertEqual(len(self.calls), 1)

    def test_a_run_that_executes_nothing_fails(self) -> None:
        self.run_output = "test result: ok. 0 passed; 0 failed\n"
        with self.assertRaisesRegex(RuntimeError, "ran no test"):
            mock.focused_tests(self.focus, {})

    def test_a_failing_named_test_is_reported(self) -> None:
        self.run_output = self.run_output.replace("... ok", "... FAILED")
        code, _, tests = mock.focused_tests(self.focus, {})
        self.assertEqual(ev.failed_tests(tests), ["opi_target_catalog::tests::search_matches_exact_target_in_any_case"])

    def _lag_row(self) -> registry.Assertion:
        self.LISTING = "tests::lag_hook::a_lag: test\n"
        self.run_output = "test tests::lag_hook::a_lag ... ok\ntest result: ok. 1 passed; 0 failed\n"
        return registry.Assertion("hub.worker.lag", "worker", "mock", ("windows", "linux"), "workspace-suite",
                                  "named-tests-ok", ("opi-probe-rs-worker::a_lag",), "minutes", "mock-host-windows",
                                  feature="lag-hook")

    def test_a_feature_row_builds_its_binary_with_the_feature_in_its_own_target(self) -> None:
        lag = self._lag_row()
        mock.focused_tests([lag], {})
        self.assertEqual(self.calls[1][:9], ["cargo", "test", "-p", "opi-probe-rs-worker", "--bin",
                                             "opi-probe-rs-worker", "--features", "lag-hook", "--frozen"])
        self.assertEqual(self.calls[1][-3:], ["--test-threads=1", "--exact", "tests::lag_hook::a_lag"])
        self.assertEqual(self.envs[1]["CARGO_TARGET_DIR"], str(mock.feature_target("lag-hook")))

    def test_a_feature_row_on_a_library_crate_builds_its_lib_with_the_feature(self) -> None:
        row = replace(self.focus[0], feature="test-support")
        mock.focused_tests([row], {})
        self.assertEqual(self.calls[1][:8], ["cargo", "test", "-p", "opi-target-catalog", "--lib",
                                             "--features", "test-support", "--frozen"])
        self.assertEqual(self.envs[1]["CARGO_TARGET_DIR"], str(mock.feature_target("test-support")))

    def test_a_feature_row_on_a_crate_with_a_library_and_binaries_builds_its_lib(self) -> None:
        lag = self._lag_row()
        with patch.patch.object(mock, "_unit_targets", lambda env: {"opi-probe-rs-worker": ["--lib", "--bins"]}):
            mock.focused_tests([lag], {})
        self.assertEqual(self.calls[1][:8], ["cargo", "test", "-p", "opi-probe-rs-worker", "--lib",
                                             "--features", "lag-hook", "--frozen"])

    def test_feature_targets_are_dropped_after_the_last_group_of_each_feature(self) -> None:
        lag = self._lag_row()
        self.LISTING += "tests::search_matches_exact_target_in_any_case: test\n"
        support = [replace(self.focus[0], feature="test-support"),
                   replace(self.focus[0], requires=("opi-spawn::search_matches_exact_target_in_any_case",),
                           feature="test-support")]
        events: list[str] = []

        def run(argv, **kwargs):
            events.append(f"run {argv[3]}" + (" --list" if "--list" in argv else ""))
            return self._run(argv, **kwargs)

        units = {"opi-probe-rs-worker": ["--lib"], "opi-spawn": ["--lib"], "opi-target-catalog": ["--lib"]}
        with patch.patch.object(mock, "_unit_targets", lambda env: units), \
                patch.patch.object(mock.spawn_boundary, "_run", run), \
                patch.patch.object(mock.spawn_boundary, "_remove_tree",
                                   lambda path: events.append(f"remove {path.name}")):
            mock.focused_tests([*support, lag], {}, drop_feature_targets=True)
            dropped = list(events)
            events.clear()
            mock.focused_tests([*support, lag], {})
        self.assertEqual([event for event in dropped if not event.endswith("--list")],
                         ["run opi-probe-rs-worker", "remove target-lag-hook", "run opi-spawn",
                          "run opi-target-catalog", "remove target-test-support"])
        self.assertFalse([event for event in events if event.startswith("remove ")])

    def test_feature_suite_drops_feature_targets_only_on_linux(self) -> None:
        passed: list[bool] = []

        def recorder(focus, worker, *, drop_feature_targets=False):
            passed.append(drop_feature_targets)
            return 0, "", []

        with patch.patch.object(mock, "focused_tests", recorder):
            mock.feature_suite(mock.ExecutionResult(), {}, linux=True)
            mock.feature_suite(mock.ExecutionResult(), {}, linux=False)
        self.assertEqual(passed, [True, False])

    def test_the_main_incremental_cache_is_dropped_once_before_the_feature_builds_only_on_linux(self) -> None:
        events: list[str] = []

        def recorder(focus, worker, *, drop_feature_targets=False):
            events.append("feature builds")
            return 0, "", []

        with patch.patch.object(mock, "focused_tests", recorder), \
                patch.patch.object(mock.spawn_boundary, "_remove_tree", lambda path: events.append(f"remove {path}")):
            mock.feature_suite(mock.ExecutionResult(), {}, linux=True)
            on_linux = list(events)
            events.clear()
            mock.feature_suite(mock.ExecutionResult(), {}, linux=False)
        incremental = mock.spawn_boundary.TARGET / "debug" / "incremental"
        self.assertEqual(on_linux, [f"remove {incremental}", "feature builds"])
        self.assertEqual(events, ["feature builds"])

    def test_an_unmarked_row_beside_a_feature_row_keeps_the_plain_build(self) -> None:
        lag = self._lag_row()
        self.LISTING += "tests::search_matches_exact_target_in_any_case: test\n"
        mock.focused_tests([lag, *self.focus], {})
        plain = [i for i, argv in enumerate(self.calls) if "opi-target-catalog" in argv]
        self.assertTrue(plain)
        for at in plain:
            self.assertNotIn("--features", self.calls[at])
            self.assertIn("--lib", self.calls[at])
            self.assertEqual(self.envs[at]["CARGO_TARGET_DIR"], str(mock.spawn_boundary.TARGET))

    def test_a_red_feature_run_joins_the_result_and_reds_it(self) -> None:
        lag = self._lag_row()
        self.run_output = self.run_output.replace("... ok", "... FAILED")
        self.returncode = 101
        result = ev.ExecutionResult(returncode=0, output="", tests=[ev.TestOutcome("hub_shell", "tests::a_test", "ok")])
        with patch.patch.object(registry, "ASSERTIONS", (lag,)):
            mock.feature_suite(result, {}, linux=False)
        self.assertEqual(result.returncode, 1)
        self.assertIn("tests::lag_hook::a_lag", [t.path for t in result.tests])
        self.assertEqual(len(result.tests), 2)

    def test_a_green_feature_run_leaves_the_result_green(self) -> None:
        lag = self._lag_row()
        result = ev.ExecutionResult(returncode=0, output="", tests=[])
        with patch.patch.object(registry, "ASSERTIONS", (lag,)):
            mock.feature_suite(result, {}, linux=True)
        self.assertEqual(result.returncode, 0)
        self.assertEqual(len(result.tests), 1)

    PAIR_BUDGET = 2 * (len("tests::p1") + 3)

    def _batch_rows(self, *names: str, feature: str = "") -> list:
        """One row naming each test, the listing holding all of them"""
        self.LISTING = "".join(f"tests::{name}: test\n" for name in names)
        return [replace(self.focus[0], requires=tuple(f"opi-target-catalog::{name}" for name in names),
                        feature=feature)]

    def _batches(self) -> list[list[str]]:
        """The paths of each run, after its exact flag"""
        return [argv[argv.index("--exact") + 1:] for argv in self.calls if "--list" not in argv]

    def _scripted(self, *results: tuple[int, str]) -> None:
        """Each run returns the next code and output, a listing the shared one"""
        pending = list(results)

        def run(argv, **kwargs):
            if "--list" in argv:
                return self._run(argv, **kwargs)
            self.calls.append(argv)
            code, output = pending.pop(0)
            return subprocess.CompletedProcess(argv, code, output)

        stub = patch.patch.object(mock.spawn_boundary, "_run", run)
        stub.start()
        self.addCleanup(stub.stop)

    def test_a_group_over_the_batch_budget_runs_in_batches_each_within_it(self) -> None:
        rows = self._batch_rows("p1", "p2", "p3", "p4", "p5")
        with patch.patch.object(mock, "EXACT_BATCH_CHARS", self.PAIR_BUDGET), \
                patch.patch("builtins.print") as printed:
            code, _, _ = mock.focused_tests(rows, {})
        batches = self._batches()
        self.assertEqual(code, 0)
        self.assertEqual([len(batch) for batch in batches], [2, 2, 1])
        for batch in batches:
            self.assertLessEqual(sum(len(path) + 3 for path in batch), self.PAIR_BUDGET)
        self.assertEqual([path for batch in batches for path in batch], [f"tests::p{i}" for i in range(1, 6)])
        self.assertEqual([call.args[0] for call in printed.call_args_list],
                         [f"HUB FOCUS RUN: -p opi-target-catalog --lib: {count} tests --exact, batch {number}/3"
                          for number, count in ((1, 2), (2, 2), (3, 1))])
        self.calls.clear()
        with patch.patch.object(mock, "EXACT_BATCH_CHARS", self.PAIR_BUDGET - 1):
            mock.focused_tests(rows, {})
        self.assertEqual([len(batch) for batch in self._batches()], [1, 1, 1, 1, 1])
        self.calls.clear()
        with patch.patch("builtins.print") as printed:
            mock.focused_tests(rows, {})
        self.assertEqual(self._batches(), [[f"tests::p{i}" for i in range(1, 6)]])
        self.assertEqual([call.args[0] for call in printed.call_args_list],
                         ["HUB FOCUS RUN: -p opi-target-catalog --lib: 5 tests --exact"])

    def test_a_path_longer_than_the_batch_budget_is_a_batch_of_its_own(self) -> None:
        long = "b" + "x" * self.PAIR_BUDGET
        rows = self._batch_rows("a1", long, "c1")
        with patch.patch.object(mock, "EXACT_BATCH_CHARS", self.PAIR_BUDGET):
            mock.focused_tests(rows, {})
        self.assertEqual(self._batches(), [["tests::a1"], [f"tests::{long}"], ["tests::c1"]])

    def test_a_red_batch_reds_the_result_and_the_next_batch_still_runs(self) -> None:
        rows = self._batch_rows("p1", "p2", "p3")
        red = "test tests::p1 ... FAILED\ntest tests::p2 ... ok\n"
        green = "test tests::p3 ... ok\n"
        self._scripted((101, red), (0, green))
        with patch.patch.object(mock, "EXACT_BATCH_CHARS", self.PAIR_BUDGET):
            code, output, tests = mock.focused_tests(rows, {})
        self.assertEqual(code, 1)
        self.assertEqual(len(self._batches()), 2)
        self.assertEqual(output, red + green)
        self.assertEqual([(t.path, t.outcome) for t in tests],
                         [("tests::p1", "FAILED"), ("tests::p2", "ok"), ("tests::p3", "ok")])

    def test_a_later_batch_that_runs_nothing_fails(self) -> None:
        rows = self._batch_rows("p1", "p2", "p3")
        nothing = "test result: ok. 0 passed; 0 failed\n"
        self._scripted((0, nothing), (0, "test tests::p1 ... ok\ntest tests::p2 ... ok\n"), (0, nothing))
        with self.assertRaises(RuntimeError) as one_batch:
            mock.focused_tests(rows, {})
        self.assertEqual(str(one_batch.exception), "cargo test -p opi-target-catalog --lib ran no test")
        with patch.patch.object(mock, "EXACT_BATCH_CHARS", self.PAIR_BUDGET), \
                self.assertRaisesRegex(RuntimeError, "ran no test, batch 2/2"):
            mock.focused_tests(rows, {})

    def test_every_batch_carries_ignored_when_the_call_has_it(self) -> None:
        rows = self._batch_rows("p1", "p2", "p3")
        with patch.patch.object(mock, "EXACT_BATCH_CHARS", self.PAIR_BUDGET):
            mock.focused_tests(rows, {}, ignored=True)
        runs = [argv for argv in self.calls if "--list" not in argv]
        self.assertEqual(len(runs), 2)
        for argv in runs:
            self.assertIn("--ignored", argv)

    def test_a_feature_target_is_dropped_only_after_the_last_batch(self) -> None:
        rows = self._batch_rows("p1", "p2", "p3", feature="test-support")
        removed: list[int] = []
        with patch.patch.object(mock, "EXACT_BATCH_CHARS", self.PAIR_BUDGET), \
                patch.patch.object(mock.spawn_boundary, "_remove_tree", lambda path: removed.append(len(self.calls))):
            mock.focused_tests(rows, {}, drop_feature_targets=True)
        self.assertEqual(len(self._batches()), 2)
        self.assertEqual(removed, [len(self.calls)])
        for env in self.envs[1:]:
            self.assertEqual(env["CARGO_TARGET_DIR"], str(mock.feature_target("test-support")))


class LinuxInnerTests(unittest.TestCase):
    """mock.linux_inner with the suite and the spawn proof stubbed"""

    def setUp(self) -> None:
        self.focus_seen: list = []
        self.proofs = 0
        self.lines: list[str] = []
        tests = [ev.TestOutcome("hub_shell", "b_test", "FAILED"), ev.TestOutcome("hub_shell", "a_test", "ok")]

        def suite(*, linux, focus=None):
            self.focus_seen.append(focus)
            return ev.ExecutionResult(returncode=1, tests=list(tests))

        def proof():
            self.proofs += 1
            return (1, 1, 1)

        for stub in (patch.patch.object(mock, "workspace_suite", suite),
                     patch.patch.object(mock, "spawn_boundary_proof", proof),
                     patch.patch.object(mock, "describe", lambda proof: "stub"),
                     patch.patch.object(mock, "_print", self.lines.append)):
            stub.start()
            self.addCleanup(stub.stop)

    def test_a_focused_run_lists_every_test_and_skips_the_spawn_proof(self) -> None:
        focus = [registry.BY_ID["hub.session.live-client-kept"]]
        self.assertEqual(mock.linux_inner(focus=focus), 1)
        self.assertEqual(self.focus_seen, [focus])
        self.assertEqual(self.proofs, 0)
        self.assertIn("HUB MOCK LINUX INNER FOCUSED: hub.session.live-client-kept", self.lines)
        tests = [line for line in self.lines if line.startswith("HUB TEST ")]
        self.assertEqual(tests, ["HUB TEST ok hub_shell a_test", "HUB TEST FAILED hub_shell b_test"])

    def test_the_whole_linux_suite_still_runs_the_spawn_proof(self) -> None:
        mock.linux_inner()
        self.assertEqual(self.focus_seen, [None])
        self.assertEqual(self.proofs, 1)

    def test_a_focused_run_fails_when_a_required_identity_or_case_does_not_hold(self) -> None:
        assertion = registry.BY_ID["hub.worker.production-adapter-identity"]
        cases = registry.BY_ID["hub.lifecycle.startup-fails-closed"]
        named = [ev.TestOutcome(*ev.split_reference(req), "ok")
                 for req in assertion.requires + cases.requires if "::" in req]
        identity = "\n".join(req[len("identity:"):] for req in assertion.requires if req.startswith("identity:"))

        def run(identity: str, count: int) -> int:
            self.lines.clear()
            result = ev.ExecutionResult(returncode=0, tests=list(named), identity=identity,
                                        cases={"startup-failures": ev.Case(True, "", count)})
            with patch.patch.object(mock, "workspace_suite", lambda *, linux, focus=None: result):
                return mock.linux_inner(focus=[assertion, cases])

        self.assertEqual(run(identity, 6), 0)
        self.assertIn("HUB PROOF hub.worker.production-adapter-identity: PASS", self.lines)
        self.assertIn("HUB PROOF hub.lifecycle.startup-fails-closed: PASS", self.lines)
        self.assertEqual(run("some other worker 0.0.0", 6), 1)
        self.assertTrue(any(line.startswith("HUB PROOF hub.worker.production-adapter-identity: FAIL identity does not "
                                            "report") for line in self.lines))
        self.assertEqual(run(identity, 5), 1)
        self.assertIn("HUB PROOF hub.lifecycle.startup-fails-closed: FAIL case 'startup-failures' ran 5 < 6",
                      self.lines)


class FailedFullRunTests(unittest.TestCase):
    """The whole suite with cargo's test run failing: everything around cargo
    is stubbed, so no cargo, validator or opi-hub runs"""

    TEST_OUTPUT = ("     Running unittests src/lib.rs (target/debug/deps/b-1a2b3c4d)\n"
                   "test t_ok1 ... ok\n"
                   "test t_ok2 ... ok\n"
                   "test t_ok3 ... ok\n"
                   "test t_fail ... FAILED\n"
                   "test result: FAILED. 3 passed; 1 failed\n")

    def setUp(self) -> None:
        self.lines: list[str] = []
        target = Path(tempfile.mkdtemp(prefix="failed-full-run-"))
        self.addCleanup(shutil.rmtree, target, ignore_errors=True)

        def run(argv, *, env, cwd, **_):
            if argv[:2] == ["cargo", "test"]:
                return subprocess.CompletedProcess(argv, 101, self.TEST_OUTPUT)
            return subprocess.CompletedProcess(argv, 0, "")

        boundary = mock.spawn_boundary
        for stub in (patch.patch.object(mock, "run", lambda argv, **_: ""),
                     patch.patch.object(boundary, "prepare", lambda: None),
                     patch.patch.object(boundary, "print_toolchain", lambda: None),
                     patch.patch.object(boundary, "_run", run),
                     patch.patch.object(boundary, "TARGET", target),
                     patch.patch.object(mock, "_steps", lambda focus: frozenset()),
                     patch.patch.object(mock, "feature_suite", lambda result, worker, *, linux: None),
                     patch.patch.object(mock, "spawn_boundary_proof", lambda: (1, 1, 1, 0)),
                     patch.patch.object(mock, "describe", lambda proof: "stub"),
                     patch.patch.object(mock, "_print", self.lines.append),
                     patch.patch("builtins.print")):
            stub.start()
            self.addCleanup(stub.stop)

    def test_a_failed_full_run_keeps_the_tests_cargo_ran_and_the_one_that_failed(self) -> None:
        result = mock.workspace_suite(linux=True)
        self.assertFalse(result.error, result.error)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(len(result.tests), 4)
        self.assertEqual(ev.failed_tests(result.tests), ["b::t_fail"])
        self.assertEqual(mock.linux_inner(), 1)
        self.assertIn("HUB MOCK LINUX INNER TESTS: 3", self.lines)
        self.assertTrue(any(line.startswith("HUB MOCK LINUX INNER FAILED") and "failed ['b::t_fail']" in line
                            for line in self.lines), self.lines)

    @staticmethod
    def _plain_folder_mode() -> int:
        """The mode a plain new folder gets in the temp folder"""
        with tempfile.TemporaryDirectory() as parent:
            plain = Path(parent, "plain")
            plain.mkdir()
            return plain.stat().st_mode & 0o777

    def _hub_case_folders(self, *, linux: bool) -> tuple[list[Path], list[int]]:
        """The folders the hub-start cases hand the hub, and each one's
        nearest existing parent's mode when it was handed"""
        folders: list[Path] = []
        modes: list[int] = []

        def handed(env) -> None:
            folder = Path(env.get("OPI_HUB_DATA_DIR") or env["XDG_STATE_HOME"])
            folders.append(folder)
            existing = next(path for path in (folder, *folder.parents) if path.exists())
            modes.append(existing.stat().st_mode & 0o777)

        def run(argv, *, env=None, **_):
            if env and "OPI_HUB_DATA_DIR" in env:
                handed(env)
            return ""

        class Stopped:
            returncode = 1

            def poll(self):
                return 1

        def start(hub, env):
            handed(env)
            return Stopped(), None, [], SimpleNamespace(join=lambda timeout: None)

        steps = frozenset({"readiness-smoke", "sigint-stop", "state-lock"})
        with patch.patch.object(mock, "run", run), \
                patch.patch.object(mock, "_start_until_ready", start), \
                patch.patch.object(mock, "host_os", lambda: "linux"), \
                patch.patch.object(mock, "_steps", lambda focus: steps):
            mock.workspace_suite(linux=linux)
        return folders, modes

    def test_the_hub_start_folders_share_a_private_temp_root_removed_after(self) -> None:
        for linux in (True, False):
            with self.subTest(linux=linux):
                folders, modes = self._hub_case_folders(linux=linux)
                self.assertEqual(len(folders), 3)
                roots = {folder.relative_to(tempfile.gettempdir()).parts[0] for folder in folders}
                self.assertEqual(len(roots), 1)
                root = Path(tempfile.gettempdir(), roots.pop())
                self.assertEqual([folder.relative_to(root).parts[0] for folder in folders],
                                 ["hub-smoke", "hub-sigint-stop", "hub-state-lock"])
                self.assertEqual(modes, [0o700 if linux else self._plain_folder_mode()] * 3)
                for folder in folders:
                    self.assertFalse(folder.is_relative_to(mock.spawn_boundary.TARGET))
                self.assertFalse(root.exists())
                self.assertIsNone(mock.hub_case_root)

    def test_a_failed_cargo_command_keeps_its_output_on_the_error(self) -> None:
        boundary = mock.spawn_boundary
        with patch.patch.object(boundary, "_run",
                                lambda argv, *, env, cwd, **_: subprocess.CompletedProcess(argv, 101, "x")):
            with self.assertRaises(boundary.BoundaryError) as raised:
                boundary.cargo("build", "--workspace")
        self.assertEqual(raised.exception.output, "x")
        self.assertEqual(str(raised.exception), "cargo build --workspace exited 101")


class SuiteThreadsTests(unittest.TestCase):
    """The test threads cargo gets, with the same stubs as a
    failed full run, so only the argv of each cargo test call is read"""

    TEST_OUTPUT = FailedFullRunTests.TEST_OUTPUT

    def setUp(self) -> None:
        FailedFullRunTests.setUp(self)  # type: ignore[arg-type]
        self.thread_args: list[list[str]] = []
        stubbed = mock.spawn_boundary._run

        def run(argv, **kwargs):
            if argv[:2] == ["cargo", "test"]:
                self.thread_args.append([a for a in argv if a.startswith("--test-threads")])
            return stubbed(argv, **kwargs)

        stub = patch.patch.object(mock.spawn_boundary, "_run", run)
        stub.start()
        self.addCleanup(stub.stop)

    def test_the_linux_suite_runs_on_4_threads_and_serial_or_windows_on_1(self) -> None:
        for kwargs, threads in (({"linux": True}, "4"), ({"linux": True, "serial": True}, "1"),
                                ({"linux": False}, "1"), ({"linux": False, "serial": True}, "1")):
            self.thread_args.clear()
            result = mock.workspace_suite(**kwargs)
            self.assertFalse(result.error, (kwargs, result.error))
            self.assertEqual(self.thread_args, [[f"--test-threads={threads}"]], kwargs)

    def test_every_cargo_call_of_a_group_run_takes_the_same_threads(self) -> None:
        for serial, threads in ((False, "4"), (True, "1")):
            self.thread_args.clear()
            result = mock.workspace_suite(linux=True, group="libs", chosen=["lib:opi_hub", "doc"], serial=serial)
            self.assertFalse(result.error, result.error)
            self.assertEqual(self.thread_args, [[f"--test-threads={threads}"]] * 2, serial)


class LinuxInnerSerialTests(unittest.TestCase):
    """linux_inner hands serial to the suite only when asked"""

    def setUp(self) -> None:
        self.seen: list[dict] = []

        def suite(**kwargs):
            self.seen.append(kwargs)
            return ev.ExecutionResult(returncode=0, tests=[ev.TestOutcome("hub_shell", "a_test", "ok")])

        for stub in (patch.patch.object(mock, "workspace_suite", suite),
                     patch.patch.object(mock, "spawn_boundary_proof", lambda: (1, 1, 1)),
                     patch.patch.object(mock, "describe", lambda proof: "stub"),
                     patch.patch.object(mock, "_print", lambda line: None)):
            stub.start()
            self.addCleanup(stub.stop)

    def test_linux_inner_passes_serial_only_when_set(self) -> None:
        mock.linux_inner(serial=True)
        mock.linux_inner()
        self.assertEqual([call.get("serial", False) for call in self.seen], [True, False])


class SerialOptionTests(unittest.TestCase):
    """hub_test --serial reaches linux_inner and goes nowhere else"""

    def test_main_forwards_serial_with_and_without_a_group(self) -> None:
        calls: list[dict] = []
        with patch.patch.object(mock, "linux_inner", lambda **kwargs: calls.append(kwargs) or 0):
            for extra in ((), ("--group", "shell")):
                for serial in ((), ("--serial",)):
                    self.assertEqual(hub_test.main(["mock", "--platform", "linux-inner", *extra, *serial]), 0)
        self.assertEqual(calls, [{"group": None, "serial": False}, {"group": None, "serial": True},
                                 {"group": "shell", "serial": False}, {"group": "shell", "serial": True}])

    def test_serial_is_refused_off_a_mock_linux_inner_suite_run(self) -> None:
        for argv in (("static", "--serial"),
                     ("mock", "--serial"),
                     ("mock", "--platform", "linux", "--serial"),
                     ("mock", "--platform", "linux-inner", "--assertion", "hub.catalog.search", "--serial"),
                     ("mock", "--platform", "linux-inner", "--build-only", "--serial")):
            with self.assertRaises(SystemExit, msg=argv), patch.patch("sys.stderr"):
                hub_test.parse_args(list(argv))
        for argv in (("mock", "--platform", "linux-inner", "--serial"),
                     ("mock", "--platform", "linux-inner", "--group", "shell", "--serial")):
            self.assertTrue(hub_test.parse_args(list(argv)).serial, argv)


class WindowsInnerTests(unittest.TestCase):
    """The Windows CI groups with cargo and the hub stubbed: what each cargo
    test call selects, and the lines the split check reads"""

    EVERY = ["bin:opi-hub", "doc", "lib:opi_hub", "lib:opi_protocol", "test:gdb", "test:hub_shell", "test:real_hub",
             "test:rtt_load", "test:soak"]

    def setUp(self) -> None:
        self.lines: list[str] = []
        self.calls: list[list[str]] = []
        self.red = ""  # The program whose run fails
        target = Path(tempfile.mkdtemp(prefix="windows-inner-"))
        self.addCleanup(shutil.rmtree, target, ignore_errors=True)
        boundary = mock.spawn_boundary
        for stub in (patch.patch.object(mock, "run", lambda argv, **_: "READY"),
                     patch.patch.object(mock, "programs", lambda env: list(self.EVERY)),
                     patch.patch.object(mock, "clean_exit_errors", lambda folder: []),
                     patch.patch.object(mock, "discovery_before_ready", lambda hub, env: []),
                     patch.patch.object(mock, "two_shutdowns", lambda hub, env: []),
                     patch.patch.object(mock, "sigint_stop", lambda hub, env: []),
                     patch.patch.object(mock, "sigterm_stop", lambda hub, env: []),
                     patch.patch.object(mock, "ctrl_break_stop", lambda hub, env: []),
                     patch.patch.object(mock, "state_lock", lambda hub, env: []),
                     patch.patch.object(mock, "catalog_startup_failures", lambda hub, env, folder: 6),
                     patch.patch.object(mock, "feature_suite", lambda result, worker, *, linux: None),
                     patch.patch.object(mock.windows_skips, "read", lambda: {"gdb::needs_gdb": "no GDB"}),
                     patch.patch.object(boundary, "prepare", lambda: None),
                     patch.patch.object(boundary, "print_toolchain", lambda: None),
                     patch.patch.object(boundary, "_run", self._cargo),
                     patch.patch.object(boundary, "TARGET", target),
                     patch.patch.object(mock, "_print", self.lines.append),
                     patch.patch("builtins.print")):
            stub.start()
            self.addCleanup(stub.stop)

    def _selected(self, argv: list[str]) -> list[str]:
        """The programs a cargo test call runs: all of them when it names none"""
        flags = argv[:argv.index("--")]
        named = {f"test:{flags[n + 1]}" for n, flag in enumerate(flags) if flag == "--test"}
        chosen = [program for program in self.EVERY
                  if program in named or (program.startswith("lib:") and "--lib" in flags)
                  or (program.startswith("bin:") and "--bins" in flags) or (program == "doc" and "--doc" in flags)]
        return chosen or list(self.EVERY)

    def _cargo(self, argv, *, env, cwd, **_):
        if argv[:2] != ["cargo", "test"]:
            return subprocess.CompletedProcess(argv, 0, "")
        self.calls.append(argv)
        output, code = "", 0
        for program in self._selected(argv):
            red = program == self.red and "--list" not in argv
            code = 101 if red else code
            output += (f"     Running x ({program.rsplit(':', 1)[-1]}-0123456789abcdef)\n"
                       f"test t ... {'FAILED' if red else 'ok'}\n")
        return subprocess.CompletedProcess(argv, code, output)

    def _run_group(self, inner, group: str, host: str) -> tuple[int, str]:
        self.lines.clear()
        self.calls.clear()
        with patch.patch.object(mock, "host_os", lambda: host):
            code = inner(group=group)
        return code, "\n".join(self.lines)

    def test_each_windows_group_lists_and_runs_its_programs_alone(self) -> None:
        for group in mock.GROUPS:
            with self.subTest(group=group):
                code, _ = self._run_group(mock.windows_inner, group, "windows")
                self.assertEqual(code, 0, self.lines)
                listed = [argv for argv in self.calls if "--list" in argv]
                ran = [argv for argv in self.calls if "--list" not in argv]
                expected = mock.group_programs(group, self.EVERY)
                self.assertLess(len(expected), len(self.EVERY))
                for calls in (listed, ran):
                    self.assertEqual(sorted(p for argv in calls for p in self._selected(argv)), expected)
                for argv in ran:
                    self.assertIn("--no-fail-fast", argv[:argv.index("--")])
                    self.assertEqual(argv[argv.index("--") + 1:],
                                     ["--test-threads=1", "--exact", "--skip", "needs_gdb"])

    def test_the_four_windows_groups_print_what_the_split_check_reads(self) -> None:
        logs = {f"hub-{group}.log": self._run_group(mock.windows_inner, group, "windows")[1] for group in mock.GROUPS}
        needs = {"tests": {"result": "success"}}
        self.assertEqual(ci_split.problems(needs, self.EVERY, logs, windows=True), [])

    def test_a_red_program_reds_its_windows_group_and_the_next_call_still_runs(self) -> None:
        self.red = "test:real_hub"
        code, text = self._run_group(mock.windows_inner, "rest", "windows")
        self.assertEqual(code, 1)
        self.assertIn("HUB MOCK WINDOWS INNER FAILED: exit 1, failed ['real_hub::t']", text)
        self.assertIn("--doc", self.calls[-1])

    def test_a_linux_group_run_takes_no_windows_option(self) -> None:
        code, text = self._run_group(mock.linux_inner, "rest", "linux")
        self.assertEqual(code, 0, text)
        self.assertIn("HUB MOCK LINUX INNER PASS", text)
        for argv in self.calls:
            self.assertFalse({"--list", "--no-fail-fast", "--exact", "--skip"} & set(argv), argv)

    def test_windows_inner_takes_one_group_and_nothing_else(self) -> None:
        inner = ("mock", "--platform", "windows-inner")
        for argv in (inner, (*inner, "--group", "nope"), (*inner, "--build-only"),
                     (*inner, "--group", "gdb", "--build-only"), (*inner, "--group", "gdb", "--serial"),
                     (*inner, "--group", "gdb", "--area", "session"),
                     (*inner, "--group", "gdb", "--check", "mock-host-windows"),
                     (*inner, "--group", "gdb", "--assertion", "hub.catalog.search"),
                     ("static", "--platform", "windows-inner", "--group", "gdb"),
                     ("mock", "--platform", "windows", "--group", "gdb"),
                     ("mock", "--platform", "linux", "--group", "gdb"), ("mock", "--group", "gdb")):
            with self.subTest(argv=argv), self.assertRaises(SystemExit), patch.patch("sys.stderr"):
                hub_test.parse_args(list(argv))
        with patch.patch.object(mock, "windows_inner", side_effect=[7]) as run:
            self.assertEqual(hub_test.main([*inner, "--group", "gdb"]), 7)
        run.assert_called_once_with("gdb")


class BuiltBinaryTests(unittest.TestCase):
    """The one rule for cargo's target folder and a binary built under it"""

    def test_a_built_binary_is_under_the_debug_folder_with_the_host_suffix(self) -> None:
        expected = Path("t") / "debug" / ("n.exe" if os.name == "nt" else "n")
        self.assertEqual(mock.spawn_boundary.built_binary(Path("t"), "n"), expected)

    def test_the_target_folder_is_cargo_target_dir_unless_it_is_empty_or_unset(self) -> None:
        root = Path("r")
        with patch.patch.dict(os.environ, {"CARGO_TARGET_DIR": ""}):
            self.assertEqual(mock.spawn_boundary.target_dir(root), root / "target")
            del os.environ["CARGO_TARGET_DIR"]
            self.assertEqual(mock.spawn_boundary.target_dir(root), root / "target")
            os.environ["CARGO_TARGET_DIR"] = "elsewhere"
            self.assertEqual(mock.spawn_boundary.target_dir(root), Path("elsewhere"))


class FailedCommandOutputTests(unittest.TestCase):
    """A failed command's own output reaches the summary: the Linux run read
    from the inner run, and a static cargo step"""

    INNER = ("     Running unittests src/lib.rs (target/debug/deps/b-1a2b3c4d)\n"
             "test t_ok1 ... ok\n"
             "test t_ok2 ... ok\n"
             "test t_ok3 ... ok\n"
             "test t_fail ... FAILED\n"
             "test result: FAILED. 3 passed; 1 failed\n"
             "HUB CASE c-one: FAIL 2 lost\n"
             "HUB IDENTITY: inner-identity\n")

    FOCUSED_INNER = ("HUB MOCK LINUX INNER FOCUSED: hub.worker.ipc-forwarder-links\n"
                     "     Running tests/soak.rs (target/debug/deps/soak-1a2b3c4d)\n"
                     "test forwarder::each_placed_program_is_a_link_of_its_original ... {outcome}\n"
                     "HUB PROOF hub.worker.ipc-forwarder-links: PASS\n"
                     "HUB MOCK LINUX INNER PASS\n")

    def linux_suite(self, host: str, output: str, focus: list | None = None, argvs: list | None = None):
        def failing_run(argv, **_):
            if argvs is not None:
                argvs.append(argv)
            raise mock.spawn_boundary.BoundaryError("x exited 1", output)

        with patch.patch.object(mock, "host_os", lambda: "windows" if host == "nt" else "linux"), \
                patch.patch.object(mock, "run", failing_run):
            return mock.linux_suite(focus=focus)

    def test_a_focused_linux_run_names_each_assertion_to_the_inner_run(self) -> None:
        focus = [registry.BY_ID["hub.worker.ipc-forwarder-links"], registry.BY_ID["hub.session.live-client-kept"]]
        inner = [sys.executable, "tools/hub_test.py", "mock", "--platform", "linux-inner"]
        for host, given, expected in (("posix", focus, inner + ["--assertion", focus[0].id, "--assertion", focus[1].id]),
                                      ("posix", None, inner)):
            with self.subTest(host=host, focused=given is not None):
                argvs: list = []
                self.linux_suite(host, self.INNER, focus=given, argvs=argvs)
                self.assertEqual(argvs, [expected])

    def test_execute_hands_the_focus_to_the_linux_suite(self) -> None:
        seen: list = []
        focus = [registry.BY_ID["hub.worker.ipc-forwarder-links"]]
        with patch.patch.object(mock, "linux_suite", lambda focus=None: seen.append(focus) or ev.ExecutionResult()):
            mock.execute("linux-suite", SimpleNamespace(focus=focus))
        self.assertEqual(seen, [focus])

    def test_a_focused_linux_log_passes_or_fails_the_row(self) -> None:
        links = "hub.worker.ipc-forwarder-links"
        for outcome, code, proof, verdict in (("ok", 0, f"PROOF {links}: PASS", "HUB RUN PASS"),
                                              ("FAILED", 1, f"PROOF {links}: FAIL", "HUB RUN FAILED")):
            argvs: list = []

            def run(argv, **_):
                argvs.append(argv)
                output = self.FOCUSED_INNER.format(outcome=outcome)
                if code:
                    raise mock.spawn_boundary.BoundaryError("inner exited 1", output)
                return output

            with self.subTest(outcome=outcome), patch.patch.object(mock, "host_os", lambda: "linux"), \
                    patch.patch.object(mock, "run", run):
                exit_code, output = _run_on("linux", "mock", "--assertion", links)
                self.assertEqual(exit_code, code, output)
                self.assertIn("HUB FOCUS: 1 named tests", output)
                self.assertIn(proof, output)
                self.assertTrue(any(line.startswith(verdict) for line in output.splitlines()), output)
                self.assertEqual(argvs[-1][-2:], ["--assertion", links])

    def test_a_failed_linux_run_keeps_its_tests_cases_and_identity(self) -> None:
        result = self.linux_suite("posix", self.INNER)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(len(result.tests), 4)
        self.assertEqual(ev.failed_tests(result.tests), ["b::t_fail"])
        self.assertEqual(list(result.cases), ["c-one"])
        self.assertFalse(result.cases["c-one"].passed)
        self.assertEqual(result.identity, "inner-identity")

    def test_a_linux_run_on_windows_is_refused_and_runs_nothing(self) -> None:
        argvs: list = []
        result = self.linux_suite("nt", self.INNER, argvs=argvs)
        self.assertEqual(argvs, [])
        self.assertEqual(result.tests, [])
        self.assertEqual(result.cases, {})
        self.assertIn("Linux host", result.error)
        self.assertIn("nothing ran", result.error)
        verdict = ev.evaluate(registry.BY_ID["hub.workspace.suite-linux"], result)
        self.assertFalse(verdict.ok)
        self.assertTrue(verdict.detail.startswith("execution failed: the Linux suite runs on a Linux host"),
                        verdict.detail)

    def test_a_failed_static_cargo_step_keeps_its_output_or_its_reason(self) -> None:
        boundary = static.spawn_boundary
        for error, expected in ((boundary.BoundaryError("m", "o"), "o"), (boundary.BoundaryError("m"), "m")):
            def cargo(*args, error=error):
                raise error

            with self.subTest(expected=expected), patch.patch.object(boundary, "cargo", cargo):
                result = static.controlled_cargo("build", "--workspace")
                self.assertEqual(result.output, expected)
                self.assertEqual(result.returncode, 1)

    def test_a_failed_command_keeps_its_output_and_its_message(self) -> None:
        with patch.patch.object(mock.subprocess, "run",
                                lambda argv, **_: subprocess.CompletedProcess(argv, 3, "x")), \
                redirect_stdout(io.StringIO()):
            with self.assertRaises(RuntimeError) as raised:
                mock.run(["a", "b"])
        self.assertEqual(str(raised.exception), "a b exited 3")
        self.assertEqual(raised.exception.output, "x")

    def test_a_failed_command_names_its_last_output_line(self) -> None:
        clean = registry.BY_ID["hub.workspace.format-clean"]
        verdict = ev.evaluate(clean, ev.ExecutionResult(output="checking\nno vendored crates\n", returncode=1))
        self.assertFalse(verdict.ok)
        self.assertIn("exit 1: no vendored crates", verdict.detail)
        verdict = ev.evaluate(clean, ev.ExecutionResult(output="start\n" + "x" * 300 + "\n\n", returncode=1))
        self.assertIn("exit 1: " + "x" * 200, verdict.detail)
        self.assertNotIn("x" * 201, verdict.detail)

    def test_a_silent_failure_names_the_exit_code_alone_and_a_pass_keeps_its_text(self) -> None:
        clean = registry.BY_ID["hub.workspace.format-clean"]
        verdict = ev.evaluate(clean, ev.ExecutionResult(output="\n  \n", returncode=2))
        self.assertFalse(verdict.ok)
        self.assertEqual(verdict.detail, "exit 2")
        verdict = ev.evaluate(clean, ev.ExecutionResult(output="checking\nall formatted\n", returncode=0))
        self.assertTrue(verdict.ok, verdict.detail)
        self.assertEqual(verdict.detail, "exit 0, 0 output rules held")


def _run_on(host: str, *argv: str) -> tuple[int, str]:
    output = io.StringIO()
    with patch.patch.object(hub_test, "host_os", return_value=host), redirect_stdout(output):
        code = hub_test.main(list(argv))
    return code, output.getvalue()


def _windows_only(check: str) -> list[str]:
    return [a.id for a in registry.ASSERTIONS if a.owner == check and a.platforms == ("windows",)]


def _linux_only(check: str) -> list[str]:
    # Linux-only rows a Windows host runs itself, outside the Linux suite
    return [a.id for a in registry.ASSERTIONS
            if a.owner == check and a.platforms == ("linux",) and registry.runs_on(a, "windows") == "windows"]


class HostOsTests(unittest.TestCase):
    def test_a_linux_host_names_each_windows_only_assertion_and_judges_the_rest(self) -> None:
        passing = ev.Verdict(True, "PASS")
        for check, invalid, judged in (("mock-host-windows", 10, 275), ("static-tooling", 3, 18)):
            module = {"mock": mock}.get(registry.CHECK_SPECS[check][0], static)
            with patch.patch.object(module, "execute", return_value=ev.ExecutionResult()) as execute, \
                    patch.patch.object(hub_test.ev, "evaluate", return_value=passing):
                code, out = _run_on("linux", registry.CHECK_SPECS[check][0], "--check", check)
            ids = _windows_only(check)
            self.assertEqual(len(ids), invalid, check)
            lines = out.splitlines()
            for assertion_id in ids:
                self.assertEqual([line for line in lines if line.startswith(f"PROOF {assertion_id}:")],
                                 [f"PROOF {assertion_id}: INVALID host linux"], check)
            self.assertIn(f"HUB ASSERTIONS PASSED: {judged}/{judged}", lines, check)
            self.assertIn(f"HUB ASSERTIONS INVALID: {invalid} on this linux host", lines, check)
            self.assertEqual(lines[-1], "HUB RUN PASS", check)
            self.assertEqual(code, 0, check)
            needed = {a.execution for a in registry.ASSERTIONS if a.owner == check and a.id not in ids}
            self.assertEqual({call.args[0] for call in execute.call_args_list}, needed, check)

    def test_a_run_with_nothing_judged_on_this_host_is_invalid(self) -> None:
        self.enterContext(_windows_only_check())
        for check, invalid in (("x-windows-mock", 2),):
            module = mock
            with patch.patch.object(module, "execute") as execute:
                code, out = _run_on("linux", registry.CHECK_SPECS[check][0], "--check", check)
            ids = _windows_only(check)
            self.assertEqual(len(ids), invalid, check)
            lines = out.splitlines()
            self.assertEqual([line for line in lines if line.startswith("PROOF ")],
                             [f"PROOF {assertion_id}: INVALID host linux" for assertion_id in ids], check)
            self.assertEqual(lines[-1], "HUB RUN INVALID: no selected assertion can be judged on this linux host",
                             check)
            self.assertNotIn("HUB RUN PASS", lines, check)
            self.assertFalse(any(line.startswith("HUB CASES") for line in lines), check)
            execute.assert_not_called()
            self.assertEqual(code, 3, check)
        self.assertEqual(_windows_only("mock-real-gdb"), [])
        with patch.patch.object(mock, "execute") as execute:
            _, out = _run_on("linux", "mock", "--check", "mock-real-gdb")
        self.assertNotIn("PROOF hub.gdb.real-gdb: INVALID host linux", out.splitlines())
        self.assertFalse(any(line.startswith("HUB RUN INVALID") for line in out.splitlines()), out)
        execute.assert_called()

    def test_a_windows_host_selects_and_prints_as_before(self) -> None:
        with patch.patch.object(hub_test, "host_os", return_value="windows"):
            for check, (type_, *_) in registry.CHECK_SPECS.items():
                self.assertEqual(_select(type_, "--check", check), registry.select(type_, owner=check), check)
            self.assertEqual(_select("mock"), registry.select("mock", owner="mock-host-windows"))
        for check, (type_, *_) in registry.CHECK_SPECS.items():
            code, out = _run_on("windows", type_, "--check", check, "--list")
            self.assertEqual(code, 0, check)
            self.assertEqual([line for line in out.splitlines() if "INVALID" in line],
                             [f"PROOF {a}: INVALID host windows" for a in _linux_only(check)], check)
        self.assertEqual(_linux_only("static-tooling"), ["hub.tooling.kill-bound-posix-self-test"])

    def test_the_mock_default_follows_the_host(self) -> None:
        for host in ("windows", "linux"):
            with patch.patch.object(hub_test, "host_os", return_value=host):
                self.assertEqual(_select("mock"), _select("mock", "--platform", host), host)
                code, out = _run_on(host, "mock", "--list")
                self.assertEqual(code, 0, host)
                self.assertNotIn("INVALID", out, host)

    def test_a_windows_only_assertion_named_on_linux_is_refused_with_the_host(self) -> None:
        windows_only = "hub.lifecycle.start-variable-any-case-windows"
        with patch.patch.object(hub_test, "host_os", return_value="linux"):
            with self.assertRaises(hub_test.SelectionError) as raised:
                _select("mock", "--assertion", windows_only)
        self.assertIn("pass --platform windows; this host is linux", str(raised.exception))
        with patch.patch.object(hub_test, "host_os", return_value="windows"):
            self.assertEqual([a.id for a in _select("mock", "--assertion", windows_only)], [windows_only])
            with self.assertRaises(hub_test.SelectionError) as raised:
                _select("mock", "--assertion", "hub.workspace.suite-linux")
        self.assertIn("pass --platform linux", str(raised.exception))
        self.assertNotIn("this host is", str(raised.exception))

    def test_the_host_os_comes_from_the_running_system(self) -> None:
        for name, platform, expected in (("nt", "win32", "windows"), ("posix", "linux", "linux"),
                                         ("posix", "darwin", "darwin")):
            # Stand-ins for os and sys since a global os.name breaks Path
            with patch.patch.object(ev, "os", SimpleNamespace(name=name)), \
                    patch.patch.object(ev, "sys", SimpleNamespace(platform=platform)):
                self.assertEqual(hub_test.host_os(), expected, platform)

    def test_the_tooling_self_test_runs_the_powershell_script_on_windows(self) -> None:
        class Stop(Exception):
            pass

        for host, shell in (("windows", "powershell"), ("linux", "bash")):
            calls = []

            def recording_run(argv, **_):
                calls.append(argv)
                raise Stop

            with self.subTest(host=host), patch.patch.object(static, "host_os", lambda host=host: host), \
                    patch.patch.object(static, "run", recording_run):
                with self.assertRaises(Stop):
                    static.tooling_selftests()
                self.assertEqual(calls[0][0], shell)
                self.assertEqual("tools/run_checks.ps1" in calls[0], host == "windows")
        for module in (static, mock):
            self.assertNotIn("os.name", Path(module.__file__).read_text(encoding="utf-8"), module.__name__)

    def test_a_hardware_assertion_is_judged_from_any_host(self) -> None:
        rig = registry.Assertion("hub.x.rig", "x", "mock", ("hardware",), "x-rig", "procedure-pass", ("x",),
                                 "long", None)
        linux_suite = registry.BY_ID["hub.workspace.suite-linux"]
        both = registry.BY_ID["hub.catalog.search"]
        for host in ("windows", "linux"):
            self.assertIsNone(registry.runs_on(rig, host))
            self.assertEqual(registry.runs_on(linux_suite, host), "linux")
            self.assertEqual(registry.runs_on(both, host), host)

    def test_the_json_report_lists_the_assertions_this_host_cannot_run(self) -> None:
        passing = ev.Verdict(True, "PASS")
        windows_only = _windows_only("mock-host-windows")
        for host, invalid in (("linux", windows_only), ("windows", None)):
            with tempfile.TemporaryDirectory(prefix="opi-hub-json-") as temporary:
                report = Path(temporary) / "run.json"
                with patch.patch.object(mock, "execute", return_value=ev.ExecutionResult()), \
                        patch.patch.object(hub_test.ev, "evaluate", return_value=passing):
                    code, _ = _run_on(host, "mock", "--check", "mock-host-windows", "--json", str(report))
                data = json.loads(report.read_bytes())
            self.assertEqual(code, 0, host)
            self.assertEqual(data.get("invalid"), invalid, host)
            judged = {a.id for a in registry.ASSERTIONS if a.owner == "mock-host-windows"} - set(invalid or ())
            self.assertEqual(set(data["assertions"]), judged, host)


class ProbeRsConfinedTests(unittest.TestCase):
    """The probe_rs guard reads the catalog error file"""

    CONFINED = registry.BY_ID["hub.worker.probe-rs-confined"]
    CATALOG_ERRORS = "crates/opi-target-catalog/src/error.rs"

    def copied_root(self, temp: str) -> Path:
        root = Path(temp)
        (root / self.CATALOG_ERRORS).parent.mkdir(parents=True)
        shutil.copyfile(static.ROOT / self.CATALOG_ERRORS, root / self.CATALOG_ERRORS)
        return root

    def test_the_confinement_verdict_passes_at_base_with_the_catalog_error_file(self) -> None:
        verdict = ev.evaluate(self.CONFINED, static.probe_rs_confined())
        self.assertTrue(verdict.ok, verdict.detail)
        self.assertEqual(verdict.count, 1)

    def test_a_probe_rs_name_in_the_catalog_error_file_fails_the_verdict(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = self.copied_root(temp)
            errors = root / self.CATALOG_ERRORS
            errors.write_text(errors.read_text(encoding="utf-8") + "use probe_rs::config::RegistryError;\n",
                              encoding="utf-8")
            verdict = ev.evaluate(self.CONFINED, static.probe_rs_confined(root))
            self.assertFalse(verdict.ok)
            self.assertIn("error.rs", verdict.detail)

    def test_a_missing_catalog_error_file_fails_the_verdict(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = self.copied_root(temp)
            (root / self.CATALOG_ERRORS).unlink()
            verdict = ev.evaluate(self.CONFINED, static.probe_rs_confined(root))
            self.assertFalse(verdict.ok)
            self.assertIn("missing", verdict.detail)


class CollectorTests(unittest.TestCase):
    """The tooling collector names every test with its own outcome"""

    def test_the_collector_names_every_test_with_its_outcome(self) -> None:
        # Planted here so the module run never loads its failures
        class Planted(unittest.TestCase):
            def test_one_subtest_passes_then_two_fail(self) -> None:
                with self.subTest(step=0):
                    pass
                with self.subTest(step=1):
                    self.fail("first")
                with self.subTest(step=2):
                    self.fail("second")

            def test_every_subtest_passes(self) -> None:
                for step in range(2):
                    with self.subTest(step=step):
                        pass

            def test_plain_pass(self) -> None:
                pass

            @unittest.expectedFailure
            def test_expected_failure(self) -> None:
                self.fail("expected")

            @unittest.expectedFailure
            def test_unexpected_success(self) -> None:
                pass

            def test_a_subtest_skips(self) -> None:
                with self.subTest(step=0):
                    pass
                with self.subTest(step=1):
                    self.skipTest("planted")

            def test_a_subtest_fails_then_one_skips(self) -> None:
                with self.subTest(step=0):
                    self.fail("kept")
                with self.subTest(step=1):
                    self.skipTest("later")

        collector = ev._Collector()
        unittest.defaultTestLoader.loadTestsFromTestCase(Planted).run(collector)
        cases = collector.cases
        self.assertEqual(sorted(cases), sorted([
            "test_one_subtest_passes_then_two_fail", "test_every_subtest_passes", "test_plain_pass",
            "test_expected_failure", "test_unexpected_success", "test_a_subtest_skips",
            "test_a_subtest_fails_then_one_skips"]))
        first = cases["test_one_subtest_passes_then_two_fail"]
        self.assertFalse(first.passed)
        self.assertIn("first", first.detail)
        self.assertNotIn("second", first.detail)
        self.assertEqual((cases["test_unexpected_success"].passed, cases["test_unexpected_success"].detail),
                         (False, "unexpected success"))
        self.assertEqual((cases["test_a_subtest_skips"].passed, cases["test_a_subtest_skips"].detail),
                         (False, "skipped: planted"))
        kept = cases["test_a_subtest_fails_then_one_skips"]
        self.assertFalse(kept.passed)
        self.assertIn("kept", kept.detail)
        self.assertNotIn("later", kept.detail)
        for name in ("test_every_subtest_passes", "test_plain_pass", "test_expected_failure"):
            self.assertTrue(cases[name].passed, name)
        self.assertEqual(collector.testsRun, len(cases))
        self.assertEqual(len(collector.failures), 3)
        self.assertEqual(len(collector.expectedFailures), 1)
        self.assertEqual(len(collector.unexpectedSuccesses), 1)


if __name__ == "__main__":
    unittest.main()
