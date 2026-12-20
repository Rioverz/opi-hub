"""Self-tests of spawn_boundary.deny_errors and advisory_errors

Run from opi-hub/tools: py -3 -m unittest hub_tests.test_deny_probe -v
prepare, _run and STATE are replaced, and CONTROLLED_HOME for the
advisory tests, so no cargo, git or toolchain step runs, the probe config and the
advisory database folder live in a temporary directory and deny.toml is only read
"""
from __future__ import annotations

import contextlib
import io
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import spawn_boundary  # noqa: E402 - needs tools/ on sys.path (insert above)

# Output shapes from real cargo-deny 0.20.2 runs in the controlled env
USAGE_ERROR = (
    "error: unexpected argument '--config' found\n"
    "\n"
    "Usage: cargo-deny check [OPTIONS] [WHICH]...\n"
    "\n"
    "For more information, try '--help'.\n"
)
BAN_LINE = "error[not-allowed]: crate 'tokio = 1.53.1' is not explicitly allowed"
GRAPH_ONLY = (
    "├── tokio-macros v2.6.0\n"
    "├── tokio-tungstenite v0.28.0\n"
    "bans FAILED\n"
)
BANNED = BAN_LINE + "\n" + GRAPH_ONLY
LICENCE_REJECTED = (
    "error[rejected]: failed to satisfy license requirements\n"
    "   ┌─ serialport-4.10.1/Cargo.toml:37:12\n"
    "licenses FAILED\n"
)
# cargo-deny exits 2 for a usage error and for a ban alike
DENY_ERROR_EXIT = 2
NOT_BANNED = f"cargo-deny probe exited {DENY_ERROR_EXIT} without banning tokio"
LISTED = '    "tokio",\n'


def _planted_root(state: Path, deny_text: str) -> Path:
    """Repo root under state holding deny_text as deny.toml"""
    root = state / "root"
    root.mkdir()
    (root / "deny.toml").write_text(deny_text, encoding="utf-8")
    # The controlled env reads the pinned toolchain from the same root
    toolchain = spawn_boundary.ROOT / "rust-toolchain.toml"
    (root / toolchain.name).write_bytes(toolchain.read_bytes())
    return root


class DenyProbeTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory(prefix="opi-deny-probe-")
        self.addCleanup(temporary.cleanup)
        self.state = Path(temporary.name)
        self.calls: list[list[str]] = []
        self.real = subprocess.CompletedProcess([], 0, "bans ok\n")
        self.probe = subprocess.CompletedProcess([], 0, "")
        self.licences = subprocess.CompletedProcess([], 0, "licenses ok\n")
        for name, value in (("prepare", mock.MagicMock()), ("_run", self._fake_run), ("STATE", self.state)):
            patcher = mock.patch.object(spawn_boundary, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def _fake_run(self, argv, *args, **kwargs) -> subprocess.CompletedProcess:
        argv = [str(part) for part in argv]
        self.calls.append(argv)
        if "--config" in argv:
            result = self.probe
        elif argv[-1] == "licenses":
            result = self.licences
        else:
            result = self.real
        return subprocess.CompletedProcess(argv, result.returncode, result.stdout)

    def _probe_returns(self, code: int, stdout: str) -> list[str]:
        self.probe = subprocess.CompletedProcess([], code, stdout)
        return spawn_boundary.deny_errors()

    def _probe_argv(self) -> list[str]:
        probes = [argv for argv in self.calls if "--config" in argv]
        self.assertEqual(len(probes), 1, self.calls)
        return probes[0]

    def test_usage_error_is_not_a_ban(self) -> None:
        errors = self._probe_returns(DENY_ERROR_EXIT, USAGE_ERROR)
        self.assertEqual(len(errors), 1, errors)
        self.assertTrue(errors[0].startswith(NOT_BANNED), errors)
        self.assertIn("unexpected argument '--config' found", errors[0])

    def test_accepted_probe_is_an_error(self) -> None:
        errors = self._probe_returns(0, "bans ok\n")
        self.assertEqual(errors, ["cargo-deny accepted a graph containing an unlisted crate"])

    def test_graph_lines_naming_other_tokio_crates_are_not_a_ban(self) -> None:
        errors = self._probe_returns(DENY_ERROR_EXIT, GRAPH_ONLY)
        self.assertEqual(len(errors), 1, errors)
        self.assertTrue(errors[0].startswith(NOT_BANNED), errors)

    def test_ban_line_for_the_planted_crate_passes(self) -> None:
        self.assertEqual(self._probe_returns(DENY_ERROR_EXIT, BANNED), [])

    def test_probe_puts_config_before_check_and_drops_only_tokio(self) -> None:
        self._probe_returns(DENY_ERROR_EXIT, BANNED)
        argv = self._probe_argv()
        self.assertEqual(argv[:3], ["cargo", "deny", "--frozen"], argv)
        config = argv.index("--config")
        self.assertLess(config, argv.index("check"), argv)
        self.assertEqual(argv[-2:], ["check", "bans"], argv)
        probe = Path(argv[config + 1])
        self.assertEqual(probe.parent, self.state, argv)
        text = probe.read_text(encoding="utf-8")
        self.assertNotIn(LISTED, text)
        self.assertIn('    "tokio-macros",\n', text)
        self.assertIn('    "tokio-tungstenite",\n', text)
        real = (spawn_boundary.ROOT / "deny.toml").read_text(encoding="utf-8")
        self.assertEqual(real.count(LISTED), 1)
        self.assertEqual(text, real.replace(LISTED, ""))

    def test_failed_real_check_is_reported(self) -> None:
        self.real = subprocess.CompletedProcess([], 1, "error[banned]: something\nbans FAILED\n")
        errors = self._probe_returns(DENY_ERROR_EXIT, BANNED)
        self.assertEqual(len(errors), 1, errors)
        self.assertTrue(errors[0].startswith("cargo-deny bans failed:\n"), errors)
        self.assertIn(["cargo", "deny", "--frozen", "check", "bans"], self.calls)

    def test_failed_licence_check_is_reported(self) -> None:
        self.licences = subprocess.CompletedProcess([], 4, LICENCE_REJECTED)
        errors = self._probe_returns(DENY_ERROR_EXIT, BANNED)
        self.assertEqual(len(errors), 1, errors)
        self.assertTrue(errors[0].startswith("cargo-deny licenses failed:\n"), errors)
        self.assertIn("serialport", errors[0])
        self.assertIn(["cargo", "deny", "--frozen", "check", "licenses"], self.calls)

    def test_allowlist_without_the_probe_crate_is_reported(self) -> None:
        real = (spawn_boundary.ROOT / "deny.toml").read_text(encoding="utf-8")
        root = _planted_root(self.state, real.replace(LISTED, ""))
        with mock.patch.object(spawn_boundary, "ROOT", root):
            errors = self._probe_returns(DENY_ERROR_EXIT, BANNED)
        self.assertEqual(errors, ["deny.toml no longer lists tokio; update the allowlist self-check"])
        self.assertEqual([argv for argv in self.calls if "--config" in argv], [])


# Advisory output shapes from real cargo-deny 0.20.2 runs
ADVISORY_REPORTED = (
    "error[unmaintained]: bincode is unmaintained, consider switching to an alternative\n"
    "   ├ ID: RUSTSEC-2025-0141\n"
    "advisories FAILED\n"
)
FETCH_FAILED = "[ERROR] failed to fetch database: failed to connect\n"
DATABASE_DATE = "2026-11-20T09:00:00+00:00"
PARTIAL_FETCH = "Fetching advisory database\n"
IGNORE_START = '    { id = "RUSTSEC-2025-0141"'
FETCH = ["cargo", "deny", "--locked", "fetch", "db"]
ADVISORY_CHECK = ["cargo", "deny", "--frozen", "check", "advisories"]


class AdvisoryTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory(prefix="opi-advisory-probe-")
        self.addCleanup(temporary.cleanup)
        self.state = Path(temporary.name)
        self.home = self.state / "cargo-home"
        self.database = self.home / "advisory-dbs" / "advisory-db-x"
        self.calls: list[tuple[list[str], str, int | None]] = []
        self.fetch = (0, "Fetched advisory database\n")
        self.fetch_times_out = False
        self.check = (0, "advisories ok\n")
        self.probe = (1, ADVISORY_REPORTED)
        self.git = (0, DATABASE_DATE + "\n")
        self.enterContext(mock.patch.object(spawn_boundary, "prepare", mock.MagicMock()))
        self.enterContext(mock.patch.object(spawn_boundary, "_run", self._fake_run))
        self.enterContext(mock.patch.object(spawn_boundary, "STATE", self.state))
        self.enterContext(mock.patch.object(spawn_boundary, "CONTROLLED_HOME", self.home))

    def _fake_run(self, argv, *, env, cwd, timeout=None) -> subprocess.CompletedProcess:
        argv = [str(part) for part in argv]
        self.calls.append((argv, env.get("CARGO_HOME", ""), timeout))
        if argv[0] == "git":
            code, stdout = self.git
        elif "fetch" in argv:
            if self.fetch_times_out:
                raise subprocess.TimeoutExpired(argv, timeout, output=PARTIAL_FETCH)
            code, stdout = self.fetch
            if code == 0:
                (self.database / ".git").mkdir(parents=True, exist_ok=True)
        elif "--config" in argv:
            code, stdout = self.probe
        else:
            code, stdout = self.check
        return subprocess.CompletedProcess(argv, code, stdout)

    def _advisories(self) -> tuple[list[str], str]:
        printed = io.StringIO()
        with contextlib.redirect_stdout(printed):
            errors = spawn_boundary.advisory_errors()
        return errors, printed.getvalue()

    def _cargo_calls(self) -> list[list[str]]:
        return [argv for argv, _, _ in self.calls if argv[0] == "cargo"]

    def _probe_argv(self) -> list[str]:
        return ["cargo", "deny", "--frozen", "--config", str(self.state / "advisory-probe.toml"), "check",
                "advisories"]

    def _fail_fetch(self) -> None:
        self.fetch = (1, FETCH_FAILED)

    def test_fetched_database_is_checked_frozen(self) -> None:
        errors, printed = self._advisories()
        self.assertEqual(errors, [])
        self.assertEqual(self._cargo_calls(), [FETCH, ADVISORY_CHECK, self._probe_argv()])
        cargo = [call for call in self.calls if call[0][0] == "cargo"]
        self.assertEqual([home for _, home, _ in cargo], [str(self.home)] * 3)
        self.assertEqual([timeout for _, _, timeout in cargo], [60, None, None])
        self.assertIn(f"ADVISORIES database of {DATABASE_DATE}\n", printed)

    def test_failed_fetch_with_a_kept_database_checks_offline_and_prints_its_date(self) -> None:
        (self.database / ".git").mkdir(parents=True)
        self._fail_fetch()
        errors, printed = self._advisories()
        self.assertEqual(errors, [])
        self.assertEqual(self._cargo_calls(), [FETCH, ADVISORY_CHECK, self._probe_argv()])
        self.assertIn(f"ADVISORIES OFFLINE: fetch failed, checking the kept database of {DATABASE_DATE}\n", printed)
        git = [argv for argv, _, _ in self.calls if argv[0] == "git"]
        self.assertEqual(git, [["git", "-C", str(self.database), "show", "-s", "--format=%cI", "HEAD"]])

    def test_failed_fetch_with_no_database_is_an_error_with_the_fetch_text(self) -> None:
        (self.home / "advisory-dbs").mkdir(parents=True)
        (self.home / "advisory-dbs" / "db.lock").write_text("", encoding="utf-8")
        self._fail_fetch()
        errors, _ = self._advisories()
        self.assertEqual(errors, [f"advisory database fetch failed and none is kept:\n{FETCH_FAILED}"])
        self.assertEqual(self._cargo_calls(), [FETCH])

    def test_timed_out_fetch_counts_as_a_failed_fetch(self) -> None:
        self.fetch_times_out = True
        errors, _ = self._advisories()
        self.assertEqual(errors, [
            f"advisory database fetch failed and none is kept:\ntimed out after 60 s\n{PARTIAL_FETCH}"
        ])
        self.assertEqual(self._cargo_calls(), [FETCH])

    def test_unreadable_database_date_prints_date_unknown(self) -> None:
        self.git = (1, "")
        errors, printed = self._advisories()
        self.assertEqual(errors, [])
        self.assertIn("ADVISORIES database of date unknown\n", printed)
        self.assertEqual(self._cargo_calls(), [FETCH, ADVISORY_CHECK, self._probe_argv()])

    def test_failed_advisory_check_is_reported_with_its_output(self) -> None:
        self.check = (1, ADVISORY_REPORTED)
        errors, _ = self._advisories()
        self.assertEqual(errors, [f"cargo-deny advisories failed:\n{ADVISORY_REPORTED}"])

    def test_advisory_probe_drops_exactly_the_one_ignore(self) -> None:
        self._advisories()
        real = (spawn_boundary.ROOT / "deny.toml").read_text(encoding="utf-8")
        ignores = [line for line in real.splitlines(keepends=True) if line.startswith(IGNORE_START)]
        self.assertEqual(len(ignores), 1, ignores)
        text = (self.state / "advisory-probe.toml").read_text(encoding="utf-8")
        self.assertEqual(text, real.replace(ignores[0], ""))
        self.assertFalse((self.state / "deny-probe.toml").exists())

    def test_accepted_advisory_probe_is_an_error(self) -> None:
        self.probe = (0, "advisories ok\n")
        errors, _ = self._advisories()
        self.assertEqual(errors, ["cargo-deny accepted a graph with an advisory no longer ignored"])

    def test_advisory_probe_without_the_id_asks_for_an_ignore_list_update(self) -> None:
        self.probe = (DENY_ERROR_EXIT, USAGE_ERROR)
        errors, _ = self._advisories()
        self.assertEqual(errors, [
            f"cargo-deny advisory probe exited {DENY_ERROR_EXIT} without reporting RUSTSEC-2025-0141; "
            f"the ignore list needs an update:\n{USAGE_ERROR}"
        ])

    def test_the_controlled_home_keeps_the_advisory_database(self) -> None:
        caches = (".package-cache", ".package-cache-mutate", ".global-cache")
        (self.database / ".git").mkdir(parents=True)
        (self.home / "junk").mkdir()
        for name in caches:
            (self.home / name).write_text("", encoding="utf-8")
        for _ in range(2):
            spawn_boundary._write_controlled_home(self.state / "crates", {})
        self.assertTrue((self.database / ".git").is_dir())
        for name in caches:
            self.assertTrue((self.home / name).is_file(), name)
        self.assertFalse((self.home / "junk").exists())

    def test_deny_toml_without_the_advisory_ignore_is_reported(self) -> None:
        real = (spawn_boundary.ROOT / "deny.toml").read_text(encoding="utf-8")
        kept = [line for line in real.splitlines(keepends=True) if not line.startswith(IGNORE_START)]
        root = _planted_root(self.state, "".join(kept))
        with mock.patch.object(spawn_boundary, "ROOT", root):
            errors, _ = self._advisories()
        self.assertEqual(errors, ["deny.toml no longer ignores RUSTSEC-2025-0141; update the advisory self-check"])
        self.assertEqual([argv for argv in self._cargo_calls() if "--config" in argv], [])


if __name__ == "__main__":
    unittest.main()
