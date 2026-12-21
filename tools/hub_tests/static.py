"""Static and build executions: validators, guards, fmt, clippy, builds

Each execution runs once per selection and returns an ExecutionResult. The
guards live in `guards/`, the boundary proofs in `spawn_boundary.py` and
target_boundary.py, and this module composes them and reports per case,
so each assertion can be decided on its own
"""
from __future__ import annotations

import contextlib
import functools
import importlib
import io
import os
import re
import subprocess
import sys
import unittest
from pathlib import Path

from . import evaluators as ev
from .evaluators import Case, ExecutionResult, _Collector, host_os

TOOLS = Path(__file__).resolve().parents[1]
ROOT = TOOLS.parent
sys.path.insert(0, str(TOOLS))

# Tool modules in tools/ import only after the path insert above
import probe_rs_update  # noqa: E402
import probe_rs_candidate  # noqa: E402
import fork_revision  # noqa: E402
import spawn_boundary  # noqa: E402
import target_boundary  # noqa: E402

from .guards import architecture as architecture_guard  # noqa: E402
from .guards import catalog_layers as catalog_guard  # noqa: E402
from .guards import core_wait  # noqa: E402
from .guards import dependency_sources  # noqa: E402
from .guards import line_endings  # noqa: E402
from .guards import probe_rs_crate  # noqa: E402
from .guards import rust_source  # noqa: E402
from .guards import session_architecture as session_guard  # noqa: E402
from .guards import target_route as route_guard  # noqa: E402


@functools.lru_cache(maxsize=1)
def workspace_errors() -> tuple[str, ...]:
    """The xtask boundary check plus workspace Clippy, run once per process"""
    spawn_boundary.prepare()
    return tuple(spawn_boundary.workspace_errors())


def run(argv: list[str], *, cwd: Path = ROOT, env: dict[str, str] | None = None,
        timeout: int | None = None) -> ExecutionResult:
    """Run a command, echo its output and return it with the exit code

    Never raises: an OSError or a timeout comes back as the result's error"""
    try:
        completed = subprocess.run(
            argv, cwd=cwd, env=env, text=True, encoding="utf-8", errors="replace",
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, check=False, timeout=timeout,
        )
    except (OSError, subprocess.TimeoutExpired) as failure:
        return ExecutionResult(error=f"{' '.join(argv)}: {failure}")
    sys.stdout.write(completed.stdout)
    sys.stdout.flush()
    return ExecutionResult(output=completed.stdout, returncode=completed.returncode)


def python(*script: str) -> ExecutionResult:
    return run([sys.executable, *script])


def controlled_cargo(*args: str) -> ExecutionResult:
    try:
        output = spawn_boundary.cargo(*args)
    except spawn_boundary.BoundaryError as failure:
        return ExecutionResult(output=failure.output or str(failure), returncode=1)
    return ExecutionResult(output=output, returncode=0)


def _case_from_errors(errors: list[str], count: int = 1) -> Case:
    return Case(not errors, "; ".join(errors)[:600], count if not errors else 0)


def _case_from_proofs(proofs: list[target_boundary.Proof]) -> Case:
    failures = [f"{p.name}: {p.detail}" for p in proofs if not p.passed]
    return Case(not failures, "; ".join(failures)[:600], len(proofs) if not failures else 0)


def sole_route() -> ExecutionResult:
    result = ExecutionResult()
    try:
        spawn_boundary.prepare()
        result.groups["workspace"] = list(workspace_errors())
        result.groups["build-units"] = target_boundary.build_unit_errors()
        result.groups["excluded-rpc"] = route_guard.excluded_rpc_errors()
    except Exception as failure:  # noqa: BLE001 - reported per assertion
        result.error = f"sole-route guard did not run: {failure}"
    return result


def target_boundary_proofs() -> ExecutionResult:
    result = ExecutionResult()
    try:
        spawn_boundary.prepare()
        groups = {
            "build-unit-proofs": target_boundary.build_unit_proofs(),
            "cargo-proofs": target_boundary.cargo_proofs(),
            "fixture-proofs": target_boundary.fixture_proofs(),
        }
        for name, proofs in groups.items():
            target_boundary.report(proofs)
            result.cases[name] = _case_from_proofs(proofs)
    except Exception as failure:  # noqa: BLE001 - reported as the execution's error
        result.error = f"target boundary proofs did not run: {failure}"
    return result


def spawn_boundary_proof() -> ExecutionResult:
    result = ExecutionResult()
    try:
        spawn_boundary.prepare()
        result.cases["workspace"] = _case_from_errors(list(workspace_errors()))
        fixtures = spawn_boundary.fixture_results()
        failures = spawn_boundary.report(fixtures, "SPAWN FIXTURE")
        applicable = [f for f in fixtures if not f.outcome.startswith("N/A")]
        result.cases["fixtures"] = Case(not failures, "; ".join(failures)[:600], len(applicable) if not failures else 0)
        scenarios = spawn_boundary.scenario_results()
        failures = spawn_boundary.report(scenarios, "SPAWN SCENARIO")
        result.cases["scenarios"] = Case(not failures, "; ".join(failures)[:600], len(scenarios) if not failures else 0)
    except Exception as failure:  # noqa: BLE001 - reported as the execution's error
        result.error = f"spawn boundary proof did not run: {failure}"
    return result


def dependency_bans() -> ExecutionResult:
    result = ExecutionResult()
    try:
        spawn_boundary.prepare()
        errors = spawn_boundary.deny_errors()
        # Three proofs (ban list and licences pass, tokio-less probe fails)
        result.cases["deny"] = _case_from_errors(errors, 3)
    except Exception as failure:  # noqa: BLE001 - reported as the execution's error
        result.error = f"cargo deny did not run: {failure}"
    return result


def dependency_advisories() -> ExecutionResult:
    result = ExecutionResult()
    try:
        spawn_boundary.prepare()
        errors = spawn_boundary.advisory_errors()
        # Two proofs (the lock passes and the probe fails)
        result.cases["advisories"] = _case_from_errors(errors, 2)
    except Exception as failure:  # noqa: BLE001 - reported as the execution error
        result.error = f"cargo deny advisories did not run: {failure}"
    return result


HUB_SOURCES = "crates/opi-hub/src"


def probe_rs_mutants(catalog: str, hub: dict[str, str]) -> list:
    """Planted leaks, each from the real text: the catalog with one item
    appended, or one opi-hub source with one line added"""
    leaked = hub | {"sessions.rs": hub["sessions.rs"] + "fn leaked() {\n    let _ = opi_target_catalog::probe_rs::Probe::open;\n}\n"}
    return [(item, catalog + item + "\n", hub) for item in (
        "pub use probe_rs;",
        "pub use probe_rs::Probe;",
        "use probe_rs::Probe;",
        "pub fn leaked(session: probe_rs::Session) -> probe_rs::Probe { todo!() }",
        "use probe_rs::{Probe, Session};",
        "use probe_rs as pr;\npub fn leaked(_: pr::Probe) {}",
        "extern crate probe_rs as pr;\npub fn leaked(_: pr::Session) {}",
        "use ::probe_rs as pr;",
        "use probe_rs::configx::A;",
        "pub(crate) use probe_rs::config::Registry;",
    )] + [("a Hub path through the catalog", catalog, leaked)]


def probe_rs_literals_pass(catalog: str, hub: dict[str, str]) -> bool:
    """A probe-rs path inside a string literal names nothing: the catalog and
    a hub source each holding one in a string still pass"""
    quoted = hub | {"sessions.rs": hub["sessions.rs"] + 'const S: &str = "opi_target_catalog::probe_rs::Probe";\n'}
    return not any(probe_rs_leaks(catalog + 'const S: &str = "probe_rs::Probe";\n', quoted))


# Files that must never name it (catalog errors opi-hub re-exports)
PROBE_RS_FREE_FILES = ("crates/opi-target-catalog/src/error.rs",)


def probe_rs_leaks(catalog: str, hub: dict[str, str]) -> tuple[list[str], list[str]]:
    code = functools.partial(rust_source.strip_comments, keep_strings=False)
    return (probe_rs_crate.catalog_reexport_errors(code(catalog)),
            probe_rs_crate.hub_path_errors({name: code(text) for name, text in hub.items()}))


def probe_rs_confined(root: Path = ROOT) -> ExecutionResult:
    result = ExecutionResult()
    files = sorted(root / name for name in PROBE_RS_FREE_FILES)
    missing = [path.relative_to(root).as_posix() for path in files if not path.is_file()]
    named = [path.relative_to(root).as_posix() for path in files
             if path.is_file() and probe_rs_crate.names_probe_rs_crate(path.read_text(encoding="utf-8"))]
    problems = ([f"missing: {', '.join(missing)}"] if missing else []) + (
        [f"names the probe_rs crate: {', '.join(named)}"] if named else [])
    result.cases["rust-sources"] = Case(not problems, "; ".join(problems), len(files) - len(missing))
    return result


def reachability() -> ExecutionResult:
    result = ExecutionResult()
    try:
        errors, routes = route_guard.reachability()
        result.cases["routes"] = Case(not errors, "; ".join(errors)[:600], routes if not errors else 0)
    except Exception as failure:  # noqa: BLE001 - reported as the execution's error
        result.error = f"reachability did not run: {failure}"
    return result


def reachability_self_test() -> int:
    """The route guard's own cases, run only when the real tree's routes
    pass"""
    errors, _ = route_guard.reachability()
    if errors:
        raise RuntimeError(f"routes fail: {'; '.join(errors)}")
    return route_guard.reachability_self_test()


def session_guard_cases() -> ExecutionResult:
    result = ExecutionResult()
    try:
        for name, passed in session_guard.cases().items():
            # Bool is one check, int is a count of mutants built and killed
            counted = type(passed) is int
            reason = "no mutant built, or one survived" if counted else "guard case false"
            result.cases[name] = Case(bool(passed), "" if passed else reason, passed if counted else 1)
    except Exception as failure:  # noqa: BLE001 - reported as the execution's error
        result.error = f"session architecture guard did not run: {failure}"
    return result


def catalog_mutants(source: str) -> list:
    """Each catalog check with its planted mutants: the real source with one
    required line turned into a comment, which the check must reject"""
    out = rust_source.commented_out
    return [
        ("source-controls kills commented-out mutants", catalog_guard.source_errors,
         [(control.split("\n")[0], {"source": out(source, control)}) for control in catalog_guard.SOURCE_CONTROLS]),
    ]


def catalog_guard_cases() -> ExecutionResult:
    result = ExecutionResult()
    try:
        source = catalog_guard.target_source()
        result.cases["source-controls"] = _case_from_errors(catalog_guard.source_errors(source), len(catalog_guard.SOURCE_CONTROLS))
        for name, errors_of, mutants in catalog_mutants(source):
            survived = [label for label, sources in mutants if not errors_of(**sources)]
            result.cases[name] = Case(not survived, f"survived: {survived}", len(mutants) if not survived else 0)
        names = {p.name for p in (ROOT / "crates/opi-target-catalog/tests/fixtures/catalog").glob("*.yaml")}
        result.cases["fixture-set"] = Case(names == catalog_guard.REQUIRED_FIXTURES,
                                           f"fixtures {sorted(names ^ catalog_guard.REQUIRED_FIXTURES)} differ", len(catalog_guard.REQUIRED_FIXTURES))
        unreferenced = sorted(n for n in catalog_guard.REQUIRED_FIXTURES if n not in source)
        result.cases["fixture-names-in-source"] = Case(not unreferenced, f"not referenced: {unreferenced}", len(catalog_guard.REQUIRED_FIXTURES))
        # Catalog hands opi-hub no probe-rs type, and opi-hub names none
        hub = {path.relative_to(ROOT / HUB_SOURCES).as_posix(): path.read_text(encoding="utf-8")
               for path in sorted((ROOT / HUB_SOURCES).rglob("*.rs"))}
        catalog_errors, hub_errors = probe_rs_leaks(source, hub)
        result.cases["catalog re-exports no probe-rs"] = _case_from_errors(catalog_errors)
        result.cases["hub names no probe-rs path"] = _case_from_errors(hub_errors, len(hub))
        mutants = probe_rs_mutants(source, hub)
        survived = [label for label, mutant_catalog, mutant_hub in mutants
                    if not any(probe_rs_leaks(mutant_catalog, mutant_hub))]
        literals = probe_rs_literals_pass(source, hub)
        result.cases["probe-rs confinement kills re-export mutants"] = Case(
            not survived and literals,
            f"survived: {survived}" if survived else "a probe-rs path inside a string literal was refused",
            len(mutants) + 1 if not survived and literals else 0)
    except Exception as failure:  # noqa: BLE001 - reported as the execution's error
        result.error = f"catalog guard did not run: {failure}"
    return result


# Registry owner contract, run in its own interpreter
REGISTRY_CONTRACT = TOOLS / "hub_tests" / "test_registry_contract.py"
UNITTEST_RAN = re.compile(r"(?m)^Ran ([0-9]+) tests? in ")
# Python 3.14 colours the unittest OK line when FORCE_COLOR is set
PLAIN_OUTPUT = {"PYTHON_COLORS": "0", "NO_COLOR": "1"}


def registry_contract() -> Case:
    if not REGISTRY_CONTRACT.is_file():
        return Case(False, f"registry contract {REGISTRY_CONTRACT} is missing", 0)
    runner = run([sys.executable, "-m", "unittest", "discover", "-s", str(REGISTRY_CONTRACT.parent),
                  "-p", REGISTRY_CONTRACT.name], env={**os.environ, **PLAIN_OUTPUT})
    ran = UNITTEST_RAN.search(runner.output)
    passed = runner.returncode == 0 and re.search(r"(?m)^OK$", runner.output) is not None
    return Case(passed, runner.error or f"exit {runner.returncode}", int(ran.group(1)) if ran else 0)


def tooling_selftests() -> ExecutionResult:
    result = ExecutionResult()
    if host_os() == "windows":
        runner = run(["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", "tools/run_checks.ps1", "-SelfTest"])
    else:
        runner = run(["bash", "tools/run_checks.sh", "--self-test"])
    ok = runner.returncode == 0 and re.search(r"(?m)^SELF-TEST PASS", runner.output) is not None
    result.cases["runner-selftest"] = Case(ok, runner.error or f"exit {runner.returncode}")
    for name, probe in (("probe-rs-guard-self-test", probe_rs_crate.self_test),
                        ("judge-self-test", spawn_boundary.judge_self_test),
                        ("reachability-self-test", reachability_self_test),
                        ("fork-revision-self-test", fork_revision.run_tests),
                        ("test-line-parser-self-test", ev.parse_cargo_tests_self_test)):
        try:
            result.cases[name] = Case(True, "", int(probe()))
        except Exception as failure:  # noqa: BLE001 - reported as this self-test's failed case
            result.cases[name] = Case(False, str(failure)[:300], 0)
    # Linux image git 2.39.5 predates merge-tree --merge-base (2.40)
    if host_os() == "windows":
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                cases = probe_rs_update.self_test()
            result.cases["probe-rs-updater-self-test"] = Case(True, "", cases)
        except Exception as failure:  # noqa: BLE001 - reported as this self-test's failed case
            result.cases["probe-rs-updater-self-test"] = Case(False, str(failure)[:300], 0)
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                cases = probe_rs_candidate.self_test()
            result.cases["probe-rs-candidate-self-test"] = Case(True, "", cases)
        except Exception as failure:  # noqa: BLE001 - reported as this self-test's failed case
            result.cases["probe-rs-candidate-self-test"] = Case(False, str(failure)[:300], 0)
    result.cases["registry-contract"] = registry_contract()
    return result


def line_endings_cases() -> ExecutionResult:
    result = ExecutionResult()
    try:
        rules = (ROOT / ".gitattributes").read_text(encoding="utf-8")
        result.cases["default-rule"] = _case_from_errors(line_endings.rule_errors(rules))
        result.cases["rejects-unsafe-rules"] = _case_from_errors(line_endings.self_test_errors(), len(line_endings.SELF_TEST_REJECTED) + 1)
    except Exception as failure:  # noqa: BLE001 - reported as the execution's error
        result.error = f"line-ending guard did not run: {failure}"
    return result


def architecture_guard_cases() -> ExecutionResult:
    result = ExecutionResult()
    try:
        for name, (passed, detail, count) in architecture_guard.cases().items():
            result.cases[name] = Case(passed, detail[:600], count if passed else 0)
    except Exception as failure:  # noqa: BLE001 - reported as the execution's error
        result.error = f"architecture guard did not run: {failure}"
    return result


def dependency_source_cases() -> ExecutionResult:
    result = ExecutionResult()
    try:
        result.cases["in-repo-paths"] = _case_from_errors(dependency_sources.path_errors(),
                                                          len(dependency_sources.cargo_files()))
        planted = len(dependency_sources.SELF_TEST_REJECTED) + len(dependency_sources.SELF_TEST_ACCEPTED)
        result.cases["rejects-outside-paths"] = _case_from_errors(dependency_sources.self_test_errors(), planted)
    except Exception as failure:  # noqa: BLE001 - reported as the execution's error
        result.error = f"dependency-source guard did not run: {failure}"
    return result


def core_wait_cases() -> ExecutionResult:
    result = ExecutionResult()
    try:
        result.cases["core-wait-arms"] = _case_from_errors(core_wait.errors(), len(core_wait.CORE_WAIT))
        planted, judged = core_wait.self_test()
        result.cases["rejects-planted"] = _case_from_errors(planted, judged)
    except Exception as failure:  # noqa: BLE001 - reported as the execution's error
        result.error = f"core-wait guard did not run: {failure}"
    return result


def tooling_unittests(module: str) -> ExecutionResult:
    result = ExecutionResult()
    try:
        tests = importlib.import_module(f".{module}", __package__)
        suite = unittest.defaultTestLoader.loadTestsFromModule(tests)
        collector = _Collector()
        # Tests drive runner code (output must miss forbidden patterns)
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            suite.run(collector)
        result.unittests = collector.cases
        if len(collector.cases) != collector.testsRun:
            result.error = f"duplicate test method names in {module}: {collector.testsRun} ran, {len(collector.cases)} named"
        result.returncode = 0 if collector.wasSuccessful() and collector.testsRun > 0 else 1
    except Exception as failure:  # noqa: BLE001 - reported as the execution's error
        result.error = f"{module} tests did not run: {failure}"
    return result


EXECUTIONS = {
    "validate-contract": lambda: python("tools/validate_contract.py"),
    "input-mutants": lambda: python("tools/mutation_checks.py"),
    "fork-validate": lambda: python("tools/check_fork_identity.py", "validate"),
    "fork-live": lambda: python("tools/check_fork_identity.py", "live-self-test"),
    "cargo:workspace-fmt": lambda: controlled_cargo("fmt", "--all", "--", "--check"),
    "cargo:workspace-clippy": lambda: controlled_cargo("clippy", "--workspace", "--all-targets", "--frozen", "--", "-D", "warnings"),
    "cargo:workspace-build": lambda: controlled_cargo("build", "--workspace", "--frozen"),
    "sole-route": sole_route,
    "target-boundary": target_boundary_proofs,
    "spawn-boundary": spawn_boundary_proof,
    "dependency-bans": dependency_bans,
    "dependency-advisories": dependency_advisories,
    "probe-rs-confined": probe_rs_confined,
    "reachability": reachability,
    "session-guard": session_guard_cases,
    "catalog-guard": catalog_guard_cases,
    "line-endings": line_endings_cases,
    "architecture-guard": architecture_guard_cases,
    "dependency-sources": dependency_source_cases,
    "core-wait-guard": core_wait_cases,
    "tooling-selftests": tooling_selftests,
    "tooling-unittests:focused-runs": lambda: tooling_unittests("test_focused_runs"),
    "tooling-unittests:deny-probe": lambda: tooling_unittests("test_deny_probe"),
    "tooling-unittests:kill-bound": lambda: tooling_unittests("test_kill_bound"),
    "tooling-unittests:hub-contract": lambda: tooling_unittests("test_hub_contract"),
    "tooling-unittests:plain-hub": lambda: tooling_unittests("test_plain_hub_guard"),
    "tooling-unittests:frozen-count": lambda: tooling_unittests("test_frozen_count_guard"),
    "tooling-unittests:ci-split": lambda: tooling_unittests("test_ci_split"),
}


def execute(key: str, context) -> ExecutionResult:  # noqa: ARG001 - uniform signature
    runner = EXECUTIONS.get(key)
    if runner is None:
        return ExecutionResult(error=f"no static execution named {key!r}")
    return runner()
