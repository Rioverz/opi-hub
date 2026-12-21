"""Live registry contract for opi-hub

The registry (`tools/hub_tests/registry.py`) is loaded by path. These
functions return every reason it, or a manifest derived from it, is not a
valid proof system: malformed entries, phase or milestone names, references
to tests, cases, fixtures or executions that do not exist, tests no assertion
owns, non-unique ownership, and hardware assertions owned by a verify check
"""
from __future__ import annotations

import importlib.util
import re
import sys
from pathlib import Path
from types import ModuleType

HUB = Path(__file__).resolve().parents[2]
PHASE = re.compile(r"hub[0-9]|cat[0-9]|-r[0-9]", re.IGNORECASE)
ID = re.compile(r"^hub\.[a-z]+\.[a-z0-9-]+$")
TEST_FN = re.compile(r"#\[(?:tokio::)?test[^\]]*\]\s*(?:#\[[^\]]*\]\s*)*(?:async )?fn ([a-z0-9_]+)")
FLOOR = re.compile(r"^([^>]+)>=([0-9]+)$")
# Case names per execution, as string literals in its source
CASE_SOURCES = {
    "session-guard": "hub_tests/guards/session_architecture.py",
    "catalog-guard": "hub_tests/static.py",
    "probe-rs-confined": "hub_tests/static.py",
    "target-boundary": "hub_tests/static.py",
    "spawn-boundary": "hub_tests/static.py",
    "dependency-bans": "hub_tests/static.py",
    "dependency-advisories": "hub_tests/static.py",
    "reachability": "hub_tests/static.py",
    "tooling-selftests": "hub_tests/static.py",
    "line-endings": "hub_tests/static.py",
    "dependency-sources": "hub_tests/static.py",
    "core-wait-guard": "hub_tests/static.py",
    "architecture-guard": "hub_tests/guards/architecture.py",
    "workspace-suite": "hub_tests/mock.py",
}
# Where unittest methods live, per execution
HIL_SCRIPTS = {
    "tooling-unittests:focused-runs": "hub_tests/test_focused_runs.py",
    "tooling-unittests:deny-probe": "hub_tests/test_deny_probe.py",
    "tooling-unittests:kill-bound": "hub_tests/test_kill_bound.py",
    "tooling-unittests:hub-contract": "hub_tests/test_hub_contract.py",
    "tooling-unittests:plain-hub": "hub_tests/test_plain_hub_guard.py",
    "tooling-unittests:frozen-count": "hub_tests/test_frozen_count_guard.py",
    "tooling-unittests:ci-split": "hub_tests/test_ci_split.py",
}
EXECUTION_MODULES = {"static": "static.py", "build": "static.py", "mock": "mock.py",
                     "mutation": "mutation.py"}
FIXTURE_PATHS = ("tools/spawn-fixtures/cases.toml", "tools/target-boundary-fixtures/cases.toml",
                 "crates/opi-target-catalog/tests/fixtures/catalog")


def load_registry(root: Path = HUB) -> ModuleType:
    """The registry module at root, loaded by path without writing bytecode"""
    name = "opi_hub_registry"
    spec = importlib.util.spec_from_file_location(name, root / "tools" / "hub_tests" / "registry.py")
    module = importlib.util.module_from_spec(spec)
    writes_bytecode = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    try:
        # Dataclasses resolve their module through sys.modules
        sys.modules[name] = module
        spec.loader.exec_module(module)
    finally:
        sys.dont_write_bytecode = writes_bytecode
    return module


def rust_tests(root: Path = HUB) -> dict[str, set[str]]:
    """Test function names per test binary key used by registry references:
    every crate's src and tests, and the xtask tool"""
    out: dict[str, set[str]] = {}
    for crate in sorted((root / "crates").iterdir()):
        if not crate.is_dir():
            continue
        src = set()
        for path in (crate / "src").rglob("*.rs") if (crate / "src").is_dir() else []:
            src |= set(TEST_FN.findall(path.read_text(encoding="utf-8", errors="replace")))
        out[crate.name] = src
        for path in sorted((crate / "tests").glob("*.rs")) if (crate / "tests").is_dir() else []:
            # Modules of a test binary live in the folder of its name
            modules = sorted(path.with_suffix("").rglob("*.rs"))
            out[f"{crate.name}/{path.stem}"] = {name for source in [path, *modules] for name in
                                                TEST_FN.findall(source.read_text(encoding="utf-8", errors="replace"))}
    xtask = root / "xtask" / "src"
    if xtask.is_dir():
        out["xtask"] = set()
        for path in xtask.rglob("*.rs"):
            out["xtask"] |= set(TEST_FN.findall(path.read_text(encoding="utf-8", errors="replace")))
    for path in sorted((root / "xtask" / "tests").glob("*.rs")) if (root / "xtask" / "tests").is_dir() else []:
        out[f"xtask/{path.stem}"] = set(TEST_FN.findall(path.read_text(encoding="utf-8", errors="replace")))
    return out


def _source(root: Path, relative: str | tuple[str, ...]) -> str:
    """Text of one tools file, or of several joined"""
    if isinstance(relative, tuple):
        return "".join(_source(root, name) for name in relative)
    path = root / "tools" / relative
    return path.read_text(encoding="utf-8") if path.is_file() else ""


def entry_errors(registry: ModuleType, root: Path = HUB) -> list[str]:
    """Every reason one or more registry entries is not a valid, resolvable proof spec"""
    found: list[str] = []
    tests = rust_tests(root)
    seen: set[str] = set()
    for a in registry.ASSERTIONS:
        where = a.id
        if a.id in seen:
            found.append(f"{where}: duplicate registry ID")
        seen.add(a.id)
        if not ID.match(a.id):
            found.append(f"{where}: ID is not hub.<area>.<behavior>")
        if PHASE.search(a.id):
            found.append(f"{where}: ID names a phase or milestone")
        if a.owner and PHASE.search(a.owner):
            found.append(f"{where}: owning check {a.owner} names a phase or milestone")
        if a.area not in registry.AREAS:
            found.append(f"{where}: unknown area {a.area!r}")
        if a.type not in registry.TYPES:
            found.append(f"{where}: unknown type {a.type!r}")
        if not a.platforms or set(a.platforms) - set(registry.PLATFORMS):
            found.append(f"{where}: invalid platforms {a.platforms!r}")
        if a.runtime not in registry.RUNTIMES:
            found.append(f"{where}: unknown runtime {a.runtime!r}")
        if a.evaluator not in registry.EVALUATORS:
            found.append(f"{where}: unknown evaluator {a.evaluator!r}")
        if a.evaluator in registry.REQUIRES_NONEMPTY and not a.requires:
            found.append(f"{where}: evaluator {a.evaluator} needs at least one requirement")
        hardware = "hardware" in a.platforms
        if hardware and a.owner is not None:
            found.append(f"{where}: hardware assertion is owned by verify check {a.owner}")
        if not hardware and a.owner is None:
            found.append(f"{where}: host assertion has no owning check")
        if hardware and set(a.platforms) != {"hardware"}:
            found.append(f"{where}: hardware assertion also claims a host platform")
        modules = EXECUTION_MODULES.get(a.type, "?")
        module_source = _source(root, tuple(f"hub_tests/{m}" for m in modules) if isinstance(modules, tuple)
                                else f"hub_tests/{modules}")
        # Exact key, or a prefix the runner dispatches with startswith()
        prefix = a.execution.split(":", 1)[0] + ":"
        dispatched = ":" in a.execution and f'startswith("{prefix}")' in module_source
        if f'"{a.execution}"' not in module_source and not dispatched:
            found.append(f"{where}: execution {a.execution!r} is not defined by the {a.type} runner")
        found += _requirement_errors(a, tests, root)
    return found


def _requirement_errors(a, tests: dict[str, set[str]], root: Path) -> list[str]:
    found = []
    if a.evaluator == "named-tests-ok":
        for req in a.requires:
            if req.startswith("case:"):
                name = FLOOR.sub(r"\1", req[len("case:"):])
                if f'"{name}"' not in _source(root, CASE_SOURCES["workspace-suite"]):
                    found.append(f"{a.id}: case {name} is not produced by the mock runner")
            elif req.startswith("identity:"):
                continue
            else:
                package, path = req.split("::", 1)
                name = path.rsplit("::", 1)[-1]
                if package not in tests:
                    found.append(f"{a.id}: test binary {package} does not exist")
                elif name not in tests[package]:
                    found.append(f"{a.id}: test {req} does not exist (dropped or renamed)")
    elif a.evaluator == "cases-pass":
        source = _source(root, CASE_SOURCES.get(a.execution, "")) if a.execution in CASE_SOURCES else ""
        for req in a.requires:
            name = FLOOR.sub(r"\1", req)
            if f'"{name}"' not in source:
                found.append(f"{a.id}: case {name!r} is not produced by {a.execution}")
    elif a.evaluator == "unittests-ok":
        script = _source(root, HIL_SCRIPTS.get(a.execution, ""))
        for method in a.requires:
            if f"def {method}(" not in script:
                found.append(f"{a.id}: unittest {method} does not exist")
    return found


def unowned_errors(registry: ModuleType, root: Path = HUB) -> list[str]:
    """Every test function in the tree that no named-tests assertion names in its own binary"""
    owned: dict[str, set[str]] = {}
    for a in registry.ASSERTIONS:
        if a.evaluator == "named-tests-ok":
            for req in a.requires:
                if "::" in req:
                    package, path = req.split("::", 1)
                    owned.setdefault(package, set()).add(path.rsplit("::", 1)[-1])
    return [f"test {binary}::{name} is owned by no assertion"
            for binary, names in sorted(rust_tests(root).items()) for name in sorted(names - owned.get(binary, set()))]


def fixture_errors(root: Path = HUB) -> list[str]:
    return [f"fixture or artifact {p} is missing" for p in FIXTURE_PATHS if not (root / p).exists()]


def ownership_errors(checks: list[dict], registry: ModuleType) -> list[str]:
    """Each non-hardware assertion owned by exactly one check; no check owns a hardware assertion"""
    found = []
    owners: dict[str, list[str]] = {}
    for check in checks:
        if PHASE.search(check.get("id", "")):
            found.append(f"check {check.get('id')} names a phase or milestone")
        for assertion in check.get("assertions", []):
            owners.setdefault(assertion, []).append(check["id"])
            if PHASE.search(assertion):
                found.append(f"{check['id']}: assertion {assertion} names a phase or milestone")
    for assertion, holders in owners.items():
        if len(holders) > 1:
            found.append(f"{assertion} is owned by {len(holders)} checks: {', '.join(holders)}")
        entry = registry.BY_ID.get(assertion)
        if entry is None:
            found.append(f"{assertion} is not in the registry")
        elif "hardware" in entry.platforms:
            found.append(f"hardware assertion {assertion} is required by verify check {holders[0]}")
    for entry in registry.ASSERTIONS:
        if "hardware" not in entry.platforms and entry.id not in owners:
            found.append(f"{entry.id} is owned by no check")
    return found


def manifest_errors(manifest: dict, registry: ModuleType) -> list[str]:
    """The registered opi-hub checks must equal the registry's generated checks exactly"""
    found = ownership_errors(manifest.get("checks", []), registry)
    expected = {c["id"]: c for c in registry.checks()}
    registered = {c.get("id"): c for c in manifest.get("checks", [])}
    for check_id in sorted(set(registered) - set(expected)):
        found.append(f"manifest check {check_id} is not generated by the registry")
    for check_id, check in expected.items():
        if registered.get(check_id) != check:
            found.append(f"manifest check {check_id} differs from the registry definition")
        if list(check["assertion_patterns"]) != check["assertions"]:
            found.append(f"{check_id} proof patterns are not in assertion order")
        if check["kind"] in ("test", "mutation") and not check.get("metrics"):
            found.append(f"{check_id} permits an empty execution")
    return found


def errors(registry: ModuleType | None = None, root: Path = HUB) -> list[str]:
    registry = registry or load_registry(root)
    return (entry_errors(registry, root) + fixture_errors(root) + unowned_errors(registry, root)
            + ownership_errors(registry.checks(), registry))
