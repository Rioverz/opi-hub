#!/usr/bin/env python3
"""Target-access boundary proofs owned by Cargo and rustc

Nothing here reads Rust source. Cargo resolved metadata (judged by the xtask),
Cargo build units and rustc compile outcomes on fixture crates decide where
probe-rs is reachable and which worker program a normal build can launch
"""
from __future__ import annotations

import json
import re
import shutil
import subprocess
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

import spawn_boundary as boundary
from fork_revision import fork_revision, probe_rs_version


ROOT = boundary.ROOT
FIXTURES = ROOT / "tools" / "target-boundary-fixtures"
STATE = boundary.STATE / "target-boundary"
REPOSITORY = "https://github.com/Rioverz/opi-engine"
REVISION = fork_revision()
VERSION = probe_rs_version()
OTHER_REVISION = "0" * 40
# Crates whose test-support feature only dev-dependencies may enable
TEST_SUPPORT_CRATES = ("opi-spawn", "opi-hub", "opi-worker-runtime")
TEST_SUPPORT = "test-support"
# Normal builds checked with the test-support crates each one builds
BUILD_SELECTIONS = ((("-p", "opi-hub"), ("opi-spawn", "opi-hub")), ((), TEST_SUPPORT_CRATES))
# Workspace files a copy needs for cargo metadata to resolve
COPIED = ("Cargo.toml", "Cargo.lock", "crates", "xtask")


@dataclass(frozen=True)
class Proof:
    name: str
    passed: bool
    detail: str


def _run_cargo(argv: list[str], cwd: Path = ROOT):
    return boundary._run(["cargo", *argv], env=boundary.controlled_env(boundary.TARGET), cwd=cwd)


def _metadata(argv: list[str], cwd: Path) -> dict:
    # Read stdout only (Cargo progress goes to stderr, not JSON)
    completed = subprocess.run(
        ["cargo", "metadata", "--all-features", "--format-version", "1", *argv],
        cwd=cwd, env=boundary.controlled_env(boundary.TARGET), stdout=subprocess.PIPE,
        stderr=subprocess.PIPE, text=True, encoding="utf-8", errors="replace", check=False,
    )
    if completed.returncode:
        raise boundary.BoundaryError(f"cargo metadata failed in {cwd}:\n{completed.stderr[-4000:]}")
    return json.loads(completed.stdout)


def metadata_errors(metadata: dict) -> list[str]:
    """Judge a cargo metadata document with the xtask dependency checks"""
    STATE.mkdir(parents=True, exist_ok=True)
    document = STATE / "metadata.json"
    document.write_bytes(json.dumps(metadata).encode("utf-8"))
    completed = _run_cargo(["run", "--frozen", "-q", "-p", "xtask", "--", "check-metadata", str(document)])
    errors = [line.removeprefix("BOUNDARY ERROR: ") for line in completed.stdout.splitlines()
              if line.startswith("BOUNDARY ERROR: ")]
    if completed.returncode and not errors:
        errors.append(f"xtask check-metadata failed:\n{completed.stdout[-4000:]}")
    return errors


def real_metadata() -> dict:
    return _metadata(["--frozen"], ROOT)


def _copy_workspace(destination: Path) -> Path:
    boundary._remove_tree(destination)
    workspace = destination / "workspace"
    for name in COPIED:
        source = ROOT / name
        if source.is_dir():
            shutil.copytree(source, workspace / name, ignore=shutil.ignore_patterns("target"))
        else:
            workspace.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source, workspace / name)
    shutil.copytree(FIXTURES / "stub-probe-rs", destination / "stub-probe-rs")
    # Patch applies only when stub meets pinned exact version
    stub = destination / "stub-probe-rs" / "Cargo.toml"
    text, count = re.subn(r'(?m)^version = "[^"]*"$', f'version = "{VERSION}"', stub.read_bytes().decode("utf-8"))
    if count != 1:
        raise boundary.BoundaryError(f"the stub {stub} has no one version line")
    stub.write_bytes(text.encode("utf-8"))
    return workspace


def _append(path: Path, text: str) -> None:
    path.write_bytes(path.read_bytes() + text.encode("utf-8"))


def _replace(path: Path, old: str, new: str) -> None:
    text = path.read_bytes().decode("utf-8")
    if text.count(old) != 1:
        raise boundary.BoundaryError(f"copy mutation anchor drifted in {path.name}: {old}")
    path.write_bytes(text.replace(old, new, 1).encode("utf-8"))


def _resolve_copy(name: str, mutate: Callable[[Path], None]) -> dict:
    """Real Cargo resolution of a mutated offline workspace copy"""
    workspace = _copy_workspace(STATE / "copies" / name)
    mutate(workspace)
    return _metadata(["--offline"], workspace)


def _stub(workspace: Path) -> str:
    return (workspace.parent / "stub-probe-rs").as_posix()


COPY_CASES: tuple[tuple[str, str, Callable[[Path], None]], ...] = (
    ("probe-rs added directly to opi-hub", "probe-rs dependents must stay",
     lambda w: _replace(w / "crates/opi-hub/Cargo.toml", "[dependencies]\n",
                        "[dependencies]\nprobe-rs.workspace = true\n")),
    ("probe-rs added to opi-protocol", "probe-rs dependents must stay",
     lambda w: _replace(w / "crates/opi-protocol/Cargo.toml", "[dependencies]\n",
                        "[dependencies]\nprobe-rs.workspace = true\n")),
    ("probe-rs redirected to a path dependency", "must resolve from",
     lambda w: _replace(w / "Cargo.toml",
                        f'probe-rs = {{ git = "{REPOSITORY}", rev = "{REVISION}", version = "={VERSION}" }}',
                        f'probe-rs = {{ path = "{_stub(w)}" }}')),
    ("probe-rs redirected through [patch]", "must resolve from",
     lambda w: _append(w / "Cargo.toml",
                       f'\n[patch."{REPOSITORY}"]\nprobe-rs = {{ path = "{_stub(w)}" }}\n')),
    ("test-support enabled on a normal dependency", "edges onto opi-spawn",
     lambda w: _replace(w / "crates/opi-hub/Cargo.toml", 'opi-spawn = { path = "../opi-spawn" }',
                        'opi-spawn = { path = "../opi-spawn", features = ["test-support"] }')),
    ("opi-hub test-support enabled on a normal dependency", "edges onto opi-hub",
     lambda w: _replace(w / "crates/opi-client-test/Cargo.toml", "[dependencies]\n",
                        '[dependencies]\nopi-hub = { path = "../opi-hub", features = ["test-support"] }\n')),
    ("probe-rs test feature on the worker's normal dependency",
     "opi-probe-rs-worker must use probe-rs as a plain normal dependency",
     lambda w: _replace(w / "crates/opi-probe-rs-worker/Cargo.toml", "probe-rs.workspace = true\n",
                        'probe-rs = { workspace = true, features = ["test"] }\n')),
    ("probe-rs test dev-dependency on opi-target-catalog",
     "opi-target-catalog must use probe-rs as a plain normal dependency",
     lambda w: _replace(w / "crates/opi-target-catalog/Cargo.toml", "\n[lints]\n",
                        '\n[dev-dependencies]\nprobe-rs = { workspace = true, features = ["test"] }\n\n[lints]\n')),
)


def _rewrite_sources(metadata: dict, change: Callable[[str], str]) -> dict:
    """Rewrite every probe-rs source string as a different resolution would"""
    def rewrite(value: str | None) -> str | None:
        return change(value) if value and REPOSITORY in value else value

    for package in metadata["packages"]:
        package["source"] = rewrite(package["source"])
        for edge in package["dependencies"]:
            edge["source"] = rewrite(edge["source"])
    return metadata


def _add_probe_rs_feature(metadata: dict) -> dict:
    ids = {package["id"] for package in metadata["packages"] if package["name"] == "probe-rs"}
    for node in metadata["resolve"]["nodes"]:
        if node["id"] in ids:
            node["features"].append("ftdi")
    return metadata


def _worker_test_edges(metadata: dict) -> tuple[list, list]:
    """Worker dependency list and its probe-rs dev edges (fake-probe edge)"""
    worker = next(package for package in metadata["packages"] if package["name"] == "opi-probe-rs-worker")
    edges = [edge for edge in worker["dependencies"] if edge["name"] == "probe-rs" and edge["kind"] == "dev"]
    if len(edges) != 1:
        raise boundary.BoundaryError(f"the worker has {len(edges)} probe-rs dev edges, expected 1")
    return worker["dependencies"], edges


def _set_worker_test_features(features: list[str]) -> Callable[[dict], dict]:
    def mutate(metadata: dict) -> dict:
        _worker_test_edges(metadata)[1][0]["features"] = features
        return metadata
    return mutate


def _drop_worker_test_edge(metadata: dict) -> dict:
    dependencies, edges = _worker_test_edges(metadata)
    dependencies.remove(edges[0])
    return metadata


METADATA_CASES: tuple[tuple[str, str, Callable[[dict], dict]], ...] = (
    ("resolved from another repository", "must resolve from",
     lambda m: _rewrite_sources(m, lambda s: s.replace(REPOSITORY, "https://github.com/probe-rs/probe-rs"))),
    ("wrong requested revision", "must resolve from",
     lambda m: _rewrite_sources(m, lambda s: s.replace(f"rev={REVISION}", f"rev={OTHER_REVISION}"))),
    ("wrong resolved commit", "must resolve from",
     lambda m: _rewrite_sources(m, lambda s: s.replace(f"#{REVISION}", f"#{OTHER_REVISION}"))),
    ("branch source", "must resolve from",
     lambda m: _rewrite_sources(m, lambda s: s.replace(f"rev={REVISION}", "branch=master"))),
    ("added probe-rs feature", "probe-rs features must be exactly", _add_probe_rs_feature),
    ("worker probe-rs dev edge with another feature",
     "opi-probe-rs-worker must use probe-rs as a plain normal dependency", _set_worker_test_features(["ftdi"])),
    ("worker probe-rs dev edge with test and another feature",
     "opi-probe-rs-worker must use probe-rs as a plain normal dependency",
     _set_worker_test_features(["test", "ftdi"])),
    ("probe-rs test feature resolved without the worker dev edge", "probe-rs features must be exactly",
     _drop_worker_test_edge),
)


def cargo_proofs() -> list[Proof]:
    proofs = []
    metadata = real_metadata()
    errors = metadata_errors(metadata)
    proofs.append(Proof("unmodified workspace metadata accepted", not errors, "; ".join(errors) or "accepted"))
    for name, reason, mutate in COPY_CASES:
        errors = metadata_errors(_resolve_copy(name.replace(" ", "-").replace("[", "").replace("]", ""), mutate))
        proofs.append(Proof(name, any(reason in error for error in errors), "; ".join(errors) or "accepted"))
    for name, reason, mutate in METADATA_CASES:
        errors = metadata_errors(mutate(json.loads(json.dumps(metadata))))
        proofs.append(Proof(name, any(reason in error for error in errors), "; ".join(errors) or "accepted"))
    return proofs


def build_unit_errors(control: bool = False) -> list[str]:
    """Check test-support features in normal opi-hub and default builds

    Errors when a crate is not built or is really compiled with test-support,
    and control adds the test-support features to each build"""
    errors = []
    for selection, crates in BUILD_SELECTIONS:
        extra = ["--features", ",".join(f"{crate}/{TEST_SUPPORT}" for crate in crates)] if control else []
        label = " ".join(selection) or "(default members)"
        completed = _run_cargo(["build", "--frozen", "--message-format=json", *selection, *extra])
        if completed.returncode:
            errors.append(f"cargo build {label} failed:\n{completed.stdout[-4000:]}")
            continue
        units = [
            (boundary._package_name(message["package_id"]), message["features"])
            for line in completed.stdout.splitlines() if line.startswith("{")
            for message in [json.loads(line)]
            if message.get("reason") == "compiler-artifact"
        ]
        for crate in crates:
            features = [unit for name, unit in units if name == crate]
            if not features:
                errors.append(f"cargo build {label} did not build {crate}")
            elif any(TEST_SUPPORT in unit for unit in features):
                errors.append(f"cargo build {label} builds {crate} with {TEST_SUPPORT}")
    return errors


def build_unit_proofs() -> list[Proof]:
    # Run control first (so normal build remains in target)
    control = build_unit_errors(control=True)
    errors = build_unit_errors()
    return [
        Proof("build-unit check detects test-support when it is enabled",
              all(any(f"{crate} with {TEST_SUPPORT}" in error for error in control) for crate in TEST_SUPPORT_CRATES),
              "; ".join(control) or "not detected"),
        Proof("normal opi-hub and default-member builds exclude test-support", not errors,
              "; ".join(errors) or "excluded"),
    ]


def fixture_proofs() -> list[Proof]:
    results = boundary.fixture_results(FIXTURES, "target-fixtures", boundary.TARGET, seed_lock=True)
    return [Proof(f"fixture: {result.name}", result.passed, f"{result.outcome} ({result.detail})")
            for result in results]


def proofs() -> list[Proof]:
    return build_unit_proofs() + cargo_proofs() + fixture_proofs()


def report(results: list[Proof]) -> list[str]:
    failures = []
    for result in results:
        print(f"TARGET BOUNDARY {'PASS' if result.passed else 'FAIL'}: {result.name}: {result.detail[:300]}")
        if not result.passed:
            failures.append(f"{result.name}: {result.detail}")
    return failures


if __name__ == "__main__":
    failed = report(proofs())
    raise SystemExit(1 if failed else 0)
