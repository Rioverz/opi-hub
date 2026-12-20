#!/usr/bin/env python3
"""The three probe-rs fork facts the workspace pins.

The one current copy of each is in the root Cargo.toml, and every tool reads
it from there: the fork revision is the `rev` and the crate version the
`version` (exactly `=MAJOR.MINOR.PATCH`) of the `probe-rs` entry in
[workspace.dependencies]; the upstream base is `upstream-revision` in
[workspace.metadata.probe-rs-fork].
This reader (tomllib) also reads a `[workspace.dependencies.probe-rs]` table;
the Rust readers read only the one-line `probe-rs = { ... }` form the manifest
uses and refuse the table. All of them refuse anything else.

The fork branch and the commit stack are read from the patch inventory,
provenance/probe-rs-fork.md, whose base and last commit must equal the
manifest's upstream base and fork revision.

  self-test   run the reader's tests
"""
from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = ROOT / "Cargo.toml"
INVENTORY = ROOT / "provenance" / "probe-rs-fork.md"
REGISTRY = ROOT / "tools" / "hub_tests" / "registry.py"
REVISION = re.compile(r"[0-9a-f]{40}")
VERSION = re.compile(r"=([0-9]+\.[0-9]+\.[0-9]+)")
PATCH_ID = re.compile(r"[A-Z0-9-]+")
STACK_HEADER = ["Order", "Commit", "Patch ids", "Upstream equivalent", "Change"]
NONE_CELL = "—"
BRANCH_ROW = re.compile(r"(?m)^\| OPI fork branch \| `([^`]*)` \|$")
# Release base opi/vX.Y.Z, master base opi/master-<12 hex>, or opi/main
BRANCH = re.compile(r"opi/(?:v([0-9]+\.[0-9]+\.[0-9]+)|master-([0-9a-f]{12})|main)")


class ForkRevisionError(RuntimeError):
    pass


def fork_revision(manifest: Path = MANIFEST) -> str:
    """Pinned fork revision, 40 lower-case hex

    Raises ForkRevisionError when the manifest does not pin one"""
    with manifest.open("rb") as handle:
        data = tomllib.load(handle)
    dependency = data.get("workspace", {}).get("dependencies", {}).get("probe-rs")
    if not isinstance(dependency, dict) or "rev" not in dependency:
        raise ForkRevisionError(f"{manifest} pins no probe-rs rev in [workspace.dependencies]")
    revision = dependency["rev"]
    if not isinstance(revision, str) or not REVISION.fullmatch(revision):
        raise ForkRevisionError(f"{manifest} probe-rs rev is not 40 lower-case hex: {revision!r}")
    return revision


def probe_rs_version(manifest: Path = MANIFEST) -> str:
    """Pinned probe-rs crate version without its leading equals sign

    Raises ForkRevisionError unless the dependency requires exactly
    =MAJOR.MINOR.PATCH"""
    with manifest.open("rb") as handle:
        data = tomllib.load(handle)
    dependency = data.get("workspace", {}).get("dependencies", {}).get("probe-rs")
    if not isinstance(dependency, dict) or "version" not in dependency:
        raise ForkRevisionError(f"{manifest} pins no probe-rs version in [workspace.dependencies]")
    requirement = dependency["version"]
    exact = VERSION.fullmatch(requirement) if isinstance(requirement, str) else None
    if exact is None:
        raise ForkRevisionError(f"{manifest} probe-rs version is not =MAJOR.MINOR.PATCH: {requirement!r}")
    return exact.group(1)


def upstream_revision(manifest: Path = MANIFEST) -> str:
    """Upstream probe-rs revision the fork is based on, 40 lower-case hex

    Raises ForkRevisionError when the manifest does not name one"""
    with manifest.open("rb") as handle:
        data = tomllib.load(handle)
    table = data.get("workspace", {}).get("metadata", {}).get("probe-rs-fork")
    if not isinstance(table, dict) or "upstream-revision" not in table:
        raise ForkRevisionError(f"{manifest} names no upstream-revision in [workspace.metadata.probe-rs-fork]")
    revision = table["upstream-revision"]
    if not isinstance(revision, str) or not REVISION.fullmatch(revision):
        raise ForkRevisionError(f"{manifest} upstream-revision is not 40 lower-case hex: {revision!r}")
    return revision


def read_stack(text: str) -> dict:
    """Read the Downstream commit stack table strictly

    Full SHAs, and patch ids that each have a ### <id> — <title> section heading
    Returns the base and the rows"""
    sections = set()
    for heading in re.findall(r"(?m)^### (.+?) — ", text):
        if PATCH_ID.fullmatch(heading):
            sections.add(heading)
    start = text.find("### Downstream commit stack")
    if start < 0:
        raise ForkRevisionError("inventory has no 'Downstream commit stack' section")
    rows = []
    for line in text[start:].split("\n")[1:]:
        if line.startswith("#"):
            break
        if line.startswith("|"):
            rows.append([cell.strip() for cell in line.strip().strip("|").split("|")])
    if not rows or rows[0][:5] != STACK_HEADER:
        raise ForkRevisionError(f"inventory stack table header is not {STACK_HEADER}")
    body = [row for row in rows[1:] if not set("".join(row)) <= set("- ")]
    if not body or body[0][0] != "base":
        raise ForkRevisionError("inventory stack table does not start with its base row")

    def sha(cell: str, what: str) -> str:
        value = cell.strip("`")
        if not REVISION.fullmatch(value):
            raise ForkRevisionError(f"inventory {what}: {cell!r} is not a full 40-hex SHA")
        return value

    stack = []
    for number, row in enumerate(body[1:], 1):
        if len(row) < 5 or row[0] != str(number):
            raise ForkRevisionError(f"inventory row {number}: order is not {number}")
        patch_ids = [part.strip() for part in row[2].split(",")]
        unknown = [pid for pid in patch_ids if pid not in sections]
        if unknown:
            raise ForkRevisionError(f"inventory row {number}: patch ids {unknown} have no inventory section")
        equivalent = None if row[3] == NONE_CELL else sha(row[3], f"row {number} upstream equivalent")
        stack.append({"order": number, "commit": sha(row[1], f"row {number} commit"),
                      "patch_ids": patch_ids, "upstream_equivalent": equivalent})
    if not stack:
        raise ForkRevisionError("inventory stack is empty")
    return {"base": sha(body[0][1], "base"), "stack": stack}


def pinned_inventory(inventory: Path = INVENTORY, manifest: Path = MANIFEST) -> dict:
    """Inventory fork branch, base and stack

    Raises ForkRevisionError unless the base and the last commit are the
    manifest's pins and the branch follows the naming rule for that base"""
    text = inventory.read_text(encoding="utf-8")
    facts = read_stack(text)
    rows = BRANCH_ROW.findall(text)
    if len(rows) != 1:
        raise ForkRevisionError(f"{inventory} names the OPI fork branch {len(rows)} times, not once")
    branch = rows[0]
    if facts["base"] != upstream_revision(manifest):
        raise ForkRevisionError(f"{inventory} base {facts['base']} is not the manifest's upstream-revision")
    if facts["stack"][-1]["commit"] != fork_revision(manifest):
        raise ForkRevisionError(f"{inventory} stack ends at {facts['stack'][-1]['commit']}, not at the manifest's rev")
    named = BRANCH.fullmatch(branch)
    if named is None:
        raise ForkRevisionError(f"{inventory} fork branch {branch!r} is not opi/vX.Y.Z, opi/master-<12 hex> or opi/main")
    if named.group(1) is not None and named.group(1) != probe_rs_version(manifest):
        raise ForkRevisionError(f"{inventory} fork branch {branch} does not name the pinned probe-rs version")
    if named.group(2) is not None and named.group(2) != facts["base"][:12]:
        raise ForkRevisionError(f"{inventory} fork branch {branch} does not name the base {facts['base'][:12]}")
    return {"branch": branch, **facts}


# Registry loaded alone, by path, no tools on sys.path
LONE_REGISTRY_LOAD = """\
import importlib.util, sys
spec = importlib.util.spec_from_file_location("opi_hub_registry", sys.argv[1])
module = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = module
spec.loader.exec_module(module)
entry = next(a for a in module.ASSERTIONS if a.id == "hub.worker.production-adapter-identity")
print(entry.requires[0])
"""


class HarnessTests(unittest.TestCase):
    GOOD = "b39fbcc2550c9fabb3acb01ea9f38ee80b1793f3"

    def manifest(self, text: str) -> Path:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        path = Path(directory.name) / "Cargo.toml"
        path.write_text(text, encoding="utf-8")
        return path

    def pinned(self, rev: str) -> Path:
        return self.manifest('[workspace.dependencies]\n'
                             f'probe-rs = {{ git = "https://github.com/Rioverz/opi-engine", rev = "{rev}" }}\n')

    def versioned(self, version: str) -> list[Path]:
        """Dependency lines with the version after and before the rev"""
        git = 'git = "https://github.com/Rioverz/opi-engine"'
        return [self.manifest(f'[workspace.dependencies]\nprobe-rs = {{ {fields} }}\n')
                for fields in (f'{git}, rev = "{self.GOOD}", version = {version}',
                               f'version = {version}, {git}, rev = "{self.GOOD}"')]

    def upstream(self, body: str) -> Path:
        return self.manifest(f"[workspace.metadata.probe-rs-fork]\n{body}\n")

    def test_the_pinned_revision_is_read(self) -> None:
        self.assertEqual(fork_revision(self.pinned(self.GOOD)), self.GOOD)
        for manifest in self.versioned('"=1.22.333"'):
            self.assertEqual(fork_revision(manifest), self.GOOD)

    def test_the_pinned_version_is_read(self) -> None:
        for manifest in self.versioned('"=1.22.333"'):
            self.assertEqual(probe_rs_version(manifest), "1.22.333")

    def test_a_version_of_another_shape_is_refused(self) -> None:
        with self.assertRaisesRegex(ForkRevisionError, "pins no probe-rs version"):
            probe_rs_version(self.pinned(self.GOOD))
        for version in ('"1.22.333"', '"^1.22"', '"=1.22"', '">=1.22, <1.23"', '"=1.22.333-rc1"', "32", '"=1..22"'):
            for manifest in self.versioned(version):
                with self.assertRaisesRegex(ForkRevisionError, "not =MAJOR.MINOR.PATCH", msg=version):
                    probe_rs_version(manifest)

    def test_the_upstream_revision_is_read(self) -> None:
        self.assertEqual(upstream_revision(self.upstream(f'upstream-revision = "{self.GOOD}"')), self.GOOD)

    def test_a_missing_or_malformed_upstream_is_refused(self) -> None:
        for text in ("", '[workspace.metadata.other]\nupstream-revision = "' + self.GOOD + '"\n'):
            with self.assertRaisesRegex(ForkRevisionError, "names no upstream-revision", msg=text):
                upstream_revision(self.manifest(text))
        with self.assertRaisesRegex(ForkRevisionError, "names no upstream-revision"):
            upstream_revision(self.upstream(""))
        for value in (f'"{self.GOOD[:39]}"', f'"{self.GOOD.upper()}"', "1"):
            with self.assertRaisesRegex(ForkRevisionError, "not 40 lower-case hex", msg=value):
                upstream_revision(self.upstream(f"upstream-revision = {value}"))

    def test_a_manifest_without_the_pin_is_refused(self) -> None:
        for text in ("", "[workspace.dependencies]\nserde = \"1\"\n",
                     '[workspace.dependencies]\nprobe-rs = { git = "https://github.com/Rioverz/opi-engine" }\n',
                     '[workspace.dependencies]\nprobe-rs = "0.32.0"\n'):
            with self.assertRaisesRegex(ForkRevisionError, "pins no probe-rs rev", msg=text):
                fork_revision(self.manifest(text))

    def test_a_malformed_revision_is_refused(self) -> None:
        for rev in (self.GOOD[:12], self.GOOD.upper(), "g" * 40, self.GOOD + "0"):
            with self.assertRaisesRegex(ForkRevisionError, "not 40 lower-case hex", msg=rev):
                fork_revision(self.pinned(rev))

    def test_the_table_form_is_read_here_though_the_rust_readers_refuse_it(self) -> None:
        # Same text Rust reader tests refuse
        table = self.manifest('[workspace.dependencies.probe-rs]\ngit = "https://github.com/Rioverz/opi-engine"\n'
                              'rev = "0123456789abcdef0123456789abcdef01234567"\n')
        self.assertEqual(fork_revision(table), "0123456789abcdef0123456789abcdef01234567")

    def test_the_workspace_pins_a_revision(self) -> None:
        self.assertRegex(fork_revision(), REVISION)
        self.assertRegex(probe_rs_version(), r"[0-9]+\.[0-9]+\.[0-9]+")
        self.assertRegex(upstream_revision(), REVISION)

    BASE = "0123456789abcdef0123456789abcdef01234567"

    def inventory(self, branch: str, base: str = BASE, tip: str = GOOD) -> tuple[Path, Path]:
        """Inventory and manifest pinning version 1.22.333, GOOD and BASE"""
        manifest = self.manifest('[workspace.dependencies]\nprobe-rs = { git = "https://github.com/Rioverz/opi-engine", '
                                 f'rev = "{self.GOOD}", version = "=1.22.333" }}\n'
                                 f'[workspace.metadata.probe-rs-fork]\nupstream-revision = "{self.BASE}"\n')
        rows = f"| OPI fork branch | `{branch}` |\n" if branch else ""
        text = (f"| Field | Value |\n| --- | --- |\n{rows}\n### Downstream commit stack\n\n"
                "| Order | Commit | Patch ids | Upstream equivalent | Change |\n| --- | --- | --- | --- | --- |\n"
                f"| base | `{base}` | — | — | base |\n| 1 | `{tip}` | FIX-A | — | change |\n\n### FIX-A — patch\n")
        path = manifest.parent / "probe-rs-fork.md"
        path.write_text(text, encoding="utf-8")
        return path, manifest

    def test_the_inventory_names_the_branch_and_the_stack(self) -> None:
        for branch in ("opi/v1.22.333", f"opi/master-{self.BASE[:12]}", "opi/main"):
            facts = pinned_inventory(*self.inventory(branch))
            self.assertEqual((facts["branch"], facts["base"]), (branch, self.BASE))
            self.assertEqual(facts["stack"], [{"order": 1, "commit": self.GOOD, "patch_ids": ["FIX-A"],
                                               "upstream_equivalent": None}])

    def test_an_inventory_off_the_pins_is_refused(self) -> None:
        with self.assertRaisesRegex(ForkRevisionError, "is not the manifest's upstream-revision"):
            pinned_inventory(*self.inventory("opi/v1.22.333", base=self.GOOD))
        with self.assertRaisesRegex(ForkRevisionError, "is not the manifest's upstream-revision"):
            pinned_inventory(*self.inventory("opi/main", base=self.GOOD))
        with self.assertRaisesRegex(ForkRevisionError, "not at the manifest's rev"):
            pinned_inventory(*self.inventory("opi/v1.22.333", tip=self.BASE))
        with self.assertRaisesRegex(ForkRevisionError, "not at the manifest's rev"):
            pinned_inventory(*self.inventory("opi/main", tip=self.BASE))

    def test_a_branch_off_the_naming_rule_is_refused(self) -> None:
        for branch, error in (("opi/v1.22.334", "does not name the pinned probe-rs version"),
                              (f"opi/master-{self.GOOD[:12]}", "does not name the base"),
                              (f"opi/master-{self.BASE[:11]}", "is not opi/vX.Y.Z"),
                              ("opi/mainline", "is not opi/vX.Y.Z"), ("", "0 times")):
            with self.assertRaisesRegex(ForkRevisionError, error, msg=branch):
                pinned_inventory(*self.inventory(branch))
        inventory, manifest = self.inventory("opi/v1.22.333")
        inventory.write_text(inventory.read_text(encoding="utf-8") * 2, encoding="utf-8")
        with self.assertRaisesRegex(ForkRevisionError, "2 times"):
            pinned_inventory(inventory, manifest)

    def test_the_workspace_inventory_matches_the_pins(self) -> None:
        facts = pinned_inventory()
        self.assertEqual((facts["base"], facts["stack"][-1]["commit"]), (upstream_revision(), fork_revision()))

    def test_registry_loads_as_a_lone_file(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            loaded = subprocess.run([sys.executable, "-I", "-c", LONE_REGISTRY_LOAD, str(REGISTRY)], cwd=directory,
                                    capture_output=True, text=True, timeout=60,
                                    env={k: v for k, v in os.environ.items() if k != "PYTHONPATH"})
        self.assertEqual(loaded.returncode, 0, loaded.stderr[-500:])
        self.assertEqual(loaded.stdout.strip(), f"identity:{fork_revision()}")


def run_tests() -> int:
    """Run HarnessTests quietly and return how many ran, raise when one fails"""
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(HarnessTests)
    with open(os.devnull, "w", encoding="utf-8") as quiet:
        result = unittest.TextTestRunner(stream=quiet, verbosity=0).run(suite)
    if not result.wasSuccessful() or result.testsRun <= 0:
        raise RuntimeError(f"{len(result.failures)} failures, {len(result.errors)} errors")
    return result.testsRun


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("mode", choices=("self-test",))
    parser.parse_args()
    try:
        count = run_tests()
    except RuntimeError as failure:
        print(f"FORK REVISION CHECK FAILED: {failure}", file=sys.stderr)
        return 1
    print(f"FORK REVISION TESTS PASS: {count}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
