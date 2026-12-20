"""Contract tests for the opi-hub proof registry

Run from opi-hub/tools: python3 -m unittest discover -s hub_tests -p test_registry_contract.py
The live registry must hold, and each rule must reject a registry clone or a
copied tree that breaks it
"""
from __future__ import annotations

import dataclasses
import shutil
import sys
import tempfile
import types
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import registry_contract as contract  # noqa: E402

REGISTRY = contract.load_registry()


def _replace(entry_id: str, **changes):
    """A registry clone whose one entry differs"""
    clone = types.SimpleNamespace(**vars(REGISTRY))
    entries = tuple(dataclasses.replace(a, **changes) if a.id == entry_id else a for a in REGISTRY.ASSERTIONS)
    clone.ASSERTIONS = entries
    clone.BY_ID = {a.id: a for a in entries}
    return clone


def _with_hardware(**changes):
    """A registry clone with one hardware entry added, made from a host one"""
    row = dataclasses.replace(REGISTRY.BY_ID["hub.tooling.kill-bound-posix-self-test"], id="hub.tooling.hardware-rig",
                              platforms=("hardware",), owner=None)
    clone = types.SimpleNamespace(**vars(REGISTRY))
    clone.ASSERTIONS = (*REGISTRY.ASSERTIONS, dataclasses.replace(row, **changes))
    clone.BY_ID = {a.id: a for a in clone.ASSERTIONS}
    return clone


class LiveRegistryContractTests(unittest.TestCase):
    def test_live_registry_is_valid_and_resolves_against_the_tree(self) -> None:
        self.assertEqual(contract.errors(REGISTRY), [])

    def test_generated_checks_own_every_host_assertion_once(self) -> None:
        checks = REGISTRY.checks()
        owned = [a for c in checks for a in c["assertions"]]
        self.assertEqual(len(owned), len(set(owned)))

    def test_rejects_a_dropped_test(self) -> None:
        clone = _replace("hub.worker.crash-restarts", requires=("opi-client-test/hub_shell::crash_was_renamed",))
        self.assertIn("hub.worker.crash-restarts: test opi-client-test/hub_shell::crash_was_renamed does not exist "
                      "(dropped or renamed)", contract.entry_errors(clone))

    def test_rejects_a_test_that_disappears_from_the_tree(self) -> None:
        with tempfile.TemporaryDirectory(prefix="opi-registry-") as temporary:
            root = Path(temporary) / "opi-hub"
            shutil.copytree(contract.HUB / "crates", root / "crates",
                            ignore=shutil.ignore_patterns("target", "fixtures"))
            shutil.copytree(contract.HUB / "tools", root / "tools", ignore=shutil.ignore_patterns("__pycache__"))
            shell = root / "crates/opi-client-test/tests/hub_shell.rs"
            shell.write_bytes(shell.read_bytes().replace(b"fn crash_restarts_generation(", b"fn crash_was_renamed(", 1))
            found = contract.entry_errors(REGISTRY, root)
            self.assertIn("hub.worker.crash-restarts: test opi-client-test/hub_shell::crash_restarts_generation "
                          "does not exist (dropped or renamed)", found)

    def test_every_test_in_the_tree_is_owned(self) -> None:
        self.assertEqual(contract.unowned_errors(REGISTRY), [])
        inventory = contract.rust_tests()
        self.assertIn("clippy_configs_skip_the_build_directory_even_without_cargos_marker", inventory["xtask"])
        self.assertIn("seeded_soak_holds_hub_invariants", inventory["opi-client-test/soak"])

    def test_rejects_a_test_whose_only_owner_drops_it(self) -> None:
        for entry_id, test in (
                ("hub.tooling.clippy-config-scope",
                 "xtask::clippy_configs_skip_the_build_directory_even_without_cargos_marker"),
                ("hub.session.default-soak-invariants", "opi-client-test/soak::seeded_soak_holds_hub_invariants")):
            clone = _replace(entry_id, requires=("opi-hub::lifecycle::tests::live_instance_is_not_replaced",))
            self.assertEqual(contract.unowned_errors(clone), [f"test {test} is owned by no assertion"], entry_id)
            self.assertIn(f"test {test} is owned by no assertion", contract.errors(clone))

    def test_rejects_a_new_test_no_assertion_names(self) -> None:
        with tempfile.TemporaryDirectory(prefix="opi-registry-") as temporary:
            root = Path(temporary) / "opi-hub"
            ignore = shutil.ignore_patterns("target", "fixtures")
            shutil.copytree(contract.HUB / "crates", root / "crates", ignore=ignore)
            shutil.copytree(contract.HUB / "xtask", root / "xtask", ignore=ignore)
            main = root / "xtask/src/main.rs"
            main.write_bytes(main.read_bytes() + b"\n#[test]\nfn an_invented_unowned_test() {}\n")
            lib = root / "crates/opi-protocol/src/lib.rs"
            lib.write_bytes(lib.read_bytes() + b"\n#[cfg(test)]\nmod invented {\n    #[tokio::test]\n"
                            b"    async fn another_invented_test() {}\n}\n")
            self.assertEqual(contract.unowned_errors(REGISTRY, root),
                             ["test opi-protocol::another_invented_test is owned by no assertion",
                              "test xtask::an_invented_unowned_test is owned by no assertion"])

    def test_rejects_a_duplicate_owner(self) -> None:
        checks = REGISTRY.checks()
        stolen = checks[0]["assertions"][0]
        checks[1]["assertions"].append(stolen)
        self.assertTrue(any(e.startswith(f"{stolen} is owned by 2 checks") for e in
                            contract.ownership_errors(checks, REGISTRY)))

    def test_rejects_phase_prefixed_ids(self) -> None:
        for bad in ("hub.session.hub2-takeover", "hub.catalog.cat2-search", "hub.worker.spawn-r4",
                    "hub.lifecycle.HUB3-ready"):
            clone = _replace("hub.worker.crash-restarts", id=bad)
            self.assertIn(f"{bad}: ID names a phase or milestone", contract.entry_errors(clone), bad)
        checks = REGISTRY.checks()
        checks[0]["id"] = "hub2-static-contract"
        self.assertIn("check hub2-static-contract names a phase or milestone", contract.ownership_errors(checks, REGISTRY))

    def test_rejects_a_malformed_or_duplicate_id(self) -> None:
        clone = _replace("hub.worker.crash-restarts", id="hub.Worker.crash_restarts")
        self.assertIn("hub.Worker.crash_restarts: ID is not hub.<area>.<behavior>", contract.entry_errors(clone))
        clone = _replace("hub.worker.crash-restarts", id="hub.session.single-authority")
        self.assertIn("hub.session.single-authority: duplicate registry ID", contract.entry_errors(clone))

    def test_rejects_unknown_area_type_runtime_and_evaluator(self) -> None:
        for field, message in (("area", "unknown area 'invented'"), ("type", "unknown type 'invented'"),
                               ("runtime", "unknown runtime 'invented'"),
                               ("evaluator", "unknown evaluator 'invented'")):
            clone = _replace("hub.worker.crash-restarts", **{field: "invented"})
            self.assertIn(f"hub.worker.crash-restarts: {message}", contract.entry_errors(clone), field)

    def test_rejects_a_host_assertion_without_an_owner(self) -> None:
        clone = _replace("hub.worker.crash-restarts", owner=None)
        self.assertIn("hub.worker.crash-restarts: host assertion has no owning check", contract.entry_errors(clone))
        self.assertIn("hub.worker.crash-restarts is owned by no check",
                      contract.ownership_errors([c for c in REGISTRY.checks()
                                                 if "hub.worker.crash-restarts" not in c["assertions"]], REGISTRY))

    def test_rejects_a_hardware_assertion_required_by_verify(self) -> None:
        checks = REGISTRY.checks()
        checks[0]["assertions"].append("hub.tooling.hardware-rig")
        self.assertIn("hardware assertion hub.tooling.hardware-rig is required by verify check static-contract",
                      contract.ownership_errors(checks, _with_hardware()))
        clone = _with_hardware(owner="static-tooling")
        self.assertIn("hub.tooling.hardware-rig: hardware assertion is owned by verify check static-tooling",
                      contract.entry_errors(clone))

    def test_rejects_a_hardware_assertion_that_claims_a_host_platform(self) -> None:
        clone = _with_hardware(platforms=("hardware", "linux"))
        self.assertIn("hub.tooling.hardware-rig: hardware assertion also claims a host platform",
                      contract.entry_errors(clone))

    def test_rejects_unresolvable_cases_executions_and_unittests(self) -> None:
        clone = _replace("hub.session.single-authority", requires=("coordinator authority", "invented case"))
        self.assertIn("hub.session.single-authority: case 'invented case' is not produced by session-guard",
                      contract.entry_errors(clone))
        clone = _replace("hub.workspace.builds", execution="cargo:workspace-invented")
        self.assertTrue(any("cargo:workspace-invented" in e for e in contract.entry_errors(clone)))
        clone = _replace("hub.tooling.kill-bound-posix-self-test", requires=("test_invented",))
        self.assertIn("hub.tooling.kill-bound-posix-self-test: unittest test_invented does not exist",
                      contract.entry_errors(clone))

    def test_rejects_missing_fixtures(self) -> None:
        self.assertEqual(contract.fixture_errors(), [])
        with tempfile.TemporaryDirectory(prefix="opi-registry-") as temporary:
            self.assertEqual(contract.fixture_errors(Path(temporary)),
                             [f"fixture or artifact {p} is missing" for p in contract.FIXTURE_PATHS])

    def test_rejects_a_phase_named_manifest(self) -> None:
        manifest = {"checks": REGISTRY.checks() + [{"id": "hub2-format", "assertions": ["hub2.workspace-format-clean"]}]}
        found = contract.manifest_errors(manifest, REGISTRY)
        self.assertIn("check hub2-format names a phase or milestone", found)
        self.assertIn("hub2-format: assertion hub2.workspace-format-clean names a phase or milestone", found)
        self.assertIn("hub2.workspace-format-clean is not in the registry", found)
        self.assertIn("manifest check hub2-format is not generated by the registry", found)

    def test_rejects_a_manifest_that_differs_from_the_registry(self) -> None:
        checks = REGISTRY.checks()
        dropped = checks.pop()
        found = contract.manifest_errors({"checks": checks}, REGISTRY)
        self.assertIn(f"manifest check {dropped['id']} differs from the registry definition", found)

    def test_a_manifest_built_from_the_registry_is_accepted(self) -> None:
        self.assertEqual(contract.manifest_errors({"checks": REGISTRY.checks()}, REGISTRY), [])


if __name__ == "__main__":
    unittest.main()
