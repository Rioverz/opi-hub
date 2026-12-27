"""Self-tests for hub_contract: contract path, load and names

Run from `opi-hub/tools`: `py -3 -m unittest hub_tests.test_hub_contract -v`
"""
from __future__ import annotations

import json
import re
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import hub_contract  # noqa: E402 - needs tools/ on sys.path (insert above)
import validate_contract  # noqa: E402 - same

# Names out of sorted order, so a sorted or reversed read differs
CONTRACT_FIXTURE = {
    "methods": [
        {"name": "b.second", "params": [{"name": "p", "schema": {"type": "integer"}}],
         "result": {"name": "r", "schema": {"type": "string"}}},
        {"name": "a.first", "params": [{"name": "p", "schema": {"type": "boolean"}}],
         "result": {"name": "r", "schema": {"type": "null"}}},
    ],
    "x-notifications": [
        {"name": "y.second", "params": [{"name": "p", "schema": {"type": "object"}}]},
        {"name": "x.first", "params": [{"name": "p", "schema": {"type": "array"}}]},
    ],
}


class HubContractTests(unittest.TestCase):
    def test_names_keep_contract_order(self) -> None:
        self.assertEqual(hub_contract.method_names(CONTRACT_FIXTURE), ["b.second", "a.first"])
        self.assertEqual(hub_contract.notification_names(CONTRACT_FIXTURE), ["y.second", "x.first"])

    def test_load_contract_reads_the_given_path(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "contract.json"
            path.write_text(json.dumps(CONTRACT_FIXTURE), encoding="utf-8")
            self.assertEqual(hub_contract.load_contract(path), CONTRACT_FIXTURE)

    def test_the_default_contract_is_the_tree_contract(self) -> None:
        expected = Path(__file__).resolve().parents[2] / "contracts" / "openrpc.json"
        self.assertEqual(hub_contract.CONTRACT, expected)
        self.assertEqual(hub_contract.load_contract(), json.loads(expected.read_text(encoding="utf-8")))

    def test_known_names_give_their_schemas(self) -> None:
        self.assertEqual(hub_contract.method_schema(CONTRACT_FIXTURE, "a.first"),
                         ({"type": "boolean"}, {"type": "null"}))
        self.assertEqual(hub_contract.notif_schema(CONTRACT_FIXTURE, "x.first"), {"type": "array"})

    def test_unknown_names_raise_err(self) -> None:
        with self.assertRaisesRegex(hub_contract.Err, "unknown method no.such"):
            hub_contract.method_schema(CONTRACT_FIXTURE, "no.such")
        with self.assertRaisesRegex(hub_contract.Err, "unknown notification no.such"):
            hub_contract.notif_schema(CONTRACT_FIXTURE, "no.such")
        self.assertIs(validate_contract.Err, hub_contract.Err)


class ConnectCaseTests(unittest.TestCase):
    def test_a_security_rule_without_a_refusing_case_is_named(self) -> None:
        generator = validate_contract._build_contract()
        cases = generator.build_connect_cases()
        generator.check_connect_cases(cases)
        for rule in [rule for rule, security, _ in generator.CONNECT_RULES if security]:
            left = []
            for case in cases:
                rules = [name for name in case["rules"]
                         if name != rule or case["expect"]["outcome"] != "refuse"]
                if rules:
                    left.append({**case, "rules": rules})
            with self.subTest(rule=rule), self.assertRaisesRegex(
                    generator.ContractError, f"connect rule {rule}: no case proves it"):
                generator.check_connect_cases(left)


PROVENANCE = Path(__file__).resolve().parents[2] / "provenance" / "PROVENANCE.md"


class ProvenanceRuleTests(unittest.TestCase):
    def setUp(self) -> None:
        self.text = PROVENANCE.read_text(encoding="utf-8")

    def test_the_tree_provenance_passes_the_breakdown_rule(self) -> None:
        self.assertIsNone(validate_contract._provenance_breakdown_error(self.text))

    def test_the_whole_extraction_called_verbatim_is_named(self) -> None:
        claimed = self.text + "\nThe copy in `src/gdb/` is verbatim probe-rs.\n"
        self.assertEqual(validate_contract._provenance_breakdown_error(claimed),
                         "still calls the whole GDB extraction verbatim")

    def test_each_required_provenance_phrase_taken_out_is_named(self) -> None:
        for phrase in ("not byte-verbatim", "upstream commit", "probe-rs-gdb"):
            with self.subTest(phrase=phrase):
                self.assertIn(phrase, self.text)
                error = validate_contract._provenance_breakdown_error(self.text.replace(phrase, ""))
                self.assertEqual(error, f"honest breakdown missing {phrase!r}")


class VersionConstantTests(unittest.TestCase):
    def _scratch_version_rs(self, name: str, line: str) -> Path:
        # version.rs copy with the named const line replaced (empty removes it)
        text = validate_contract.VERSION_RS.read_text(encoding="utf-8")
        text, count = re.subn(rf"^pub const {name}: .*$", lambda _: line, text, flags=re.MULTILINE)
        self.assertEqual(count, 1)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        path = Path(tmp.name) / "version.rs"
        path.write_text(text, encoding="utf-8")
        return path

    def test_the_tree_constants_match_the_generator(self) -> None:
        validate_contract.check_version_constants()

    def test_each_differing_constant_is_named_with_both_values(self) -> None:
        generator = validate_contract._build_contract()
        api, jsonrpc, ipc = generator.API_VERSION, generator.JSONRPC_VERSION, generator.WORKER_IPC_VERSION
        cases = (
            ("RPC_API_VERSION", "&str", f"{api}.9", api),
            ("JSONRPC_VERSION", "&str", f"{jsonrpc}.9", jsonrpc),
            ("WORKER_IPC_VERSION", "u16", str(ipc + 1), ipc),
        )
        for name, rust_type, scratch, want in cases:
            with self.subTest(name):
                literal = f'"{scratch}"' if rust_type == "&str" else scratch
                path = self._scratch_version_rs(name, f"pub const {name}: {rust_type} = {literal};")
                expected = (rf"{name} is '{re.escape(scratch)}' in version\.rs, "
                            rf"but build_contract\.py \w+ is '{re.escape(str(want))}'")
                with self.assertRaisesRegex(hub_contract.Err, expected):
                    validate_contract.check_version_constants(path)

    def test_a_missing_constant_is_named(self) -> None:
        path = self._scratch_version_rs("RPC_API_VERSION", "")
        with self.assertRaisesRegex(hub_contract.Err, "RPC_API_VERSION is missing"):
            validate_contract.check_version_constants(path)

    def test_a_constant_written_twice_is_named(self) -> None:
        api = validate_contract._build_contract().API_VERSION
        line = f'pub const RPC_API_VERSION: &str = "{api}";'
        path = self._scratch_version_rs("RPC_API_VERSION", f"{line}\n{line}")
        with self.assertRaisesRegex(hub_contract.Err, "RPC_API_VERSION is written more than once"):
            validate_contract.check_version_constants(path)

    def test_each_other_copy_of_the_api_version_is_checked(self) -> None:
        api = validate_contract._build_contract().API_VERSION
        copies = validate_contract.API_VERSION_COPIES
        self.assertIs(validate_contract.check_version_constants.__defaults__[1], copies)
        self.assertEqual([path.name for path, _ in copies], ["hub_ws.py", "CONTRACTS.md"])
        for index, (source, pattern) in enumerate(copies):
            text = source.read_text(encoding="utf-8")
            line = next(row for row in text.splitlines() if re.search(pattern, row))
            for case, scratch, found in (
                ("other", line.replace(api, f"{api}.9"), [f"{api}.9"]),
                ("missing", "", []),
                ("twice", f"{line}\n{line}", [api, api]),
            ):
                with self.subTest(source.name, case=case), tempfile.TemporaryDirectory() as folder:
                    path = Path(folder) / source.name
                    path.write_text(text.replace(line, scratch), encoding="utf-8")
                    changed = (*copies[:index], (path, pattern), *copies[index + 1:])
                    expected = re.escape(f"{source.name}: hub API version is {found}, want ['{api}']")
                    with self.assertRaisesRegex(hub_contract.Err, expected):
                        validate_contract.check_version_constants(api_copies=changed)

    def test_main_runs_the_version_check(self) -> None:
        with mock.patch.object(validate_contract, "check_version_constants",
                               side_effect=hub_contract.Err("version check ran")):
            with self.assertRaisesRegex(hub_contract.Err, "version check ran"):
                validate_contract.main()


if __name__ == "__main__":
    unittest.main()
