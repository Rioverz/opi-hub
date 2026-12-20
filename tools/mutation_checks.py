#!/usr/bin/env python3
"""Mutation-adequacy check for the opi-hub contract guards

A validator is only worth its exit code if it rejects malformed input
Applies a fixed catalogue of single-point mutations to otherwise valid
contract messages, then feeds each mutant back through the real validation
logic (validate_contract). A mutant that still validates has survived: a
guard is missing or too loose, so the run fails. Every mutant must be killed

Stdlib only and nothing changes on disk: all mutations are in memory
Run: py -3 tools/mutation_checks.py
"""

from __future__ import annotations

import copy
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))

import build_contract as bc                       # noqa: E402 (needs tools/ on sys.path)
from validate_contract import validate, Err       # noqa: E402 (needs tools/ on sys.path)
import validate_contract as vc                    # noqa: E402 (needs tools/ on sys.path)

ROOT = pathlib.Path(__file__).resolve().parent.parent

survivors: list[str] = []
killed = 0


def expect_reject(label: str, fn) -> None:
    """A mutant is killed if and only if the validator raises Err on it"""
    global killed
    try:
        fn()
    except Err:
        killed += 1
        return
    survivors.append(label)


# Contract Mutants (validated against wire schemas)

def contract_mutants() -> None:
    doc = bc.build_openrpc()
    worker = bc.build_standalone_schemas()["worker-ipc.schema.json"]
    cmd_env = {"$ref": "#/$defs/commandEnvelope"}
    rep_env = {"$ref": "#/$defs/replyEnvelope"}
    fixtures = bc.build_fixtures()

    # Worker command drops required field
    m = copy.deepcopy(fixtures["worker_cmd_attach"])
    del m["body"]["under_reset"]
    expect_reject("worker_cmd_attach missing under_reset",
                  lambda: validate(m, cmd_env, worker))

    # Worker command with unknown discriminator tag
    m = copy.deepcopy(fixtures["worker_cmd_run"])
    m["body"]["command"] = "teleport"
    expect_reject("worker_cmd unknown tag",
                  lambda: validate(m, cmd_env, worker))

    # Worker error reply drops required uncertainty flag
    m = copy.deepcopy(fixtures["worker_reply_error"])
    del m["body"]["target_state_uncertain"]
    expect_reject("worker_reply_error missing uncertainty",
                  lambda: validate(m, rep_env, worker))

    # Worker envelope with wrong protocol version
    m = copy.deepcopy(fixtures["worker_cmd_run"])
    m["version"] += 1
    expect_reject("worker envelope bad version",
                  lambda: validate(m, cmd_env, worker))

    # Wrong-direction body (reply inside command envelope)
    m = copy.deepcopy(fixtures["worker_cmd_run"])
    m["body"] = {"reply": "detached"}
    expect_reject("reply body in command envelope",
                  lambda: validate(m, cmd_env, worker))

    # session.attach transport carrying a RunState value (classic bug)
    m = copy.deepcopy(fixtures["req_session_attach"])["params"]
    m["transport"] = "halted"
    params, _ = vc.method_schema(doc, "session.attach")
    expect_reject("session.attach transport=RunState",
                  lambda: validate(m, params, doc))

    # control_changed to field neither owner nor null
    m = copy.deepcopy(fixtures["ntf_session_control_changed"])["params"]
    m["to"] = 123
    schema = vc.notif_schema(doc, "session.control_changed")
    expect_reject("control_changed to=invalid",
                  lambda: validate(m, schema, doc))

    # hub.negotiate result drops always-present accepted field
    m = copy.deepcopy(fixtures["res_hub_negotiate"])["result"]
    del m["accepted"]
    _, res = vc.method_schema(doc, "hub.negotiate")
    expect_reject("negotiate result missing accepted",
                  lambda: validate(m, res, doc))

    # Capabilities drop a required boolean
    caps = copy.deepcopy(bc.SCHEMAS_DEFS["Capabilities"])
    inst = dict(bc._CAPS)
    del inst["debug"]
    expect_reject("capabilities missing debug",
                  lambda: validate(inst, caps, doc))


def expect_accept(label: str, fn) -> None:
    """A sound input must pass (a guard that rejects it is too tight)"""
    global killed
    try:
        fn()
    except Err:
        survivors.append(f"{label} (sound input rejected)")
        return
    killed += 1


def _rows_with(code: int, change) -> dict:
    rows = copy.deepcopy(bc._error_rows())
    change(rows[code][0])
    return rows


def _table_rejects(rows: dict) -> None:
    try:
        bc.check_error_rows(rows)
    except bc.ContractError as error:
        raise Err(str(error)) from error


def _md_is_fresh(text: str) -> None:
    if vc.check_errors_md(bc, text):
        raise Err("stale error table")


def error_table_mutants() -> None:
    # Generator refuses a retry on a row that may be uncertain
    for action in ("retry", "retry_later"):
        rows = _rows_with(-32016, lambda row, a=action: row.update(action=a))
        expect_reject(f"uncertain row with {action}",
                      lambda rows=rows: _table_rejects(rows))
    # and a row with two actions
    rows = _rows_with(-32012, lambda row: row.update(
        action=["reattach", "stop"]))
    expect_reject("row with two actions", lambda: _table_rejects(rows))

    # Error fixture without action or flag fails its code data schema
    doc = bc.build_openrpc()
    fixture = bc.build_fixtures()["err_32024_queue_full"]
    schema = vc.error_data_schema(doc, -32024)
    for member in ("action", "target_state_uncertain"):
        data = copy.deepcopy(fixture["error"]["data"])
        del data[member]
        expect_reject(f"error data without {member}",
                      lambda data=data: validate(data, schema, doc))

    # ERRORS.md: an edit inside the markers, a missing or doubled marker
    text = bc.render_errors_md(
        f"# Errors\n\n{bc.ERRORS_MD_BEGIN}\n{bc.ERRORS_MD_END}\n")
    expect_reject("ERRORS.md edit inside the markers",
                  lambda: _md_is_fresh(text.replace("`stop`", "`retry`", 1)))
    expect_reject("ERRORS.md missing marker",
                  lambda: _md_is_fresh(text.replace(bc.ERRORS_MD_END, "")))
    expect_reject("ERRORS.md doubled marker",
                  lambda: _md_is_fresh(text + bc.ERRORS_MD_BEGIN + "\n"))
    expect_accept("ERRORS.md edit outside the markers",
                  lambda: _md_is_fresh(text.replace("# Errors", "# Hub errors")))


def frozen_name_mutants() -> None:
    # Each frozen name must stay live in the contract
    # A name of None drops the whole key
    changes = (
        ("control_changed removed", "x-notifications",
         "session.control_changed", None),
        ("control_changed renamed back", "x-notifications",
         "session.control_changed", "session.control_seized"),
        ("force_control removed", "methods", "session.force_control", None),
        ("contract without x-notifications", "x-notifications", None, None),
    )
    base = bc.build_openrpc()
    for label, key, name, renamed in changes:
        doc = copy.deepcopy(base)
        if name is None:
            del doc[key]
        else:
            for entry in doc[key]:
                if entry["name"] == name and renamed:
                    entry["name"] = renamed
            doc[key] = [e for e in doc[key] if e["name"] != name]
        expect_reject(f"frozen name {label}",
                      lambda doc=doc: vc.check_cross_docs(doc))


def main() -> int:
    contract_mutants()
    error_table_mutants()
    frozen_name_mutants()
    total = killed + len(survivors)
    if survivors:
        for label in survivors:
            print(f"SURVIVED: {label}")
        print(f"MUTATION FAILED: {len(survivors)}/{total} mutants survived",
              file=sys.stderr)
        return 1
    print(f"MUTATION OK: {total} mutants, all killed (contract guards reject "
          "every single-point defect).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
