#!/usr/bin/env python3
"""Validate the frozen opi-hub v1 contract, schemas and golden fixtures

Stdlib only. Implements the subset of JSON Schema 2020-12 the contract uses
(type, required, properties, additionalProperties:false, enum, const, items,
minimum/maximum, oneOf/allOf/anyOf, internal $ref), enough to check our own
schemas without a network dependency

Checks:
  1. OpenRPC document is structurally valid and every $ref resolves
  2. Error codes are unique and in the JSON-RPC and OPI ranges
  3. Every golden fixture conforms to the contract: params vs method schema,
     results vs method result schema, notifications vs notification schema,
     errors are known codes, worker IPC vs the worker-ipc schema
  4. The generator is deterministic: re-running produces identical bytes
  5. Cross-document consistency: frozen names present, removed verbs absent

Exit non-zero on the first category that fails, else print a summary
"""

from __future__ import annotations

import json
import pathlib
import re
import sys
import tempfile

from hub_contract import Err, load_contract, method_names, method_schema, notif_schema, notification_names

ROOT = pathlib.Path(__file__).resolve().parent.parent
CONTRACTS = ROOT / "contracts"
FIXTURES = CONTRACTS / "fixtures"
SCHEMAS = CONTRACTS / "schemas"
VERSION_RS = ROOT / "crates" / "opi-protocol" / "src" / "version.rs"
# (Rust constant in VERSION_RS, its copy in build_contract.py)
VERSION_CONSTANTS = (("RPC_API_VERSION", "API_VERSION"),
                     ("JSONRPC_VERSION", "JSONRPC_VERSION"),
                     ("WORKER_IPC_VERSION", "WORKER_IPC_VERSION"))
# (file, pattern of its hand-written copy of RPC_API_VERSION)
API_VERSION_COPIES = ((ROOT / "tools" / "hub_ws.py", r'^CLIENT_API_VERSION = "([^"]*)"$'),
                      (ROOT / "docs" / "CONTRACTS.md", r"^\| opi-hub API \|.*\| today `([^`]*)`"))

REMOVED_VERBS = ["stream.", "swo.", "probe.transport_status",
                 "flash_page", "flash_write_word", "program_flash_flm"]
FROZEN_NAMES = ["session.control_changed", "session.force_control",
                "session.release_control"]


# Minimal JSON Schema Validator (2020-12 subset)

def _resolve(ref: str, root: dict):
    if not ref.startswith("#/"):
        raise Err(f"only internal $ref supported: {ref}")
    node = root
    for part in ref[2:].split("/"):
        node = node[part]
    return node


def validate(inst, schema, root, path="$"):
    if "$ref" in schema:
        return validate(inst, _resolve(schema["$ref"], root), root, path)

    for key in ("oneOf", "anyOf"):
        if key in schema:
            oks = 0
            for sub in schema[key]:
                try:
                    validate(inst, sub, root, path)
                    oks += 1
                except Err:
                    pass
            if key == "oneOf" and oks != 1:
                raise Err(f"{path}: matched {oks} of oneOf (want 1)")
            if key == "anyOf" and oks == 0:
                raise Err(f"{path}: matched none of anyOf")
    if "allOf" in schema:
        for sub in schema["allOf"]:
            validate(inst, sub, root, path)

    if "const" in schema and inst != schema["const"]:
        raise Err(f"{path}: {inst!r} != const {schema['const']!r}")
    if "enum" in schema and inst not in schema["enum"]:
        raise Err(f"{path}: {inst!r} not in enum {schema['enum']}")

    t = schema.get("type")
    if t is not None:
        types = t if isinstance(t, list) else [t]
        if not any(_is_type(inst, tt) for tt in types):
            raise Err(f"{path}: {type(inst).__name__} not in type {types}")

    if "pattern" in schema and isinstance(inst, str):
        if re.search(schema["pattern"], inst) is None:
            raise Err(f"{path}: {inst!r} does not match pattern "
                      f"{schema['pattern']!r}")
    if isinstance(inst, str):
        if len(inst) < schema.get("minLength", 0):
            raise Err(f"{path}: shorter than minLength {schema['minLength']}")
        if "maxLength" in schema and len(inst) > schema["maxLength"]:
            raise Err(f"{path}: longer than maxLength {schema['maxLength']}")
    if isinstance(inst, list):
        if len(inst) < schema.get("minItems", 0):
            raise Err(f"{path}: fewer than minItems {schema['minItems']}")
        if "maxItems" in schema and len(inst) > schema["maxItems"]:
            raise Err(f"{path}: more than maxItems {schema['maxItems']}")
        if schema.get("uniqueItems") and len(
                {json.dumps(v, sort_keys=True) for v in inst}) != len(inst):
            raise Err(f"{path}: items are not unique")
        if "contains" in schema:
            matched = 0
            for i, v in enumerate(inst):
                try:
                    validate(v, schema["contains"], root, f"{path}[{i}]")
                    matched += 1
                except Err:
                    pass
            if matched < schema.get("minContains", 1):
                raise Err(f"{path}: {matched} items match contains, fewer "
                          f"than minContains {schema.get('minContains', 1)}")
            if "maxContains" in schema and matched > schema["maxContains"]:
                raise Err(f"{path}: {matched} items match contains, more "
                          f"than maxContains {schema['maxContains']}")

    if isinstance(inst, dict):
        props = schema.get("properties", {})
        for req in schema.get("required", []):
            if req not in inst:
                raise Err(f"{path}: missing required '{req}'")
        ap = schema.get("additionalProperties", True)
        for k, v in inst.items():
            if k in props:
                validate(v, props[k], root, f"{path}.{k}")
            elif ap is False:
                raise Err(f"{path}: unexpected property {k!r}")
            elif isinstance(ap, dict):
                # Schema-valued additionalProperties (every unlisted value must match)
                validate(v, ap, root, f"{path}.{k}")
    if isinstance(inst, list) and "items" in schema:
        for i, v in enumerate(inst):
            validate(v, schema["items"], root, f"{path}[{i}]")
    if isinstance(inst, (int, float)) and not isinstance(inst, bool):
        if "minimum" in schema and inst < schema["minimum"]:
            raise Err(f"{path}: {inst} < minimum {schema['minimum']}")
        if "maximum" in schema and inst > schema["maximum"]:
            raise Err(f"{path}: {inst} > maximum {schema['maximum']}")


def _is_type(inst, t):
    if t == "object":
        return isinstance(inst, dict)
    if t == "array":
        return isinstance(inst, list)
    if t == "string":
        return isinstance(inst, str)
    if t == "boolean":
        return isinstance(inst, bool)
    if t == "integer":
        return isinstance(inst, int) and not isinstance(inst, bool)
    if t == "number":
        return isinstance(inst, (int, float)) and not isinstance(inst, bool)
    if t == "null":
        return inst is None
    raise Err(f"unknown type {t}")



def load(p: pathlib.Path):
    return json.loads(p.read_text(encoding="utf-8"))


def check_openrpc(doc):
    if doc.get("openrpc") != "1.3.2":
        raise Err("openrpc spec version wrong")
    names = method_names(doc)
    if len(names) != len(set(names)):
        raise Err("duplicate method names")
    # Every $ref resolves
    def walk(node):
        if isinstance(node, dict):
            if "$ref" in node:
                _resolve(node["$ref"], doc)
            for v in node.values():
                walk(v)
        elif isinstance(node, list):
            for v in node:
                walk(v)
    walk(doc)
    return names


def check_errors(doc):
    codes = [e["code"] for e in doc["x-error-codes"]]
    if len(codes) != len(set(codes)):
        raise Err("duplicate error codes")
    for e in doc["x-error-codes"]:
        c = e["code"]
        ok = c in (-32700, -32600, -32601, -32602, -32603) or \
            (-32039 <= c <= -32010)
        if not ok:
            raise Err(f"error code {c} out of range")
    return {e["name"]: e["code"] for e in doc["x-error-codes"]}


def _worker_envelope_schema(worker_schema, direction):
    """Root-anchored schema that validates one direction only

    A wrong-direction body (a reply in a command envelope, or the reverse) fails"""
    key = "commandEnvelope" if direction == "cmd" else "replyEnvelope"
    return {"$ref": f"#/$defs/{key}"}, worker_schema


def error_data_schema(doc, code):
    for e in doc["x-error-codes"]:
        if e["code"] == code and "data_schema" in e:
            schema = e["data_schema"]
            return _resolve(schema["$ref"], doc) if "$ref" in schema else schema
    return None


def request_params_error(doc, msg):
    """None when a request's params satisfy its method, else the reason

    A method that declares no params rejects any present params member, even
    an empty object, an empty array or null"""
    params, _ = method_schema(doc, msg["method"])
    if params is None:
        return f"{msg['method']} takes no params" if "params" in msg else None
    try:
        validate(msg.get("params", {}), params, doc, "params")
    except Err as failure:
        return str(failure)
    return None


def _contains_self_test():
    """contains, minContains and maxContains on a two-sink list

    Each sink at most once passes, a sink twice is refused, and the default
    minimum of one refuses a list without it"""
    def sink_rule(sink, **bounds):
        return dict({"contains": {"required": ["sink"],
                                  "properties": {"sink": {"const": sink}}}},
                    **bounds)
    at_most_once = {"type": "array", "allOf": [
        sink_rule(sink, minContains=0, maxContains=1)
        for sink in ("hub", "session")]}
    hub, session = {"sink": "hub"}, {"sink": "session"}
    validate([hub, session], at_most_once, {})
    validate([], at_most_once, {})
    for label, inst, schema in (
            ("a sink twice", [hub, hub], at_most_once),
            ("no item with the default minimum", [], sink_rule("hub"))):
        try:
            validate(inst, schema, {})
        except Err:
            continue
        raise Err(f"contains self-test: {label} was accepted")


def check_fixtures(doc, error_codes):
    _contains_self_test()
    worker_schema = load(SCHEMAS / "worker-ipc.schema.json")
    n = 0
    reqs = {}
    for p in sorted(FIXTURES.glob("req_*.json")):
        reqs[p.stem[len("req_"):]] = load(p)
    for p in sorted(FIXTURES.glob("*.json")):
        stem = p.stem
        msg = load(p)
        if stem.startswith("req_"):
            if msg.get("jsonrpc") != "2.0" or "id" not in msg:
                raise Err(f"{stem}: bad request envelope")
            error = request_params_error(doc, msg)
            if error is not None:
                raise Err(f"{stem}: {error}")
        elif stem.startswith("neg_worker_"):
            # Expected-fail worker message (shape cases must fail schema)
            # Semantic cases pass schema (masks, alignment, reads, read budget)
            direction = "cmd" if "command" in msg.get("body", {}) else "reply"
            sch, root = _worker_envelope_schema(worker_schema, direction)
            try:
                validate(msg, sch, root, stem)
                schema_rejects = False
            except Err:
                schema_rejects = True
            semantic = stem in _build_contract().WORKER_SEMANTIC_NEGATIVES
            if schema_rejects == semantic:
                raise Err(f"{stem}: expected the "
                          f"{'semantic checks' if semantic else 'schema'} "
                          f"to reject it")
        elif stem.startswith("neg_res_"):
            # Expected-fail result must not match its request method result schema
            key = stem[len("neg_res_"):]
            req = None
            for rk, rv in sorted(reqs.items(), key=lambda kv: -len(kv[0])):
                if key.startswith(rk):
                    req = rv
                    break
            if req is None:
                raise Err(f"{stem}: no matching request fixture")
            _, result = method_schema(doc, req["method"])
            try:
                validate(msg.get("result"), result, doc, stem)
            except Err:
                pass
            else:
                raise Err(f"{stem}: negative result fixture unexpectedly "
                          f"VALIDATED against {req['method']} result")
        elif stem.startswith("neg_"):
            # Expected-fail fixture must not match its method params
            # Guards schema re-accepting a known-bad message
            if "method" not in msg:
                raise Err(f"{stem}: negative fixture needs a method")
            if request_params_error(doc, msg) is None:
                raise Err(f"{stem}: negative fixture unexpectedly VALIDATED "
                          f"against {msg['method']} params")
        elif stem.startswith("res_"):
            key = stem[len("res_"):]
            req = None
            for rk, rv in sorted(reqs.items(), key=lambda kv: -len(kv[0])):
                if key.startswith(rk):
                    req = rv
                    break
            if req is None:
                raise Err(f"{stem}: no matching request fixture")
            if msg.get("jsonrpc") != "2.0" or "result" not in msg:
                raise Err(f"{stem}: bad response envelope")
            _, result = method_schema(doc, req["method"])
            validate(msg["result"], result, doc, stem)
        elif stem.startswith("ntf_"):
            if msg.get("jsonrpc") != "2.0" or "id" in msg:
                raise Err(f"{stem}: notification must have no id")
            sch = notif_schema(doc, msg["method"])
            validate(msg.get("params", {}), sch, doc, stem)
        elif stem.startswith("err_"):
            if "error" not in msg:
                raise Err(f"{stem}: missing error")
            if msg["error"]["code"] not in error_codes.values():
                raise Err(f"{stem}: unknown error code {msg['error']['code']}")
            data_schema = error_data_schema(doc, msg["error"]["code"])
            if data_schema is not None:
                if "data" not in msg["error"]:
                    raise Err(f"{stem}: error data is required for this code")
                validate(msg["error"]["data"], data_schema, doc, stem)
        elif stem.startswith("worker_cmd_"):
            sch, root = _worker_envelope_schema(worker_schema, "cmd")
            validate(msg, sch, root, stem)
        elif stem.startswith("worker_reply_"):
            sch, root = _worker_envelope_schema(worker_schema, "reply")
            validate(msg, sch, root, stem)
        else:
            raise Err(f"{stem}: unrecognized fixture prefix")
        n += 1
    return n


def check_worker_ipc_negatives():
    """Adversarial worker-IPC cases that must be rejected

    Positive fixtures on disk prove acceptance, these prove the union discriminates"""
    ws = load(SCHEMAS / "worker-ipc.schema.json")
    cmd = {"$ref": "#/$defs/commandEnvelope"}
    rep = {"$ref": "#/$defs/replyEnvelope"}
    # Schema own version (so each case fails for its own reason)
    version = ws["$defs"]["commandEnvelope"]["properties"]["version"]["const"]
    base = {"version": version, "generation": 1, "request_id": 1}

    def must_reject(label, inst, schema):
        try:
            validate(inst, schema, ws, label)
        except Err:
            return
        raise Err(f"worker-ipc negative '{label}' unexpectedly validated")

    # Unknown command tag
    must_reject("unknown_tag",
                {**base, "body": {"command": "teleport"}}, cmd)
    # Missing required field (attach without under_reset)
    must_reject("missing_field",
                {**base, "body": {"command": "attach", "target": "x"}}, cmd)
    # Attached reply without transport it used
    must_reject("attached_without_transport",
                {**base, "body": {"reply": "attached", "target": "x",
                                  "cortex_m": True}}, rep)
    # Attached reply without core type fact (since IPC version 10)
    must_reject("attached_without_cortex_m",
                {**base, "body": {"reply": "attached", "target": "x",
                                  "transport": "swd"}}, rep)
    # Wrong direction (reply body in command envelope)
    must_reject("wrong_direction",
                {**base, "body": {"reply": "detached"}}, cmd)
    # Stale or malformed generation (wrong type)
    must_reject("bad_generation",
                {"version": version, "generation": "1", "request_id": 1,
                 "body": {"command": "run"}}, cmd)
    # Malformed reply (extra property, additionalProperties false)
    must_reject("malformed_reply",
                {**base, "body": {"reply": "shutdown", "surprise": 1}}, rep)
    # Uncertainty field omitted from error reply
    must_reject("error_without_uncertainty",
                {**base, "body": {"reply": "error", "code": "x",
                                  "message": "y"}}, rep)
    # Uncertainty field on non-error reply
    must_reject("uncertainty_on_wrong_reply",
                {**base, "body": {"reply": "shutdown",
                                  "target_state_uncertain": True}}, rep)
    # Wrong envelope version
    must_reject("bad_version",
                {"version": version + 1, "generation": 1, "request_id": 1,
                 "body": {"command": "run"}}, cmd)
    # Detect command names no target
    # Detected reply holds only target and transport
    detected = {"reply": "detected", "target": "STM32F072RB", "transport": "swd"}
    must_reject("detect_target",
                {**base, "body": {"command": "detect", "target": "STM32F072RB"}}, cmd)
    must_reject("detect_runstate_transport",
                {**base, "body": {"command": "detect", "transport": "halted"}}, cmd)
    must_reject("detected_without_target",
                {**base, "body": {"reply": "detected", "transport": "swd"}}, rep)
    must_reject("detected_without_transport",
                {**base, "body": {"reply": "detected", "target": "STM32F072RB"}}, rep)
    must_reject("detected_with_cpuid",
                {**base, "body": {**detected, "cpuid": 1}}, rep)
    must_reject("detected_in_command_envelope",
                {**base, "body": detected}, cmd)

def check_target_list_negatives(doc):
    """Catalog entries and target.list requests carry nothing extra

    No guessed transport, observed identity, support status, retired provenance
    or executable catalog data in an entry, and no params member at all in a
    target.list request"""
    _, result = method_schema(doc, "target.list")
    entry = load(FIXTURES / "res_target_list.json")["result"]["targets"][-1]

    def must_reject(label, changed):
        try:
            validate({"targets": [changed]}, result, doc, label)
        except Err:
            return
        raise Err(f"target.list negative '{label}' unexpectedly validated")

    for key, value in (("transport", "swd"), ("cpuid", 1090552832),
                       ("dev_id", 1096), ("flash_size", 131072),
                       ("identity_confidence", "resolved"),
                       ("qualification", "unqualified"),
                       ("memory_map", []), ("flash_algorithms", [])):
        must_reject(f"extra_{key}", {**entry, key: value})
    must_reject("support_status", {**entry, "support_status": "catalog_unqualified"})
    must_reject("imported_provenance", {**entry, "provenance": "imported"})
    must_reject("qualification_records", {**entry, "qualification_records": []})

    # target.list takes no params (any member invalid)
    request = load(FIXTURES / "req_target_list.json")
    if request_params_error(doc, request) is not None:
        raise Err("target.list request without params was rejected")
    for label, params in (("empty_object", {}), ("empty_array", []),
                          ("null", None), ("probe", {"probe": "dap:0"})):
        if request_params_error(doc, {**request, "params": params}) is None:
            raise Err(f"target.list request negative 'params_{label}' "
                      f"unexpectedly validated")


def check_target_search_negatives(doc):
    """target.search takes exactly one string query, which may be blank

    It returns the target.list result shape"""
    request = load(FIXTURES / "req_target_search.json")
    for label, query in (("blank", ""), ("whitespace", " \t")):
        if request_params_error(doc, {**request, "params": {"query": query}}):
            raise Err(f"target.search request '{label}' query was rejected")
    without = {k: v for k, v in request.items() if k != "params"}
    for label, msg in (("absent", without),
                       ("null", {**request, "params": None}),
                       ("array", {**request, "params": ["stm32f0"]}),
                       ("empty_object", {**request, "params": {}}),
                       ("null_query", {**request, "params": {"query": None}}),
                       ("array_query", {**request, "params": {"query": ["stm32f0"]}})):
        if request_params_error(doc, msg) is None:
            raise Err(f"target.search request negative '{label}' "
                      f"unexpectedly validated")
    _, search = method_schema(doc, "target.search")
    _, listed = method_schema(doc, "target.list")
    if search != listed:
        raise Err("target.search result is not the target.list result shape")


def check_session_target_identity(doc):
    """A session target is resolved or explicitly chosen, never ambiguous

    Never unresolved either, and an identity-unverified one carries exactly the
    one warning value"""
    _, result = method_schema(doc, "session.attach")
    attached = load(FIXTURES / "res_session_attach_identity_unverified.json")["result"]
    target = attached["status"]["target"]
    if target.get("identity_warning") != "identity_unverified":
        raise Err("identity-unverified fixture lost its warning")

    def must_reject(label, changed):
        try:
            validate({**attached, "status": {**attached["status"], "target": changed}},
                     result, doc, label)
        except Err:
            return
        raise Err(f"identity warning negative '{label}' unexpectedly validated")

    for label, value in (("other_value", "unverified"), ("null", None),
                         ("boolean", True), ("array", ["identity_unverified"])):
        must_reject(f"warning_{label}", {**target, "identity_warning": value})
    for confidence in ("ambiguous", "unresolved", "guessed", None):
        must_reject(f"confidence_{confidence}",
                    {**target, "identity_confidence": confidence})
    must_reject("confidence_missing", {
        key: value for key, value in target.items()
        if key != "identity_confidence"
    })
    resolved = load(FIXTURES / "res_session_attach.json")["result"]["status"]["target"]
    for confidence in ("resolved", "explicit"):
        validate({**attached, "status": {**attached["status"], "target": {
            **resolved, "identity_confidence": confidence}}}, result, doc,
            f"session_target_{confidence}")
    # target.resolve reports one TargetIdentity (unknown value rejected)
    _, resolve_result = method_schema(doc, "target.resolve")
    identity = load(FIXTURES / "res_target_resolve.json")["result"]
    try:
        validate({**identity, "identity_confidence": "guessed"}, resolve_result,
                 doc, "resolve_confidence_guessed")
    except Err:
        return
    raise Err("target.resolve negative 'confidence_guessed' unexpectedly validated")


def _build_contract():
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "bc", ROOT / "tools" / "build_contract.py")
    bc = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(bc)
    return bc


def check_version_constants(source: pathlib.Path = VERSION_RS, api_copies=API_VERSION_COPIES) -> None:
    # Generator protocol versions equal the Rust constants in source
    # The generator's API version equals its other copies
    text = source.read_text(encoding="utf-8")
    bc = _build_contract()
    for rust_name, generator_name in VERSION_CONSTANTS:
        found = re.findall(rf'^pub const {rust_name}: [^=]+= "?([^";]*)"?;$', text, re.MULTILINE)
        if not found:
            raise Err(f"{source.name}: {rust_name} is missing (no `pub const {rust_name}` line)")
        if len(found) > 1:
            raise Err(f"{source.name}: {rust_name} is written more than once ({len(found)} lines)")
        want = str(getattr(bc, generator_name))
        if found[0] != want:
            raise Err(f"{rust_name} is '{found[0]}' in {source.name}, "
                      f"but build_contract.py {generator_name} is '{want}'")
    for path, pattern in api_copies:
        found = re.findall(pattern, path.read_text(encoding="utf-8"), re.MULTILINE)
        if found != [bc.API_VERSION]:
            raise Err(f"{path.name}: hub API version is {found}, want ['{bc.API_VERSION}']")


def check_deterministic():
    with tempfile.TemporaryDirectory() as td:
        # Re-run generator into scratch copy and diff bytes
        env_root = pathlib.Path(td)
        # Build in place (compare current files to fresh render)
        import importlib.util
        spec = importlib.util.spec_from_file_location(
            "bc", ROOT / "tools" / "build_contract.py")
        bc = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(bc)
        mismatches = []
        renders = {CONTRACTS / "openrpc.json": bc.build_openrpc(),
                   CONTRACTS / "connect.json": bc.build_connect()}
        for fn, sch in bc.build_standalone_schemas().items():
            renders[SCHEMAS / fn] = sch
        for nm, msg in bc.build_fixtures().items():
            renders[FIXTURES / f"{nm}.json"] = msg
        for path, obj in renders.items():
            want = json.dumps(obj, sort_keys=True, indent=2) + "\n"
            if not path.exists():
                mismatches.append(str(path.relative_to(ROOT)) + " (missing)")
                continue
            got = path.read_text(encoding="utf-8")
            if want != got:
                mismatches.append(str(path.relative_to(ROOT)))
        errors_md = ROOT / "docs" / "ERRORS.md"
        if not errors_md.exists():
            mismatches.append("docs/ERRORS.md (missing)")
        elif check_errors_md(bc, errors_md.read_text(encoding="utf-8")):
            mismatches.append("docs/ERRORS.md")
        contracts_md = ROOT / "docs" / "CONTRACTS.md"
        if _block_is_stale(bc, bc.render_contracts_md,
                           contracts_md.read_text(encoding="utf-8")):
            mismatches.append("docs/CONTRACTS.md")
        # Orphan detection (generated file no longer produced is stale)
        expected = set(renders)
        for d, pat in ((FIXTURES, "*.json"), (SCHEMAS, "*.json")):
            for p in d.glob(pat):
                if p not in expected:
                    mismatches.append(str(p.relative_to(ROOT)) + " (orphan)")
        if mismatches:
            raise Err("non-deterministic / stale / orphaned: "
                      + ", ".join(sorted(mismatches)))


def check_errors_md(bc, text):
    """True when the generated error table in ERRORS.md is stale

    A missing, doubled or misordered marker raises Err, text outside is not compared"""
    return _block_is_stale(bc, bc.render_errors_md, text)


def _block_is_stale(bc, render, text):
    try:
        return render(text) != text
    except bc.ContractError as error:
        raise Err(str(error)) from error


def check_precondition_errors(doc, error_codes):
    """Global pre-dispatch version rule is declared with exact exemptions

    It exempts exactly hub.status and hub.negotiate
    Declared so OpenRPC consumers can discover it, which makes ProtocolMismatch
    enforceable without adding it to every method's errors"""
    pre = doc.get("x-precondition-errors")
    if not pre:
        raise Err("x-precondition-errors missing (version rule not discoverable)")
    entry = None
    for e in pre:
        if e.get("error", {}).get("code") == error_codes["ProtocolMismatch"]:
            entry = e
            break
    if entry is None:
        raise Err("x-precondition-errors does not declare ProtocolMismatch")
    if entry.get("applies_to") != "all_versioned_methods":
        raise Err("ProtocolMismatch precondition must apply to all versioned "
                  "methods")
    if sorted(entry.get("exempt_methods", [])) != ["hub.negotiate", "hub.status"]:
        raise Err("version precondition must exempt exactly hub.status and "
                  "hub.negotiate")
    names = set(method_names(doc))
    for exempt in entry["exempt_methods"]:
        if exempt not in names:
            raise Err(f"exempt method '{exempt}' is not a real method")


def _worker_union_tags(worker_schema, key):
    return {v["properties"][key]["const"]
            for v in worker_schema["$defs"][key]["oneOf"]}


def check_worker_tag_coverage(worker_schema):
    """Positive worker fixtures equal the union tags exactly

    Adding a protocol variant without a fixture, or a stale fixture, fails"""
    cmd_tags = _worker_union_tags(worker_schema, "command")
    rep_tags = _worker_union_tags(worker_schema, "reply")
    cmd_fx, rep_fx = set(), set()
    for p in FIXTURES.glob("worker_cmd_*.json"):
        cmd_fx.add(load(p)["body"]["command"])
    for p in FIXTURES.glob("worker_reply_*.json"):
        rep_fx.add(load(p)["body"]["reply"])
    if cmd_fx != cmd_tags:
        raise Err(f"worker command fixtures != union tags: "
                  f"missing {sorted(cmd_tags - cmd_fx)}, "
                  f"extra {sorted(cmd_fx - cmd_tags)}")
    if rep_fx != rep_tags:
        raise Err(f"worker reply fixtures != union tags: "
                  f"missing {sorted(rep_tags - rep_fx)}, "
                  f"extra {sorted(rep_fx - rep_tags)}")


class _Matcher:
    """Supervisor-side reply matcher model

    The parent owns the current generation and a set of outstanding request ids
    A reply is accepted only for the current generation and an outstanding id
    A flash request stays outstanding across flash_progress replies and is
    closed by exactly one final reply reusing its (generation, request_id)"""

    def __init__(self, generation):
        self.generation = generation
        self.outstanding = {}          # request_id to flash or plain

    def issue(self, request_id, kind="plain"):
        self.outstanding[request_id] = kind

    def bump_generation(self):
        # Worker restart bumps generation and abandons outstanding ids
        self.generation += 1
        self.outstanding.clear()

    def accept(self, generation, request_id, final=True):
        """True if and only if this reply is correlated and should be delivered"""
        if generation != self.generation:
            return False               # previous or future generation
        if request_id not in self.outstanding:
            return False               # unknown, closed or mismatched id
        if not final and self.outstanding[request_id] != "flash":
            return False               # progress answers only a flash
        if final:
            del self.outstanding[request_id]   # close request
        return True


def check_ipc_correlation():
    """Stateful correlation model, partly driven by shared-id flash fixtures

    It checks accept and reject decisions, beyond schema shape"""
    prog = load(FIXTURES / "worker_reply_flash_progress.json")
    cmd = load(FIXTURES / "worker_cmd_flash_program.json")
    fin = load(FIXTURES / "worker_reply_flash_result.json")
    # Fixtures share originating generation and request_id
    ids = {(m["generation"], m["request_id"]) for m in (cmd, prog, fin)}
    if len(ids) != 1:
        raise Err("flash command/progress/result fixtures do not share ids: "
                  f"{sorted(ids)}")
    gen, rid = cmd["generation"], cmd["request_id"]

    m = _Matcher(gen)
    m.issue(rid, "flash")
    other = rid + 100
    m.issue(other, "plain")

    # Zero or more progress then exactly one final, same ids
    if not m.accept(gen, rid, final=False):
        raise Err("correlation: first flash_progress rejected")
    if not m.accept(gen, rid, final=False):
        raise Err("correlation: second flash_progress rejected")
    if not m.accept(gen, rid, final=True):
        raise Err("correlation: final flash_result rejected")
    # Duplicate final for closed id discarded
    if m.accept(gen, rid, final=True):
        raise Err("correlation: duplicate final reply was accepted")
    # Progress for plain request refused (as opi-hub refuses it)
    if m.accept(gen, other, final=False):
        raise Err("correlation: flash_progress for a plain request accepted")
    check_cancel_correlation()
    # Previous- and future-generation replies for open plain id
    if m.accept(gen - 1, other):
        raise Err("correlation: previous-generation reply accepted")
    if m.accept(gen + 1, other):
        raise Err("correlation: future-generation reply accepted")
    # Unknown or mismatched request id
    if m.accept(gen, other + 999):
        raise Err("correlation: unknown request id accepted")
    # Outstanding plain id accepted exactly once
    if not m.accept(gen, other, final=True):
        raise Err("correlation: outstanding plain reply rejected")
    if m.accept(gen, other, final=True):
        raise Err("correlation: duplicate plain reply accepted")
    # Old-generation in-flight id dead after generation bump
    m.issue(rid, "flash")
    m.bump_generation()
    if m.accept(gen, rid):
        raise Err("correlation: stale-generation reply survived a restart")


def check_cancel_correlation():
    """A cancel is its own request

    Its cancel_ack closes it and leaves the target flash outstanding, which
    cancelled then closes"""
    flash = load(FIXTURES / "worker_cmd_flash_program.json")
    cancel = load(FIXTURES / "worker_cmd_cancel.json")
    ack = load(FIXTURES / "worker_reply_cancel_ack.json")
    stopped = load(FIXTURES / "worker_reply_cancelled.json")
    target = flash["request_id"]
    if {cancel["body"]["target_request_id"], ack["body"]["target_request_id"],
            stopped["body"]["target_request_id"], stopped["request_id"]} != {target}:
        raise Err("cancel fixtures do not name the flash_program request")
    if ack["request_id"] != cancel["request_id"]:
        raise Err("cancel_ack does not answer the cancel's request id")
    gen = flash["generation"]
    m = _Matcher(gen)
    m.issue(target, "flash")
    m.issue(cancel["request_id"], "plain")
    if not m.accept(gen, ack["request_id"], final=True):
        raise Err("correlation: cancel_ack rejected")
    if target not in m.outstanding:
        raise Err("correlation: cancel_ack closed the target")
    if not m.accept(gen, stopped["request_id"], final=True):
        raise Err("correlation: cancelled rejected for the target")


def check_negotiation_gate(doc):
    """Per-connection negotiation state machine

    Proves the mandatory rule is enforceable: unnegotiated or rejected
    connections fail versioned calls"""
    exempt = set(doc["x-precondition-errors"][0]["exempt_methods"])
    ok = load(FIXTURES / "res_hub_negotiate.json")["result"]["accepted"]
    bad = load(FIXTURES / "res_hub_negotiate_incompatible.json")["result"][
        "accepted"]
    if ok is not True or bad is not False:
        raise Err("negotiation fixtures do not model accepted true/false")

    def allowed(negotiated, method):
        # negotiated: None never, True compatible, False rejected
        if method in exempt:
            return True
        return negotiated is True

    # Never negotiated (versioned call refused, exempt pair allowed)
    if allowed(None, "session.attach"):
        raise Err("negotiation: unnegotiated versioned call was allowed")
    if not allowed(None, "hub.status"):
        raise Err("negotiation: hub.status must not require negotiation")
    if not allowed(None, "hub.negotiate"):
        raise Err("negotiation: hub.negotiate must not require negotiation")
    # Compatible negotiation opens versioned calls
    if not allowed(ok, "session.attach"):
        raise Err("negotiation: compatible call was refused")
    # Rejected negotiation keeps versioned calls closed
    if allowed(bad, "session.attach"):
        raise Err("negotiation: call after accepted=false was allowed")


class _Lease:
    """Lease-ownership model

    Authority is the server-issued connection_id, never the display client_id
    Every real control transition emits exactly one (from, to) control_changed event
    A no-op (a stale release, an acquire while owned, or a force by the current
    owner) emits none
    A takeover demotes the previous controller to observer and cancels its
    not-yet-started queued operations"""

    def __init__(self):
        self.owner = None          # connection_id or None
        self.observers = set()     # demoted but connected connection_ids
        self.queues = {}           # connection_id to queued op ids
        self.cancelled = []        # op ids cancelled by demotion
        self.events = []           # control_changed emissions as from, to

    def _emit(self, new):
        self.events.append((self.owner, new))
        self.owner = new

    def enqueue(self, conn, op_id):
        self.queues.setdefault(conn, []).append(op_id)

    def _cancel_queue(self, conn):
        self.cancelled.extend(self.queues.get(conn, []))
        self.queues[conn] = []

    def attach(self, conn):
        # Atomic create-and-own (no prior lease needed)
        self._emit(conn)

    def acquire_if_unowned(self, conn):
        if self.owner is None:
            self.observers.discard(conn)
            self._emit(conn)
            return True
        return False                       # owned (no-op, no event)

    def force(self, conn):
        if self.owner == conn:
            return False                   # force by current owner (no-op, no event)
        previous = self.owner
        if previous is not None:
            self.observers.add(previous)   # demote, stays connected
            self._cancel_queue(previous)   # cancel its queued operations
        self.observers.discard(conn)
        self._emit(conn)
        return True

    def release_if_lease(self, conn):
        # Release only if this connection holds lease
        # Stale release cannot evict newer owner
        if self.owner == conn:
            self._emit(None)
            return True
        return False

    def disconnect(self, conn):
        # Owner disconnect releases to null
        # Demoted observer disconnect is no control change
        self.observers.discard(conn)
        return self.release_if_lease(conn)


def check_lease_model():
    lease = _Lease()
    lease.attach(7)                       # null to 7 (initial controller)
    if lease.owner != 7 or lease.events[-1] != (None, 7):
        raise Err("lease: attach did not assign the initial controller")
    lease.enqueue(7, "op-a")              # controller queues work
    lease.enqueue(7, "op-b")

    # Forced takeover by other connection (authority moves)
    # Previous controller demoted, not disconnected, queued ops cancelled
    if not lease.force(9) or lease.owner != 9:
        raise Err("lease: force takeover did not move ownership")
    if lease.events[-1] != (7, 9):
        raise Err("lease: takeover did not emit (old controller, new)")
    if 7 == 9 or lease.events[-1][0] == lease.events[-1][1]:
        raise Err("lease: takeover connection_id (authority) did not change")
    if 7 not in lease.observers:
        raise Err("lease: demoted controller was not moved to observer")
    if lease.cancelled != ["op-a", "op-b"]:
        raise Err("lease: demotion did not cancel the queued operations")

    # Force by current owner is no-op (no false control_changed)
    events_before = len(lease.events)
    if lease.force(9) or len(lease.events) != events_before:
        raise Err("lease: force by the current owner emitted a false event")

    # Demoted connection stale release keeps newer owner, no event
    if lease.release_if_lease(7) or lease.owner != 9 or len(lease.events) != events_before:
        raise Err("lease: a stale release cleared a newer controller or emitted")

    # Owner disconnect releases to null (exactly one event)
    if not lease.disconnect(9) or lease.owner is not None:
        raise Err("lease: owner disconnect did not drop to null")
    if lease.events[-1] != (9, None):
        raise Err("lease: disconnect did not emit a controller->null event")

    # Non-owner observer disconnect is no control change
    events_before = len(lease.events)
    if lease.disconnect(7) or len(lease.events) != events_before:
        raise Err("lease: an observer disconnect emitted a false event")

    # Acquire from unowned re-owns (second acquire no-op, no event)
    if not lease.acquire_if_unowned(5) or lease.owner != 5:
        raise Err("lease: acquire-from-unowned failed")
    events_before = len(lease.events)
    if lease.acquire_if_unowned(6) or len(lease.events) != events_before:
        raise Err("lease: acquire while owned succeeded or emitted an event")

    # One event per real transition (attach, takeover, disconnect, acquire)
    # 4 events in all, none for no-ops
    if len(lease.events) != 4:
        raise Err(f"lease: expected 4 control_changed events, got {len(lease.events)}")
    print("PROOF contract.lease-model: the spec's lease model: transitions, demotion, cancellation, "
          "no-op and cardinality validated")


def check_no_qualification_members():
    """No golden fixture may carry a qualification or support status member"""
    def scan(node, where):
        if isinstance(node, dict):
            for key in ("qualification", "support_status", "qualification_records"):
                if key in node:
                    raise Err(f"{where}: fixture carries '{key}'")
            for k, v in node.items():
                scan(v, where)
        elif isinstance(node, list):
            for v in node:
                scan(v, where)
    for p in sorted(FIXTURES.glob("*.json")):
        scan(load(p), p.name)


# Exact filename to cause map (fixture set on disk must equal it)
# Each cause fixes complete from and to controller identity
# Relabelled endpoint, swapped fields or other connection_id fails
_CONTROL_CHANGED_CAUSES = {
    "ntf_session_control_changed_attach.json": "attach",
    "ntf_session_control_changed_acquire.json": "acquire",
    "ntf_session_control_changed_release.json": "release",
    "ntf_session_control_changed_disconnect.json": "disconnect",
    "ntf_session_control_changed.json": "force",
    "ntf_session_control_changed_loss.json": "loss",
}
# Controller identities (endpoint is one, all four fields, or null)
_CLI7 = {"client_id": "cli", "connection_id": 7, "kind": "rpc", "role": "controller"}
_GDB9 = {"client_id": "gdb", "connection_id": 9, "kind": "gdb", "role": "controller"}
_CONTROL_CHANGED_EXPECT = {
    "attach": (None, _CLI7),
    "acquire": (None, _CLI7),
    "release": (_CLI7, None),
    "disconnect": (_GDB9, None),
    "force": (_CLI7, _GDB9),
    "loss": (_CLI7, None),
}
# Force carries its request reason (req_session_force_control.json)
# Every other change carries null
_CONTROL_CHANGED_REASON = {
    "attach": None,
    "acquire": None,
    "release": None,
    "disconnect": None,
    "force": "bench reset",
    "loss": None,
}
# How each change says key moved (attach and acquire both say acquire)
_CONTROL_CHANGED_HOW = {
    "attach": "acquire",
    "acquire": "acquire",
    "release": "release",
    "disconnect": "disconnect",
    "force": "force",
    "loss": "loss",
}
_CONTROL_CHANGED_FIELDS = ("client_id", "connection_id", "kind", "role")


def _control_changed_endpoint_error(actual, expected, side):
    """Error unless actual exactly matches expected, else None

    expected is a full identity dict or None. Null vs non-null must match, and
    client_id, connection_id, kind and role must all be equal with no extra fields
    Pure, no disk, so it is testable directly"""
    if expected is None:
        if actual is not None:
            return f"{side} must be null but is {actual!r}"
        return None
    if not isinstance(actual, dict):
        return f"{side} must be a controller identity object, got {actual!r}"
    for field in _CONTROL_CHANGED_FIELDS:
        if actual.get(field) != expected[field]:
            return (f"{side} {field} {actual.get(field)!r} != expected "
                    f"{expected[field]!r}")
    if set(actual) != set(_CONTROL_CHANGED_FIELDS):
        extra = sorted(set(actual) - set(_CONTROL_CHANGED_FIELDS))
        return f"{side} has unexpected fields {extra}"
    return None


def _control_changed_coverage_error(present):
    """Error unless the on-disk cause fixtures are exactly the expected set

    No missing, unexpected or duplicate cause, None on success"""
    expected = set(_CONTROL_CHANGED_CAUSES)
    missing = sorted(expected - present)
    if missing:
        return f"control_changed causes missing: {missing}"
    unexpected = sorted(present - expected)
    if unexpected:
        return (f"control_changed has unexpected/duplicate cause fixtures: "
                f"{unexpected} (each cause maps to exactly one fixture)")
    return None


def _validate_control_changed(cause, params, where):
    """Raise Err unless params exactly model cause

    Checks its (from, to) controller identities, its reason and its how
    Pure, no disk, so the same guards run on the on-disk fixtures and on the
    in-memory adversarial cases below, which makes each guard a live assertion
    a mutation can kill"""
    if "from" not in params or "to" not in params:
        raise Err(f"{where}: control_changed needs both from and to")
    exp_from, exp_to = _CONTROL_CHANGED_EXPECT[cause]
    for side, actual, expected in (("from", params["from"], exp_from),
                                   ("to", params["to"], exp_to)):
        err = _control_changed_endpoint_error(actual, expected, side)
        if err is not None:
            raise Err(f"{where}: cause {cause!r} {err}")
    if "reason" not in params:
        raise Err(f"{where}: control_changed needs reason")
    if params["reason"] != _CONTROL_CHANGED_REASON[cause]:
        raise Err(f"{where}: cause {cause!r} reason {params['reason']!r} != "
                  f"expected {_CONTROL_CHANGED_REASON[cause]!r}")
    if "how" not in params:
        raise Err(f"{where}: control_changed needs how")
    if params["how"] != _CONTROL_CHANGED_HOW[cause]:
        raise Err(f"{where}: cause {cause!r} how {params['how']!r} != "
                  f"expected {_CONTROL_CHANGED_HOW[cause]!r}")


def _control_changed_self_test():
    """Adversarial in-memory cases the transition guards must reject

    A source mutant of any guard is killed, which the fixtures alone cannot do
    Covers each identity field, nullability both directions, swapped endpoints,
    extra fields, and missing or unexpected cause coverage"""
    def must_reject(label, cause, params):
        try:
            _validate_control_changed(cause, params, label)
        except Err:
            return
        raise Err(f"control_changed negative '{label}' unexpectedly validated")

    # Exact identities must validate (else negatives pass wrongly)
    for cause, (exp_from, exp_to) in _CONTROL_CHANGED_EXPECT.items():
        _validate_control_changed(cause, {"from": exp_from, "to": exp_to,
                                         "reason": _CONTROL_CHANGED_REASON[cause],
                                         "how": _CONTROL_CHANGED_HOW[cause]},
                                 f"base-{cause}")

    # Every identity field mismatch on force endpoint rejected
    must_reject("wrong_client_id", "force",
                {"from": dict(_CLI7), "to": {**_GDB9, "client_id": "mallory"},
                 "reason": "bench reset", "how": "force"})
    must_reject("wrong_connection_id", "force",
                {"from": dict(_CLI7), "to": {**_GDB9, "connection_id": 8},
                 "reason": "bench reset", "how": "force"})
    must_reject("wrong_kind", "force",
                {"from": dict(_CLI7), "to": {**_GDB9, "kind": "rpc"}, "reason": "bench reset",
                 "how": "force"})
    must_reject("wrong_role", "force",
                {"from": dict(_CLI7), "to": {**_GDB9, "role": "observer"},
                 "reason": "bench reset", "how": "force"})
    # Nullability, both directions
    must_reject("attach_non_null_from", "attach",
                {"from": dict(_CLI7), "to": dict(_CLI7), "reason": None, "how": "acquire"})
    must_reject("attach_null_to", "attach",
                {"from": None, "to": None, "reason": None, "how": "acquire"})
    must_reject("release_non_null_to", "release",
                {"from": dict(_CLI7), "to": dict(_GDB9), "reason": None, "how": "release"})
    # Swapped identities rejected (right shape, wrong endpoints)
    must_reject("force_swapped", "force",
                {"from": dict(_GDB9), "to": dict(_CLI7), "reason": "bench reset", "how": "force"})
    # Extra endpoint field rejected
    must_reject("extra_field", "force",
                {"from": dict(_CLI7), "to": {**_GDB9, "surprise": 1},
                 "reason": "bench reset", "how": "force"})
    # Reason (force has own, others null, member required)
    must_reject("force_wrong_reason", "force",
                {"from": dict(_CLI7), "to": dict(_GDB9), "reason": "other", "how": "force"})
    must_reject("force_null_reason", "force",
                {"from": dict(_CLI7), "to": dict(_GDB9), "reason": None, "how": "force"})
    must_reject("release_with_reason", "release",
                {"from": dict(_CLI7), "to": None, "reason": "bench reset", "how": "release"})
    must_reject("force_missing_reason", "force",
                {"from": dict(_CLI7), "to": dict(_GDB9), "how": "force"})
    must_reject("attach_missing_reason", "attach",
                {"from": None, "to": dict(_CLI7), "how": "acquire"})
    # How (each change its own word, member required)
    must_reject("force_wrong_how", "force",
                {"from": dict(_CLI7), "to": dict(_GDB9), "reason": "bench reset",
                 "how": "acquire"})
    must_reject("force_missing_how", "force",
                {"from": dict(_CLI7), "to": dict(_GDB9), "reason": "bench reset"})
    # Coverage (exact set accepted, missing and unexpected rejected)
    expected = set(_CONTROL_CHANGED_CAUSES)
    if _control_changed_coverage_error(expected) is not None:
        raise Err("control_changed coverage self-test: exact set wrongly rejected")
    if _control_changed_coverage_error(
            expected - {"ntf_session_control_changed.json"}) is None:
        raise Err("control_changed coverage self-test: a missing cause was accepted")
    if _control_changed_coverage_error(
            expected | {"ntf_session_control_changed_extra.json"}) is None:
        raise Err("control_changed coverage self-test: an unexpected cause was accepted")


def check_control_changed_transitions():
    """session.control_changed causes map one to one to their transitions

    Exactly attach, acquire, release, disconnect, force/takeover and loss
    must be present (duplicate, missing and unexpected causes are rejected), and
    each cause's complete from/to controller identity, reason and how are
    validated, beyond endpoint shape or fixture count"""
    _control_changed_self_test()
    present = {p.name for p in FIXTURES.glob("ntf_session_control_changed*.json")}
    coverage_error = _control_changed_coverage_error(present)
    if coverage_error is not None:
        raise Err(coverage_error)
    covered = set()
    for filename, cause in _CONTROL_CHANGED_CAUSES.items():
        if cause in covered:
            raise Err(f"control_changed cause {cause!r} mapped more than once")
        covered.add(cause)
        params = load(FIXTURES / filename)["params"]
        _validate_control_changed(cause, params, filename)
    if covered != set(_CONTROL_CHANGED_EXPECT):
        raise Err(f"control_changed causes {sorted(covered)} != required "
                  f"{sorted(_CONTROL_CHANGED_EXPECT)}")
    print("PROOF contract.control-seized-coverage: attach/acquire/release/"
          "disconnect/force/loss causes validated, each with its how")


def _canary_claim_error(text):
    """Error if any sentence presents the upstream-main canary as existing

    No canary workflow exists, so every mention must say planned"""
    for sentence in re.split(r"(?<=[.;])\s+", " ".join(text.split())):
        if "canary" in sentence.lower() and "planned" not in sentence.lower():
            return f"canary described as existing: {sentence.strip()!r}"
    return None


# Phrases the provenance paragraph on probe-rs copies must hold
_PROVENANCE_REQUIRED = ("not byte-verbatim", "upstream commit", "probe-rs-gdb")


def _provenance_breakdown_error(text: str) -> str | None:
    """Error if the text calls the whole GDB extraction verbatim

    Also an error when it lacks a phrase of the breakdown"""
    if "src/gdb/` is verbatim probe-rs" in text:
        return "still calls the whole GDB extraction verbatim"
    for needed in _PROVENANCE_REQUIRED:
        if needed not in text:
            return f"honest breakdown missing {needed!r}"
    return None


def check_provenance_honesty():
    """Provenance names the probe-rs copies as not byte-verbatim

    It gives their upstream commit and names the fork's probe-rs-gdb crate
    The fork record must not present the planned canary as running"""
    text = (ROOT / "provenance" / "PROVENANCE.md").read_text(encoding="utf-8")
    error = _provenance_breakdown_error(text)
    if error:
        raise Err(f"provenance: {error}")
    if _canary_claim_error("A scheduled canary is planned; none exists yet.") is not None:
        raise Err("provenance self-test: an honest planned-canary sentence was rejected")
    if _canary_claim_error("Production is pinned; canary CI tracks upstream `main`.") is None:
        raise Err("provenance self-test: a present-tense canary claim was accepted")
    fork = (ROOT / "provenance" / "probe-rs-fork.md").read_text(encoding="utf-8")
    canary_error = _canary_claim_error(fork)
    if canary_error:
        raise Err(f"provenance: probe-rs-fork.md {canary_error}")
    print("PROOF contract.provenance-honest: copies named, none called "
          "verbatim; canary stated as planned")


# Planning-note residue banned in product code
# Built from fragments so the guard skips itself
_SLICE_PHRASE = "corrective" + " slice"
_AUTHORSHIP_FORBIDDEN = re.compile(
    r"\bHUB-\d+[A-Z]*-R\d*" + "|" + _SLICE_PHRASE + "|"   # slice name, review suffix
    + r"TODO\(agent\)", re.IGNORECASE)
_AUTHORSHIP_FILES = [
    ROOT / "tools" / "build_contract.py",
    ROOT / "tools" / "validate_contract.py",
    ROOT / "tools" / "mutation_checks.py",
]


def _authorship_self_test():
    """The residue pattern refuses each seed and passes a clean line

    Seeds are built from fragments so the file scan never sees them whole"""
    for label, line in (
            ("a numbered slice name", "HUB-" + "7Z-R3"),
            ("a lower case slice name", "hub-" + "0a-r"),
            ("the slice phrase", _SLICE_PHRASE),
            ("an agent todo", "TODO(" + "agent)")):
        if not _AUTHORSHIP_FORBIDDEN.search(line):
            raise Err(f"authorship self-test: {label} was accepted")
    if _AUTHORSHIP_FORBIDDEN.search("run hub-" + "quick before R2"):
        raise Err("authorship self-test: a clean hub- word was rejected")


def check_authorship():
    """Three product tools carry no work-history tags

    Evidence and provenance docs keep their history, product tools do not"""
    _authorship_self_test()
    offenders = []
    for f in _AUTHORSHIP_FILES:
        if f.exists() and _AUTHORSHIP_FORBIDDEN.search(f.read_text(encoding="utf-8")):
            offenders.append(str(f.relative_to(ROOT)))
    if offenders:
        raise Err("task-history residue in product code: " + ", ".join(offenders))


def check_cross_docs(doc):
    # Frozen names must be live in the generated contract
    for key in ("methods", "x-notifications"):
        if key not in doc:
            raise Err(f"contract has no '{key}'")
    names = method_names(doc)
    live = set(names) | set(notification_names(doc))
    for frozen in FROZEN_NAMES:
        if frozen not in live:
            raise Err(f"frozen name '{frozen}' is not a live method or "
                      "notification")
    # Removed verbs not live method names in OpenRPC doc
    for verb in REMOVED_VERBS:
        for nm in names:
            if verb in nm:
                raise Err(f"removed verb '{verb}' present as method '{nm}'")


def main() -> int:
    doc = load_contract()
    names = check_openrpc(doc)
    error_codes = check_errors(doc)
    nfx = check_fixtures(doc, error_codes)
    check_worker_ipc_negatives()
    check_target_list_negatives(doc)
    check_target_search_negatives(doc)
    check_session_target_identity(doc)
    worker_schema = load(SCHEMAS / "worker-ipc.schema.json")
    check_worker_tag_coverage(worker_schema)
    check_precondition_errors(doc, error_codes)
    check_ipc_correlation()
    check_negotiation_gate(doc)
    check_lease_model()
    check_control_changed_transitions()
    check_no_qualification_members()
    check_provenance_honesty()
    check_authorship()
    check_deterministic()
    check_version_constants()
    check_cross_docs(doc)
    print(f"OK: {len(names)} methods, {len(notification_names(doc))} "
          f"notifications, {len(error_codes)} error codes, {nfx} fixtures "
          "(incl. negative + per-variant worker IPC); worker-IPC discrimination "
          "+ tag coverage; IPC-correlation, negotiation-gate, and lease models; "
          "control_changed transitions; ProtocolMismatch precondition; no "
          "qualification members; provenance honesty; "
          "protocol version constants; deterministic (no orphans); cross-doc consistent.")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Err as e:
        print(f"CONTRACT VALIDATION FAILED: {e}", file=sys.stderr)
        sys.exit(1)
