"""Sole target route guard and live reachability checks

Each public target operation must reach the production adapter through the
typed route table and the dispatcher
"""
from __future__ import annotations

import re
from pathlib import Path

import hub_contract

from . import rust_source


ROOT = Path(__file__).resolve().parents[3]
AUTHORIZED = Path("crates/opi-probe-rs-worker/src/adapter.rs")
# Bodies of the long execute_attached arms (one function per arm)
ATTACHED = Path("crates/opi-probe-rs-worker/src/attached.rs")
EXCLUDED_RPC = ("stream.", "swo.", "probe.transport_status")
RPC_ROOT = Path("crates/opi-hub/src/rpc.rs")


def read(relative: str | Path) -> str:
    return (ROOT / relative).read_text(encoding="utf-8")


def rpc_sources() -> list[Path]:
    """RPC module production files: its root and child files, no tests"""
    children = sorted((ROOT / RPC_ROOT.with_suffix("")).glob("*.rs"))
    return [RPC_ROOT] + [path.relative_to(ROOT) for path in children if path.name != "tests.rs"]


def excluded_rpc_text_errors(text: str, label: str) -> list[str]:
    """Excluded RPC surfaces text names, reported against label"""
    return [
        f"excluded RPC surface {method} in {label}"
        for method in EXCLUDED_RPC
        if re.search(rf'(?i)["`]\s*{re.escape(method)}', text)
    ]


def excluded_rpc_errors() -> list[str]:
    errors = []
    for base in (Path("contracts"), Path("crates"), Path("docs")):
        for path in sorted((ROOT / base).rglob("*")):
            if not path.is_file() or path.suffix not in {".rs", ".json", ".md"}:
                continue
            errors.extend(excluded_rpc_text_errors(
                path.read_text(encoding="utf-8"), path.relative_to(ROOT).as_posix()))
    return errors


def camel(command: str) -> str:
    return "".join(part.capitalize() for part in command.split("_"))


def method_variant(method: str) -> str:
    """Method variant of a contract name

    Split on `.` and _, each part capitalised: debug.read_memory gives DebugReadMemory"""
    return "".join(part.capitalize() for part in re.split(r"[._]", method))


# rpc::dispatch arms (8-space lines opening with Method::Variant)
# Variant alone or in a list, body runs to next arm or function end
# Reaches worker when last arm passes request, parser to worker_command
# Parsers in rpc/debug.rs, rpc/flash.rs, rpc/session.rs
# worker_command queues CommandJob for execute_worker (rpc/operation.rs)
# session.attach goes through attach (reserves probe first)
DISPATCH_ARM = re.compile(r"(?m)^ {8}Method::")


# flash.program and flash.verify stage their image in a job of their own before the command
ENTRY = {"session.attach": "attach(", "flash.program": "flash::program_job(",
         "flash.verify": "flash::verify_job("}


def dispatches_to_worker(rpc: str, method: str) -> bool:
    entry = ENTRY.get(method, "worker_command(")
    variant = method_variant(method)
    heads = list(re.finditer(rf"(?m)^ {{8}}(?:Method::\w+\s*\|\s*)*Method::{variant}\b", rpc))
    if not heads:
        return False
    start = heads[-1].start()
    following = DISPATCH_ARM.search(rpc, heads[-1].end())
    end_function = rpc.find("\n}\n", start)
    end = following.start() if following else len(rpc)
    if 0 <= end_function < end:
        end = end_function
    # Comment lines cannot name the entry point for the arm
    body = "\n".join(line for line in rpc[start:end].split("\n")
                     if not line.lstrip().startswith("//"))
    return entry in body


# Top-level wildcard or binding arm in dispatch match is refused
# It would answer a contract method added without its own arm
# Arms are lines at match indent, none found fails (reformat safe)
CATCH_ALL_ARM = re.compile(r"(?m)^ {8}(?:_|[a-z][a-z0-9_]*)\s*(?:=>|if\b)")
METHOD_ARM = re.compile(r"(?m)^ {8}(?:\| )?Method::\w+")


def dispatch_catch_all_errors(rpc: str) -> list[str]:
    start = rpc.find("\nfn dispatch_at(")
    match = rpc.find("\n    match method {\n", start) if start >= 0 else -1
    if match < 0:
        return ["dispatch has no `match method` at its arm indent"]
    end = rpc.find("\n    }\n", match)
    arms = rpc[match:end if end >= 0 else len(rpc)]
    errors = [f"dispatch has a catch-all arm: {found.group(0).strip()}"
              for found in CATCH_ALL_ARM.finditer(arms)]
    if len(METHOD_ARM.findall(arms)) < 30:
        errors.append("dispatch's `match method` arms were not found at their indent")
    return errors


# Adapter two match blocks
# Attach and Detach in execute_running (called by execute)
# Every other target operation in execute_attached
EXECUTE_BLOCKS = {"execute_running": ("Attach", "Detach"), "execute_attached": None}
# Arm is a 12-space line opening a WorkerCommand:: pattern
# Or the command catch-all, runs to the next one
ARM_START = re.compile(r"(?m)^ {12}(?:WorkerCommand::|command\s*=>)")
# One arm may answer unsupported_operation, one arm two routes share
# Hardware watchpoints still open
UNSUPPORTED_BY_DESIGN = frozenset({"WatchpointSet", "WatchpointClear"})


def adapter_arms(adapter: str, function: str) -> list[tuple[set[str], str]]:
    """Arms of the function match in the adapter, comments stripped

    Each arm gives its pattern variants and its whole text
    A layout this does not read gives no arms, so a check on it fails closed"""
    code = rust_source.strip_comments(adapter)
    start = code.find(f"\n    fn {function}(")
    if start < 0:
        return []
    end = code.find("\n    }\n", start)
    block = code[start:len(code) if end < 0 else end]
    starts = [match.start() for match in ARM_START.finditer(block)] + [len(block)]
    arms = []
    for begin, finish in zip(starts, starts[1:]):
        arm = block[begin:finish]
        pattern = arm.split("=>", 1)[0]
        arms.append((set(re.findall(r"WorkerCommand::(\w+)", pattern)), arm))
    return arms


def adapter_arm_errors(adapter: str, variants: dict[str, str]) -> list[str]:
    """Each route variant has a match arm of its own in the adapter

    variants maps method to WorkerCommand variant
    Only the watchpoint arm is shared, and only it answers unsupported_operation"""
    arms = {function: adapter_arms(adapter, function) for function in EXECUTE_BLOCKS}
    errors = []
    for method, variant in variants.items():
        function = "execute_running" if variant in EXECUTE_BLOCKS["execute_running"] else "execute_attached"
        own = any(names == {variant} or (variant in UNSUPPORTED_BY_DESIGN and names == UNSUPPORTED_BY_DESIGN)
                  for names, _ in arms[function])
        if not own:
            errors.append(f"ProbeRsAdapter has no arm of its own in {function} for {method}")
    methods = {variant: method for method, variant in variants.items()}
    for function, function_arms in arms.items():
        for names, arm in function_arms:
            if '"unsupported_operation"' in arm and names != UNSUPPORTED_BY_DESIGN:
                named = sorted(methods.get(name, name) for name in names) or [arm.strip().split("\n")[0]]
                errors.append(f"ProbeRsAdapter answers unsupported_operation in {function} for {', '.join(named)}")
    return errors


# Flash arms check safe point before the call that changes target
# Cancel answered will_stop true must stop it there
# Write call, or verify call, of each body in attached.rs that has a safe point of its own
SAFE_POINTS = {"flash_verify": "loader.verify_reporting(",
               "flash_program": "loader.commit_reporting(", "flash_erase": "erase_reported(",
               "flash_erase_all": "erase_all_kept(", "flash_erase_range": "erase_kept("}
# Functions in attached.rs holding the bodies of each flash command
# FlashErase takes one of three (main flash, every region, a range)
FLASH_BODIES = {"FlashProgram": ("flash_program",),
                "FlashErase": ("flash_erase", "flash_erase_all", "flash_erase_sectors"),
                "FlashEraseRange": ("flash_erase_range",),
                "FlashVerify": ("flash_verify",)}
# Range erase of a client, writes only through the body it hands over to
RANGE_ERASE, RANGE_ERASE_BODY = "flash_erase_sectors", "flash_erase_range"
# Every call in attached.rs that writes flash or verifies it
FLASH_WRITE = re.compile(r"\bloader\.(?:commit(?:_reporting)?|verify_reporting)\(|\berase_(?:reported|kept|all_kept|with_options|all_with_options)\(")
# Shared erase of the main flash erase (never resets either)
SHARED_ERASE = "erase_reported"
# Whole check (a call whose answer is dropped stops no flash)
SAFE_POINT_CHECK = re.compile(r"if let Some\(stopped\) = running\.safe_point\(\) \{\s*return stopped;\s*\}")


def function_body(source: str, name: str) -> str | None:
    """Top-level name function of source, comments stripped

    Crate public or private. None when this layout is not found, so a check
    on it fails closed"""
    code = rust_source.strip_comments(source)
    start = max(code.find(f"\npub(crate) fn {name}("), code.find(f"\nfn {name}("))
    end = code.find("\n}\n", start)
    return None if start < 0 or end < 0 else code[start:end + 3]


def flash_call_errors(adapter: str) -> list[str]:
    """Each flash command of execute_attached calls each of its attached.rs functions once

    Commands are those of FLASH_BODIES. Each arm of one calls a function of its
    own, and no other arm calls any of them"""
    arms = adapter_arms(adapter, "execute_attached")
    errors = []
    for variant, functions in FLASH_BODIES.items():
        own = [arm for names, arm in arms if names == {variant}]
        others = [arm for names, arm in arms if names != {variant}]
        calls = {function: re.compile(rf"\b{function}\(") for function in functions}
        for function, call in calls.items():
            if sum(len(call.findall(arm)) for arm in own) != 1:
                errors.append(f"ProbeRsAdapter's {variant} arm does not call {function} once")
            if any(call.search(arm) for arm in others):
                errors.append(f"ProbeRsAdapter calls {function} outside its {variant} arm")
        if not all(any(call.search(arm) for call in calls.values()) for arm in own):
            errors.append(f"ProbeRsAdapter has a {variant} arm that calls none of {', '.join(functions)}")
    return errors


def safe_point_errors(adapter: str, attached: str) -> list[str]:
    """Flash bodies return what running.safe_point() stops with before writing

    Bodies in attached.rs of the FLASH_BODIES arms, comments stripped. The range
    erase of a client has no safe point of its own, so it only hands over to a
    body that has one"""
    arms = adapter_arms(adapter, "execute_attached")
    errors = [f"ProbeRsAdapter has no {variant} arm in execute_attached"
              for variant in FLASH_BODIES if not any(names == {variant} for names, _ in arms)]
    for name in (name for functions in FLASH_BODIES.values() for name in functions):
        body = function_body(attached, name)
        if body is None:
            errors.append(f"{ATTACHED.as_posix()} has no fn {name}")
            continue
        if name == RANGE_ERASE:
            if body.count(f"{RANGE_ERASE_BODY}(") != 1 or FLASH_WRITE.search(body):
                errors.append(f"{name} does not write through {RANGE_ERASE_BODY} alone")
            continue
        write = SAFE_POINTS[name]
        found, first = SAFE_POINT_CHECK.search(body), FLASH_WRITE.search(body)
        if write not in body:
            errors.append(f"{name} does not call {write}")
        elif not found or first.start() < found.start():
            errors.append(f"{name} calls {first.group(0)} before returning what running.safe_point() stops with")
    return errors


# Finished program resets core and lets it run (as cargo flash)
# Reset called once, in the Ok arm of the commit result
# Erase, verify, failed or unverified program leaves core alone
PROGRAM_RESET = "reset_after_program("
PROGRAM_RESET_ARM = re.compile(r"let \(committed, effects\) = probed\(\|\| loader\.commit_reporting\([^)]*\)\);\s*"
                               r"let mut reply = match committed \{\s*Ok\(\(\)\) =>\s*\{?\s*"
                               + re.escape(PROGRAM_RESET))


def program_reset_errors(attached: str) -> list[str]:
    """FlashProgram body resets only in the Ok arm of loader.commit_reporting

    No erase or verify body nor the shared erase ever resets, comments stripped
    A missing body is reported by safe_point_errors"""
    program = function_body(attached, "flash_program")
    errors = []
    if program is not None and (program.count(PROGRAM_RESET) != 1 or not PROGRAM_RESET_ARM.search(program)):
        errors.append("ProbeRsAdapter's FlashProgram arm does not reset the core once, only when "
                      "loader.commit_reporting returns Ok")
    for name in (*FLASH_BODIES["FlashErase"], *FLASH_BODIES["FlashEraseRange"],
                 *FLASH_BODIES["FlashVerify"], SHARED_ERASE):
        body = function_body(attached, name)
        if body is not None and PROGRAM_RESET in body:
            errors.append(f"{name} resets the core")
    return errors


def reachability(overrides: dict[Path, str] | None = None) -> tuple[list[str], int]:
    overrides = overrides or {}
    protocol = overrides.get(Path("crates/opi-protocol/src/methods.rs"), read("crates/opi-protocol/src/methods.rs"))
    rpc = overrides.get(RPC_ROOT, read(RPC_ROOT))
    rpc_all = "\n".join(overrides.get(path, read(path)) for path in rpc_sources())
    adapter = overrides.get(AUTHORIZED, read(AUTHORIZED))
    attached = overrides.get(ATTACHED, read(ATTACHED))
    block = re.search(r"pub const TARGET_OPERATION_ROUTES:.*?= &\[(.*?)\];", protocol, re.DOTALL)
    errors: list[str] = []
    openrpc = hub_contract.load_contract()
    public = set(hub_contract.method_names(openrpc))
    by_variant = {method_variant(name): name for name in public}
    routes = []
    for variant, command in re.findall(r'\(Method::(\w+),\s*"([^"]+)"\)', block.group(1) if block else ""):
        if variant not in by_variant:
            errors.append(f"route variant Method::{variant} names no public method")
            continue
        routes.append((by_variant[variant], command))
    expected = {
        "session.attach", "session.detach", "debug.halt", "debug.run", "debug.step",
        "debug.reset", "debug.reset_halt", "debug.list_registers", "debug.read_register",
        "debug.write_register", "debug.read_memory", "debug.write_memory",
        "debug.set_breakpoint", "debug.clear_breakpoint", "debug.set_watchpoint",
        "debug.clear_watchpoint", "flash.program", "flash.verify", "flash.erase", "rtt.write",
    }
    if {method for method, _ in routes} != expected:
        errors.append("typed route table does not enumerate the exact target-operation set")
    errors.extend(adapter_arm_errors(adapter, {method: camel(command) for method, command in routes}))
    errors.extend(safe_point_errors(adapter, attached))
    errors.extend(flash_call_errors(adapter))
    errors.extend(program_reset_errors(attached))
    for method, command in routes:
        variant = camel(command)
        if method not in public:
            errors.append(f"route names absent public method {method}")
        if not dispatches_to_worker(rpc, method) or f"WorkerCommand::{variant}" not in rpc_all:
            errors.append(f"dispatcher route missing for {method}")
    errors.extend(dispatch_catch_all_errors(rpc))
    return errors, len(routes)


def replaced_once(text: str, old: str, new: str) -> str:
    """text with its one old replaced, raises unless old is there once

    So a mutant never silently tests nothing"""
    if text.count(old) != 1:
        raise RuntimeError(f"mutant anchor not found once: {old!r}")
    return text.replace(old, new)


def adapter_arm_mutants(adapter: str, attached: str) -> list[tuple[str, Path, str]]:
    """Planted adapter and attached.rs mutants built from the real text

    Each comes with the file it replaces, and reachability must reject it"""
    halt = "            WorkerCommand::Halt { timeout_ms } =>"
    halt_end = "\n            WorkerCommand::Run =>"
    begin = adapter.index(halt)
    halt_arm = adapter[begin:adapter.index(halt_end, begin) + 1]
    shared = replaced_once(replaced_once(adapter, halt_arm, ""), "            | WorkerCommand::Shutdown =>",
                           "            | WorkerCommand::Shutdown\n            | WorkerCommand::Halt { .. } =>")
    commented = replaced_once(adapter, halt_arm,
                              "".join("// " + line for line in halt_arm.splitlines(keepends=True)))
    read_memory = ("            WorkerCommand::ReadMemory {\n                address,\n"
                   "                length,\n                access_width,\n            } =>")
    begin = adapter.index(read_memory)
    read_body = adapter[begin + len(read_memory):adapter.index("\n            WorkerCommand::WriteMemory", begin)]
    refused = replaced_once(adapter, read_memory + read_body,
                            read_memory + ' error("unsupported_operation", "x", false),')
    check = "    if let Some(stopped) = running.safe_point() {\n        return stopped;\n    }\n"
    no_program_check = replaced_once(attached, check + "    let options", "    let options")
    erase_call = "    erase_reported(session, running, &ranges)"
    no_erase_check = replaced_once(attached, check + erase_call, erase_call)
    full_call = "    erase_all_kept("
    no_full_erase_check = replaced_once(attached, check + full_call, full_call)
    range_next = "    // Reports count whole sectors"
    no_range_erase_check = replaced_once(attached, check + range_next, range_next)
    verify_next = "    // A reset the verify makes"
    no_verify_check = replaced_once(attached, check + verify_next, verify_next)
    own_range_erase = replaced_once(attached, "flash_erase_range(session, running, start, length, restore, user_file)",
                                    "erase_reported(session, running, &[start..end])")
    swapped_erase = replaced_once(adapter, "flash_erase_all(session, running, user_file)",
                                  "flash_erase(session, running, user_file)")
    bare_erase = replaced_once(adapter, "flash_erase_sectors(session, running, range, restore_unwritten, user_file)",
                               "erase_reply()")
    dropped = "    let _ = running.safe_point();\n"
    dropped_program_check = replaced_once(attached, check + "    let options",
                                          dropped + "    let options")
    reset_arm = ("reset_after_program(\n            session,\n            reset,\n"
                 "            rtt_block,\n            last,\n            previous,\n"
                 "            program_reply(Ok(()), &effects, verify, written, rtt_block),\n        )")
    no_reset = replaced_once(attached, reset_arm, "program_reply(Ok(()), &effects, verify, written, rtt_block)")
    failed_arm = "failed => program_reply(failed, &effects, verify, written, None)"
    reset_on_failure = replaced_once(
        attached, failed_arm,
        "failed => reset_after_program(session, reset, None, None, program_reply(failed, &effects, verify, written, None))")
    reset_first = replaced_once(no_reset, "    let options",
                                "    reset_after_program(session, ResetAfterProgram::Run, None, None, WorkerReply::Ack { stop_reason: None });\n"
                                "    let options")
    reset = "    reset_after_program(session, ResetAfterProgram::Run, None, None, WorkerReply::Ack { stop_reason: None });\n"
    shared_next = "    // One range erased by probe-rs"
    erase_reset = replaced_once(attached, shared_next, reset + shared_next)
    full_erase_reset = replaced_once(attached, full_call, reset + full_call)
    verify_reset = replaced_once(attached, verify_next, reset + verify_next)
    return [("the halt arm folded into the runtime-handled arm", AUTHORIZED, shared),
            ("the halt arm commented out", AUTHORIZED, commented),
            ("read_memory answered unsupported_operation", AUTHORIZED, refused),
            ("the program's safe point removed", ATTACHED, no_program_check),
            ("the erase's safe point removed", ATTACHED, no_erase_check),
            ("the full erase's safe point removed", ATTACHED, no_full_erase_check),
            ("the range erase's safe point removed", ATTACHED, no_range_erase_check),
            ("the verify's safe point removed", ATTACHED, no_verify_check),
            ("the client's range erase past the safe point", ATTACHED, own_range_erase),
            ("the full erase answered by the main flash erase", AUTHORIZED, swapped_erase),
            ("the client's range erase arm without its call", AUTHORIZED, bare_erase),
            ("the program's safe point answer dropped", ATTACHED, dropped_program_check),
            ("the program's reset removed", ATTACHED, no_reset),
            ("the program's reset on a failed commit too", ATTACHED, reset_on_failure),
            ("the program's reset before the write", ATTACHED, reset_first),
            ("a reset before the erase", ATTACHED, erase_reset),
            ("a reset before the full erase", ATTACHED, full_erase_reset),
            ("a reset before the verify", ATTACHED, verify_reset)]


def reachability_self_test() -> int:
    protocol_path = Path("crates/opi-protocol/src/methods.rs")
    removed = replaced_once(read(protocol_path), '(Method::DebugHalt, "halt"),', "")
    if not reachability({protocol_path: removed})[0]:
        raise RuntimeError("missing target route mutant survived")
    mutants = adapter_arm_mutants(read(AUTHORIZED), read(ATTACHED))
    for label, path, mutant in mutants:
        if not reachability({path: mutant})[0]:
            raise RuntimeError(f"adapter mutant survived: {label}")
    rpc = read(RPC_ROOT)
    close = rpc.index("\n    }\n", rpc.index("\n    match method {\n", rpc.index("\nfn dispatch_at(")))
    catch_alls = [rpc[:close] + "\n        _ => unreachable!()," + rpc[close:],
                  rpc[:close] + "\n        other => unreachable!(\"{other:?}\")," + rpc[close:],
                  rpc.replace("\n        Method::", "\n            Method::")]
    for mutant in catch_alls:
        if not dispatch_catch_all_errors(mutant):
            raise RuntimeError("dispatch catch-all mutant survived")
    if dispatch_catch_all_errors(rpc):
        raise RuntimeError(f"dispatch check refuses the real dispatch: {dispatch_catch_all_errors(rpc)}")
    # Attach built outside the root (its route still counts there)
    attach = {path: read(path).replace("WorkerCommand::Attach", "WorkerCommand::Detach")
              for path in rpc_sources() if "WorkerCommand::Attach" in read(path)}
    if not attach or "dispatcher route missing for session.attach" not in reachability(attach)[0]:
        raise RuntimeError("attach route mutant survived")
    return 2 + len(mutants) + len(catch_alls)
