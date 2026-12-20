"""Core-wait wiring guard

The worker's Halt and Step arms wait for the core through with_core_wait,
ResetHalt through with_core_reset_halt, and Run and Reset through
with_core_settle, so a timeout in that wait answers by the call, not as a
lost link. Every other arm keeps the read or mutation path. Checks the
source wiring: reads the adapter's dispatch through
target_route.adapter_arms and every other worker source file. The runtime
half is the worker's per-command rows
"""
from __future__ import annotations

import re
from pathlib import Path

from . import rust_source
from . import target_route


ROOT = target_route.ROOT
ADAPTER = target_route.AUTHORIZED
FUNCTION = "execute_attached"
WORKER_SOURCES = Path("crates/opi-probe-rs-worker/src")
DEFINITION = WORKER_SOURCES / "core_state.rs"
# Each waiting arm and the one runner it calls
CORE_WAIT = {
    "Halt": "with_core_wait",
    "Step": "with_core_wait",
    "ResetHalt": "with_core_reset_halt",
    "Run": "with_core_settle",
    "Reset": "with_core_settle",
}
HELPER = "with_core_wait"
HELPERS = tuple(dict.fromkeys(CORE_WAIT.values()))
# The read and mutation paths (the waiting runners do not match)
OTHER_CALL = re.compile(r"\bwith_core(?:_read)?\s*\(")


def call(helper: str) -> re.Pattern[str]:
    return re.compile(rf"\b{helper}\s*\(")


def defined(helper: str) -> re.Pattern[str]:
    return re.compile(rf"\bfn\s+{helper}\s*[<(]")
ARM = re.compile(r"(?m)^ {12}(?:WorkerCommand::|command\s*=>)")


def is_test_file(relative: Path) -> bool:
    return relative.name == "tests.rs" or relative.name.endswith("_tests.rs")


def worker_sources() -> dict[Path, str]:
    """Every worker source file but the test files, by path from ROOT"""
    return {path.relative_to(ROOT): path.read_text(encoding="utf-8")
            for path in sorted((ROOT / WORKER_SOURCES).rglob("*.rs"))
            if not is_test_file(path.relative_to(ROOT))}


def code(text: str) -> str:
    """What the crate builds outside its tests: no comments, no string
    contents, no inline test module"""
    return rust_source.without_test_module(rust_source.strip_comments(text, keep_strings=False))


def arm_errors(adapter: str) -> list[str]:
    """Each waiting arm stands alone and calls its own runner once

    It calls no other waiting runner and not the read or mutation path. No
    other arm calls a waiting runner, and no other adapter text calls one"""
    adapter = code(adapter)
    arms = target_route.adapter_arms(adapter, FUNCTION)
    if not arms:
        return [f"ProbeRsAdapter's {FUNCTION} arms were not found"]
    errors = []
    for variant, helper in CORE_WAIT.items():
        own = [text for names, text in arms if names == {variant}]
        if not own:
            errors.append(f"ProbeRsAdapter has no {variant} arm of its own in {FUNCTION}")
            continue
        if len(call(helper).findall(own[0])) != 1:
            errors.append(f"ProbeRsAdapter's {variant} arm does not call {helper} once")
        for other in HELPERS:
            if other != helper and call(other).search(own[0]):
                errors.append(f"ProbeRsAdapter's {variant} arm calls {other}")
        if OTHER_CALL.search(own[0]):
            errors.append(f"ProbeRsAdapter's {variant} arm also takes the read or mutation path")
    for helper in HELPERS:
        for names, text in arms:
            if call(helper).search(text) and names - set(CORE_WAIT):
                errors.append(f"ProbeRsAdapter's {', '.join(sorted(names - set(CORE_WAIT)))} arm calls {helper}")
        in_arms = sum(len(call(helper).findall(text)) for _, text in arms)
        if len(call(helper).findall(adapter)) != in_arms:
            errors.append(f"ProbeRsAdapter calls {helper} outside the {FUNCTION} dispatch")
    return errors


def source_errors(sources: dict[Path, str]) -> list[str]:
    """No worker source file but the adapter calls a waiting runner (its
    definition and the test files aside), and each runner is defined once"""
    errors = []
    for helper in HELPERS:
        count = 0
        for relative, text in sorted(sources.items()):
            if relative == ADAPTER or is_test_file(relative):
                continue
            built = code(text)
            definitions = len(defined(helper).findall(built)) if relative == DEFINITION else 0
            count += definitions
            if len(call(helper).findall(built)) > definitions:
                errors.append(f"{relative.as_posix()} calls {helper} outside the {FUNCTION} dispatch")
        if count != 1:
            errors.append(f"{DEFINITION.as_posix()} does not define {helper} once")
    return errors


def errors(overrides: dict[Path, str] | None = None) -> list[str]:
    sources = {**worker_sources(), **(overrides or {})}
    return arm_errors(sources[ADAPTER]) + source_errors(sources)


def arm_span(adapter: str, variant: str) -> tuple[int, int]:
    """Start and end of the variant's arm in the raw adapter text"""
    head = re.search(rf"(?m)^ {{12}}WorkerCommand::{variant}\b", adapter)
    if head is None:
        raise RuntimeError(f"mutant anchor not found: the {variant} arm")
    following = ARM.search(adapter, head.end())
    return head.start(), following.start() if following else len(adapter)


def in_arm(adapter: str, variant: str, old: str, new: str) -> str:
    """Adapter text with the one old in the variant's arm replaced by new"""
    start, end = arm_span(adapter, variant)
    return adapter[:start] + target_route.replaced_once(adapter[start:end], old, new) + adapter[end:]


def stray(helper: str) -> str:
    return f"\nfn stray(session: &mut Session) -> WorkerReply {{\n    {helper}(session, |core| status(core))\n}}\n"


STRAY = stray(HELPER)
STRAY_FILE = WORKER_SOURCES / "rtt.rs"


Rejected = list[tuple[str, dict[Path, str], str]]
Accepted = list[tuple[str, dict[Path, str]]]


def planted(sources: dict[Path, str]) -> tuple[Rejected, Accepted]:
    """Mutants built from the real text and controls the guard must accept

    Each mutant carries the error fragment that must reject it"""
    adapter = sources[ADAPTER]
    rejected = [(f"the {variant} arm back on the mutation path",
                 {ADAPTER: in_arm(adapter, variant, f"{helper}(", "with_core(")},
                 f"{variant} arm does not call {helper}")
                for variant, helper in CORE_WAIT.items()]
    rejected += [
        ("the WriteMemory arm moved to the core wait",
         {ADAPTER: in_arm(adapter, "WriteMemory", "with_core(", f"{HELPER}(")},
         f"WriteMemory arm calls {HELPER}"),
        ("the WriteMemory arm moved to the settle runner",
         {ADAPTER: in_arm(adapter, "WriteMemory", "with_core(", "with_core_settle(")},
         "WriteMemory arm calls with_core_settle"),
        ("the Halt arm also on the mutation path",
         {ADAPTER: in_arm(adapter, "Halt", f"{HELPER}(", f"with_core(session, |_| unreachable!());\n{HELPER}(")},
         "Halt arm also takes the read or mutation path"),
        ("a call in the adapter outside the dispatch", {ADAPTER: adapter + STRAY},
         f"ProbeRsAdapter calls {HELPER} outside"),
        ("a call in another worker file", {STRAY_FILE: sources[STRAY_FILE] + STRAY},
         f"{STRAY_FILE.as_posix()} calls {HELPER}"),
        ("a settle call in the adapter outside the dispatch",
         {ADAPTER: adapter + stray("with_core_settle")},
         "ProbeRsAdapter calls with_core_settle outside"),
        ("a reset-halt call in another worker file",
         {STRAY_FILE: sources[STRAY_FILE] + stray("with_core_reset_halt")},
         f"{STRAY_FILE.as_posix()} calls with_core_reset_halt"),
    ]
    accepted = [
        ("a call in a test file", {WORKER_SOURCES / "tests.rs": STRAY}),
        ("the helper named in a comment and a string",
         {STRAY_FILE: sources[STRAY_FILE] + f'\n// {HELPER}(session)\nconst NAME: &str = "{HELPER}(";\n'}),
    ]
    return rejected, accepted


def self_test() -> tuple[list[str], int]:
    """Each planted mutant is rejected for its own reason and each control is
    accepted: (errors, number judged). The real tree must pass first, so no
    mutant is judged on a tree that already fails"""
    if found := errors():
        return [f"the real tree fails, no mutant judged: {'; '.join(found)}"], 0
    rejected, accepted = planted(worker_sources())
    out = []
    for label, overrides, fragment in rejected:
        found = errors(overrides)
        if not any(fragment in error for error in found):
            out.append(f"mutant not rejected for '{fragment}': {label}: {found}")
    for label, overrides in accepted:
        if found := errors(overrides):
            out.append(f"control rejected: {label}: {found}")
    return out, len(rejected) + len(accepted)
