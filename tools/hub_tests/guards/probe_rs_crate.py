"""The probe_rs crate stays confined to the production worker

Standalone so the guard mutants can rewrite this file and run
self_test() in a fresh interpreter through runpy
"""
from __future__ import annotations

import re

# probe-rs crate as a path segment (probe_rs::Probe, use probe_rs::...)
# Not an identifier starting with it (frozen wire field probe_rs_target)
PROBE_RS_CRATE = re.compile(r"\bprobe_rs\b")

# Source, whether the guard must reject it
PROBE_RS_GUARD_CASES = (
    ("probe_rs", True),
    ("let probe = probe_rs::Probe::open(info)?;", True),
    ("use probe_rs::Probe;", True),
    ("use probe_rs::{MemoryInterface, Permissions, Session};", True),
    ("pub probe_rs_target: String,", False),
    ('{"probe_rs_target": "STM32F072RB"}', False),
)


# pub re-export of the crate or anything in it
PROBE_RS_REEXPORT = re.compile(r"\bpub(?:\s*\([^)]*\))?\s+(?:use|extern\s+crate)\b[^;]*\bprobe_rs\b")
# probe-rs path other than probe_rs::config
# Catalog may name configuration types only, never probe or session
PROBE_RS_NON_CONFIG_PATH = re.compile(r"\bprobe_rs\s*::(?!\s*config\s*::)")
# use or extern crate of the bare crate (use probe_rs as pr)
# Alias would name probe-rs types without a probe_rs:: path
PROBE_RS_BARE_IMPORT = re.compile(r"\b(?:use|extern\s+crate)\s+(?:::\s*)?probe_rs\b(?!\s*::)")
# Any probe-rs path
PROBE_RS_PATH = re.compile(r"\bprobe_rs\s*::")


def names_probe_rs_crate(source: str) -> bool:
    return PROBE_RS_CRATE.search(source) is not None


def _line(code: str, offset: int) -> int:
    return code.count("\n", 0, offset) + 1


def catalog_reexport_errors(code: str) -> list[str]:
    """Errors for a probe-rs re-export, non-config path or bare import

    Catalog code comes with comments and literals already stripped, and a
    bare import is flagged because an alias would need one"""
    errors = [f"line {_line(code, m.start())}: re-exports probe-rs" for m in PROBE_RS_REEXPORT.finditer(code)]
    errors += [f"line {_line(code, m.start())}: names a probe-rs path outside probe_rs::config"
               for m in PROBE_RS_NON_CONFIG_PATH.finditer(code)]
    errors += [f"line {_line(code, m.start())}: imports the probe-rs crate itself"
               for m in PROBE_RS_BARE_IMPORT.finditer(code)]
    return errors


def hub_path_errors(sources: dict[str, str]) -> list[str]:
    """Errors for each probe-rs path named in opi-hub source code

    Sources are keyed by name, with comments and literals already stripped"""
    return [f"{name} line {_line(code, m.start())}: names a probe-rs path"
            for name, code in sources.items() for m in PROBE_RS_PATH.finditer(code)]


def self_test() -> int:
    for source, rejected in PROBE_RS_GUARD_CASES:
        if names_probe_rs_crate(source) != rejected:
            raise RuntimeError(
                f"probe_rs guard {'accepted' if rejected else 'rejected'} {source!r}"
            )
    return len(PROBE_RS_GUARD_CASES)
