"""Architecture guard: module layers, panic sites, crate-root docs

Checks the opi-hub module layers, the panic-site ratchet, the crate-root docs
and the one rpc encode helper
Each case reads the real tree and then plants edits in memory, which it must
reject or accept as stated, and writes no file. The case detail lists every
plant and its result, and py -3 -m hub_tests.guards.architecture from tools/
prints them
"""
from __future__ import annotations

import json
import re
import tomllib
from pathlib import Path

from . import rust_source


ROOT = Path(__file__).resolve().parents[3]
HUB_SRC = "crates/opi-hub/src"
# Test doubles and test driver (test code without a cfg test mod)
TEST_SUPPORT_FILES = (f"{HUB_SRC}/catalog_tests.rs", f"{HUB_SRC}/main_tests.rs", f"{HUB_SRC}/sessions/scripted.rs",
                      f"{HUB_SRC}/sessions/test_driver.rs", "crates/opi-spawn/src/scripted.rs",
                      f"{HUB_SRC}/rpc/fuzz.rs", f"{HUB_SRC}/sessions/tape.rs",
                      "crates/opi-probe-rs-worker/src/fuzz.rs",
                      "crates/opi-probe-rs-worker/src/test_support.rs")
BASELINE = Path(__file__).with_name("panic_sites.json")
PANIC_CRATES = ("opi-client", "opi-crash", "opi-hub", "opi-identity", "opi-probe-rs-worker", "opi-protocol",
                "opi-target-catalog", "opi-spawn", "opi-worker-runtime")

# opi-hub module map of the workspace architecture doc, top to bottom
# Rows are (layer, modules, may call), edges inside a module unchecked
# Map change edits this table and that doc in one commit
LAYERS = (
    # rpc and gdb may call each other
    # GDB door opens at attach and reattach, commands run through RPC path
    ("transport and dispatch", ("rpc", "gdb"),
     ("rpc", "gdb", "catalog", "resolve", "sessions", "coordinator", "ownership", "worker",
      "action_log", "records", "lifecycle")),
    # resolve to catalog is the layer one named same-layer edge
    ("services", ("catalog", "resolve"), ("catalog", "worker", "records")),
    ("sessions", ("sessions",), ("coordinator", "ownership", "worker", "records", "lifecycle")),
    # coordinator and ownership may call each other
    ("coordination", ("coordinator", "ownership"), ("records", "coordinator", "ownership")),
    ("worker supervision", ("worker",), ("records", "lifecycle")),
    ("action log", ("action_log",), ("lifecycle",)),
    ("records", ("records",), ()),
    ("log and files", ("lifecycle",), ()),
)

# Code only a test build has, on every system or on one
TEST_ONLY = r"#\[cfg\((?:test|all\(test, [^()]*\))\)\]"
# Inline test module start and declared test file
TEST_BLOCK = re.compile(TEST_ONLY + r"\s*(?:pub(?:\([a-z]+\))? )?mod \w+ \{")
TEST_FILE = re.compile(TEST_ONLY + r"\s*(?:pub(?:\([a-z]+\))? )?mod (\w+);")
PANIC = re.compile(r"\.unwrap\(\)|\.expect\(|\b(?:panic|unreachable|todo|unimplemented)!\(")
CRATE_PATH = re.compile(r"\b(crate::|(?:super::)+)(\w+|\{)")
REEXPORT = re.compile(r"(?m)^[ \t]*pub(?:\([a-z]+\))? use (\w+)::(\w+|\{)")
MODULE = re.compile(r"(?m)^[ \t]*mod (\w+);")
# rpc encode helper and any serde encode use (call or path)
ENCODED = re.compile(r"\bfn encoded\b")
TO_VALUE = re.compile(r"\bto_value\b")


def production(text: str) -> str:
    """text without comments or string contents, test modules blanked

    Each #[cfg(test)] mod x { block is blanked from its start to its own closing
    brace. Newlines are kept, so line numbers hold"""
    code = rust_source.strip_comments(text, keep_strings=False)
    out, index = [], 0
    for match in TEST_BLOCK.finditer(code):
        if match.start() < index:
            continue
        end = rust_source.item_end(code, match.start())
        out += [code[index:match.start()], "\n" * code.count("\n", match.start(), end)]
        index = end
    out.append(code[index:])
    return "".join(out)


def test_files(src: Path) -> set[Path]:
    """Each file a #[cfg(test)] mod x declaration under src names, by path"""
    found = set()
    for path in src.rglob("*.rs"):
        code = rust_source.strip_comments(path.read_text(encoding="utf-8"), keep_strings=False)
        parent = path.parent if path.stem in ("lib", "main", "mod") else path.parent / path.stem
        found |= {parent / f"{name}.rs" for name in TEST_FILE.findall(code)}
    return found


def excluded(root: Path = ROOT) -> set[Path]:
    """The test files the panic and layer cases leave out"""
    files = {root / path for path in TEST_SUPPORT_FILES}
    for crate in PANIC_CRATES:
        files |= test_files(root / "crates" / crate / "src")
    return files


def _sources(src: Path, skip: set[Path]) -> dict[str, str]:
    return {path.relative_to(src).as_posix(): path.read_text(encoding="utf-8")
            for path in sorted(src.rglob("*.rs")) if path not in skip}


def _leaves(group: str) -> list[str]:
    """The top-level parts of a {...} use group, without its braces"""
    parts, depth, start = [], 0, 1
    for index, char in enumerate(group[:-1]):
        if char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
        elif char == "," and depth == 1:
            parts.append(group[start:index])
            start = index + 1
    parts.append(group[start:-1])
    return [part.strip() for part in parts if part.strip()]


def _names(group: str) -> list[str]:
    """Every name a {...} use group brings in"""
    names = []
    for part in _leaves(group):
        if "{" in part:
            names += _names(part[part.index("{"):])
        elif part != "self":
            names.append(part.split(" as ")[-1].strip().split("::")[-1])
    return names


def _depth(path: str) -> int:
    """How many super:: steps lead from the file at path to the crate root"""
    parts = path.removesuffix(".rs").split("/")
    return len(parts) - 1 if parts[-1] == "mod" else len(parts)


def _first_names(code: str, depth: int) -> list[tuple[int, str, str]]:
    """(offset, path prefix, first path part) of each crate-root path in code

    A crate-root path starts with crate:: or a super:: chain of depth steps
    A shorter chain stays inside the file's own top-level module"""
    found = []
    for match in CRATE_PATH.finditer(code):
        prefix = match.group(1)
        if prefix != "crate::" and prefix.count("super::") != depth:
            continue
        if match.group(2) != "{":
            found.append((match.start(), prefix, match.group(2)))
            continue
        brace = match.end() - 1
        group = code[brace:rust_source.item_end(code, brace)]
        found += [(match.start(), prefix, re.match(r"\w+", part).group()) for part in _leaves(group)]
    return found


def module_edge_errors(sources: dict[str, str], lib: str) -> list[str]:
    """Each crate-root edge its module's row does not name

    Over the production sources (paths relative to HUB_SRC), plus each file
    in no layer and each name that resolves to nothing"""
    lib_code = rust_source.strip_comments(lib, keep_strings=False)
    modules = set(MODULE.findall(lib_code))
    owners: dict[str, str] = {}
    for match in REEXPORT.finditer(lib_code):
        owner, rest = match.group(1), match.group(2)
        if rest == "{":
            brace = match.end() - 1
            names = _names(lib_code[brace:rust_source.item_end(lib_code, brace)])
        else:
            names = [rest]
        owners.update(dict.fromkeys(names, owner))
    may_call = {module: set(calls) for _, layer_modules, calls in LAYERS for module in layer_modules}
    errors = []
    for path, text in sorted(sources.items()):
        if path in ("lib.rs", "main.rs"):
            continue
        module = path.split("/")[0].removesuffix(".rs")
        if module not in may_call:
            errors.append(f"{path}: module {module} is in no layer")
            continue
        code = production(text)
        for offset, prefix, name in _first_names(code, _depth(path)):
            target = name if name in modules else owners.get(name)
            line = code.count("\n", 0, offset) + 1
            if target is None:
                errors.append(f"{path}:{line}: {prefix}{name} resolves to no module")
            elif target in modules and target != module and target not in may_call[module]:
                errors.append(f"{path}:{line}: {prefix}{name} is an edge {module} -> {target}, not in the map")
    return errors


def panic_count(texts) -> int:
    return sum(len(PANIC.findall(production(text))) for text in texts)


def panic_counts(root: Path = ROOT) -> dict[str, int]:
    skip = excluded(root)
    return {crate: panic_count(_sources(root / "crates" / crate / "src", skip).values()) for crate in PANIC_CRATES}


def panic_errors(counts: dict[str, int], baseline: dict[str, int]) -> list[str]:
    errors = []
    for crate, count in counts.items():
        if count > baseline[crate]:
            errors.append(f"{crate}: {count} panic sites, baseline {baseline[crate]}")
        elif count < baseline[crate]:
            errors.append(f"{crate}: {count} panic sites, lower the baseline to {count}")
    return errors


def crate_roots(root: Path = ROOT) -> dict[str, str]:
    """Each workspace member's src/lib.rs and src/main.rs that exists"""
    members = tomllib.loads((root / "Cargo.toml").read_text(encoding="utf-8"))["workspace"]["members"]
    return {f"{member}/src/{name}": (root / member / "src" / name).read_text(encoding="utf-8")
            for member in members for name in ("lib.rs", "main.rs") if (root / member / "src" / name).is_file()}


def root_doc_errors(roots: dict[str, str]) -> list[str]:
    errors = []
    for path, text in sorted(roots.items()):
        first = next((line for line in text.splitlines() if line.strip()), "")
        if not first.startswith("//!"):
            errors.append(f"{path}: the first line is not a //! doc line")
    return errors


def _plants(real_errors: list[str], plants: list[tuple[str, bool, list[str]]]) -> tuple[bool, str, int]:
    """A case: the real tree has no error and each plant fails or passes as
    stated. The detail lists the real tree and every plant with its result"""
    lines = [f"real tree: {'clean' if not real_errors else '; '.join(real_errors)}"]
    passed = not real_errors
    for name, must_fail, errors in plants:
        ok = bool(errors) == must_fail
        passed &= ok
        result = f"fails ({errors[0]})" if errors else "passes"
        lines.append(f"{name}: {result}{'' if ok else ' (WRONG)'}")
    return passed, "; ".join(lines), 1 + len(plants)


def module_layer_case(root: Path = ROOT) -> tuple[bool, str, int]:
    src = root / HUB_SRC
    sources = _sources(src, excluded(root))
    lib = sources["lib.rs"]
    upward = "\nuse crate::sessions::SessionState;\n"
    test_block = "\n#[cfg(test)]\nmod planted {\n    use crate::sessions::SessionState;\n}\n"

    def planted(path: str, extra: str, new_lib: str = lib) -> list[str]:
        return module_edge_errors({**sources, path: sources.get(path, "") + extra}, new_lib)

    return _plants(module_edge_errors(sources, lib), [
        ("worker.rs uses crate::sessions::SessionState", True, planted("worker.rs", upward)),
        ("lifecycle.rs uses crate::ClientRef", True, planted("lifecycle.rs", "\nuse crate::ClientRef;\n")),
        ("catalog.rs uses crate::resolve::TargetDetector", True,
         planted("catalog.rs", "\nuse crate::resolve::TargetDetector;\n")),
        ("a new extra.rs, declared in lib.rs", True, planted("extra.rs", "pub(crate) fn extra() {}\n",
                                                             "mod extra;\n" + lib)),
        ("worker.rs uses super::sessions::SessionState", True,
         planted("worker.rs", "\nuse super::sessions::SessionState;\n")),
        ("sessions/state.rs uses super::super::rpc::Planted", True,
         planted("sessions/state.rs", "\nuse super::super::rpc::Planted;\n")),
        ("sessions/state.rs uses super::queue::Planted, inside sessions", False,
         planted("sessions/state.rs", "\nuse super::queue::Planted;\n")),
        ("the worker.rs use inside a #[cfg(test)] module", False, planted("worker.rs", test_block)),
        ("the worker.rs use after a #[cfg(test)] module", True, planted("worker.rs", test_block + upward)),
    ])


def panic_site_case(root: Path = ROOT) -> tuple[bool, str, int]:
    baseline = json.loads(BASELINE.read_text(encoding="utf-8"))
    skipped = sorted(path.relative_to(root).as_posix() for path in excluded(root) if path.is_file())
    real = panic_errors(panic_counts(root), baseline["counts"])
    if baseline["excluded"] != skipped:
        real.append(f"panic_sites.json excluded {baseline['excluded']} is not the paths left out, {skipped}")
    hub = _sources(root / HUB_SRC, excluded(root))
    unwrap = "\nfn planted() {\n    None::<u8>.unwrap();\n}\n"
    test_block = "\n#[cfg(test)]\nmod planted_tests {\n    fn planted() {\n        None::<u8>.unwrap();\n    }\n}\n"

    def planted(extra: str) -> list[str]:
        texts = {**hub, "worker.rs": hub["worker.rs"] + extra}.values()
        return panic_errors({"opi-hub": panic_count(texts)}, baseline["counts"])

    return _plants(real, [
        (".unwrap() in a production function of worker.rs", True, planted(unwrap)),
        (".unwrap() after a #[cfg(test)] module in worker.rs", True, planted(test_block + unwrap)),
        (".unwrap() in a comment", False, planted("\n// None::<u8>.unwrap();\n")),
        (".unwrap() in a string", False, planted('\nconst PLANTED: &str = "None::<u8>.unwrap()";\n')),
        (".unwrap() in a #[cfg(test)] module", False, planted(test_block)),
        (".unwrap() in a #[cfg(all(test, unix))] module", False,
         planted(test_block.replace("cfg(test)", "cfg(all(test, unix))"))),
        (".unwrap() in a #[cfg(unix)] module", True, planted(test_block.replace("cfg(test)", "cfg(unix)"))),
    ])


def encode_helper_errors(sources: dict[str, str]) -> list[str]:
    """Each to_value outside the body of the one fn encoded, and a missing
    or second fn encoded, over the production code of sources"""
    errors, bodies = [], []
    codes = {path: production(text) for path, text in sources.items()}
    for path, code in codes.items():
        bodies += [(path, match.start(), rust_source.item_end(code, match.start()))
                   for match in ENCODED.finditer(code)]
    if len(bodies) != 1:
        errors.append(f"{len(bodies)} `fn encoded` found, want one: {[path for path, _, _ in bodies]}")
    for path, code in codes.items():
        for match in TO_VALUE.finditer(code):
            if not any(path == home and start <= match.start() < end for home, start, end in bodies):
                errors.append(f"{path}:{code.count(chr(10), 0, match.start()) + 1} uses to_value outside encoded")
    return errors


def encode_helper_case(root: Path = ROOT) -> tuple[bool, str, int]:
    src = root / HUB_SRC
    skip = excluded(root)
    rpc = {path: text for path, text in _sources(src, skip).items() if path == "rpc.rs" or path.startswith("rpc/")}
    test_block = "\n#[cfg(test)]\nmod planted_tests {\n    fn planted() {\n        let _ = serde_json::to_value(1);\n    }\n}\n"
    second = "\nfn encoded(value: u8) -> u8 {\n    value\n}\n"

    def planted(path: str, extra: str) -> list[str]:
        return encode_helper_errors({**rpc, path: rpc[path] + extra})

    without = {path: ENCODED.sub("fn not_encoded", text) for path, text in rpc.items()}
    return _plants(encode_helper_errors(rpc), [
        ("to_value outside encoded in hub.rs", True,
         planted("rpc/hub.rs", "\nfn planted() {\n    let _ = serde_json::to_value(1);\n}\n")),
        (".map(serde_json::to_value) in hub.rs", True,
         planted("rpc/hub.rs", "\nfn planted() {\n    let _ = Some(1).map(serde_json::to_value);\n}\n")),
        ("a second fn encoded", True, planted("rpc/hub.rs", second)),
        ("no fn encoded", True, encode_helper_errors(without)),
        ("to_value in a #[cfg(test)] module", False, planted("rpc/hub.rs", test_block)),
        ("to_value in a comment", False, planted("rpc/hub.rs", "\n// let _ = serde_json::to_value(1);\n")),
    ])


def root_doc_case(root: Path = ROOT) -> tuple[bool, str, int]:
    roots = crate_roots(root)
    path = "crates/opi-protocol/src/lib.rs"
    return _plants(root_doc_errors(roots), [
        ("a root opening with use", True, root_doc_errors({path: "use std::io;\n"})),
        ("a root opening with a plain // comment", True, root_doc_errors({path: "// plain\nuse std::io;\n"})),
    ])


def cases(root: Path = ROOT) -> dict[str, tuple[bool, str, int]]:
    """Each case as (passed, detail, count of the real check and its plants)"""
    return {
        "module-layers": module_layer_case(root),
        "panic-sites": panic_site_case(root),
        "crate-root-docs": root_doc_case(root),
        "encode-helper": encode_helper_case(root),
    }


if __name__ == "__main__":
    for case, (passed, detail, count) in cases().items():
        print(f"{case}: {'PASS' if passed else 'FAIL'} {count}")
        for line in detail.split("; "):
            print(f"  {line}")
