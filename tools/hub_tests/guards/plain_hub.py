"""Plain opi-hub guard

The shipped hub serves TLS only and the shipped client dials it pinned, so a
plain dial (`connect_async` with a `ws://` URL) is test support. A call to the
plain listener `HubServer::plain` needs no check here: the build compiles it
only under the test-support feature. This guard reads the hub and client sources,
comments dropped, and names any of them in code the crates build outside
their tests: outside a `cfg(test)` or `cfg(any(test, feature = "test-support"))`
item and outside the test files
"""
from __future__ import annotations

import re
from pathlib import Path

from . import rust_source


ROOT = Path(__file__).resolve().parents[3]
SOURCES = (Path("crates/opi-hub/src"), Path("crates/opi-client/src"))
TRANSPORT = Path("crates/opi-hub/src/rpc/transport.rs")
TEST_FILES = ("tests.rs", "test_hub.rs")
TEST_DIRECTORY = "tests"
# An item the crate builds only for its tests or the test support
TEST_ATTRIBUTE = re.compile(r'#\[cfg\((?:test|any\(\s*test\s*,\s*feature\s*=\s*"test-support"\s*\))\)\]')
# Item a test attribute stands on (a field or a match arm is none)
ITEM = re.compile(r"\s*(?:#\[[^\]]*\]\s*)*(?:pub(?:\([^)]*\))?\s+)?(?:(?:async|const|unsafe)\s+)*"
                  r"(?:fn|impl|mod|use|struct|enum|const|static|type|trait)\b")
PLAIN_BUILDER = re.compile(r"\bfn\s+plain\s*\(")
PUBLIC_CONNECT = re.compile(r"\bpub\s+async\s+fn\s+connect\s*\(")
PLAIN_DIAL = re.compile(r"\bconnect_async\s*\(")
PLAIN_URL = "ws://"


def is_test_file(relative: Path) -> bool:
    return relative.name in TEST_FILES or TEST_DIRECTORY in relative.parts[:-1]


def _line_starts(code: str) -> list[int]:
    return [0] + [index + 1 for index, char in enumerate(code) if char == "\n"]


def live_code(text: str) -> tuple[str, set[int]]:
    """`text` with no comments or string contents and every test item
    blanked (its newlines kept), and the numbers of the lines that hold
    no live code at all"""
    kept = rust_source.strip_comments(text)
    bare = rust_source.strip_comments(text, keep_strings=False)
    starts = _line_starts(bare)
    chars = list(bare)
    for match in TEST_ATTRIBUTE.finditer(kept):
        attribute = bare.index("#[", starts[kept.count("\n", 0, match.start())])
        after = rust_source._closing(bare, attribute + 1) + 1
        if not ITEM.match(bare, after):
            continue
        end = rust_source.item_end(bare, after)
        for index in range(attribute, end):
            if chars[index] != "\n":
                chars[index] = " "
    live = "".join(chars)
    blank = {number for number, line in enumerate(live.split("\n")) if not line.strip()}
    return live, blank


def file_entries(relative: Path, text: str) -> list[str]:
    """One line for each plain entry in the live code of one source file"""
    live, blank = live_code(text)
    found = [(PUBLIC_CONNECT, "a public plain connect")]
    if relative == TRANSPORT:
        found.append((PLAIN_BUILDER, "fn plain"))
    kept_lines = rust_source.strip_comments(text).split("\n")
    if any(PLAIN_URL in line for number, line in enumerate(kept_lines) if number not in blank):
        found.append((PLAIN_DIAL, "connect_async with a ws:// URL"))
    entries = []
    for pattern, what in found:
        for match in pattern.finditer(live):
            entries.append(f"{relative.as_posix()}:{live.count(chr(10), 0, match.start()) + 1}: {what} outside the tests")
    return entries


def plain_entries(root: Path) -> list[str]:
    """Every plain listener or dial built outside the hub and client tests"""
    entries = []
    for source in SOURCES:
        for path in sorted((root / source).rglob("*.rs")):
            relative = path.relative_to(root)
            if not is_test_file(relative):
                entries += file_entries(relative, path.read_text(encoding="utf-8"))
    return entries
