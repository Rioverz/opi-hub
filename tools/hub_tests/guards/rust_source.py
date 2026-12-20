"""Rust source as the compiler reads it: comments dropped, literals kept"""
from __future__ import annotations

import re


# Char literal (one character or one escape between quotes)
# Unclosed quote starts a lifetime or loop label (static, outer)
CHAR = re.compile(r"'(?:\\(?:x[0-9a-fA-F]{2}|u\{[0-9a-fA-F]{1,6}\}|[^\n])|[^\\'\n])'")
# Raw string opener with its hash count (r, r#, br##, cr)
RAW_STRING = re.compile(r'[bc]?r(#*)"')
# Start of a file unit-test module
TEST_MODULE = re.compile(r"(?m)^[ \t]*#\[cfg\(test\)\]\s*\n[ \t]*(?:pub(?:\([a-z]+\))? )?mod \w+ \{")


def _ident(char: str) -> bool:
    return char.isalnum() or char == "_"


def _literal(literal: str, keep: bool) -> str:
    """literal as is, or an empty string literal holding its newlines"""
    return literal if keep else '"' + "\n" * literal.count("\n") + '"'


def strip_comments(text: str, keep_strings: bool = True) -> str:
    """text without its `//` and nested `/* */` comments

    Every newline is kept, so a line number in the result is the same line in the source
    Strings, raw strings and char literals are kept byte for byte, or with
    keep_strings=False each becomes an empty string literal that keeps its newlines,
    so a later scan never matches text inside one"""
    out: list[str] = []
    i, end = 0, len(text)
    while i < end:
        char = text[i]
        if text.startswith("//", i):
            newline = text.find("\n", i)
            i = end if newline < 0 else newline
        elif text.startswith("/*", i):
            depth, i = 1, i + 2
            while i < end and depth:
                if text.startswith("/*", i):
                    depth, i = depth + 1, i + 2
                elif text.startswith("*/", i):
                    depth, i = depth - 1, i + 2
                else:
                    if text[i] == "\n":
                        out.append("\n")
                    i += 1
        elif char == '"':
            close = i + 1
            while close < end and text[close] != '"':
                close += 2 if text[close] == "\\" else 1
            out.append(_literal(text[i:close + 1], keep_strings))
            i = close + 1
        elif char in "bcr" and (i == 0 or not _ident(text[i - 1])) and (raw := RAW_STRING.match(text, i)):
            terminator = '"' + raw.group(1)
            close = text.find(terminator, raw.end())
            close = end if close < 0 else close + len(terminator)
            out.append(_literal(text[i:close], keep_strings))
            i = close
        elif char == "'" and (literal := CHAR.match(text, i)):
            out.append(_literal(literal.group(), keep_strings))
            i = literal.end()
        else:
            out.append(char)
            i += 1
    return "".join(out)


def without_test_module(code: str) -> str:
    """code up to its `#[cfg(test)] mod … {` unit-test module

    What the crate builds outside its tests"""
    match = TEST_MODULE.search(code)
    return code if match is None else code[:match.start()]


def _closing(code: str, start: int) -> int:
    """Index of the bracket that closes the one at start"""
    depth = 0
    for index in range(start, len(code)):
        if code[index] in "([{":
            depth += 1
        elif code[index] in ")]}":
            depth -= 1
            if depth == 0:
                return index
    raise ValueError(f"unbalanced bracket at {start}")


def item_end(code: str, start: int) -> int:
    """Index just past the item at start: its semicolon or closing brace

    Brackets in attributes and signatures are skipped
    `code` must have no comments or string contents (`strip_comments` with
    keep_strings=False)"""
    index = start
    while index < len(code):
        if code[index] == ";":
            return index + 1
        if code[index] == "{":
            return _closing(code, index) + 1
        if code[index] in "([":
            index = _closing(code, index)
        index += 1
    raise ValueError(f"item at {start} has no end")


def commented_out(source: str, needle: str) -> str:
    """Planted mutant: source with `// ` on each line where needle starts

    Raises if needle is not there, so a mutant never silently tests nothing"""
    starts = {source.count("\n", 0, match.start()) for match in re.finditer(re.escape(needle), source)}
    if not starts:
        raise ValueError(f"mutant needle not in the source: {needle!r}")
    return "\n".join("// " + line if number in starts else line
                     for number, line in enumerate(source.split("\n")))


def self_test() -> int:
    """Check strip_comments and commented_out on fixed input

    Gives the case count"""
    cases = [
        ("a // x\n/// doc\n//! inner\nb", "a \n\n\nb"),
        ("a /* x /* y */\n z */ b\nc", "a \n b\nc"),
        ('let u = "ws://{}"; // c\nlet v = "a /* b"; let w = "q \\" // r";',
         'let u = "ws://{}"; \nlet v = "a /* b"; let w = "q \\" // r";'),
        ('r##"x "# y"## // c\nr#"x"# br"/*" // d', 'r##"x "# y"## \nr#"x"# br"/*" '),
        ('let s = r#"\n// kept\n"#; // gone', 'let s = r#"\n// kept\n"#; '),
        ("let q = '\"'; let s = \"// in\"; // c", "let q = '\"'; let s = \"// in\"; "),
        ("fn f<'a>(x: &'a str) -> &'static str { x } // c\n"
         "let e = ['\\'', '\\\\', '\\n', '\\x7f', '\\u{1F600}', b'/']; // d",
         "fn f<'a>(x: &'a str) -> &'static str { x } \n"
         "let e = ['\\'', '\\\\', '\\n', '\\x7f', '\\u{1F600}', b'/']; "),
        ("'outer: loop { break 'outer; } // c", "'outer: loop { break 'outer; } "),
    ]
    for number, (source, expected) in enumerate(cases, 1):
        stripped = strip_comments(source)
        if stripped != expected or stripped.count("\n") != source.count("\n"):
            raise AssertionError(f"comment stripper case {number}: {stripped!r}")
    mutant = commented_out("a\nkeep\nb keep keep\n", "keep")
    spanning = commented_out("x\ny\n", "x\ny")
    try:
        commented_out("a\n", "absent")
        refused = False
    except ValueError:
        refused = True
    if (mutant != "a\n// keep\n// b keep keep\n" or strip_comments(mutant) != "a\n\n\n"
            or spanning != "// x\ny\n" or not refused):
        raise AssertionError(f"comment stripper case 9: {mutant!r} {spanning!r} refused={refused}")
    production = "const A: u8 = 1;\n#[cfg(test)]\nmod tests {\n    const B: u8 = 2;\n}\n"
    if without_test_module(production) != "const A: u8 = 1;\n" or without_test_module("fn f() {}\n") != "fn f() {}\n":
        raise AssertionError("comment stripper case 10: the test module is not cut")
    blanked = strip_comments('let a = "probe_rs::X"; let b = probe_rs::Y; // c\nlet r = r#"\n"#; let q = \'"\';',
                             keep_strings=False)
    if blanked != 'let a = ""; let b = probe_rs::Y; \nlet r = "\n"; let q = "";':
        raise AssertionError(f"comment stripper case 11: {blanked!r}")
    return len(cases) + 3
