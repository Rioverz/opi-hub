"""Line-ending guard: every checkout gets LF

The static checks compare LF bytes (rustfmt Unix newlines, multi-line mutation
anchors), so a Windows clone with core.autocrlf=true must not turn them into
CRLF. Reads .gitattributes itself instead of asking Git, so it runs the
same on a tree snapshot
"""
from __future__ import annotations


DEFAULT_RULE = "* text=auto eol=lf"
# Attributes a later rule may set (only stop line-ending conversion)
ALLOWED_LATER_ATTRIBUTES = {"-text", "binary"}

# Rule texts the guard must reject, and the shape it must accept
SELF_TEST_REJECTED = {
    "no default rule": "/docs/evidence/a.json -text\n",
    "default not first": "/docs/evidence/** -text\n* text=auto eol=lf\n",
    "default without eol": "* text=auto\n",
    "later crlf rule": "* text=auto eol=lf\n*.json text eol=crlf\n",
    "later text rule": "* text=auto eol=lf\n/docs/** text\n",
    "unsupported pattern": "* text=auto eol=lf\n*.log -text\n",
}
SELF_TEST_ACCEPTED = "# comment\n\n* text=auto eol=lf\n/a.json -text\n/b/** -text\n/c.bin binary\n"


def rules(text: str) -> list[tuple[str, list[str]]]:
    """(pattern, attributes) for each rule line, comments and blanks dropped"""
    found = []
    for line in text.splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            pattern, *attributes = line.split()
            found.append((pattern, attributes))
    return found


def rule_errors(text: str) -> list[str]:
    parsed = rules(text)
    if not parsed or " ".join([parsed[0][0], *parsed[0][1]]) != DEFAULT_RULE:
        return [f"the first rule must be '{DEFAULT_RULE}'"]
    errors = []
    for pattern, attributes in parsed[1:]:
        if not set(attributes) <= ALLOWED_LATER_ATTRIBUTES:
            errors.append(f"'{pattern}' sets {attributes}; only {sorted(ALLOWED_LATER_ATTRIBUTES)} may follow the default")
        if not _supported(pattern):
            errors.append(f"'{pattern}': unsupported pattern (use /path or /dir/**)")
    return errors


def _supported(pattern: str) -> bool:
    return pattern.startswith("/") and "*" not in pattern.removesuffix("/**")


def self_test_errors() -> list[str]:
    errors = [f"accepted: {name}" for name, text in SELF_TEST_REJECTED.items() if not rule_errors(text)]
    if rule_errors(SELF_TEST_ACCEPTED):
        errors.append(f"rejected the supported shape: {rule_errors(SELF_TEST_ACCEPTED)}")
    return errors
