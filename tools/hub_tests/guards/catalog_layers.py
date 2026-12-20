"""Fail-closed guards over target catalog layers and source controls"""
from __future__ import annotations

from pathlib import Path

from . import rust_source


ROOT = Path(__file__).resolve().parents[3]
TARGET_SOURCE = Path("crates/opi-target-catalog/src/lib.rs")
REQUIRED_FIXTURES = {
    "corrected-family.yaml", "user-debug-only.yaml", "user-flash-capable.yaml",
    "malformed.yaml", "conflicting.yaml",
}
SOURCE_CONTROLS = (
    "        pinned_revision(WORKSPACE_MANIFEST)\n            .unwrap_or_else(|problem| panic!(\"root Cargo.toml: {problem}\"))",
    "let correction: ChipFamily =",
    "yaml_serde::from_str(yaml)",
    "let mut merged = base.clone();",
    "claim_family_targets(&mut self.target_families, &family)?;",
)


def read(relative: str | Path) -> str:
    return (ROOT / relative).read_text(encoding="utf-8")


def target_source(replaced: dict[str, str] | None = None) -> str:
    """Catalog crate src .rs files joined in sorted path order
    replaced: POSIX path from the root to text used instead"""
    replaced = replaced or {}
    paths = sorted(path.relative_to(ROOT).as_posix() for path in (ROOT / TARGET_SOURCE.parent).rglob("*.rs"))
    return "\n".join(replaced[path] if path in replaced else read(path) for path in paths)


def source_errors(source: str | None = None) -> list[str]:
    """Catalog source controls, each once in code with comments stripped"""
    source = rust_source.strip_comments(source if source is not None else target_source())
    errors = [f"missing catalog source control: {control}" for control in SOURCE_CONTROLS if source.count(control) != 1]
    if "Registry::from_builtin_families()" not in source:
        errors.append("offline catalog does not consume probe-rs built-in families")
    if "Path::new(root).join(\"OPI\").join(\"targets\")" not in source:
        errors.append("Windows user target directory contract is absent")
    if 'Path::new(root).join(".local/share/opi/targets")' not in source:
        errors.append("Linux HOME user target directory contract is absent")
    return errors
