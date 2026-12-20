"""Guard that every build input comes from the repo or a pinned source

No Cargo manifest or Cargo config may point a path dependency outside the
repository, so a build uses the repo and its pinned sources only

Build roots are skipped: the resolved CARGO_TARGET_DIR and any target folder
beside a Cargo.toml, the same rule as tools/source_mutation.py, since checks
write generated manifests with absolute paths there. A source folder that
happens to be named target is still read
"""
from __future__ import annotations

import os
import tempfile
import tomllib
from pathlib import Path, PurePosixPath, PureWindowsPath


ROOT = Path(__file__).resolve().parents[3]
DEPENDENCY_TABLES = ("dependencies", "dev-dependencies", "build-dependencies")

# Planted trees {relative file: text} the guard must reject
OUTSIDE_PATH = '[package]\nname = "x"\n\n[dependencies]\ndep = {{ path = "{path}" }}\n'
SELF_TEST_REJECTED = {
    "windows absolute path": {"Cargo.toml": OUTSIDE_PATH.format(path="C:/elsewhere/dep")},
    "posix absolute path": {"Cargo.toml": OUTSIDE_PATH.format(path="/opt/dep")},
    "relative path leaving the repo": {"crates/a/Cargo.toml": OUTSIDE_PATH.format(path="../../../dep")},
    "patch path outside": {"Cargo.toml": '[patch."https://example.com/dep"]\ndep = { path = "/opt/dep" }\n'},
    "source folder named target": {"Cargo.toml": OUTSIDE_PATH.format(path="crates/a"),
                                   "src/gdb/target/Cargo.toml": OUTSIDE_PATH.format(path="/opt/dep")},
}
# Planted trees to accept (in-repo path, generated copies in builds)
SELF_TEST_ACCEPTED = {
    "relative path inside the repo": {"Cargo.toml": OUTSIDE_PATH.format(path="crates/a")},
    "generated copies under build roots": {"Cargo.toml": OUTSIDE_PATH.format(path="crates/a"),
                                           "target/copies/x/Cargo.toml": OUTSIDE_PATH.format(path="/opt/stub"),
                                           "build-out/copies/x/Cargo.toml": OUTSIDE_PATH.format(path="/opt/stub")},
}
SELF_TEST_TARGET_DIR = "build-out"


def _build_root(directory: Path, cargo_target_dir: Path | None) -> bool:
    if cargo_target_dir is not None and directory.resolve() == cargo_target_dir:
        return True
    return directory.name == "target" and (directory.parent / "Cargo.toml").is_file()


def cargo_files(root: Path = ROOT, cargo_target_dir: str | None = None) -> list[Path]:
    """Every Cargo.toml and .cargo config under root

    Build roots and .git are skipped"""
    target = cargo_target_dir if cargo_target_dir is not None else os.environ.get("CARGO_TARGET_DIR")
    target_dir = Path(target).resolve() if target else None
    found = []
    for current, directories, files in os.walk(root):
        here = Path(current)
        directories[:] = sorted(d for d in directories
                                if d != ".git" and not _build_root(here / d, target_dir))
        if "Cargo.toml" in files:
            found.append(here / "Cargo.toml")
        if here.name == ".cargo":
            found += [here / name for name in ("config", "config.toml") if name in files]
    return found


def _paths(document: dict) -> list[str]:
    """Every path a manifest or config gives Cargo for a dependency"""
    tables = [document.get(name, {}) for name in DEPENDENCY_TABLES]
    tables.append(document.get("workspace", {}).get("dependencies", {}))
    for platform in document.get("target", {}).values():
        tables += [platform.get(name, {}) for name in DEPENDENCY_TABLES]
    tables += list(document.get("patch", {}).values())
    tables.append(document.get("replace", {}))
    found = [spec["path"] for table in tables for spec in table.values()
             if isinstance(spec, dict) and "path" in spec]
    return found + list(document.get("paths", []))


def _outside(base: Path, path: str, root: Path) -> bool:
    if PurePosixPath(path).is_absolute() or PureWindowsPath(path).is_absolute() or PureWindowsPath(path).drive:
        return True
    resolved = Path(os.path.normpath(base / path))
    return not resolved.is_relative_to(Path(os.path.normpath(root)))


def path_errors(root: Path = ROOT, cargo_target_dir: str | None = None) -> list[str]:
    errors = []
    for file in cargo_files(root, cargo_target_dir):
        name = file.relative_to(root).as_posix()
        try:
            document = tomllib.loads(file.read_text(encoding="utf-8"))
        except (OSError, tomllib.TOMLDecodeError) as failure:
            errors.append(f"{name}: unreadable: {failure}")
            continue
        # Config paths relative to the folder holding .cargo
        base = file.parent.parent if file.parent.name == ".cargo" else file.parent
        errors += [f"{name}: path dependency '{path}' is outside the repository"
                   for path in _paths(document) if _outside(base, path, root)]
    return errors


def _planted_errors(files: dict[str, str]) -> list[str]:
    with tempfile.TemporaryDirectory() as scratch:
        root = Path(scratch)
        for name, text in files.items():
            (root / name).parent.mkdir(parents=True, exist_ok=True)
            (root / name).write_text(text, encoding="utf-8")
        return path_errors(root, str(root / SELF_TEST_TARGET_DIR))


def self_test_errors() -> list[str]:
    errors = [f"accepted: {name}" for name, files in SELF_TEST_REJECTED.items() if not _planted_errors(files)]
    for name, files in SELF_TEST_ACCEPTED.items():
        if found := _planted_errors(files):
            errors.append(f"rejected {name}: {found}")
    return errors
