#!/usr/bin/env python3
"""Source-mutation adequacy for the opi-hub validators and guards

Input mutation (tools/mutation_checks.py) proves the validators reject malformed
*inputs*. This tool mutates the validators' own *production logic* and proves an
existing behavioral assertion detects each change. A mutant that leaves a
validator still passing has survived: a guard is dead code, so the run fails

Method, per mutant:
  1. Copy the whole opi-hub tree into an isolated temp dir, leaving out only real
     Cargo build dirs (a target beside a Cargo.toml), build-* dirs, VCS,
     caches and .pyc files, so nested production directories named target
     stay. The real tree is untouched
  2. Prove the UNMODIFIED copy's relevant validator passes (baseline), so a later
     failure comes from the mutation and not from a missing tool
  3. Apply exactly one single-point mutation to one production LOGIC file (never a
     fixture, schema or data record) in the copy, and prove the file's sha256
     changed
  4. Run that validator against the mutant. The mutant is KILLED only if the
     validator fails (nonzero exit) through a behavioral assertion, and a
     Python SyntaxError or IndentationError does not count as a kill

The run fails for zero mutants, any survivor, an invalid mutation (find-string
absent or hash unchanged), a missing baseline or tool, a non-behavioral failure, a
cleanup failure, or any change ANYWHERE in the real opi-hub source snapshot
during the run. Change detection takes tracked plus untracked files (git ls-files
--cached --others --exclude-standard, falling back to a directory walk) and never
hashes build output, .git internals, caches or temp dirs. On success it prints
exactly:

  SOURCE MUTATION OK: <n> mutants, all killed

Stdlib only. NON-MUTATING on the real tree. `--self-test` exercises the harness's
own failure modes (baseline failure, invalid mutation, survivor, non-behavioral
failure, cleanup failure, real-tree-change detection) without touching the tree
"""

from __future__ import annotations

import hashlib
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import git_top

ROOT = Path(__file__).resolve().parent.parent          # opi-hub
PYTHON = sys.executable

# Mutant: logic file, unique find, behaviour change, catching validator
# Covers contract validation
MUTANTS = [
    {
        "label": "contract/ipc-correlation: ignore the generation match",
        "file": "tools/validate_contract.py",
        "validator": "tools/validate_contract.py",
        "find": "if generation != self.generation:",
        "replace": "if False:",
    },
    {
        "label": "contract/lease: stale release clears any owner",
        "file": "tools/validate_contract.py",
        "validator": "tools/validate_contract.py",
        "find": "        if self.owner == conn:\n            self._emit(None)",
        "replace": "        if True:\n            self._emit(None)",
    },
    {
        "label": "contract/negotiation: allow unnegotiated versioned calls",
        "file": "tools/validate_contract.py",
        "validator": "tools/validate_contract.py",
        "find": "        return negotiated is True",
        "replace": "        return True",
    },
    {
        "label": "contract/control_changed: stop comparing endpoint identity fields",
        "file": "tools/validate_contract.py",
        "validator": "tools/validate_contract.py",
        "find": "        if actual.get(field) != expected[field]:",
        "replace": "        if False:  # mutated: identity comparison disabled",
    },
    {
        "label": "contract/control_changed: stop enforcing endpoint nullability",
        "file": "tools/validate_contract.py",
        "validator": "tools/validate_contract.py",
        "find": ("        if actual is not None:\n"
                 "            return f\"{side} must be null but is {actual!r}\""),
        "replace": ("        if False:\n"
                    "            return f\"{side} must be null but is {actual!r}\""),
    },
    {
        "label": "contract/control_changed: stop rejecting a missing cause fixture",
        "file": "tools/validate_contract.py",
        "validator": "tools/validate_contract.py",
        "find": ("    if missing:\n"
                 "        return f\"control_changed causes missing: {missing}\""),
        "replace": ("    if False:\n"
                    "        return f\"control_changed causes missing: {missing}\""),
    },
    {
        "label": "contract/lease: stop cancelling a demoted controller's queued ops",
        "file": "tools/validate_contract.py",
        "validator": "tools/validate_contract.py",
        "find": "            self._cancel_queue(previous)   # cancel its queued operations",
        "replace": "            pass  # mutated: cancellation disabled",
    },
]

SYNTAX_MARKERS = ("SyntaxError", "IndentationError")
# Kill must be behavioural (validator fails in own assertion path)
# Failure signatures of the three validators
KILL_MARKERS = ("VALIDATION FAILED", "self-test FAIL", "GUARD FAIL")

# VCS, cache and temp dirs (never in mutation copy or snapshot)
_ALWAYS_IGNORED_DIRS = {
    ".git", "__pycache__", ".pytest_cache", "node_modules", ".venv", "venv",
}
# Non-git snapshot exclusions (any target part, as root workflow)
_SNAPSHOT_IGNORED_DIRS = _ALWAYS_IGNORED_DIRS | {"target"}


class MutationFailure(Exception):
    """A hard failure of the mutation campaign (not a survivor)"""


def sha256_file(path: Path | str) -> str:
    """The file's sha256 as lower-case hex"""
    with open(path, "rb") as fh:
        return hashlib.file_digest(fh, "sha256").hexdigest()


def _copy_ignore(src_dir: str, names: list[str]) -> set[str]:
    """copytree ignore: drop VCS, cache, .pyc and build-* names always

    Drops target ONLY when it is a real Cargo build dir (a target sibling
    of a Cargo.toml), so a production module directory named target is
    kept in the copy"""
    ignored = set()
    for name in names:
        if name in _ALWAYS_IGNORED_DIRS or name.endswith(".pyc") or name.startswith("build-"):
            ignored.add(name)
    if "target" in names and "Cargo.toml" in names:
        ignored.add("target")
    return ignored


def _copy_tree(dst: Path) -> None:
    shutil.copytree(ROOT, dst, ignore=_copy_ignore, symlinks=False)


def _run_validator(copy_root: Path, rel: str) -> "tuple[int, str]":
    proc = subprocess.run(
        [PYTHON, str(copy_root / rel)],
        cwd=str(copy_root), capture_output=True, text=True,
        encoding="utf-8", errors="replace", timeout=180, check=False,
    )
    return proc.returncode, proc.stdout + "\n" + proc.stderr


def _tree_files(root: Path) -> "list[Path]":
    """Tracked + untracked (not-ignored) files

    git mode when root is a git worktree, else a directory walk that
    excludes VCS/cache/build dirs. Never lists .git internals or build output"""
    if git_top.own_top(root)[0]:
        listed = subprocess.run(
            ["git", "-C", str(root), "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
            capture_output=True, check=False,
        )
        if listed.returncode != 0:
            raise MutationFailure(f"git ls-files failed for {root}")
        files = [root / os.fsdecode(raw) for raw in listed.stdout.split(b"\0") if raw]
        return sorted(files, key=lambda p: p.as_posix())
    result: list[Path] = []
    for path in root.rglob("*"):
        parts = path.relative_to(root).parts
        if any(part in _SNAPSHOT_IGNORED_DIRS or part.startswith("build-") for part in parts):
            continue
        if path.is_file() or path.is_symlink():
            result.append(path)
    return sorted(result, key=lambda p: p.as_posix())


def _tree_digest(root: Path) -> str:
    """A single digest over the whole tracked+untracked source snapshot: any
    added, removed, or modified file changes it"""
    digest = hashlib.sha256()
    for path in _tree_files(root):
        rel = path.relative_to(root).as_posix()
        if path.is_symlink():
            record = "symlink:" + os.readlink(path)
        elif not path.exists():
            record = "missing"
        elif path.is_dir():
            record = "directory"
        else:
            record = "sha256:" + sha256_file(path)
        digest.update(rel.encode("utf-8") + b"\0" + record.encode("utf-8") + b"\0")
    return digest.hexdigest()


def run_campaign(mutants, *, root=ROOT, copytree=_copy_tree,
                 run_validator=_run_validator, snapshot=_tree_digest,
                 rmtree=shutil.rmtree):
    """Run the mutation campaign and return (killed, survivors)

    Raises MutationFailure for any hard failure. Fail-closed: ANY
    exception from copytree/tempfile/subprocess/file I/O/mutation data/snapshots
    or an injected dependency is turned into a deterministic failure, and cleanup
    error checking, the final real-tree snapshot comparison, and failure
    reporting run on EVERY exit path, with no returns inside the try/finally
    The dependency seams (copytree/run_validator/snapshot/rmtree) exist so
    --self-test can inject each failure mode"""
    if not mutants:
        raise MutationFailure("no mutants defined")

    temp_dirs: list[Path] = []
    survivors: list[str] = []
    killed = 0
    error: str | None = None
    before: str | None = None
    try:
        before = snapshot(root)
        # Baseline (each distinct validator passes on unmutated copy)
        base = Path(tempfile.mkdtemp(prefix="opi-srcmut-base-"))
        temp_dirs.append(base)
        base_root = base / "opi-hub"
        copytree(base_root)
        for rel in sorted({m["validator"] for m in mutants}):
            rc, out = run_validator(base_root, rel)
            if rc != 0:
                raise MutationFailure(
                    f"baseline validator {rel} did not pass on clean source "
                    f"(rc={rc}); a tool may be missing:\n{out[-800:]}")

        # Each mutant in own isolated copy
        for m in mutants:
            work = Path(tempfile.mkdtemp(prefix="opi-srcmut-"))
            temp_dirs.append(work)
            copy_root = work / "opi-hub"
            copytree(copy_root)
            target = copy_root / m["file"]
            # Keep exact line endings so hash matches disk bytes
            # Path.read_text takes newline only from Python 3.13
            with target.open(encoding="utf-8", newline="") as stream:
                original = stream.read()
            if m["find"] == m["replace"]:
                raise MutationFailure(f"invalid mutation {m['label']!r}: no-op replacement")
            if original.count(m["find"]) != 1:
                raise MutationFailure(
                    f"invalid mutation {m['label']!r}: find-string occurs "
                    f"{original.count(m['find'])} times in {m['file']} (need 1)")
            mutated = original.replace(m["find"], m["replace"], 1)
            before_hash = hashlib.sha256(original.encode("utf-8")).hexdigest()
            after_hash = hashlib.sha256(mutated.encode("utf-8")).hexdigest()
            if before_hash == after_hash:
                raise MutationFailure(f"invalid mutation {m['label']!r}: source hash unchanged")
            target.write_text(mutated, encoding="utf-8", newline="")
            if sha256_file(target) != after_hash:
                raise MutationFailure(f"invalid mutation {m['label']!r}: write mismatch")

            rc, out = run_validator(copy_root, m["validator"])
            if any(marker in out for marker in SYNTAX_MARKERS):
                raise MutationFailure(
                    f"mutation {m['label']!r} produced a syntax error, not a "
                    f"behavioral detection:\n{out[-800:]}")
            if rc == 0:
                survivors.append(m["label"])
            elif not any(marker in out for marker in KILL_MARKERS):
                raise MutationFailure(
                    f"mutation {m['label']!r} failed without a behavioral "
                    f"assertion marker {KILL_MARKERS}:\n{out[-800:]}")
            else:
                killed += 1
    except MutationFailure as exc:
        error = str(exc)
    except Exception as exc:                       # fail closed on any surprise
        error = f"unexpected campaign exception: {type(exc).__name__}: {exc}"
    finally:
        cleanup_errors: list[str] = []
        for d in temp_dirs:
            try:
                rmtree(d)
            except Exception as exc:               # cleanup must never mask
                cleanup_errors.append(f"{d}: {exc}")

    # Final real-tree snapshot (guarded so its failure cannot skip report)
    after: str | None = None
    snap_error: str | None = None
    try:
        after = snapshot(root)
    except Exception as exc:
        snap_error = f"could not compute post-run snapshot: {type(exc).__name__}: {exc}"

    # Gather every problem on every exit path, fail if any
    problems: list[str] = []
    if before is None:
        problems.append("could not compute pre-run snapshot")
    if snap_error is not None:
        problems.append(snap_error)
    elif before is not None and before != after:
        problems.append("real working tree changed during the run")
    if cleanup_errors:
        problems.append("temp cleanup failed: " + "; ".join(cleanup_errors))
    if error is not None:
        problems.append(error)
    if problems:
        raise MutationFailure("; ".join(problems))
    return killed, survivors


def _harness_self_tests() -> None:
    """Exercise the harness's own failure modes on injected fakes

    Never the real tree. Each case asserts run_campaign surfaces the right outcome"""
    def m(**over):
        base = {"file": "f.py", "validator": "f.py", "find": "AAA",
                "replace": "BBB", "label": "t", "_content": "xAAAx"}
        base.update(over)
        return base

    def scenario(*, mutants, responses, snapshots=("S",), rmtree_raises=False):
        root = Path(tempfile.mkdtemp(prefix="opi-srcmut-selftest-"))
        state = {"i": 0}

        def fake_copytree(dst):
            dst.mkdir(parents=True, exist_ok=True)
            for mut in mutants:
                f = dst / mut["file"]
                f.parent.mkdir(parents=True, exist_ok=True)
                f.write_bytes(mut.get("_content", "x").encode("utf-8"))

        def fake_validator(_copy_root, _rel):
            r = responses[state["i"]]
            state["i"] += 1
            if isinstance(r, Exception):           # inject unexpected error
                raise r
            if callable(r):
                return r(_copy_root, _rel)
            return r

        snaps = list(snapshots)

        def fake_snapshot(_root):
            return snaps.pop(0) if len(snaps) > 1 else snaps[0]

        def fake_rmtree(d):
            if rmtree_raises:
                raise OSError("injected cleanup failure")
            shutil.rmtree(d)

        # No return in try/finally (capture outcome, return after block)
        outcome = None
        try:
            result = run_campaign(
                mutants, root=root, copytree=fake_copytree,
                run_validator=fake_validator, snapshot=fake_snapshot,
                rmtree=fake_rmtree)
            outcome = ("ok", result)
        except MutationFailure as exc:
            outcome = ("fail", str(exc))
        finally:
            shutil.rmtree(root, ignore_errors=True)
        return outcome

    def expect(cond, msg):
        if not cond:
            raise MutationFailure(f"harness self-test FAIL: {msg}")

    # Baseline failure (clean copy validator does not pass)
    kind, detail = scenario(mutants=[m()], responses=[(1, "baseline boom")])
    expect(kind == "fail" and "baseline" in detail, f"baseline failure: {detail}")

    # Invalid mutation (find-string absent in copy)
    kind, detail = scenario(mutants=[m(find="NOPE")], responses=[(0, "")])
    expect(kind == "fail" and "invalid mutation" in detail, f"invalid mutation: {detail}")

    # Exact line endings (CRLF file mutated in place, byte for byte)
    def crlf_bytes(copy_root, rel):
        data = (copy_root / rel).read_bytes()
        return (1, "VALIDATION FAILED") if data == b"x\r\nBBB\r\nx" else (0, repr(data))

    kind, detail = scenario(mutants=[m(_content="x\r\nAAA\r\nx")],
                            responses=[(0, ""), crlf_bytes])
    expect(kind == "ok" and detail == (1, []), f"exact line endings: {detail}")

    # Survivor (mutated validator still passes)
    kind, detail = scenario(mutants=[m()], responses=[(0, ""), (0, "still ok")])
    expect(kind == "ok" and detail[1] == ["t"], f"survivor: {detail}")

    # Non-behavioural failure (nonzero exit without assertion marker)
    kind, detail = scenario(mutants=[m()], responses=[(0, ""), (1, "random error")])
    expect(kind == "fail" and "behavioral" in detail, f"non-behavioral: {detail}")

    # Cleanup failure (rmtree raises, reported on exit)
    kind, detail = scenario(mutants=[m()], responses=[(0, ""), (1, "VALIDATION FAILED")],
                            rmtree_raises=True)
    expect(kind == "fail" and "cleanup" in detail, f"cleanup failure: {detail}")

    # Real-tree change (snapshot differs before and after)
    kind, detail = scenario(mutants=[m()], responses=[(0, ""), (1, "VALIDATION FAILED")],
                            snapshots=("S1", "S2"))
    expect(kind == "fail" and "tree changed" in detail, f"tree change: {detail}")

    # Unexpected exception (not MutationFailure) caught, fails closed
    # Final checks still run
    kind, detail = scenario(mutants=[m()], responses=[(0, ""), ValueError("boom")])
    expect(kind == "fail" and "unexpected campaign exception" in detail,
           f"unexpected exception: {detail}")

    # Unexpected exception plus cleanup failure (both reported)
    kind, detail = scenario(mutants=[m()], responses=[(0, ""), ValueError("boom")],
                            rmtree_raises=True)
    expect(kind == "fail" and "unexpected campaign exception" in detail
           and "cleanup" in detail, f"unexpected+cleanup: {detail}")

    # Unexpected exception plus real-tree change (both reported)
    # Exception did not skip snapshot comparison
    kind, detail = scenario(mutants=[m()], responses=[(0, ""), ValueError("boom")],
                            snapshots=("S1", "S2"))
    expect(kind == "fail" and "unexpected campaign exception" in detail
           and "tree changed" in detail, f"unexpected+tree change: {detail}")


def main(argv: list[str]) -> int:
    try:
        _harness_self_tests()
    except MutationFailure as exc:
        print(f"SOURCE MUTATION FAILED: {exc}", file=sys.stderr)
        return 1
    if "--self-test" in argv:
        print("SOURCE MUTATION harness self-test: pass")
        return 0
    try:
        killed, survivors = run_campaign(MUTANTS)
    except MutationFailure as exc:
        print(f"SOURCE MUTATION FAILED: {exc}", file=sys.stderr)
        return 1
    if survivors:
        for label in survivors:
            print(f"SURVIVED: {label}")
        print(f"SOURCE MUTATION FAILED: {len(survivors)}/{len(MUTANTS)} mutants "
              "survived", file=sys.stderr)
        return 1
    print(f"SOURCE MUTATION OK: {killed} mutants, all killed")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
