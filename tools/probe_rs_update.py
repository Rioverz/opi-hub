#!/usr/bin/env python3
"""Replays the OPI probe-rs patch stack onto an upstream release or commit.

  update (--release vX.Y.Z | --rev <40-hex> | --approved-rev <40-hex> --approval TEXT)
         [--out DIR] [--inventory PATH] [--fork PATH] [--upstream URL]
      Builds DIR/repo.git, a disposable bare repository that borrows the fork's
      objects, checks the inventory against the pinned fork identity, fetches
      the upstream target, verifies a release tag's signature against
      provenance/probe-rs-allowed-signers or that an approved commit is
      reachable from upstream master, checks the live fork against the
      pinned identity, and replays each inventory commit onto the target with
      git plumbing (no checkout, no worktree). Writes DIR/report.json, and the
      same input gives the same bytes. On success the repository holds
      refs/heads/opi/update-<target>, the production fork commit (the
      inventory's last) under refs/opi/production, upstream master under
      refs/upstream/master (the candidate tool reads it), and stands
      alone. On any failure it is deleted and only the report is left. The
      fork is only read. A --rev run is never a production candidate, an
      --approved-rev run is one, and --approval says where a maintainer's
      approval of that exact master commit is recorded
  steps [--fork PATH]
      Checks each upstream file (or #fn item) the probe-rs copies name in
      their headers at the pinned fork commit (read from the fork checkout, never
      upstream) against the header's upstream commit. update runs the same
      check on the replayed tree before it writes the report
  self-test
      Runs the updater against temporary repositories and throwaway SSH keys
      (no network, no fork)

Exit codes:
  0   every commit applied or already upstream (steps: every step matches)
  1   a stop: a flash step, driver value or GDB copy source that differs
      from its opi-hub copy, a conflict, a patch that changes nothing on the
      target, a release tag that is not annotated, names another release, is
      unsigned or is signed by a key that is not an allowed signer, an
      approved commit not on upstream master, a fork off its pinned
      identity, or another failed check
  2   bad input: arguments, inventory, an unreachable fork or upstream, a
      fork identity check that could not run, no ssh-keygen, or a git older
      than 2.40

Python because the xtask spawn guard keeps process spawning out of the
Rust workspace tools
"""

from __future__ import annotations

import argparse
import contextlib
import functools
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import check_fork_identity as fork_identity
import fork_revision
import spawn_boundary

SCHEMA = "opi.probe-rs-update/3"
REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_INVENTORY = REPO_ROOT / "provenance" / "probe-rs-fork.md"
ALLOWED_SIGNERS = REPO_ROOT / "provenance" / "probe-rs-allowed-signers"
SSH_KEYGEN = "ssh-keygen"
# Kept so a later step can compare against the production fork
PRODUCTION_REF = "refs/opi/production"
# Fork clone beside workspace
DEFAULT_FORK = REPO_ROOT.parents[1] / "probe-rs-rioverz"
# merge-tree --merge-base needs git 2.40
GIT_FLOOR = (2, 40)
COMMITTER_NAME = "OPI probe-rs updater"
COMMITTER_EMAIL = "updater@opi.invalid"
SHA = re.compile(r"[0-9a-f]{40}")
RELEASE = re.compile(r"v[0-9]+\.[0-9]+\.[0-9]+")
STACK_HEADER = fork_revision.STACK_HEADER
NONE_CELL = fork_revision.NONE_CELL
# No system or user git config (no identity, signing or URL rewrite)
ISOLATED = {"GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull, "GIT_TERMINAL_PROMPT": "0"}
GIT_TIMEOUT_S = 300
FETCH_TIMEOUT_S = 1800
UPSTREAM_MASTER = "refs/upstream/master"
# verify-tag verdict lines (stderr), the only parts kept
GOOD_SIGNER = re.compile(r'(?m)^Good "git" signature for (\S+) with [A-Z0-9-]+ key (SHA256:[A-Za-z0-9+/]{43})$')
GOOD_UNKNOWN = re.compile(r'(?m)^Good "git" signature with [A-Z0-9-]+ key (SHA256:[A-Za-z0-9+/]{43})$')
STATUSES = ("applied", "already_upstream", "empty", "conflicted", "not_reached")
# probe-rs copies with upstream headers (leading or before a copied fn)
PROBE_RS_COPIES = (REPO_ROOT / "crates" / "opi-hub" / "src" / "gdb" / "arch.rs",
                   REPO_ROOT / "crates" / "opi-target-catalog" / "src" / "user_file_checks.rs")
# The catalog parses family files with this probe-rs crate
SHARED_CRATE = "yaml_serde"
CARGO_LOCK = REPO_ROOT / "Cargo.lock"
HEADER_COMMIT = re.compile(r"//!? Upstream commit ([0-9a-f]{40})")
HEADER_FILE = re.compile(r"//!? Upstream file ([\w./-]+)(?:#(\w+))?")


class InputError(Exception):
    """Bad input: exit 2"""


class Stop(Exception):
    """A failed run: exit 1, with the report's result status"""

    def __init__(self, status: str, detail: str) -> None:
        super().__init__(detail)
        self.status = status


def git(repo: Path | None, *args: str, env: dict[str, str] | None = None, data: str | bytes | None = None,
        timeout: int = GIT_TIMEOUT_S, binary: bool = False) -> subprocess.CompletedProcess:
    """With binary, data and git output are exact bytes"""
    base = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
    command = ["git", "--no-optional-locks", "-c", "credential.helper="]
    if repo is not None:
        command += ["-C", str(repo)]
    text = {} if binary else {"text": True, "encoding": "utf-8", "errors": "replace"}
    try:
        return subprocess.run(command + list(args), input=data, capture_output=True, **text,
                              env={**base, **ISOLATED, **(env or {})}, check=False, timeout=timeout)
    except FileNotFoundError as exc:
        raise InputError(f"git is unavailable: {exc}") from exc
    except subprocess.TimeoutExpired as exc:
        raise Stop("git_error", f"git {args[0]} timed out") from exc


def git_out(repo: Path | None, *args: str, strip: bool = True, **kwargs) -> str | bytes:
    done = git(repo, *args, **kwargs)
    if done.returncode != 0:
        raise Stop("git_error", f"git {args[0]} failed")
    return done.stdout.strip() if strip else done.stdout


@functools.cache
def check_git_version() -> None:
    found = git(None, "version").stdout.strip()
    match = re.search(r"(\d+)\.(\d+)", found)
    if match is None or (int(match.group(1)), int(match.group(2))) < GIT_FLOOR:
        raise InputError(f"git {'.'.join(map(str, GIT_FLOOR))} or newer is needed; found {found!r}")


def read_inventory(text: str) -> dict:
    """Downstream commit stack table, read strictly by fork_revision"""
    try:
        return fork_revision.read_stack(text)
    except fork_revision.ForkRevisionError as exc:
        raise InputError(str(exc)) from exc


def fork_snapshot(fork: Path) -> list[str]:
    status = git(fork, "status", "--porcelain=v1", "--untracked-files=all")
    refs = git(fork, "for-each-ref", "--format=%(objectname) %(refname)")
    if status.returncode != 0 or refs.returncode != 0:
        raise InputError(f"fork is not a readable git repository: {fork}")
    return [status.stdout, refs.stdout]


def make_repo(repo: Path, fork: Path) -> None:
    git_out(None, "init", "--bare", "-q", str(repo))
    with open(repo / "config", "a", encoding="utf-8", newline="\n") as handle:
        handle.write("[core]\n\tlongpaths = true\n\tautocrlf = false\n[gc]\n\tauto = 0\n")
    objects = Path(git_out(fork, "rev-parse", "--path-format=absolute", "--git-common-dir")) / "objects"
    # LF only (git reads CR as part of path)
    with open(repo / "objects" / "info" / "alternates", "w", encoding="utf-8", newline="\n") as handle:
        handle.write(objects.as_posix() + "\n")


def fetch_target(repo: Path, upstream: str, kind: str, target: str) -> dict:
    if kind == "release":
        ref = f"refs/upstream/tags/{target}"
        if git(repo, "fetch", "--no-tags", "-q", upstream, f"+refs/tags/{target}:{ref}",
               timeout=FETCH_TIMEOUT_S).returncode != 0:
            raise InputError(f"upstream tag {target} could not be fetched")
    else:
        if git(repo, "fetch", "--no-tags", "-q", upstream, target, timeout=FETCH_TIMEOUT_S).returncode != 0:
            raise InputError(f"upstream commit {target} could not be fetched")
        ref = target
    peeled = git(repo, "rev-parse", ref, f"{ref}^{{commit}}", f"{ref}^{{tree}}")
    if peeled.returncode != 0:
        raise InputError(f"upstream {target} is not a commit")
    named, commit, tree = peeled.stdout.split()
    if kind != "release" and named != commit:
        raise InputError(f"upstream {target} is not a commit")
    git_out(repo, "update-ref", "refs/upstream/target", commit)
    # Annotated tag is own object (lightweight tag names the commit)
    return {"tag_object": named if named != commit else None, "commit": commit, "tree": tree}


def verify_on_master(repo: Path, upstream: str, commit: str, approval: dict) -> None:
    """Check the approved commit is reachable from upstream master

    Fills approval with the verdict"""
    if git(repo, "fetch", "--no-tags", "-q", upstream, f"+refs/heads/master:{UPSTREAM_MASTER}",
           timeout=FETCH_TIMEOUT_S).returncode != 0:
        raise InputError("upstream master could not be fetched")
    if git(repo, "merge-base", "--is-ancestor", commit, UPSTREAM_MASTER).returncode != 0:
        approval.update(verdict="not_on_master")
        raise Stop("not_on_master", f"upstream commit {commit} is not reachable from upstream master")
    approval.update(verdict="on_master")


def check_linear(repo: Path, fork: Path, inventory: dict) -> None:
    stack = [row["commit"] for row in inventory["stack"]]
    listed = git(repo, "rev-list", "--parents", "--no-walk=unsorted", *stack)
    if listed.returncode != 0:
        # Alternates lend fork objects (fetch only what they lack)
        git(repo, "fetch", "--no-tags", "-q", str(fork), stack[-1])
        listed = git(repo, "rev-list", "--parents", "--no-walk=unsorted", *stack)
    parents = {line.split()[0]: line.split()[1:] for line in listed.stdout.splitlines() if line}
    parent = inventory["base"]
    for commit in stack:
        if parents.get(commit) != [parent]:
            raise Stop("stack_invalid", "missing, reordered or merge commit in the stack")
        parent = commit


def check_inventory(inventory: dict, expected: dict) -> None:
    if inventory["base"] != expected["upstream_base_revision"]:
        raise Stop("fork_identity", "inventory base differs from the pinned identity")
    if [row["commit"] for row in inventory["stack"]] != expected["commit_stack"]:
        raise Stop("fork_identity", "inventory stack differs from the pinned identity")


def verify_release(repo: Path, target: str, tag_object: str | None, signers: Path, verdict: dict) -> None:
    """Check the tag is annotated, names target and has an allowed signer

    Fills verdict with the principal and key fingerprint"""
    if tag_object is None:
        verdict.update(verdict="tag_not_annotated")
        raise Stop("tag_not_annotated", f"upstream tag {target} is not an annotated tag")
    raw = git_out(repo, "cat-file", "tag", tag_object, strip=False, binary=True)
    header = raw.partition(b"\n\n")[0].decode("utf-8", "replace")
    named = re.search(r"(?m)^tag (.+)$", header)
    if named is None or named.group(1) != target:
        verdict.update(verdict="tag_name_mismatch")
        raise Stop("tag_name_mismatch", f"the tag object under {target} names another tag")
    keygen = shutil.which(SSH_KEYGEN)
    if keygen is None:
        raise InputError("ssh-keygen is unavailable")
    # Untranslated verdict lines for the patterns
    checked = git(repo, "-c", "gpg.format=ssh", "-c", f"gpg.ssh.allowedSignersFile={signers}",
                  "-c", f"gpg.ssh.program={keygen}", "verify-tag", tag_object, env={"LC_ALL": "C"})
    good = GOOD_SIGNER.search(checked.stderr)
    if checked.returncode == 0 and good:
        verdict.update(verdict="verified", principal=good.group(1), fingerprint=good.group(2))
        return
    unknown = GOOD_UNKNOWN.search(checked.stderr)
    if unknown:
        verdict.update(verdict="signer_unknown", fingerprint=unknown.group(1))
        raise Stop("signer_unknown", "the tag is signed by a key that is not an allowed signer; "
                   "a new key is a maintainer's call")
    status = "tag_unsigned" if "no signature found" in checked.stderr else "signature_invalid"
    verdict.update(verdict=status)
    raise Stop(status, "the tag has no signature" if status == "tag_unsigned" else "the tag signature did not verify")


def check_fork(fork: Path, expected: dict) -> str:
    """Check the live fork matches expected

    A missing origin branch is a fork state (exit 1), and a check that
    cannot run is bad input (exit 2)
    return: digest of its identity fields"""
    branch = expected["remote_branch_ref"]
    heads = git(fork, "ls-remote", "--heads", "origin", branch)
    if heads.returncode != 0:
        raise InputError("fork origin could not be listed")
    if len([line for line in heads.stdout.splitlines() if line.endswith("\t" + branch)]) != 1:
        raise Stop("fork_identity", "fork branch not found exactly once on origin")
    saved = dict(fork_identity.GIT_ENV)
    fork_identity.GIT_ENV.update(ISOLATED)
    try:
        observed = fork_identity.inspect(fork, expected)
    except fork_identity.ForkError as exc:
        raise InputError(f"fork identity check could not run: {exc}") from exc
    finally:
        fork_identity.GIT_ENV.clear()
        fork_identity.GIT_ENV.update(saved)
    artifact, errors = fork_identity.evaluate_capture(observed, expected)
    if errors:
        raise Stop("fork_identity", "; ".join(errors))
    return fork_identity.artifact_digest({key: artifact[key] for key in fork_identity.IDENTITY_FIELDS})


AUTHOR = re.compile(r"(?m)^author (.*) <(.*)> (\d+ [+-]\d{4})$")


def commit_identity(repo: Path, commit: str, committer_date: str) -> tuple[dict, bytes]:
    """The replay env for commit and its message as git stores it"""
    raw = git_out(repo, "cat-file", "commit", commit, strip=False, binary=True)
    header, _, message = raw.partition(b"\n\n")
    name, email, date = AUTHOR.search(header.decode("utf-8", "replace")).groups()
    env = {"GIT_AUTHOR_NAME": name, "GIT_AUTHOR_EMAIL": email, "GIT_AUTHOR_DATE": date,
           "GIT_COMMITTER_NAME": COMMITTER_NAME, "GIT_COMMITTER_EMAIL": COMMITTER_EMAIL,
           "GIT_COMMITTER_DATE": committer_date}
    return env, message


def replay(repo: Path, inventory: dict, target: str, target_tree: str, committer_date: str,
           rows: list[dict]) -> str:
    """Replay each row onto target, filling rows

    A row that changes nothing on the tree it lands on stops the run
    return: the last commit"""
    onto, onto_tree = target, target_tree
    for row in rows:
        commit, equivalent = row["commit"], row["upstream_equivalent"]
        if equivalent and git(repo, "merge-base", "--is-ancestor", equivalent, target).returncode == 0:
            row["status"] = "already_upstream"
            continue
        merged = git(repo, "merge-tree", "--write-tree", "--name-only", "--no-messages",
                     f"--merge-base={commit}^", onto, commit)
        lines = merged.stdout.split("\n")
        if merged.returncode == 1:
            row["status"] = "conflicted"
            row["conflicted_files"] = sorted({line for line in lines[1:] if line})
            raise Stop("conflicted", f"commit {row['order']} conflicts")
        if merged.returncode != 0:
            raise Stop("git_error", f"merge-tree failed at commit {row['order']}")
        if lines[0] == onto_tree:
            row["status"] = "empty"
            raise Stop("empty", f"commit {row['order']} ({', '.join(row['patch_ids'])}) changes nothing on the "
                       "target and names no upstream equivalent")
        env, message = commit_identity(repo, commit, committer_date)
        onto = git_out(repo, "commit-tree", "--no-gpg-sign", lines[0], "-p", onto, env=env, data=message,
                       binary=True).decode("ascii")
        onto_tree = lines[0]
        row.update(status="applied", result_commit=onto, tree=lines[0])
    return onto


def copy_header(name: str, text: str) -> list[tuple[str, list[tuple[str, str | None]]]]:
    """Upstream commit and files of each header in copy name

    Each file comes with an item name or None. A header is a comment block
    naming either, and the run stops when the copy has no header or a
    header misses either"""
    blocks, commit, files = [], None, []
    for line in text.splitlines() + [""]:
        if line.startswith("//"):
            if match := HEADER_COMMIT.fullmatch(line):
                commit = match[1]
            elif match := HEADER_FILE.fullmatch(line):
                files.append((match[1], match[2]))
            continue
        if commit is not None or files:
            blocks.append((commit, files))
        commit, files = None, []
    for commit, files in blocks or [(None, [])]:
        if commit is None or not files:
            missing = "commit" if commit is None else "file"
            raise Stop("copy_drift", f"{name}: header names no upstream {missing}")
    return blocks


def upstream_item(text: str, name: str) -> str:
    """fn name in text (top-level or a method), from its start line
    through the next line that is its indentation followed by a closing brace
    ValueError unless found exactly once"""
    lines = text.splitlines()
    start = re.compile(rf"(\s*)(pub(\(crate\))? )?fn {re.escape(name)}[(<]")
    found = [(index, match[1]) for index, line in enumerate(lines) if (match := start.match(line))]
    if len(found) != 1:
        raise ValueError(f"{len(found)} fn {name}, 1 expected")
    first, indent = found[0]
    end = next((index for index in range(first, len(lines)) if lines[index] == indent + "}"), None)
    if end is None:
        raise ValueError(f"fn {name} has no closing line")
    return "\n".join(lines[first:end + 1])


def copy_errors(copies: dict[str, str], show, commit: str) -> list[str]:
    """Upstream files or items a copy names, changed since its header

    Copy text is by name. Reports each that differs between the copy's
    header commit and commit, or is missing at either
    show: show(commit, path) gives the file text or None"""
    errors = []
    named = [(name, base, path, item) for name, text in copies.items()
             for base, files in copy_header(name, text) for path, item in files]
    for name, base, path, item in named:
        label = f"{path}#{item}" if item else path
        sources = []
        for at in (base, commit):
            source = show(at, path)
            if source is None:
                errors.append(f"{name}: {label} missing at {at[:12]}")
            elif item:
                try:
                    source = upstream_item(source, item)
                except ValueError as exc:
                    errors.append(f"{name}: {label} at {at[:12]}: {exc}")
                    source = None
            sources.append(source)
        if None not in sources and sources[0] != sources[1]:
            errors.append(f"{name}: {label} differs at {commit[:12]}")
    return errors


def check_copies(repo: Path, commit: str) -> None:
    """Stop when an upstream file or item a probe-rs copy ports differs
    between the copy's header commit and commit"""
    def show(at: str, path: str) -> str | None:
        done = git(repo, "show", f"{at}:{path}")
        return done.stdout if done.returncode == 0 else None

    copies = {path.name: path.read_text(encoding="utf-8") for path in PROBE_RS_COPIES}
    errors = copy_errors(copies, show, commit)
    if errors:
        raise Stop("copy_drift", "; ".join(errors))


def lock_errors(lock: str) -> str | None:
    """Name how many SHARED_CRATE packages lock holds when that is not one

    One copy so the catalog and probe-rs parse with the same version"""
    count = lock.count(f'\nname = "{SHARED_CRATE}"\n')
    return None if count == 1 else f"Cargo.lock holds {count} {SHARED_CRATE} packages, 1 expected"


def steps(fork: Path) -> int:
    """Run the copy checks at the pinned fork commit, in fork"""
    check_git_version()
    revision = fork_revision.fork_revision()
    if git(fork, "cat-file", "-e", f"{revision}^{{commit}}").returncode != 0:
        raise InputError(f"fork {fork} lacks the pinned commit {revision}")
    check_copies(fork, revision)
    lock = lock_errors(CARGO_LOCK.read_text(encoding="utf-8"))
    if lock:
        raise Stop("copy_drift", lock)
    names = ", ".join(path.name for path in PROBE_RS_COPIES)
    print(f"probe-rs copies match at {revision}: {names}")
    return 0


def update(kind: str, target: str, out: Path | None, inventory_path: Path, fork: Path, upstream: str,
           during=None, expected: dict | None = None, signers: Path = ALLOWED_SIGNERS,
           approval_where: str | None = None) -> int:
    """Run the update
    kind: release, rev or approved
    approval_where: goes with approved only
    during: test seam, called after the replay and before the fork is
    checked again
    expected, signers: self-test seams the CLI never sets, without them the
    pinned identity and the allowed signers file hold"""
    expected = expected or fork_identity.EXPECTED
    check_git_version()
    if kind == "release" and not RELEASE.fullmatch(target):
        raise InputError(f"--release must look like vX.Y.Z: {target!r}")
    if kind == "rev" and not SHA.fullmatch(target):
        raise InputError(f"--rev must be a full 40-hex commit: {target!r}")
    if kind == "approved" and not SHA.fullmatch(target):
        raise InputError(f"--approved-rev must be a full 40-hex commit: {target!r}")
    if kind == "approved" and not (approval_where or "").strip():
        raise InputError("--approved-rev needs --approval naming where the approval is recorded")
    if kind != "approved" and approval_where is not None:
        raise InputError("--approval goes only with --approved-rev")
    epoch = os.environ.get("SOURCE_DATE_EPOCH")
    if epoch is not None and not epoch.isdigit():
        raise InputError(f"SOURCE_DATE_EPOCH is not a whole number: {epoch!r}")
    inventory_text = inventory_path.read_text(encoding="utf-8")
    inventory = read_inventory(inventory_text)
    before = fork_snapshot(fork)
    out = out or Path(tempfile.mkdtemp(prefix="probe-rs-update-"))
    print(f"out: {out}")
    repo = out / "repo.git"
    if repo.exists():
        raise InputError(f"{repo} already exists")
    out.mkdir(parents=True, exist_ok=True)
    rows = [{**row, "status": "not_reached", "result_commit": None, "tree": None, "conflicted_files": []}
            for row in inventory["stack"]]
    release = {"verdict": None, "principal": None, "fingerprint": None} if kind == "release" else None
    # Master tip left out (reports stay identical when master moves)
    approval = ({"commit": target, "where": approval_where, "upstream_branch": "master", "verdict": None}
                if kind == "approved" else None)
    report = {
        "schema": SCHEMA,
        "production_candidate": False,
        "upstream": {"url": fork_identity._normalize_url(upstream), "requested": target,
                     "tag_object": None, "commit": None, "tree": None},
        "release_identity": release,
        "approval": approval,
        "fork_identity_digest": None,
        "inventory_sha256": hashlib.sha256(fork_identity._canonical(inventory)).hexdigest(),
        "source_date_epoch": None,
        "committer": f"{COMMITTER_NAME} <{COMMITTER_EMAIL}>",
        "stack": rows,
        "counts": {},
        "result": {"status": "replayed", "detail": None, "commit": None, "tree": None},
        "fork_unchanged": None,
    }
    code = 0
    try:
        make_repo(repo, fork)
        check_linear(repo, fork, inventory)
        check_inventory(inventory, expected)
        report["upstream"].update(fetch_target(repo, upstream, kind, target))
        if release is not None:
            verify_release(repo, target, report["upstream"]["tag_object"], signers, release)
        if approval is not None:
            verify_on_master(repo, upstream, report["upstream"]["commit"], approval)
        report["fork_identity_digest"] = check_fork(fork, expected)
        commit = report["upstream"]["commit"]
        seconds = int(epoch) if epoch is not None else int(git_out(repo, "log", "-1", "--format=%ct", commit))
        report["source_date_epoch"] = seconds
        result = replay(repo, inventory, commit, report["upstream"]["tree"], f"{seconds} +0000", rows)
        check_copies(repo, result)
        git_out(repo, "update-ref", f"refs/heads/opi/update-{commit[:12]}", result)
        git_out(repo, "update-ref", PRODUCTION_REF, inventory["stack"][-1]["commit"])
        git_out(repo, "repack", "-a", "-d", "-q", timeout=FETCH_TIMEOUT_S)
        (repo / "objects" / "info" / "alternates").unlink()
        applied = [row["tree"] for row in rows if row["status"] == "applied"]
        report["result"].update(commit=result, tree=applied[-1] if applied else report["upstream"]["tree"])
    except InputError as failure:
        report["result"].update(status="unreachable", detail=str(failure))
        code = 2
    except Stop as failure:
        report["result"].update(status=failure.status, detail=str(failure))
        code = 1
    except Exception as failure:  # noqa: BLE001 - nothing installable may survive a crash
        report["result"].update(status="internal_error", detail=type(failure).__name__)
        code = 1
    if during is not None:
        during()
    try:
        report["fork_unchanged"] = fork_snapshot(fork) == before
    except (InputError, Stop):
        report["fork_unchanged"] = False
    if not report["fork_unchanged"]:
        report["result"].update(status="fork_changed", detail="fork checkout changed during the run")
        code = code or 1
    if code:
        spawn_boundary._remove_tree(repo)
        report["result"].update(commit=None, tree=None)
    report["production_candidate"] = kind in ("release", "approved") and code == 0
    report["counts"] = {status: sum(row["status"] == status for row in rows) for status in STATUSES}
    temporary = out / "report.json.tmp"
    temporary.write_bytes(fork_identity._canonical(report))
    os.replace(temporary, out / "report.json")
    for row in rows:
        print(f"{row['order']} {row['commit'][:12]} {','.join(row['patch_ids'])}: {row['status']}")
    print(f"result: {report['result']['status']} {report['result']['commit'] or ''}".rstrip())
    return code


# Self-test

IDENTITY = {"GIT_AUTHOR_NAME": "fixture", "GIT_AUTHOR_EMAIL": "fixture@example.invalid",
            "GIT_COMMITTER_NAME": "fixture", "GIT_COMMITTER_EMAIL": "fixture@example.invalid"}


class _Fixture:
    """Upstream with signed tags and a fork of three commits with its origin

    In temporary repositories, with throwaway SSH keys"""

    PRINCIPAL = "fixture@example.invalid"

    def __init__(self, root: Path) -> None:
        self.root = root
        self.upstream = root / "upstream.git"
        self.origin = root / "origin.git"
        self.fork = root / "fork"
        self.keygen = shutil.which(SSH_KEYGEN)
        _expect(self.keygen is not None, "fixture", "ssh-keygen is needed")
        keys = root / "keys"
        keys.mkdir()
        # ssh-keygen writes the private key owner only (0600)
        for name in ("allowed", "stranger"):
            done = subprocess.run([self.keygen, "-q", "-t", "ed25519", "-N", "", "-C", name, "-f", str(keys / name)],
                                  capture_output=True, check=False)
            _expect(done.returncode == 0, "fixture", f"ssh-keygen {name} failed")
        self.key, self.stranger = keys / "allowed", keys / "stranger"
        public = " ".join((keys / "allowed.pub").read_text(encoding="utf-8").split()[:2])
        self.signers = keys / "allowed-signers"
        self.signers.write_text(f'{self.PRINCIPAL} namespaces="git" {public}\n', encoding="utf-8", newline="\n")
        git_out(None, "init", "--bare", "-q", str(self.upstream))
        git_out(None, "init", "--bare", "-q", str(self.origin))
        git_out(None, "init", "-q", "-b", "main", str(self.fork))
        self.base = self.commit({"a.txt": "a\n", "b.txt": "b\n", "c.txt": "c\n"}, "base")
        git_out(self.fork, "push", "-q", str(self.upstream), f"{self.base}:refs/heads/master", env=IDENTITY)
        self.tag("v1.0.0")
        # Base tags for gate 1 (stranger key, unsigned, lightweight, wrong name)
        self.tag("v1.0.1", key=self.stranger)
        self.tag("v1.0.2", key=None)
        git_out(self.fork, "push", "-q", str(self.upstream), f"{self.base}:refs/tags/v1.0.3", env=IDENTITY)
        self.tag("v9.9.9", ref="v1.0.4")
        self.tampered_tag("v1.0.5")
        self.stack = [self.commit({"a.txt": "a fork\n"}, "fork a"),
                      self.commit({"b.txt": "b fork\n"}, "fork b"),
                      self.commit({"c.txt": "c fork\n"}, "fork c")]
        # v1.1.0 changes fork commit 2 line, v1.2.0 carries fork commit 3 change
        self.conflict = self.upstream_commit({"b.txt": "b upstream\n"}, "upstream b", "v1.1.0")
        self.equivalent = self.upstream_commit({"c.txt": "c fork\n"}, "upstream c", "v1.2.0")
        git_out(self.fork, "checkout", "-q", "main", env=IDENTITY)
        git_out(self.fork, "branch", "-q", "-D", "scratch", env=IDENTITY)
        git_out(self.fork, "remote", "add", "origin", str(self.origin), env=IDENTITY)
        git_out(self.fork, "push", "-q", "origin", "main", env=IDENTITY)
        git_out(self.fork, "fetch", "-q", "origin", env=IDENTITY)
        git_out(self.fork, "remote", "add", "upstream", str(self.upstream), env=IDENTITY)

    def expected(self, **changes) -> dict:
        """The fixture's identity in the pinned identity's shape"""
        return {"origin_url": str(self.origin), "upstream_url": str(self.upstream), "branch": "main",
                "fork_revision": self.stack[-1], "upstream_base_revision": self.base,
                "commit_stack": list(self.stack), "remote_tracking_ref": "origin/main",
                "remote_branch_ref": "refs/heads/main", **changes}

    def copy(self, name: str, with_origin: bool = False) -> Path:
        """A copy of the fork, optionally with its own copy of origin"""
        fork = self.root / "copies" / name / "fork"
        shutil.copytree(self.fork, fork)
        if with_origin:
            origin = self.root / "copies" / name / "origin.git"
            shutil.copytree(self.origin, origin)
            git_out(fork, "remote", "set-url", "origin", str(origin), env=IDENTITY)
        return fork

    def commit(self, files: dict[str, str], message: str) -> str:
        for name, text in files.items():
            (self.fork / name).write_text(text, encoding="utf-8", newline="\n")
        git_out(self.fork, "add", *files, env=IDENTITY)
        git_out(self.fork, "commit", "-q", "-m", message, env=IDENTITY)
        return git_out(self.fork, "rev-parse", "HEAD")

    def tag(self, name: str, key: Path | None | bool = True, ref: str | None = None) -> None:
        """Push tag name to upstream as ref, signed by key

        The allowed key by default, None for unsigned"""
        key = self.key if key is True else key
        # Signing settings on the command line (the isolated env drops config)
        signing = (["-c", "gpg.format=ssh", "-c", f"user.signingkey={key}", "-c", f"gpg.ssh.program={self.keygen}"]
                   if key else [])
        git_out(self.fork, *signing, "tag", "-s" if key else "-a", "-m", name, name, env=IDENTITY)
        git_out(self.fork, "push", "-q", str(self.upstream), f"refs/tags/{name}:refs/tags/{ref or name}", env=IDENTITY)
        git_out(self.fork, "tag", "-d", name, env=IDENTITY)

    def tampered_tag(self, name: str) -> None:
        """Push a signed tag name whose message changed after signing"""
        self.tag(name, ref=f"{name}-signed")
        raw = git_out(self.upstream, "cat-file", "tag", f"refs/tags/{name}-signed", strip=False, binary=True)
        _expect(f"\n\n{name}\n-----BEGIN SSH SIGNATURE-----".encode() in raw, "fixture", "signed tag layout")
        tampered = raw.replace(f"\n\n{name}\n".encode(), f"\n\n{name} changed\n".encode(), 1)
        made = git_out(self.upstream, "mktag", data=tampered, binary=True).decode("ascii")
        git_out(self.upstream, "update-ref", f"refs/tags/{name}", made)

    def upstream_commit(self, files: dict[str, str], message: str, tag: str) -> str:
        git_out(self.fork, "checkout", "-q", "-B", "scratch", self.base, env=IDENTITY)
        commit = self.commit(files, message)
        self.tag(tag)
        return commit

    def inventory(self, name: str, rows: list[tuple] | None = None, equivalent: str | None = None) -> Path:
        rows = rows or [(self.stack[0], "FIX-A"), (self.stack[1], "FIX-B"), (self.stack[2], "FIX-A, FIX-C")]
        lines = ["# inventory", "", "### Downstream commit stack", "",
                 "| " + " | ".join(STACK_HEADER) + " |", "| --- | --- | --- | --- | --- |",
                 f"| base | `{self.base}` | {NONE_CELL} | {NONE_CELL} | base |"]
        for order, (commit, patch_ids) in enumerate(rows, 1):
            eq = equivalent if order == len(rows) and equivalent else NONE_CELL
            lines.append(f"| {order} | `{commit}` | {patch_ids} | {eq} | change {order} |")
        lines += ["", "## Patch inventory", ""] + [f"### {pid} — patch {pid}" for pid in ("FIX-A", "FIX-B", "FIX-C")]
        path = self.root / f"{name}.md"
        path.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
        return path

    def run(self, name: str, target: str, inventory: Path | None = None, kind: str = "release",
            during=None, expected: dict | None = None, fork: Path | None = None,
            approval: str | None = None) -> tuple[int, Path]:
        out = self.root / "out" / name
        # Fixture trees hold no probe-rs (the step cases run on text)
        with _swapped("check_copies", lambda _repo, _commit: None):
            code = update(kind, target, out, inventory or self.inventory("inventory"), fork or self.fork,
                          str(self.upstream), during=during, expected=expected or self.expected(),
                          signers=self.signers, approval_where=approval)
        return code, out


def _report(out: Path) -> dict:
    return json.loads((out / "report.json").read_bytes())


def _expect(condition: bool, case: str, detail: object = "") -> None:
    if not condition:
        raise RuntimeError(f"probe-rs updater self-test FAIL: {case}: {detail}")


def _no_update_refs(repo: Path) -> bool:
    return not repo.exists() or not git_out(repo, "for-each-ref", "refs/heads/opi/update-*")


class _Planted(Exception):
    """An unexpected failure planted by the self-test"""


@contextlib.contextmanager
def _swapped(name: str, value):
    """Test seam: replace a module global (a function, or SSH_KEYGEN) for
    the duration of one case"""
    real = globals()[name]
    globals()[name] = value
    try:
        yield real
    finally:
        globals()[name] = real


@contextlib.contextmanager
def _swapped_env(value: dict[str, str]):
    """Test seam: set the fork identity git env for one case"""
    saved = dict(fork_identity.GIT_ENV)
    fork_identity.GIT_ENV.clear()
    fork_identity.GIT_ENV.update(value)
    try:
        yield
    finally:
        fork_identity.GIT_ENV.clear()
        fork_identity.GIT_ENV.update(saved)


def _crash(*_args, **_kwargs):
    raise _Planted("planted crash")


def _stopped(code: int, out: Path, status: str, case: str, want: int = 1) -> dict:
    """The run stopped with status, replayed nothing and left no repository"""
    report = _report(out)
    _expect(code == want and report["result"]["status"] == status and not report["production_candidate"]
            and all(row["status"] == "not_reached" for row in report["stack"])
            and not (out / "repo.git").exists(), case, report["result"])
    return report


def _release_cases(fx: _Fixture, noop_a: Path) -> list[str]:
    """Gate 1, the release identity"""
    cases = []
    report = _report(noop_a)
    fingerprint = subprocess.run([fx.keygen, "-l", "-f", str(fx.key) + ".pub"], capture_output=True, text=True,
                                 check=False).stdout.split()[1]
    _expect(report["release_identity"] == {"verdict": "verified", "principal": fx.PRINCIPAL,
                                           "fingerprint": fingerprint}
            and report["production_candidate"] is True
            and report["counts"] == {"applied": 3, "already_upstream": 0, "empty": 0, "conflicted": 0,
                                     "not_reached": 0},
            "release identity verified", report["release_identity"])
    cases.append("release identity verified")

    code, out = fx.run("stranger", "v1.0.1")
    report = _stopped(code, out, "signer_unknown", "stranger key")
    stranger = subprocess.run([fx.keygen, "-l", "-f", str(fx.stranger) + ".pub"], capture_output=True, text=True,
                              check=False).stdout.split()[1]
    _expect(report["release_identity"] == {"verdict": "signer_unknown", "principal": None, "fingerprint": stranger}
            and "not an allowed signer" in report["result"]["detail"], "stranger key", report["release_identity"])
    cases.append("stranger key")

    for label, tag, status in (("unsigned tag", "v1.0.2", "tag_unsigned"),
                               ("lightweight tag", "v1.0.3", "tag_not_annotated"),
                               ("tag name mismatch", "v1.0.4", "tag_name_mismatch"),
                               ("bad signature", "v1.0.5", "signature_invalid")):
        code, out = fx.run(label.replace(" ", "-"), tag)
        report = _stopped(code, out, status, label)
        _expect(report["release_identity"]["verdict"] == status, label, report["release_identity"])
        cases.append(label)

    with _swapped("SSH_KEYGEN", "opi-no-such-ssh-keygen"):
        code, out = fx.run("no-ssh-keygen", "v1.0.0")
    _stopped(code, out, "unreachable", "no ssh-keygen", want=2)
    cases.append("no ssh-keygen")

    code, out = fx.run("rev", fx.base, kind="rev")
    report = _report(out)
    _expect(code == 0 and report["release_identity"] is None and report["production_candidate"] is False
            and report["approval"] is None
            and [row["status"] for row in report["stack"]] == ["applied"] * 3, "rev run", report)
    cases.append("rev run not a production candidate")
    return cases


def _approval_cases(fx: _Fixture) -> list[str]:
    """An exact master commit a maintainer approved"""
    cases = []
    where = "approval record, fixture"
    code, first = fx.run("approved-a", fx.base, kind="approved", approval=where)
    report = _report(first)
    _expect(code == 0 and report["production_candidate"] is True and report["release_identity"] is None
            and report["approval"] == {"commit": fx.base, "where": where, "upstream_branch": "master",
                                       "verdict": "on_master"}
            and [row["status"] for row in report["stack"]] == ["applied"] * 3, "approved run", report)
    cases.append("approved run is a production candidate")

    code, second = fx.run("approved-b", fx.base, kind="approved", approval=where)
    _expect(code == 0 and (first / "report.json").read_bytes() == (second / "report.json").read_bytes(),
            "approved determinism", "reports differ")
    cases.append("approved runs give identical reports")

    # v1.1.0 commit sits on a tag only, never on master
    code, out = fx.run("approved-off-master", fx.conflict, kind="approved", approval=where)
    report = _stopped(code, out, "not_on_master", "approved commit off master")
    _expect(report["approval"]["verdict"] == "not_on_master"
            and report["result"]["detail"] == f"upstream commit {fx.conflict} is not reachable from upstream master",
            "approved commit off master", report["result"])
    cases.append("approved commit off master")

    for label, argv in (("approved rev without approval", ["update", "--approved-rev", fx.base]),
                        ("approval without approved rev", ["update", "--release", "v1.0.0", "--approval", where])):
        with contextlib.redirect_stderr(io.StringIO()) as stderr:
            code = main(argv)
        _expect(code == 2 and "--approval" in stderr.getvalue(), label, (code, stderr.getvalue()))
        cases.append(label)
    return cases


def _fork_cases(fx: _Fixture, noop_a: Path, noop_b: Path) -> list[str]:
    """Gate 2, the fork identity, and the empty patch stop"""
    cases = []
    for name, expected in (("other-base", fx.expected(upstream_base_revision=fx.stack[0])),
                           ("short-stack", fx.expected(commit_stack=fx.stack[:2]))):
        code, out = fx.run(name, "v1.0.0", expected=expected)
        report = _stopped(code, out, "fork_identity", "inventory off identity")
        _expect(report["upstream"]["commit"] is None and "inventory" in report["result"]["detail"],
                "inventory off identity", report["upstream"])
    cases.append("inventory off identity")

    ahead = fx.copy("ahead")
    (ahead / "d.txt").write_text("d\n", encoding="utf-8", newline="\n")
    git_out(ahead, "add", "d.txt", env=IDENTITY)
    git_out(ahead, "commit", "-q", "-m", "local", env=IDENTITY)
    code, out = fx.run("ahead", "v1.0.0", fork=ahead)
    report = _stopped(code, out, "fork_identity", "fork ahead of origin")
    _expect("local and remote-tracking ref differ" in report["result"]["detail"]
            and report["release_identity"]["verdict"] == "verified", "fork ahead of origin", report["result"])
    cases.append("fork ahead of origin")

    gone = fx.copy("unreachable")
    git_out(gone, "remote", "set-url", "origin", str(fx.root / "no-such-origin.git"), env=IDENTITY)
    no_upstream = fx.copy("no-upstream")
    git_out(no_upstream, "remote", "remove", "upstream", env=IDENTITY)
    for label, fork in (("unreachable origin", gone), ("missing upstream remote", no_upstream)):
        code, out = fx.run(label.replace(" ", "-"), "v1.0.0", fork=fork)
        _stopped(code, out, "unreachable", label, want=2)
        cases.append(label)

    # Sentinel shows the run hands the identity env back
    with _swapped_env({"GIT_EXAMPLE": "kept"}):
        for name, fork, want in (("env-mismatch", ahead, 1), ("env-error", no_upstream, 2)):
            code, out = fx.run(name, "v1.0.0", fork=fork)
            _expect(code == want and fork_identity.GIT_ENV == {"GIT_EXAMPLE": "kept"}, "identity env restored",
                    (name, code, fork_identity.GIT_ENV))
    cases.append("identity env restored")

    branchless = fx.copy("branchless", with_origin=True)
    origin = Path(git_out(branchless, "remote", "get-url", "origin"))
    git_out(origin, "update-ref", "-d", "refs/heads/main")
    code, out = fx.run("branchless", "v1.0.0", fork=branchless, expected=fx.expected(origin_url=str(origin)))
    report = _stopped(code, out, "fork_identity", "origin branch gone")
    _expect(report["result"]["detail"] == "fork branch not found exactly once on origin", "origin branch gone",
            report["result"])
    cases.append("origin branch gone")

    # v1.2.0 carries fork commit 3 change, inventory names no equivalent
    code, out = fx.run("empty", "v1.2.0")
    report = _report(out)
    _expect(code == 1 and report["result"]["status"] == "empty"
            and [row["status"] for row in report["stack"]] == ["applied", "applied", "empty"]
            and "FIX-A, FIX-C" in report["result"]["detail"]
            and report["counts"] == {"applied": 2, "already_upstream": 0, "empty": 1, "conflicted": 0,
                                     "not_reached": 0}
            and not (out / "repo.git").exists(), "empty patch", report["result"])
    cases.append("empty patch")

    observed = {key: fx.expected()[key] for key in ("origin_url", "upstream_url", "branch", "fork_revision",
                                                    "upstream_base_revision", "commit_stack")}
    observed.update(origin_url=fork_identity._normalize_url(str(fx.origin)),
                    upstream_url=fork_identity._normalize_url(str(fx.upstream)), remote_branch_revision=fx.stack[-1])
    digest = hashlib.sha256(json.dumps(observed, sort_keys=True, separators=(",", ":")).encode() + b"\n").hexdigest()
    _expect(_report(noop_a)["fork_identity_digest"] == _report(noop_b)["fork_identity_digest"] == digest,
            "identity digest stable", _report(noop_a)["fork_identity_digest"])
    cases.append("identity digest stable")
    return cases


# GDB copies and their upstream texts at two commits
_GDB_OLD, _GDB_NEW = "a" * 40, "b" * 40
_GDB_DATA = "probe-rs-tools/src/bin/probe-rs/cmd/gdb_server/target/desc/data.rs"
_GDB_MOD = "probe-rs-tools/src/bin/probe-rs/cmd/gdb_server/target/desc/mod.rs"
_GDB_INFO = "probe-rs-tools/src/bin/probe-rs/rpc/functions/info.rs"
_GDB_ARCH = "probe-rs-tools/src/bin/probe-rs/cmd/gdb_server/arch.rs"
_GDB_COPY_TEXTS = {
    "gdb_description.rs": f"""//! description
//
// Upstream commit {_GDB_OLD}
// Upstream file {_GDB_DATA}
// Upstream file {_GDB_MOD}
// Upstream file {_GDB_INFO}#wire_flash_sectors

use std::fmt::Write;
""",
    "arch.rs": f"""//! layout
//!
//! Upstream commit {_GDB_OLD}
//! Upstream file {_GDB_ARCH}

use gdbstub::arch::Arch;
""",
}
_GDB_INFO_TEXT = """fn wire_flash_sectors(target: &Target) -> Vec<WireFlashSector> {
    let mut regions = BTreeMap::new();
    regions.into_values().collect()
}

pub async fn target_info(request: Request) -> Response {
    todo!()
}
"""
# Copy naming a method and its upstream text
_METHOD_FILE = "src/loader.rs"
_METHOD_COPY = {"catalog.rs": f"""//! checks
//!
//! Upstream commit {_GDB_OLD}
//! Upstream file {_METHOD_FILE}#pick

use std::ops::Range;
"""}
_METHOD_TEXT = """impl Loader {
    pub(crate) fn pick<'a>(
        &'a self,
        region: &Range<u64>,
    ) -> Option<&'a Algorithm> {
        if region.is_empty() {
            return None;
        }
        self.algorithms.first()
    }

    fn after(&self) -> usize {
        self.algorithms.len()
    }
}
"""
_GDB_SOURCES = {_GDB_DATA: "fn build() {}\n", _GDB_MOD: "fn map() {}\n", _GDB_INFO: _GDB_INFO_TEXT,
                _GDB_ARCH: "struct Arch;\n", _METHOD_FILE: _METHOD_TEXT}


def _gdb_errors(changed: dict[str, str], copies: dict[str, str] | None = None) -> list[str]:
    """Copy errors with changed texts at the newer commit"""
    def show(at: str, path: str) -> str | None:
        return changed.get(path, _GDB_SOURCES[path]) if at == _GDB_NEW else _GDB_SOURCES.get(path)

    return copy_errors(copies or _GDB_COPY_TEXTS, show, _GDB_NEW)


def _gdb_cases() -> list[str]:
    new = _GDB_NEW[:12]
    _expect(_gdb_errors({}) == [], "gdb copies match", _gdb_errors({}))
    cases = ["gdb copies match"]
    for copy, path, label in (("gdb_description.rs", _GDB_DATA, "gdb data.rs change is named"),
                              ("gdb_description.rs", _GDB_MOD, "gdb desc/mod.rs change is named"),
                              ("arch.rs", _GDB_ARCH, "gdb arch.rs change is named")):
        errors = _gdb_errors({path: _GDB_SOURCES[path] + "// upstream change\n"})
        _expect(errors == [f"{copy}: {path} differs at {new}"], label, errors)
        cases.append(label)
    item = f"{_GDB_INFO}#wire_flash_sectors"
    errors = _gdb_errors({_GDB_INFO: _GDB_INFO_TEXT.replace("BTreeMap::new()", "BTreeMap::default()")})
    _expect(errors == [f"gdb_description.rs: {item} differs at {new}"], "gdb item change is named", errors)
    errors = _gdb_errors({_GDB_INFO: _GDB_INFO_TEXT.replace("todo!()", "unimplemented!()")})
    _expect(errors == [], "gdb change outside the item passes", errors)
    errors = _gdb_errors({_GDB_INFO: _GDB_INFO_TEXT.replace("fn wire_flash_sectors(", "fn flash_sectors(")})
    _expect(errors == [f"gdb_description.rs: {item} at {new}: 0 fn wire_flash_sectors, 1 expected"],
            "gdb item not found stops", errors)
    errors = _gdb_errors({_GDB_INFO: _GDB_INFO_TEXT + "\npub(crate) fn wire_flash_sectors(a: u32) {\n}\n"})
    _expect(errors == [f"gdb_description.rs: {item} at {new}: 2 fn wire_flash_sectors, 1 expected"],
            "gdb item defined twice stops", errors)
    cases += ["gdb item change is named", "gdb change outside the item passes", "gdb item not found stops",
              "gdb item defined twice stops"]
    for drop, missing, label in ((f"// Upstream commit {_GDB_OLD}\n", "commit", "gdb header without commit stops"),
                                 (f"//! Upstream file {_GDB_ARCH}\n", "file", "gdb header without file stops")):
        copies = {name: text.replace(drop, "") for name, text in _GDB_COPY_TEXTS.items()}
        try:
            _gdb_errors({}, copies)
            stopped = None
        except Stop as failure:
            stopped = (failure.status, str(failure))
        copy = "gdb_description.rs" if missing == "commit" else "arch.rs"
        _expect(stopped == ("copy_drift", f"{copy}: header names no upstream {missing}"), label, stopped)
        cases.append(label)
    return cases



def _method_cases() -> list[str]:
    """A copy naming an indented method: its body is checked, the code
    after it is not, and two methods of that name stop"""
    new, item = _GDB_NEW[:12], f"{_METHOD_FILE}#pick"
    cases = []
    for changed, want, label in (
            (_METHOD_TEXT, [], "copy method unchanged passes"),
            (_METHOD_TEXT.replace("algorithms.first()", "algorithms.last()"),
             [f"catalog.rs: {item} differs at {new}"], "copy method change is named"),
            (_METHOD_TEXT + "\nimpl Other {\n    fn pick(&self) {\n    }\n}\n",
             [f"catalog.rs: {item} at {new}: 2 fn pick, 1 expected"], "copy method defined twice stops"),
            (_METHOD_TEXT.replace("algorithms.len()", "algorithms.len() + 1"), [],
             "change after the method passes")):
        errors = _gdb_errors({_METHOD_FILE: changed}, _METHOD_COPY)
        _expect(errors == want, label, errors)
        cases.append(label)
    return cases


def _mid_file_cases() -> list[str]:
    """A header before a copied fn is checked like the leading one, and
    the real copy list names every copy with a header"""
    mid = {"discovery.rs": f"""// Upstream commit {_GDB_OLD}
// Upstream file {_GDB_ARCH}

fn list() {{}}

// Copy of pick
// Upstream commit {_GDB_OLD}
// Upstream file {_METHOD_FILE}#pick
fn pick() {{}}
"""}
    item = f"{_METHOD_FILE}#pick"
    errors = _gdb_errors({_METHOD_FILE: _METHOD_TEXT.replace("algorithms.first()", "algorithms.last()")}, mid)
    _expect(errors == [f"discovery.rs: {item} differs at {_GDB_NEW[:12]}"], "copy header mid file changed stops",
            errors)
    names = [path.name for path in PROBE_RS_COPIES]
    _expect(names == ["arch.rs", "user_file_checks.rs"],
            "the checked copies name every header copy", names)
    return ["copy header mid file changed stops", "the checked copies name every header copy"]


_LOCK_PACKAGE = f'\n[[package]]\nname = "{SHARED_CRATE}"\nversion = "0.10.7"\n'
_LOCK_TWICE = _LOCK_PACKAGE + _LOCK_PACKAGE.replace("0.10.7", "0.11.0")


def _lock_cases() -> list[str]:
    """The lock holds the shared crate once, or steps stops"""
    cases = []
    for lock, count, label in (
            (_LOCK_PACKAGE, None, "lock with one shared crate passes"),
            (_LOCK_PACKAGE + _LOCK_PACKAGE.replace(SHARED_CRATE, SHARED_CRATE + "_x"), None,
             "lock with a near name passes"),
            (_LOCK_TWICE, 2, "lock with two shared crates stops"),
            ("", 0, "lock without the shared crate stops")):
        errors = lock_errors(lock)
        want = None if count is None else f"Cargo.lock holds {count} {SHARED_CRATE} packages, 1 expected"
        _expect(errors == want, label, errors)
        cases.append(label)
    return cases


def _gdb_git_cases(root: Path) -> list[str]:
    """steps reads a GDB copy's header and git texts in a fork

    A changed upstream file stops, an unchanged one passes, and a lock
    holding the shared crate twice stops"""
    fork = root / "gdb-fork"
    git_out(None, "init", "-q", "-b", "main", str(fork))
    upstream = fork / "upstream.rs"
    commits = []
    for text in ("fn one() {}\n", "fn one() {}\n", "fn two() {}\n"):
        upstream.write_text(text, encoding="utf-8", newline="\n")
        git_out(fork, "add", "upstream.rs", env=IDENTITY)
        git_out(fork, "commit", "-q", "--allow-empty", "-m", "upstream", env=IDENTITY)
        commits.append(git_out(fork, "rev-parse", "HEAD"))
    copy = root / "gdb-copy.rs"
    copy.write_text(f"// Upstream commit {commits[0]}\n// Upstream file upstream.rs\n", encoding="utf-8", newline="\n")
    lock = root / "Cargo.lock"
    cases = []
    for later, lock_text, want, label in (
            (commits[1], _LOCK_PACKAGE, None, "gdb git copy unchanged passes"),
            (commits[2], _LOCK_PACKAGE, f"gdb-copy.rs: upstream.rs differs at {commits[2][:12]}",
             "gdb git copy changed stops"),
            (commits[1], _LOCK_TWICE, f"Cargo.lock holds 2 {SHARED_CRATE} packages, 1 expected",
             "steps lock with two shared crates stops")):
        lock.write_text(lock_text, encoding="utf-8", newline="\n")
        revision = type("Revision", (), {"fork_revision": staticmethod(lambda later=later: later)})
        with (_swapped("fork_revision", revision), _swapped("PROBE_RS_COPIES", (copy,)),
              _swapped("CARGO_LOCK", lock), contextlib.redirect_stdout(io.StringIO())):
            try:
                code, detail = steps(fork), None
            except Stop as failure:
                code, detail = 1, (failure.status, str(failure))
        _expect((code, detail) == ((0, None) if want is None else (1, ("copy_drift", want))), label,
                detail)
        cases.append(label)
    return cases


def self_test() -> int:
    check_git_version()
    saved = {key: os.environ.pop(key) for key in ("SOURCE_DATE_EPOCH", "GIT_COMMITTER_NAME", "GIT_COMMITTER_EMAIL")
             if key in os.environ}
    cases = []
    try:
        with tempfile.TemporaryDirectory(prefix="probe-rs-update-self-test-") as raw:
            fx = _Fixture(Path(raw))
            fork_before = fork_snapshot(fx.fork)

            code, a = fx.run("noop-a", "v1.0.0")
            report = _report(a)
            _expect(code == 0 and [r["status"] for r in report["stack"]] == ["applied"] * 3, "no-op replay", report)
            tip_tree = git_out(fx.fork, "rev-parse", f"{fx.stack[-1]}^{{tree}}")
            repo = a / "repo.git"
            _expect(report["result"]["tree"] == tip_tree, "no-op replay tree", report["result"])
            _expect(not (repo / "objects" / "info" / "alternates").exists()
                    and git(repo, "cat-file", "-e", f"{report['result']['commit']}^{{tree}}").returncode == 0
                    and git_out(repo, "for-each-ref", "--format=%(refname)", "refs/heads/opi")
                    == f"refs/heads/opi/update-{fx.base[:12]}"
                    and git(repo, "rev-parse", "--verify", "-q", f"{PRODUCTION_REF}^{{commit}}").stdout.strip()
                    == fx.stack[-1]
                    and git(repo, "cat-file", "-e", f"{fx.base}^{{tree}}").returncode == 0, "no-op replay stands alone")
            cases.append("no-op replay")

            code, b = fx.run("noop-b", "v1.0.0")
            _expect(code == 0 and (a / "report.json").read_bytes() == (b / "report.json").read_bytes(),
                    "determinism", "reports differ")
            cases.append("determinism")

            code, c = fx.run("conflict-a", "v1.1.0")
            report = _report(c)
            row2, row3 = report["stack"][1], report["stack"][2]
            _expect(code == 1 and report["result"]["status"] == "conflicted" and row2["status"] == "conflicted"
                    and row2["patch_ids"] == ["FIX-B"] and row2["conflicted_files"] == ["b.txt"]
                    and row3["status"] == "not_reached", "saved conflict case: report", report)
            _expect(not (c / "repo.git").exists() and _no_update_refs(fx.fork), "saved conflict case: report",
                    "repository or update ref left")
            print("saved conflict case: report")
            cases.append("saved conflict case: report")

            code, d = fx.run("upstream", "v1.2.0", fx.inventory("equivalent", equivalent=fx.equivalent))
            statuses = [r["status"] for r in _report(d)["stack"]]
            _expect(code == 0 and statuses == ["applied", "applied", "already_upstream"], "already upstream", statuses)
            cases.append("already upstream")

            reordered = fx.inventory("reordered", [(fx.stack[0], "FIX-A"), (fx.stack[2], "FIX-C"),
                                                   (fx.stack[1], "FIX-B")])
            code, e = fx.run("reordered", "v1.0.0", reordered)
            report = _report(e)
            _expect(code == 1 and report["result"]["status"] == "stack_invalid"
                    and all(r["status"] == "not_reached" for r in report["stack"])
                    and not (e / "repo.git").exists(), "reordered stack", report["result"])
            cases.append("reordered stack")

            for label, inventory in (
                    ("abbreviated SHA", fx.inventory("short", [(fx.stack[0][:12], "FIX-A"), (fx.stack[1], "FIX-B"),
                                                              (fx.stack[2], "FIX-C")])),
                    ("unknown patch id", fx.inventory("unknown", [(fx.stack[0], "FIX-A"), (fx.stack[1], "FIX-X"),
                                                                 (fx.stack[2], "FIX-C")]))):
                try:
                    fx.run(label.replace(" ", "-"), "v1.0.0", inventory)
                    refused = False
                except InputError:
                    refused = True
                _expect(refused and not (fx.root / "out" / label.replace(" ", "-")).exists(), label, "accepted")
            cases.append("abbreviated SHA or unknown patch id")

            stray = fx.fork / "stray.txt"
            code, f = fx.run("fork-changed", "v1.0.0", during=lambda: stray.write_text("x\n", encoding="utf-8"))
            stray.unlink()
            report = _report(f)
            _expect(code == 1 and report["result"]["status"] == "fork_changed" and report["fork_unchanged"] is False
                    and not (f / "repo.git").exists(), "fork unchanged", report["result"])
            _expect(fork_snapshot(fx.fork) == fork_before, "fork unchanged", "the self-test changed the fork")
            cases.append("fork unchanged")

            os.environ.update(SOURCE_DATE_EPOCH="1700000000", GIT_COMMITTER_NAME="leaked-name",
                              GIT_COMMITTER_EMAIL="leaked@example.invalid")
            try:
                code, g = fx.run("identity", "v1.0.0")
            finally:
                for key in ("SOURCE_DATE_EPOCH", "GIT_COMMITTER_NAME", "GIT_COMMITTER_EMAIL"):
                    os.environ.pop(key)
            result = _report(g)["result"]["commit"]
            lines = git_out(g / "repo.git", "cat-file", "commit", result).split("\n")
            fork_author = next(line for line in git_out(fx.fork, "cat-file", "commit", fx.stack[-1]).split("\n")
                               if line.startswith("author "))
            _expect(code == 0 and f"committer {COMMITTER_NAME} <{COMMITTER_EMAIL}> 1700000000 +0000" in lines
                    and fork_author in lines and b"leaked" not in (g / "report.json").read_bytes(),
                    "pinned identity", lines[:5])
            cases.append("pinned identity")

            # A fork message with CRLF and a lone CR, written exactly
            message = b"fork message\r\n\r\nline one\r\nline two\rend\n"
            fork = fx.copy("message")
            tree = git_out(fork, "rev-parse", f"{fx.stack[0]}^{{tree}}")
            exact = git_out(fork, "commit-tree", tree, "-p", fx.base, env=IDENTITY, data=message,
                            binary=True).decode("ascii")
            written = git_out(fork, "cat-file", "commit", exact, strip=False, binary=True).partition(b"\n\n")[2]
            _expect(written == message and b"\r\n" in written and b"\rend" in written, "fork message exact",
                    written)
            rows = [{"order": 1, "commit": exact, "upstream_equivalent": None, "patch_ids": ["FIX-A"]}]
            onto_tree = git_out(fork, "rev-parse", f"{fx.base}^{{tree}}")
            result = replay(fork, {}, fx.base, onto_tree, "1700000000 +0000", rows)
            replayed = git_out(fork, "cat-file", "commit", result, strip=False, binary=True).partition(b"\n\n")[2]
            _expect(rows[0]["status"] == "applied" and replayed == written, "replayed message exact",
                    (rows[0]["status"], replayed))
            cases.append("replayed message exact")

            inventory = read_inventory(DEFAULT_INVENTORY.read_text(encoding="utf-8"))
            expected = fork_identity.EXPECTED
            _expect([row["commit"] for row in inventory["stack"]] == expected["commit_stack"]
                    and inventory["base"] == expected["upstream_base_revision"]
                    and inventory["stack"][-1]["commit"] == expected["fork_revision"],
                    "inventory against the identity record", inventory)
            cases.append("inventory against the identity record")

            code_a, first = fx.run("saved-a", "v1.1.0")
            code_b, second = fx.run("saved-b", "v1.1.0")
            _expect(code_a == code_b == 1
                    and (first / "report.json").read_bytes() == (second / "report.json").read_bytes()
                    and not (first / "repo.git").exists() and not (second / "repo.git").exists(),
                    "saved conflict case: identical reports", "reports differ or a repository is left")
            print("saved conflict case: identical reports")
            cases.append("saved conflict case: identical reports")

            code, h = None, None
            with _swapped("replay", _crash):
                try:
                    code, h = fx.run("internal-error", "v1.0.0")
                except _Planted:
                    pass
            _expect(code == 1 and _report(h)["result"] == {"status": "internal_error", "detail": "_Planted",
                                                            "commit": None, "tree": None}
                    and not (h / "repo.git").exists(), "internal error", "the crash escaped or left a repository")
            cases.append("internal error")

            # Re-check after run hits git failure (timeout raises Stop)
            calls = []

            def stop_on_recheck(fork: Path) -> list[str]:
                calls.append(fork)
                if len(calls) == 2:
                    raise Stop("git_error", "git status timed out")
                return real_snapshot(fork)

            code, i = None, None
            with _swapped("fork_snapshot", stop_on_recheck) as real_snapshot:
                try:
                    code, i = fx.run("recheck-stop", "v1.0.0")
                except Stop:
                    pass
            _expect(code == 1 and _report(i)["result"]["status"] == "fork_changed"
                    and _report(i)["fork_unchanged"] is False and not (i / "repo.git").exists(),
                    "re-check failure", "the failure escaped or left a repository")
            cases.append("re-check failure")

            cases += (_release_cases(fx, a) + _approval_cases(fx) + _fork_cases(fx, a, b) + _gdb_cases()
                      + _method_cases() + _mid_file_cases() + _lock_cases() + _gdb_git_cases(fx.root))

            # Merge-tree failure not a conflict (last commit tree object removed)
            # Commit stays so stack checks linear (merge-tree reads tree first)
            git_out(fx.fork, "checkout", "-q", "-b", "broken", env=IDENTITY)
            broken = fx.commit({"d.txt": "d\n"}, "fork d")
            git_out(fx.fork, "checkout", "-q", "main", env=IDENTITY)
            tree = git_out(fx.fork, "rev-parse", f"{broken}^{{tree}}")
            loose = fx.fork / ".git" / "objects" / tree[:2] / tree[2:]
            loose.chmod(0o644)  # git writes objects read-only
            loose.unlink()
            stack = [(fx.stack[0], "FIX-A"), (fx.stack[1], "FIX-B"), (fx.stack[2], "FIX-C"), (broken, "FIX-C")]
            # Fork HEAD has 3 commits, this stack 4 (live check stubbed)
            with _swapped("check_fork", lambda _fork, _expected: "stub"):
                code, j = fx.run("merge-tree-error", "v1.0.0", fx.inventory("broken", stack),
                                 expected=fx.expected(commit_stack=fx.stack + [broken]))
            report = _report(j)
            _expect(code == 1 and report["result"]["status"] == "git_error"
                    and report["result"]["detail"] == "merge-tree failed at commit 4"
                    and [r["status"] for r in report["stack"]] == ["applied"] * 3 + ["not_reached"]
                    and not (j / "repo.git").exists(), "merge-tree error", report["result"])
            cases.append("merge-tree error")
    finally:
        os.environ.update(saved)
    return len(cases)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    commands = parser.add_subparsers(dest="command", required=True)
    run = commands.add_parser("update")
    target = run.add_mutually_exclusive_group(required=True)
    target.add_argument("--release")
    target.add_argument("--rev")
    target.add_argument("--approved-rev")
    run.add_argument("--approval")
    run.add_argument("--out", type=Path)
    run.add_argument("--inventory", type=Path, default=DEFAULT_INVENTORY)
    run.add_argument("--fork", type=Path, default=DEFAULT_FORK)
    run.add_argument("--upstream", default=fork_identity.EXPECTED["upstream_url"])
    commands.add_parser("steps").add_argument("--fork", type=Path, default=DEFAULT_FORK)
    commands.add_parser("self-test")
    args = parser.parse_args(argv)
    try:
        if args.command == "steps":
            return steps(args.fork)
        if args.command == "self-test":
            count = self_test()
            print(f"PROBE-RS UPDATER SELF-TEST PASS: {count} cases")
            return 0
        kind, value = (("release", args.release) if args.release else ("rev", args.rev) if args.rev
                       else ("approved", args.approved_rev))
        return update(kind, value, args.out, args.inventory, args.fork, args.upstream,
                      approval_where=args.approval)
    except InputError as failure:
        print(f"PROBE-RS UPDATE INPUT ERROR: {failure}", file=sys.stderr)
        return 2
    except (Stop, RuntimeError) as failure:
        print(f"PROBE-RS UPDATE FAILED: {failure}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
