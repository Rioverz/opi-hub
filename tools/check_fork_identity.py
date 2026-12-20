#!/usr/bin/env python3
"""Typed fork-identity evidence for the published OPI probe-rs fork.

  capture --repo <path> [--out <artifact>]
      Read-only live inspection of a fork clone, including `git ls-remote`
      against its origin, written to the retained artifact.
  live-check --repo <path>
      The same inspection, compared with the retained artifact; writes nothing.
  validate [--artifact <artifact>]
      Offline validation of the retained artifact. This is the portable opi-hub gate
      check and never needs the fork checkout.
  live-self-test
      Runs the live inspection against temporary Git repositories to prove it
      accepts an honest fork and fails closed on every broken one.

Only URLs, refs, revisions, tag names, and Git stdout are recorded; stderr,
credentials, and user identity never are.
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from fork_revision import fork_revision, pinned_inventory, upstream_revision

ARTIFACT_SCHEMA = "opi.fork-identity/2"
REMOTE_METHOD = "git ls-remote"

# Expected side only (live capture reads git)
_INVENTORY = pinned_inventory()
FORK_BRANCH = _INVENTORY["branch"]

# Pinned identity of production fork (provenance/probe-rs-fork.md)
EXPECTED = {
    "origin_url": "https://github.com/Rioverz/opi-engine",
    "upstream_url": "https://github.com/probe-rs/probe-rs",
    "branch": FORK_BRANCH,
    "fork_revision": fork_revision(),
    "upstream_base_revision": upstream_revision(),
    # OPI commits on upstream base, oldest first
    "commit_stack": [row["commit"] for row in _INVENTORY["stack"]],
    "remote_tracking_ref": f"origin/{FORK_BRANCH}",
    "remote_branch_ref": f"refs/heads/{FORK_BRANCH}",
}

ARTIFACT_FIELDS = [
    "schema", "captured_at_utc", "repo_label", "origin_url", "upstream_url",
    "branch", "fork_revision", "upstream_base_revision", "commit_stack",
    "base_is_ancestor_of_fork", "worktree_clean", "remote_tracking_ref",
    "local_matches_remote", "ahead", "behind", "remote_branch_ref",
    "remote_branch_revision", "remote_verified_via", "opi_created_tags",
    "tags_on_opi_commits", "remote_opi_tags", "remote_tags_on_opi_commits",
    "command_results", "digest",
]

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_ARTIFACT = REPO_ROOT / "provenance" / "fork-identity.json"

GIT = "git"
# Extra Git env (live self-test isolates it from user config)
GIT_ENV: dict[str, str] = {}


class ForkError(Exception):
    """A fail-closed fork-identity failure"""


def _normalize_url(url: str) -> str:
    url = (url or "").strip()
    if url.endswith(".git"):
        url = url[: -len(".git")]
    return url.rstrip("/")


def _canonical(obj: object) -> bytes:
    return (json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n").encode("utf-8")


def artifact_digest(artifact: dict) -> str:
    """SHA-256 of the canonical artifact without its own digest field"""
    body = {k: v for k, v in artifact.items() if k != "digest"}
    return hashlib.sha256(_canonical(body)).hexdigest()


def _is_opi_tag(name: str) -> bool:
    return name.lower().startswith("opi")


def evaluate_capture(observed: dict, expected: dict = EXPECTED) -> tuple[dict | None, list[str]]:
    """Return (artifact without digest, errors) for inspected Git metadata"""
    errors: list[str] = []
    for key in ("origin_url", "upstream_url"):
        if _normalize_url(observed.get(key, "")) != _normalize_url(expected[key]):
            errors.append(f"{key} differs from expected")
    for key in ("branch", "fork_revision", "upstream_base_revision"):
        if observed.get(key) != expected[key]:
            errors.append(f"{key} differs from expected")
    if list(observed.get("commit_stack") or []) != expected["commit_stack"]:
        errors.append("base..fork is not exactly the expected commit stack")
    if observed.get("base_is_ancestor_of_fork") is not True:
        errors.append("upstream base is not an ancestor of the fork tip")
    if observed.get("worktree_clean") is not True:
        errors.append("fork worktree is dirty")
    if observed.get("ahead") != 0 or observed.get("behind") != 0:
        errors.append("local and remote-tracking ref differ (nonzero ahead/behind)")
    if observed.get("remote_branch_revision") != expected["fork_revision"]:
        errors.append("remote branch does not point at the expected fork revision")
    for key in ("opi_created_tags", "tags_on_opi_commits", "remote_opi_tags", "remote_tags_on_opi_commits"):
        if observed.get(key):
            errors.append(f"unexpected tags: {key}")
    if errors:
        return None, errors
    artifact = {
        "schema": ARTIFACT_SCHEMA,
        "captured_at_utc": observed["captured_at_utc"],
        "repo_label": observed["repo_label"],
        "origin_url": _normalize_url(observed["origin_url"]),
        "upstream_url": _normalize_url(observed["upstream_url"]),
        "branch": observed["branch"],
        "fork_revision": observed["fork_revision"],
        "upstream_base_revision": observed["upstream_base_revision"],
        "commit_stack": list(observed["commit_stack"]),
        "base_is_ancestor_of_fork": True,
        "worktree_clean": True,
        "remote_tracking_ref": expected["remote_tracking_ref"],
        "local_matches_remote": True,
        "ahead": 0,
        "behind": 0,
        "remote_branch_ref": expected["remote_branch_ref"],
        "remote_branch_revision": observed["remote_branch_revision"],
        "remote_verified_via": REMOTE_METHOD,
        "opi_created_tags": [],
        "tags_on_opi_commits": [],
        "remote_opi_tags": [],
        "remote_tags_on_opi_commits": [],
        "command_results": observed["command_results"],
    }
    return artifact, []


def validate_artifact(artifact: dict, expected: dict = EXPECTED) -> list[str]:
    """Offline check of a retained artifact: schema, fields, digest, values"""
    if not isinstance(artifact, dict):
        return ["artifact is not an object"]
    errors: list[str] = []
    if artifact.get("schema") != ARTIFACT_SCHEMA:
        errors.append(f"artifact schema is not {ARTIFACT_SCHEMA}")
    missing = [f for f in ARTIFACT_FIELDS if f not in artifact]
    if missing:
        errors.append(f"artifact missing fields: {', '.join(missing)}")
    extra = sorted(set(artifact) - set(ARTIFACT_FIELDS))
    if extra:
        errors.append(f"artifact has unexpected fields: {', '.join(extra)}")
    if artifact.get("digest") != artifact_digest(artifact):
        errors.append("artifact digest does not match its contents")
    stamp = artifact.get("captured_at_utc")
    try:
        dt.datetime.strptime(stamp, "%Y-%m-%dT%H:%M:%SZ")
    except (TypeError, ValueError):
        errors.append("captured_at_utc is not a UTC timestamp")
    for key in ("origin_url", "upstream_url"):
        if _normalize_url(artifact.get(key, "")) != _normalize_url(expected[key]):
            errors.append(f"{key} is not the expected value")
    for key in ("branch", "fork_revision", "upstream_base_revision", "remote_tracking_ref", "remote_branch_ref"):
        if artifact.get(key) != expected[key]:
            errors.append(f"{key} is not the expected value")
    if artifact.get("commit_stack") != expected["commit_stack"]:
        errors.append("commit_stack is not the expected downstream stack")
    if expected["commit_stack"][-1] != expected["fork_revision"]:
        errors.append(f"the expected commit stack ends at {expected['commit_stack'][-1]}, not at the pinned fork "
                      f"revision {expected['fork_revision']} (Cargo.toml)")
    if artifact.get("remote_branch_revision") != expected["fork_revision"]:
        errors.append("remote branch revision is not the expected fork tip")
    if artifact.get("remote_verified_via") != REMOTE_METHOD:
        errors.append("artifact does not record remote verification via git ls-remote")
    for key in ("base_is_ancestor_of_fork", "worktree_clean", "local_matches_remote"):
        if artifact.get(key) is not True:
            errors.append(f"artifact does not record {key}")
    if artifact.get("ahead") != 0 or artifact.get("behind") != 0:
        errors.append("artifact records local/remote divergence")
    for key in ("opi_created_tags", "tags_on_opi_commits", "remote_opi_tags", "remote_tags_on_opi_commits"):
        if artifact.get(key) != []:
            errors.append(f"artifact records {key}")
    results = artifact.get("command_results")
    if not isinstance(results, list) or not results:
        errors.append("artifact records no command results")
    else:
        for item in results:
            if not isinstance(item, dict) or set(item) != {"command", "exit_code", "result", "stdout_sha256"}:
                errors.append("artifact command result is malformed")
                break
            if item["exit_code"] != 0:
                errors.append(f"artifact records a failed command: {item['command']}")
        commands = " ".join(str(item.get("command")) for item in results if isinstance(item, dict))
        if REMOTE_METHOD not in commands:
            errors.append("artifact command results do not include git ls-remote")
    return errors


def _git(repo: Path, *args: str) -> subprocess.CompletedProcess:
    env = {**os.environ, "GIT_TERMINAL_PROMPT": "0", **GIT_ENV}
    try:
        return subprocess.run(
            [GIT, "-c", "credential.helper=", "-C", str(repo), *args],
            capture_output=True, text=True, encoding="utf-8", errors="replace",
            env=env, check=False, timeout=120,
        )
    except FileNotFoundError as exc:
        raise ForkError(f"Git is unavailable: {exc}") from exc
    except subprocess.TimeoutExpired as exc:
        raise ForkError(f"Git timed out: git {' '.join(args)}") from exc


def inspect(repo: Path, expected: dict = EXPECTED) -> dict:
    """Read-only inspection, where any failed Git command fails closed"""
    if not repo.is_dir():
        raise ForkError(f"--repo is absent: {repo}")
    results: list[dict] = []

    def run(*args: str, summary=None) -> str:
        completed = _git(repo, *args)
        stdout = completed.stdout.strip()
        command = "git " + " ".join(args)
        results.append({
            "command": command,
            "exit_code": completed.returncode,
            "result": summary(stdout) if summary else stdout,
            "stdout_sha256": hashlib.sha256(completed.stdout.encode("utf-8")).hexdigest(),
        })
        if completed.returncode != 0:
            raise ForkError(f"fork-identity command failed ({completed.returncode}): {command}")
        return stdout

    if run("rev-parse", "--is-inside-work-tree") != "true":
        raise ForkError(f"--repo is not a Git work tree: {repo}")
    base = expected["upstream_base_revision"]
    tracking = expected["remote_tracking_ref"]
    origin = run("remote", "get-url", "origin")
    upstream = run("remote", "get-url", "upstream")
    branch = run("rev-parse", "--abbrev-ref", "HEAD")
    head = run("rev-parse", "HEAD")
    porcelain = run("--no-optional-locks", "status", "--porcelain")
    run("rev-parse", "--verify", tracking + "^{commit}")
    behind, ahead = (int(x) for x in run("rev-list", "--left-right", "--count", f"{tracking}...HEAD").split())
    run("cat-file", "-e", base + "^{commit}")
    ancestry = _git(repo, "merge-base", "--is-ancestor", base, "HEAD")
    results.append({"command": f"git merge-base --is-ancestor {base} HEAD", "exit_code": ancestry.returncode,
                    "result": "ancestor" if ancestry.returncode == 0 else "not an ancestor",
                    "stdout_sha256": hashlib.sha256(ancestry.stdout.encode("utf-8")).hexdigest()})
    if ancestry.returncode not in (0, 1):
        raise ForkError("fork-identity command failed: git merge-base --is-ancestor")
    stack = run("rev-list", "--reverse", f"{base}..HEAD").split()
    tags_on_commits = []
    for commit in stack:
        tags_on_commits.extend(t for t in run("tag", "--points-at", commit).splitlines() if t.strip())
    opi_tags = [t for t in run("tag", "--list").splitlines() if _is_opi_tag(t.strip())]

    remote_ref = expected["remote_branch_ref"]
    heads = run("ls-remote", "--heads", "origin", remote_ref)
    remote_revisions = [line.split()[0] for line in heads.splitlines() if line.endswith("\t" + remote_ref)]
    if len(remote_revisions) != 1:
        raise ForkError(f"remote verification failed: {remote_ref} not found exactly once on origin")

    def tag_summary(stdout: str) -> str:
        return f"{len([l for l in stdout.splitlines() if not l.endswith('^{}')])} remote tags listed"

    remote_tags = run("ls-remote", "--tags", "origin", summary=tag_summary)
    remote_opi, remote_on_stack = set(), set()
    for line in remote_tags.splitlines():
        sha, _, ref = line.partition("\t")
        name = ref.removeprefix("refs/tags/").removesuffix("^{}")
        if _is_opi_tag(name):
            remote_opi.add(name)
        if sha in stack or sha in expected["commit_stack"]:
            remote_on_stack.add(name)
    return {
        "captured_at_utc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "repo_label": repo.name,
        "origin_url": origin,
        "upstream_url": upstream,
        "branch": branch,
        "fork_revision": head,
        "upstream_base_revision": base,
        "commit_stack": stack,
        "base_is_ancestor_of_fork": ancestry.returncode == 0,
        "worktree_clean": porcelain == "",
        "ahead": ahead,
        "behind": behind,
        "remote_branch_revision": remote_revisions[0],
        "opi_created_tags": opi_tags,
        "tags_on_opi_commits": tags_on_commits,
        "remote_opi_tags": sorted(remote_opi),
        "remote_tags_on_opi_commits": sorted(remote_on_stack),
        "command_results": results,
    }


def inspect_and_seal(repo: Path, expected: dict = EXPECTED) -> dict:
    artifact, errors = evaluate_capture(inspect(repo, expected), expected)
    if errors:
        raise ForkError("fork state does not match expected identity: " + "; ".join(errors))
    artifact["digest"] = artifact_digest(artifact)
    return artifact


# Identity fields live check compares with retained artifact
IDENTITY_FIELDS = [
    "origin_url", "upstream_url", "branch", "fork_revision", "upstream_base_revision",
    "commit_stack", "remote_branch_revision",
]


def load_artifact(path: Path) -> dict:
    """The parsed retained artifact, and a missing file names its path"""
    if not path.is_file():
        raise ForkError(f"retained artifact {path} is missing")
    return json.loads(path.read_text(encoding="utf-8"))


def live_check(repo: Path, artifact_path: Path) -> dict:
    retained = load_artifact(artifact_path)
    errors = validate_artifact(retained)
    if errors:
        raise ForkError("retained artifact is invalid: " + "; ".join(errors))
    live = inspect_and_seal(repo)
    drift = [key for key in IDENTITY_FIELDS if live[key] != retained[key]]
    if drift:
        raise ForkError("live fork differs from the retained artifact: " + ", ".join(drift))
    return live


def _good_artifact() -> dict:
    stack = EXPECTED["commit_stack"]
    observed = {
        "captured_at_utc": "2026-09-27T00:00:00Z", "repo_label": "probe-rs-opi-fork",
        "origin_url": EXPECTED["origin_url"] + ".git", "upstream_url": EXPECTED["upstream_url"] + ".git",
        "branch": EXPECTED["branch"], "fork_revision": EXPECTED["fork_revision"],
        "upstream_base_revision": EXPECTED["upstream_base_revision"], "commit_stack": list(stack),
        "base_is_ancestor_of_fork": True, "worktree_clean": True, "ahead": 0, "behind": 0,
        "remote_branch_revision": EXPECTED["fork_revision"],
        "opi_created_tags": [], "tags_on_opi_commits": [], "remote_opi_tags": [],
        "remote_tags_on_opi_commits": [],
        "command_results": [
            {"command": f"git ls-remote --heads origin refs/heads/{FORK_BRANCH}", "exit_code": 0,
             "result": EXPECTED["fork_revision"], "stdout_sha256": "0" * 64},
        ],
    }
    artifact, errors = evaluate_capture(observed)
    if errors:
        raise ForkError(f"self-test: honest artifact was rejected: {errors}")
    artifact["digest"] = artifact_digest(artifact)
    return artifact


def _resealed(**changes):
    def mutate(artifact):
        artifact.update(changes)
        artifact["digest"] = artifact_digest(artifact)
    return mutate


def _resealed_pop(key):
    def mutate(artifact):
        artifact.pop(key)
        artifact["digest"] = artifact_digest(artifact)
    return mutate


def _failed_command(artifact):
    artifact["command_results"] = [{**artifact["command_results"][0], "exit_code": 128}]
    artifact["digest"] = artifact_digest(artifact)


def run_artifact_self_tests() -> int:
    """Each case breaks one rule and must be rejected by that rule"""
    if validate_artifact(_good_artifact()) != []:
        raise ForkError("self-test: honest artifact was rejected")
    wrong = "deadbeef" * 5
    cases = [
        ("tampered value", lambda a: a.update(branch="opi/v9.9.9"), "digest does not match"),
        ("missing field", _resealed_pop("remote_branch_revision"), "missing fields"),
        ("unexpected field", _resealed(note="x"), "unexpected fields"),
        ("wrong schema", _resealed(schema="opi.fork-identity/1"), "schema is not"),
        ("wrong origin", _resealed(origin_url="https://github.com/evil/probe-rs"), "origin_url is not"),
        ("wrong upstream", _resealed(upstream_url="https://github.com/evil/upstream"), "upstream_url is not"),
        ("wrong branch", _resealed(branch="opi/v9.9.9"), "branch is not"),
        ("wrong fork revision", _resealed(fork_revision=wrong), "fork_revision is not"),
        ("wrong base", _resealed(upstream_base_revision=wrong), "upstream_base_revision is not"),
        ("wrong stack", _resealed(commit_stack=[wrong]), "commit_stack is not"),
        ("stale remote", _resealed(remote_branch_revision=wrong), "remote branch revision"),
        ("no remote verification", _resealed(remote_verified_via="tracking ref"), "git ls-remote"),
        ("divergence", _resealed(ahead=1), "divergence"),
        ("dirty tree", _resealed(worktree_clean=False), "worktree_clean"),
        ("broken ancestry", _resealed(base_is_ancestor_of_fork=False), "base_is_ancestor_of_fork"),
        ("local opi tag", _resealed(opi_created_tags=["opi/x"]), "opi_created_tags"),
        ("remote opi tag", _resealed(remote_opi_tags=["opi/x"]), "remote_opi_tags"),
        ("tag on opi commit", _resealed(tags_on_opi_commits=["v1"]), "records tags_on_opi_commits"),
        ("remote tag on opi commit", _resealed(remote_tags_on_opi_commits=["v1"]), "remote_tags_on_opi_commits"),
        ("no command results", _resealed(command_results=[]), "no command results"),
        ("no ls-remote result", _resealed(command_results=[{"command": "git rev-parse HEAD", "exit_code": 0,
                                                            "result": "x", "stdout_sha256": "0" * 64}]),
         "do not include git ls-remote"),
        ("failed command", _failed_command, "failed command"),
        ("non-utc timestamp", _resealed(captured_at_utc="2026-09-27"), "UTC timestamp"),
    ]
    for label, mutate, needle in cases:
        artifact = _good_artifact()
        mutate(artifact)
        if not any(needle in error for error in validate_artifact(artifact)):
            raise ForkError(f"self-test: validate did not reject {label} by its own rule")
    moved = {**EXPECTED, "fork_revision": wrong}
    if not any("not at the pinned fork revision" in error for error in validate_artifact(_good_artifact(), moved)):
        raise ForkError("self-test: validate accepted a commit stack that does not end at the pinned fork revision")
    with tempfile.TemporaryDirectory() as folder:
        missing = Path(folder) / "fork-identity.json"
        try:
            load_artifact(missing)
        except ForkError as exc:
            if str(missing) not in str(exc):
                raise ForkError("self-test: a missing artifact was refused without its path") from exc
        else:
            raise ForkError("self-test: a missing artifact was not refused")
    return len(cases) + 2


def validate(artifact_path: Path) -> int:
    try:
        artifact = load_artifact(artifact_path)
        errors = validate_artifact(artifact)
        if errors:
            raise ForkError("; ".join(errors))
        cases = run_artifact_self_tests()
    except (OSError, ValueError, ForkError) as exc:
        print(f"FORK IDENTITY FAILED: {exc}", file=sys.stderr)
        return 1
    print(f"PROOF fork.artifact-integrity: retained artifact {artifact_path.name} parses, "
          f"self-digest matches, all {len(ARTIFACT_FIELDS)} schema fields present")
    print(f"PROOF fork.origin-identity: recorded origin {artifact['origin_url']} "
          f"upstream {artifact['upstream_url']}")
    print(f"PROOF fork.branch-revision: recorded branch {artifact['branch']} fork "
          f"{artifact['fork_revision']} base {artifact['upstream_base_revision']}")
    print(f"PROOF fork.commit-stack-ancestry: recorded base {artifact['upstream_base_revision']} is an "
          f"ancestor of the fork and base..fork is exactly {' -> '.join(artifact['commit_stack'])}")
    print(f"PROOF fork.clean-synchronized: clean worktree; local == {artifact['remote_tracking_ref']} "
          f"== remote {artifact['remote_branch_ref']} via {artifact['remote_verified_via']} "
          f"({artifact['ahead']} ahead, {artifact['behind']} behind at capture {artifact['captured_at_utc']})")
    print("PROOF fork.no-opi-tags: recorded: no OPI-created tags and no tag points at the OPI commits, "
          "locally or on the remote")
    print(f"PROOF fork.artifact-validation-adversarial: {cases} retained-artifact adversarial "
          "cases fail closed")
    print(f"OK: fork identity artifact validated ({len(ARTIFACT_FIELDS)} fields)")
    return 0


class _Fixture:
    """Temporary upstream and fork remotes plus a clean clone of the fork"""

    BRANCH = FORK_BRANCH

    def __init__(self, root: Path) -> None:
        self.root = root
        self.upstream = root / "upstream.git"
        self.origin = root / "fork.git"
        seed = root / "seed"
        self._git_ok(root, "init", "--bare", "-q", str(self.upstream))
        self._git_ok(root, "init", "--bare", "-q", str(self.origin))
        self._git_ok(root, "init", "-q", "-b", "main", str(seed))
        self.base = self._commit(seed, "base")
        self._git_ok(seed, "push", "-q", str(self.upstream), "main")
        self._git_ok(seed, "checkout", "-q", "-b", self.BRANCH)
        self.stack = [self._commit(seed, name) for name in ("clock", "gdb", "hardening")]
        self._git_ok(seed, "push", "-q", str(self.origin), self.BRANCH)
        self.clone = root / "clone"
        self._git_ok(root, "clone", "-q", "-b", self.BRANCH, str(self.origin), str(self.clone))
        self._git_ok(self.clone, "remote", "add", "upstream", str(self.upstream))
        self.seed = seed

    def expected(self, origin: Path | None = None) -> dict:
        return {
            "origin_url": str(origin or self.origin), "upstream_url": str(self.upstream),
            "branch": self.BRANCH, "fork_revision": self.stack[-1],
            "upstream_base_revision": self.base, "commit_stack": list(self.stack),
            "remote_tracking_ref": "origin/" + self.BRANCH,
            "remote_branch_ref": "refs/heads/" + self.BRANCH,
        }

    def copy(self, name: str, with_origin: bool = False) -> tuple[Path, Path]:
        clone = self.root / name / "clone"
        shutil.copytree(self.clone, clone)
        origin = self.origin
        if with_origin:
            origin = self.root / name / "fork.git"
            shutil.copytree(self.origin, origin)
            self._git_ok(clone, "remote", "set-url", "origin", str(origin))
        return clone, origin

    def _commit(self, repo: Path, name: str) -> str:
        (repo / f"{name}.txt").write_text(name + "\n", encoding="utf-8")
        self._git_ok(repo, "add", f"{name}.txt")
        self._git_ok(repo, "commit", "-q", "-m", name)
        return self._git_ok(repo, "rev-parse", "HEAD")

    @staticmethod
    def _git_ok(repo: Path, *args: str) -> str:
        completed = _git(repo, *args)
        if completed.returncode != 0:
            raise ForkError(f"live self-test fixture: git {' '.join(args)} failed: {completed.stderr.strip()}")
        return completed.stdout.strip()


def _rejection(repo: Path, expected: dict) -> str:
    try:
        inspect_and_seal(repo, expected)
    except ForkError as exc:
        return str(exc)
    return ""


def run_live_self_tests() -> int:
    global GIT
    saved_env = dict(GIT_ENV)
    GIT_ENV.update({
        "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_AUTHOR_NAME": "fixture", "GIT_AUTHOR_EMAIL": "fixture@example.invalid",
        "GIT_COMMITTER_NAME": "fixture", "GIT_COMMITTER_EMAIL": "fixture@example.invalid",
    })
    with tempfile.TemporaryDirectory() as raw:
        fx = _Fixture(Path(raw))
        git_ok = fx._git_ok
        artifact = inspect_and_seal(fx.clone, fx.expected())
        if validate_artifact(artifact, fx.expected()) != []:
            raise ForkError("live self-test: honest fixture artifact failed validation")

        def dirty():
            clone, _ = fx.copy("dirty")
            (clone / "stray.txt").write_text("x\n", encoding="utf-8")
            return clone, fx.expected()

        def wrong_origin():
            return fx.clone, {**fx.expected(), "origin_url": "https://example.invalid/other"}

        def wrong_branch():
            clone, _ = fx.copy("branch")
            git_ok(clone, "checkout", "-q", "-b", "opi/other")
            return clone, fx.expected()

        def local_ahead():
            clone, _ = fx.copy("ahead")
            fx._commit(clone, "extra")
            return clone, fx.expected()

        def remote_moved():
            clone, origin = fx.copy("moved", with_origin=True)
            pusher = fx.root / "moved" / "pusher"
            git_ok(fx.root, "clone", "-q", "-b", fx.BRANCH, str(origin), str(pusher))
            fx._commit(pusher, "remote-only")
            git_ok(pusher, "push", "-q", "origin", fx.BRANCH)
            return clone, fx.expected(origin)

        def remote_unreachable():
            clone, _ = fx.copy("unreachable")
            gone = fx.root / "unreachable" / "gone.git"
            git_ok(clone, "remote", "set-url", "origin", str(gone))
            return clone, fx.expected(gone)

        def tracking_ref_missing():
            clone, _ = fx.copy("tracking")
            git_ok(clone, "update-ref", "-d", "refs/remotes/origin/" + fx.BRANCH)
            return clone, fx.expected()

        def wrong_stack():
            return fx.clone, {**fx.expected(), "commit_stack": fx.stack[1:]}

        def base_not_ancestor():
            unrelated = fx.root / "unrelated"
            git_ok(fx.root, "init", "-q", str(unrelated))
            commit = fx._commit(unrelated, "unrelated")
            clone, _ = fx.copy("ancestry")
            git_ok(clone, "fetch", "-q", str(unrelated), "HEAD")
            return clone, {**fx.expected(), "upstream_base_revision": commit}

        def local_opi_tag():
            clone, _ = fx.copy("localtag")
            git_ok(clone, "tag", f"{FORK_BRANCH}-rc1", fx.base)
            return clone, fx.expected()

        def remote_opi_tag():
            clone, origin = fx.copy("remotetag", with_origin=True)
            git_ok(fx.seed, "push", "-q", str(origin), f"{fx.base}:refs/tags/OPI-release")
            return clone, fx.expected(origin)

        def remote_tag_on_stack():
            clone, origin = fx.copy("stacktag", with_origin=True)
            git_ok(fx.seed, "push", "-q", str(origin), f"{fx.stack[1]}:refs/tags/v9.9.9")
            return clone, fx.expected(origin)

        def missing_repo():
            return fx.root / "missing", fx.expected()

        def not_a_repo():
            plain = fx.root / "plain"
            plain.mkdir()
            return plain, fx.expected()

        cases = [
            (dirty, "worktree is dirty"), (wrong_origin, "origin_url differs"),
            (wrong_branch, "branch differs"), (local_ahead, "nonzero ahead/behind"),
            (remote_moved, "remote branch does not point"), (remote_unreachable, "ls-remote"),
            (tracking_ref_missing, "rev-parse --verify"), (wrong_stack, "commit stack"),
            (base_not_ancestor, "not an ancestor"), (local_opi_tag, "opi_created_tags"),
            (remote_opi_tag, "remote_opi_tags"), (remote_tag_on_stack, "remote_tags_on_opi_commits"),
            (missing_repo, "absent"), (not_a_repo, "is-inside-work-tree"),
        ]
        for case, needle in cases:
            repo, expected = case()
            if needle not in _rejection(repo, expected):
                raise ForkError(f"live self-test: {case.__name__} was not rejected by its own rule")
        GIT = "opi-missing-git-7f29"
        try:
            if "Git is unavailable" not in _rejection(fx.clone, fx.expected()):
                raise ForkError("live self-test: a missing Git executable was not rejected")
        finally:
            GIT = "git"
            GIT_ENV.clear()
            GIT_ENV.update(saved_env)
    return len(cases) + 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    cap = sub.add_parser("capture", help="live read-only inspection; write the retained artifact")
    cap.add_argument("--repo", type=Path, required=True)
    cap.add_argument("--out", type=Path, default=DEFAULT_ARTIFACT)
    live = sub.add_parser("live-check", help="live read-only inspection compared with the retained artifact")
    live.add_argument("--repo", type=Path, required=True)
    live.add_argument("--artifact", type=Path, default=DEFAULT_ARTIFACT)
    val = sub.add_parser("validate", help="offline validation of the retained artifact (Hub gate)")
    val.add_argument("--artifact", type=Path, default=DEFAULT_ARTIFACT)
    sub.add_parser("live-self-test", help="prove live inspection fails closed on temporary repositories")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "validate":
        return validate(args.artifact)
    try:
        if args.command == "capture":
            artifact = inspect_and_seal(args.repo.resolve())
            args.out.parent.mkdir(parents=True, exist_ok=True)
            args.out.write_bytes((json.dumps(artifact, indent=2, sort_keys=True) + "\n").encode("utf-8"))
            print(f"OK: captured fork identity for {artifact['fork_revision']} to {args.out}")
        elif args.command == "live-check":
            live = live_check(args.repo.resolve(), args.artifact)
            print(f"OK: live fork matches the retained artifact at {live['fork_revision']}")
        elif args.command == "live-self-test":
            cases = run_live_self_tests()
            print(f"PROOF fork.live-inspection-adversarial: honest temporary fork accepted; {cases} "
                  "live-inspection cases against temporary Git repositories fail closed")
            print("OK: live inspection fails closed")
    except (OSError, ValueError, ForkError) as exc:
        print(f"FORK IDENTITY FAILED: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
