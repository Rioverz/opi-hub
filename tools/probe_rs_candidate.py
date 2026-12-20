#!/usr/bin/env python3
"""Turns a passing probe-rs update into one immutable, non-production candidate.

  build --update DIR --out DIR
      Reads the updater's DIR/report.json and its kept DIR/repo.git, checks
      them, and writes one candidate folder: the root Cargo.toml with the
      exact fork pin and the Cargo.lock that cargo resolves for it, listed in
      candidate.json with their hashes. Nothing in the checkout, the fork or
      DIR is written
  verify DIR
      Recomputes every hash and the candidate id and names the first file
      that differs
  self-test
      Runs the tool against the updater's temporary repositories and a
      stand-in Cargo workspace, no network

The candidate is not complete: its manifest lists the parts still owed (the
licence inventory), and no later step may use it while that list is not
empty. Target changes are reviewed in the upstream diff, and bench rows on
the new pin are the proof a board still works

Exit codes:
  0 built or verified
  1 a stop: the update did not pass, is not a verified release or an approved
    commit its kept upstream master holds, its repository does not match its
    report, the pin cannot be rewritten exactly, cargo cannot resolve the lock,
    the checkout changed during the run, or a candidate file differs
  2 bad input: arguments, a missing file, an --out that exists or lies inside
    the checkout, no cargo
"""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path

import fork_revision
import probe_rs_update as updater
import spawn_boundary
import target_boundary

SCHEMA = "opi.probe-rs-candidate/3"
REPO_ROOT = Path(__file__).resolve().parent.parent
MANIFEST = "candidate.json"
# Tracked production files the run must leave byte-equal
PRODUCTION = (Path("Cargo.toml"), Path("Cargo.lock"))
# Pinned toolchain, so cargo in the copy uses the workspace pin
TOOLCHAIN = "rust-toolchain.toml"
PARTS_OWED = ["licence"]
# Bounds each cargo run, 60x a 9 s fresh resolve
CARGO_TIMEOUT_S = 600
# Exit 2 and exit 1 with a fixed status, as in the updater
InputError, Stop = updater.InputError, updater.Stop


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canonical(obj: object) -> bytes:
    return (json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n").encode("utf-8")


def production_hashes(checkout: Path) -> dict[str, str]:
    hashes = {}
    for part in PRODUCTION:
        path = checkout / part
        files = sorted(p for p in path.rglob("*") if p.is_file()) if path.is_dir() else [path]
        for file in files:
            hashes[file.relative_to(checkout).as_posix()] = sha256(file.read_bytes())
    return hashes


def read_update(update_dir: Path, signers: Path) -> tuple[dict, str]:
    """The updater report, checked against the run's rules and its kept
    repository, with its sha256"""
    try:
        raw = (update_dir / "report.json").read_bytes()
        report = json.loads(raw)
    except (OSError, ValueError) as exc:
        raise InputError(f"no readable report.json in {update_dir}") from exc
    if not isinstance(report, dict):
        raise Stop("schema", "report.json is not a JSON object")
    if report.get("schema") != updater.SCHEMA:
        raise Stop("schema", f"report schema is not {updater.SCHEMA}")
    try:
        return _checked_update(report, update_dir, signers), sha256(raw)
    except (KeyError, TypeError, AttributeError) as exc:
        raise Stop("schema", f"the report misses a field: {exc}") from exc


def _checked_update(report: dict, update_dir: Path, signers: Path) -> dict:
    if report.get("result", {}).get("status") != "replayed":
        raise Stop("not_replayed", "the update did not replay cleanly")
    if report.get("production_candidate") is not True:
        raise Stop("not_production_candidate", "the update is not a production candidate (a --rev run)")
    repo = update_dir / "repo.git"
    upstream, result = report["upstream"], report["result"]
    ref = f"refs/heads/opi/update-{upstream['commit'][:12]}"
    if updater.git(repo, "rev-parse", "--verify", "-q", ref).stdout.strip() != result["commit"]:
        raise Stop("repository_mismatch", f"{ref} does not point at the reported result")
    if updater.git(repo, "rev-parse", f"{result['commit']}^{{tree}}").stdout.strip() != result["tree"]:
        raise Stop("repository_mismatch", "the result commit's tree is not the reported tree")
    if updater.git(repo, "merge-base", "--is-ancestor", upstream["commit"], result["commit"]).returncode != 0:
        raise Stop("repository_mismatch", "the upstream commit is not an ancestor of the result")
    if report.get("approval") is not None:
        _checked_approval(report, repo)
    else:
        _checked_release(report, repo, signers)
    if not isinstance(report["fork_identity_digest"], str):
        raise Stop("schema", "the report names no fork identity digest")
    return report


def _checked_release(report: dict, repo: Path, signers: Path) -> None:
    identity = report.get("release_identity") or {}
    if identity.get("verdict") != "verified":
        raise Stop("release_not_verified", "the release tag was not verified")
    upstream = report["upstream"]
    tag = f"refs/upstream/tags/{upstream['requested']}"
    if updater.git(repo, "rev-parse", "--verify", "-q", tag).stdout.strip() != upstream["tag_object"] or \
            updater.git(repo, "rev-parse", f"{tag}^{{commit}}").stdout.strip() != upstream["commit"]:
        raise Stop("repository_mismatch", "the kept release tag does not match the report")
    # Release identity checked again, so an edited report stops
    verdict = {"verdict": None, "principal": None, "fingerprint": None}
    try:
        updater.verify_release(repo, upstream["requested"], upstream["tag_object"], signers, verdict)
    except Stop as exc:
        raise Stop("release_not_verified", str(exc)) from exc
    if verdict != identity:
        raise Stop("release_not_verified", "the release identity differs from the report")


def _checked_approval(report: dict, repo: Path) -> None:
    """An approved master commit: the replayed commit, a recorded place, and
    a kept upstream master that still holds it"""
    approval, commit = report["approval"], report["upstream"]["commit"]
    where = approval.get("where")
    if (approval.get("verdict") != "on_master" or approval.get("upstream_branch") != "master"
            or approval.get("commit") != commit or not isinstance(where, str) or not where.strip()
            or report.get("release_identity") is not None):
        raise Stop("approval_not_verified", "the approval does not name the replayed master commit and where "
                   "it is recorded")
    if updater.git(repo, "merge-base", "--is-ancestor", commit, updater.UPSTREAM_MASTER).returncode != 0:
        raise Stop("approval_not_verified", "the kept upstream master does not hold the approved commit")


def candidate_version(repo: Path, commit: str) -> str:
    """probe-rs's version at commit: the crate's own, else its workspace's"""
    def manifest(path: str) -> dict:
        shown = updater.git(repo, "show", f"{commit}:{path}")
        if shown.returncode != 0:
            raise Stop("version", f"the candidate has no {path}: {shown.stderr[-400:]}")
        try:
            return tomllib.loads(shown.stdout)
        except tomllib.TOMLDecodeError as exc:
            raise Stop("version", f"the candidate's {path} is not TOML: {exc}") from exc
    version = manifest("probe-rs/Cargo.toml").get("package", {}).get("version")
    if isinstance(version, dict) and version == {"workspace": True}:
        version = manifest("Cargo.toml").get("workspace", {}).get("package", {}).get("version")
    if not isinstance(version, str) or not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version):
        raise Stop("version", "the candidate names no exact probe-rs version")
    return version


def rewrite_pin(text: str, values: list[tuple[str, str]], counts: dict[str, int] | None = None) -> str:
    """Replace each old value, which must occur counts.get(old, 1) times"""
    counts = counts or {}
    for old, new in values:
        if text.count(old) != counts.get(old, 1):
            raise Stop("pin_rewrite", "a pin value does not occur as often as expected in Cargo.toml")
        text = text.replace(old, new)
    return text


def fork_lines(manifest: Path) -> dict[str, str]:
    """Fork entries of [workspace.dependencies], name to rev

    A fork entry has the same git as the probe-rs entry"""
    with manifest.open("rb") as handle:
        deps = tomllib.load(handle).get("workspace", {}).get("dependencies", {})
    url = deps.get("probe-rs", {}).get("git")
    return {name: dep.get("rev") for name, dep in deps.items() if isinstance(dep, dict) and dep.get("git") == url}


def pin_manifest(checkout: Path, scratch: Path, pin: dict) -> bytes:
    """The production Cargo.toml with only the three pin values changed"""
    production = checkout / "Cargo.toml"
    old = {"rev": fork_revision.fork_revision(production), "version": fork_revision.probe_rs_version(production),
           "upstream": fork_revision.upstream_revision(production)}
    values = [(old["rev"], pin["rev"]), (f'"={old["version"]}"', f'"={pin["version"]}"'),
              (old["upstream"], pin["upstream"])]
    text = production.read_bytes().decode("utf-8")
    pinned = rewrite_pin(text, values, {old["rev"]: len(fork_lines(production))})
    copy = scratch / "Cargo.toml"
    copy.write_bytes(pinned.encode("utf-8"))
    read = {"rev": fork_revision.fork_revision(copy), "version": fork_revision.probe_rs_version(copy),
            "upstream": fork_revision.upstream_revision(copy)}
    if read != pin:
        raise Stop("pin_rewrite", "the rewritten Cargo.toml does not read back the candidate pin")
    if any(rev != pin["rev"] for rev in fork_lines(copy).values()):
        raise Stop("pin_rewrite", "a fork git line does not read back the candidate rev")
    check_rewrite(text, pinned, values)
    return pinned.encode("utf-8")


def check_rewrite(text: str, pinned: str, values: list[tuple[str, str]]) -> None:
    """Every changed line differs from text only by values"""
    before, after = text.split("\n"), pinned.split("\n")
    stray = len(before) != len(after) or any(
        line != new and _substituted(line, values) != new for line, new in zip(before, after))
    if stray:
        raise Stop("pin_rewrite", "a Cargo.toml changed outside its pin values")


def _substituted(line: str, values: list[tuple[str, str]]) -> str:
    for old, new in values:
        line = line.replace(old, new)
    return line


def inherited_env() -> dict[str, str]:
    """This process's env without git or cargo settings, so no token or URL
    rewrite reaches a child"""
    return {key: value for key, value in os.environ.items() if not key.startswith(("GIT_", "CARGO"))}


def cargo_env(scratch: Path, repo: Path, url: str) -> dict[str, str]:
    """Cargo with its own home in scratch, git reading url from the kept
    repository (the git CLI honours insteadOf) and nothing pushed"""
    # Plain path: git on Windows reads file:///C:/x as path /C:/x
    return {**inherited_env(), **updater.ISOLATED, "CARGO_HOME": str(scratch / "cargo-home"),
            "CARGO_NET_GIT_FETCH_WITH_CLI": "true", "GIT_CONFIG_COUNT": "1",
            "GIT_CONFIG_KEY_0": f"url.{repo.resolve().as_posix()}.insteadOf", "GIT_CONFIG_VALUE_0": url}


def run_cargo(args: list[str], cwd: Path, env: dict[str, str], status: str, failed: str) -> None:
    cargo = shutil.which("cargo")
    if cargo is None:
        raise InputError("cargo is unavailable")
    try:
        done = subprocess.run([cargo, *args], capture_output=True, text=True, encoding="utf-8", errors="replace",
                              env=env, cwd=cwd, check=False, timeout=CARGO_TIMEOUT_S)
    except subprocess.TimeoutExpired as exc:
        raise Stop(status, f"cargo timed out after {CARGO_TIMEOUT_S} s") from exc
    if done.returncode != 0:
        raise Stop(status, f"{failed}:\n{done.stderr[-4000:]}")


def resolve_lock(checkout: Path, scratch: Path, manifest: bytes, repo: Path, url: str) -> bytes:
    """The lock cargo resolves for manifest in a copy of the workspace"""
    workspace = scratch / "workspace"
    # Parts the boundary check copies (its copier reads the repo root)
    for name in target_boundary.COPIED:
        source = checkout / name
        if source.is_dir():
            shutil.copytree(source, workspace / name, ignore=shutil.ignore_patterns("target"))
        else:
            workspace.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source, workspace / name)
    if (checkout / TOOLCHAIN).is_file():
        shutil.copyfile(checkout / TOOLCHAIN, workspace / TOOLCHAIN)
    (workspace / "Cargo.toml").write_bytes(manifest)
    # Keeps every locked crate that still fits, resolves only what moved
    run_cargo(["metadata", "--format-version", "1", "--manifest-path", str(workspace / "Cargo.toml")], workspace,
              cargo_env(scratch, repo, url), "lock_resolution", "cargo could not resolve the candidate lock")
    return (workspace / "Cargo.lock").read_bytes()


def lock_packages(lock: bytes) -> dict[str, set[tuple[str, str]]]:
    packages: dict[str, set[tuple[str, str]]] = {}
    for package in tomllib.loads(lock.decode("utf-8")).get("package", []):
        packages.setdefault(package["name"], set()).add((package["version"], package.get("source", "")))
    return packages


def changed_crates(before: bytes, after: bytes) -> list[dict]:
    old, new = lock_packages(before), lock_packages(after)
    return [{"name": name, "before": sorted(v for v, _ in old.get(name, ())),
             "after": sorted(v for v, _ in new.get(name, ()))}
            for name in sorted(set(old) | set(new)) if old.get(name) != new.get(name)]


def check_lock(lock: bytes, url: str, commit: str) -> None:
    """Every package from the fork names the candidate commit"""
    want = f"git+{url}?rev={commit}#{commit}"
    forked = [source for versions in lock_packages(lock).values() for _, source in versions
              if source.startswith(f"git+{url}")]
    if not forked or any(source != want for source in forked):
        raise Stop("lock_resolution", "the lock does not name the candidate commit for every fork package")


def deny_allowed(checkout: Path) -> set[str]:
    with (checkout / "deny.toml").open("rb") as handle:
        allow = tomllib.load(handle).get("bans", {}).get("allow", [])
    return {item if isinstance(item, str) else item.get("crate", item.get("name", "")) for item in allow}


def build(update_dir: Path, out: Path, checkout: Path = REPO_ROOT,
          signers: Path = updater.ALLOWED_SIGNERS) -> int:
    """checkout and signers are self-test seams the CLI never sets"""
    try:
        return _build(update_dir, out, checkout, signers)
    except tomllib.TOMLDecodeError as exc:
        raise Stop("toml_unreadable", f"a TOML input does not parse: {exc}") from exc


def _build(update_dir: Path, out: Path, checkout: Path, signers: Path) -> int:
    out = out.resolve()
    if out.exists():
        raise InputError(f"{out} already exists")
    if out.is_relative_to(checkout.resolve()):
        raise InputError("--out lies inside the checkout")
    if out.is_relative_to(update_dir.resolve()):
        raise InputError("--out lies inside the update folder")
    updater.check_git_version()
    before = production_hashes(checkout)
    report, report_sha = read_update(update_dir, signers)
    repo, commit = update_dir / "repo.git", report["result"]["commit"]
    url = fork_revision_url(checkout)
    pin = {"rev": commit, "version": candidate_version(repo, commit), "upstream": report["upstream"]["commit"]}
    building = out.parent / f".{out.name}.building"
    spawn_boundary._remove_tree(building)
    files: dict[str, bytes] = {}
    try:
        with tempfile.TemporaryDirectory(prefix="probe-rs-candidate-") as raw:
            scratch = Path(raw)
            try:
                files["Cargo.toml"] = pin_manifest(checkout, scratch, pin)
            except fork_revision.ForkRevisionError as exc:
                raise Stop("pin_rewrite", str(exc)) from exc
            files["Cargo.lock"] = resolve_lock(checkout, scratch, files["Cargo.toml"], repo, url)
            check_lock(files["Cargo.lock"], url, commit)
        changed = changed_crates((checkout / "Cargo.lock").read_bytes(), files["Cargo.lock"])
        allowed = deny_allowed(checkout)
        if production_hashes(checkout) != before:
            raise Stop("production_changed", "the checkout's production files changed during the run")
        manifest = {
            "schema": SCHEMA,
            "update_report_sha256": report_sha,
            "release_identity": None if report["approval"] else {"tag": report["upstream"]["requested"], **{
                key: report["release_identity"][key] for key in ("principal", "fingerprint")}},
            "approval": ({key: report["approval"][key] for key in ("commit", "where")} if report["approval"]
                         else None),
            "fork_identity_digest": report["fork_identity_digest"],
            "candidate_commit": commit,
            "probe_rs_version": pin["version"],
            "upstream_commit": pin["upstream"],
            "files": {name: sha256(data) for name, data in sorted(files.items())},
            "changed_crates": changed,
            "not_in_deny_allow_list": sorted({c["name"] for c in changed if c["after"]} - allowed),
            "not_in_candidate": ["deny.toml"],
            "production_unchanged": True,
            "parts_owed": PARTS_OWED,
        }
        manifest["candidate_id"] = sha256(canonical(manifest))
        for name, data in files.items():
            (building / name).parent.mkdir(parents=True, exist_ok=True)
            (building / name).write_bytes(data)
        (building / MANIFEST).write_bytes(canonical(manifest))
        os.replace(building, out)
    finally:
        spawn_boundary._remove_tree(building)
    print(f"candidate: {out} {manifest['candidate_id']}")
    return 0


def fork_revision_url(checkout: Path) -> str:
    with (checkout / "Cargo.toml").open("rb") as handle:
        manifest = tomllib.load(handle)
    try:
        return manifest["workspace"]["dependencies"]["probe-rs"]["git"]
    except (KeyError, TypeError) as exc:
        raise Stop("pin_rewrite", "Cargo.toml names no probe-rs git URL") from exc


def verify(folder: Path) -> int:
    """0 when every file and the id match the manifest, else names the
    first that differs"""
    try:
        manifest = json.loads((folder / MANIFEST).read_bytes())
    except (OSError, ValueError) as exc:
        raise InputError(f"no readable {MANIFEST} in {folder}") from exc
    if not isinstance(manifest, dict) or not isinstance(manifest.get("files"), dict):
        raise Stop("verify", f"{MANIFEST} differs from the candidate shape")
    present = sorted(p.relative_to(folder).as_posix() for p in folder.rglob("*") if p.is_file())
    for name in sorted(set(manifest["files"]) | set(present) - {MANIFEST}):
        path = folder / name
        if name not in manifest["files"] or not path.is_file() or sha256(path.read_bytes()) != manifest["files"][name]:
            raise Stop("verify", f"{name} differs from the manifest")
    body = {key: value for key, value in manifest.items() if key != "candidate_id"}
    if ((folder / MANIFEST).read_bytes() != canonical(manifest)
            or sha256(canonical(body)) != manifest.get("candidate_id")):
        raise Stop("verify", f"{MANIFEST} differs from its candidate id")
    print(f"verified: {manifest['candidate_id']}")
    return 0


# Self-test

def _workspace_files(version: str, extra: bool) -> dict[str, str]:
    """A stand-in probe-rs fork workspace, extra adds a new dependency"""
    members = '"probe-rs", "probe-rs-target"' + (', "extra"' if extra else "")
    files = {
        "Cargo.toml": f'[workspace]\nmembers = [{members}]\nresolver = "2"\n\n[workspace.package]\n'
                      f'version = "{version}"\nedition = "2021"\n',
        "probe-rs/Cargo.toml": '[package]\nname = "probe-rs"\nversion.workspace = true\nedition.workspace = true\n\n'
                               '[dependencies]\nprobe-rs-target = '
                               f'{{ path = "../probe-rs-target", version = "{version}" }}\n'
                               + ('extra = { path = "../extra" }\n' if extra else ""),
        "probe-rs/src/lib.rs": "",
        "probe-rs-target/Cargo.toml": '[package]\nname = "probe-rs-target"\nversion.workspace = true\n'
                                      'edition.workspace = true\n',
        "probe-rs-target/src/lib.rs": "",
    }
    if extra:
        files.update({"extra/Cargo.toml": '[package]\nname = "extra"\nversion = "0.1.0"\nedition = "2021"\n',
                      "extra/src/lib.rs": ""})
    return files


class _Fixture(updater._Fixture):
    """The updater's fixture with a stand-in probe-rs workspace in its base,
    a v1.3.0 release that adds a dependency and a stand-in checkout"""

    URL = "https://github.com/Rioverz/opi-engine"

    def __init__(self, root: Path) -> None:
        super().__init__(root)
        self.release = self.upstream_commit(_workspace_files("1.3.0", extra=True),
                                            "upstream 1.3", "v1.3.0")
        updater.git_out(self.fork, "checkout", "-q", "main", env=updater.IDENTITY)
        updater.git_out(self.fork, "branch", "-q", "-D", "scratch", env=updater.IDENTITY)
        self.checkout = root / "checkout"
        files = {
            "Cargo.toml": '[workspace]\nmembers = ["crates/member"]\nresolver = "2"\n\n[workspace.dependencies]\n'
                          f'probe-rs = {{ git = "{self.URL}", rev = "{self.stack[-1]}", version = "=1.0.0" }}\n\n'
                          '# The upstream commit the fork is based on\n[workspace.metadata.probe-rs-fork]\n'
                          f'upstream-revision = "{self.base}"\n',
            "crates/member/Cargo.toml": '[package]\nname = "member"\nversion = "0.1.0"\nedition = "2021"\n\n'
                                        '[dependencies]\nprobe-rs.workspace = true\n',
            "crates/member/src/lib.rs": "",
            "xtask/README": "stand-in\n",
            "deny.toml": '[bans]\nallow = ["member", "probe-rs", "probe-rs-target"]\n',
        }
        # Workspace toolchain pin, as a real checkout has it
        files[TOOLCHAIN] = (REPO_ROOT / TOOLCHAIN).read_text(encoding="utf-8")
        for name, text in files.items():
            (self.checkout / name).parent.mkdir(parents=True, exist_ok=True)
            (self.checkout / name).write_text(text, encoding="utf-8", newline="\n")
        self.lock(self.checkout, self.origin)
    def commit(self, files: dict[str, str], message: str) -> str:
        files = {**_workspace_files("1.0.0", extra=False), **files} if message == "base" else files
        for name in files:
            (self.fork / name).parent.mkdir(parents=True, exist_ok=True)
        return super().commit(files, message)

    def lock(self, checkout: Path, repo: Path, url: str = URL) -> None:
        """The checkout's production lock, by cargo from repo"""
        done = subprocess.run(["cargo", "generate-lockfile", "--manifest-path", str(checkout / "Cargo.toml")],
                              capture_output=True, text=True, env=cargo_env(self.root, repo, url), check=False)
        # Git fatal lines name the cause, the cargo tail does not
        fatal = dict.fromkeys(line for line in done.stderr.splitlines() if line.startswith("fatal:"))
        _expect(done.returncode == 0, "fixture", " | ".join(fatal) or done.stderr[-300:])

    def build(self, name: str, update_dir: Path, **kwargs) -> tuple[int | None, Path, str]:
        """Run build like the CLI and return its exit code, --out and status"""
        out = self.root / "candidates" / name
        try:
            return build(update_dir, out, checkout=kwargs.get("checkout", self.checkout),
                         signers=self.signers), out, ""
        except Stop as stop:
            return 1, out, stop.status
        except InputError as error:
            return 2, out, str(error)


def _expect(condition: bool, case: str, detail: object = "") -> None:
    if not condition:
        raise RuntimeError(f"probe-rs candidate self-test FAIL: {case}: {detail}")


def _edited(update_dir: Path, target: Path, change) -> Path:
    """A copy of the update folder whose report change edits"""
    shutil.copytree(update_dir, target)
    report = json.loads((target / "report.json").read_bytes())
    change(report)
    (target / "report.json").write_bytes(canonical(report))
    return target


def _happy_cases(fx: _Fixture, update_dir: Path) -> tuple[list[str], Path]:
    cases = []
    tracked = production_hashes(fx.checkout)
    report = json.loads((update_dir / "report.json").read_bytes())
    commit = report["result"]["commit"]
    code, out, status = fx.build("first", update_dir)
    _expect(code == 0, "build", status)
    before = (fx.checkout / "Cargo.toml").read_text(encoding="utf-8").split("\n")
    after = (out / "Cargo.toml").read_text(encoding="utf-8").split("\n")
    changed = [(old, new) for old, new in zip(before, after) if old != new]
    _expect(len(before) == len(after) and len(changed) == 2
            and fork_revision.fork_revision(out / "Cargo.toml") == commit
            and fork_revision.probe_rs_version(out / "Cargo.toml") == "1.3.0"
            and fork_revision.upstream_revision(out / "Cargo.toml") == fx.release, "exact pin", changed)
    cases.append("exact pin")
    lock = (out / "Cargo.lock").read_text(encoding="utf-8")
    _expect(lock.count(f'source = "git+{fx.URL}?rev={commit}#{commit}"') == 3 and 'name = "extra"' in lock,
            "lock by cargo", lock)
    cases.append("lock by cargo")
    manifest = json.loads((out / MANIFEST).read_bytes())
    _expect(manifest["parts_owed"] == PARTS_OWED and manifest["not_in_deny_allow_list"] == ["extra"]
            and {c["name"] for c in manifest["changed_crates"]} == {"extra", "probe-rs", "probe-rs-target"}
            and manifest["release_identity"]["principal"] == fx.PRINCIPAL and manifest["approval"] is None,
            "manifest", manifest)
    cases.append("manifest")
    _expect(verify(out) == 0, "verify", "")
    cases.append("verify")
    # The second build makes its temporary folders in one the test owns
    owned = fx.root / "second-tmp"
    owned.mkdir()
    real_tempdir = tempfile.tempdir
    tempfile.tempdir = str(owned)
    try:
        code, second, status = fx.build("second", update_dir)
    finally:
        tempfile.tempdir = real_tempdir
    left = sorted(path.name for path in owned.iterdir())
    _expect(not left, "production temporary folder removed", left)
    cases.append("production temporary folder removed")
    _expect(code == 0 and sorted(p.name for p in out.rglob("*")) == sorted(p.name for p in second.rglob("*"))
            and all((out / n).read_bytes() == (second / n).read_bytes() for n in [*manifest["files"], MANIFEST]),
            "determinism", status)
    cases.append("determinism")
    _expect(production_hashes(fx.checkout) == tracked, "no production write", "checkout changed")
    cases.append("no production write")
    return cases, out


def _stop_cases(fx: _Fixture, update_dir: Path, rev_dir: Path, candidate: Path) -> list[str]:
    cases = []
    edits = fx.root / "edits"
    report = json.loads((update_dir / "report.json").read_bytes())
    stops = [
        ("wrong schema", _edited(update_dir, edits / "schema", lambda r: r.update(schema="opi.probe-rs-update/1")),
         1, "schema"),
        ("rev report", rev_dir, 1, "not_production_candidate"),
        ("report misses a field", _edited(update_dir, edits / "field", lambda r: r.pop("upstream")), 1, "schema"),
        ("release not verified", _edited(update_dir, edits / "release",
                                         lambda r: r["release_identity"].update(verdict="signer_unknown")),
         1, "release_not_verified"),
        ("not replayed", _edited(update_dir, edits / "status", lambda r: r["result"].update(status="conflicted")),
         1, "not_replayed"),
        ("tree differs", _edited(update_dir, edits / "tree",
                                 lambda r: r["result"].update(tree=report["upstream"]["tree"])),
         1, "repository_mismatch"),
        ("report edited", _edited(update_dir, edits / "fingerprint",
                                  lambda r: r["release_identity"].update(fingerprint="SHA256:" + "A" * 43)),
         1, "release_not_verified"),
    ]
    moved = shutil.copytree(update_dir, edits / "moved")
    ref = f"refs/heads/opi/update-{report['upstream']['commit'][:12]}"
    updater.git_out(moved / "repo.git", "update-ref", ref, report["upstream"]["commit"])
    stops.append(("ref moved", moved, 1, "repository_mismatch"))
    stops.append(("kept tag differs", _edited(update_dir, edits / "tag",
                                              lambda r: r["upstream"].update(tag_object=fx.release)),
                  1, "repository_mismatch"))
    # Same tree, but the result no longer descends from the upstream commit
    rewritten = shutil.copytree(update_dir, edits / "rewritten")
    orphan = updater.git_out(rewritten / "repo.git", "commit-tree", report["result"]["tree"], "-m", "rewritten",
                             env=updater.IDENTITY)
    updater.git_out(rewritten / "repo.git", "update-ref", ref, orphan)
    edited = json.loads((rewritten / "report.json").read_bytes())
    edited["result"]["commit"] = orphan
    (rewritten / "report.json").write_bytes(canonical(edited))
    stops.append(("result not on upstream", rewritten, 1, "repository_mismatch"))
    for label, folder, want, status in stops:
        tracked = production_hashes(fx.checkout)
        code, out, got = fx.build(label.replace(" ", "-"), folder)
        _expect(code == want and got == status and not out.exists()
                and not (out.parent / f".{out.name}.building").exists()
                and production_hashes(fx.checkout) == tracked, label, (code, got))
        cases.append(label)
    code, _, detail = fx.build("first", update_dir)
    _expect(code == 2 and "already exists" in detail, "out exists", detail)
    cases.append("out exists")
    inside = fx.checkout / "candidate"
    try:
        build(update_dir, inside, checkout=fx.checkout, signers=fx.signers)
        code = 0
    except InputError:
        code = 2
    _expect(code == 2 and not inside.exists(), "out inside the checkout", code)
    cases.append("out inside the checkout")
    nested = update_dir / "candidate"
    try:
        build(update_dir, nested, checkout=fx.checkout, signers=fx.signers)
        code, detail = 0, ""
    except InputError as error:
        code, detail = 2, str(error)
    _expect(code == 2 and "update folder" in detail and not nested.exists(), "out inside the update folder", detail)
    cases.append("out inside the update folder")

    def too_old() -> None:
        raise InputError("git 2.40 or newer is needed")
    real = updater.check_git_version
    updater.check_git_version = too_old
    try:
        code, out, detail = fx.build("old-git", update_dir)
    finally:
        updater.check_git_version = real
    _expect(code == 2 and "2.40" in detail and not out.exists(), "updater input error is exit 2", detail)
    cases.append("updater input error is exit 2")
    real = globals()["rewrite_pin"]
    globals()["rewrite_pin"] = lambda *args: real(*args).replace("resolver", "resolverx")
    try:
        code, out, status = fx.build("stray", update_dir)
    finally:
        globals()["rewrite_pin"] = real
    _expect(code == 1 and status == "pin_rewrite" and not out.exists(), "stray Cargo.toml edit", status)
    cases.append("stray Cargo.toml edit")
    real = globals()["resolve_lock"]
    globals()["resolve_lock"] = lambda checkout, *_: (checkout / "Cargo.lock").read_bytes()
    try:
        code, out, status = fx.build("old-lock", update_dir)
    finally:
        globals()["resolve_lock"] = real
    _expect(code == 1 and status == "lock_resolution" and not out.exists(), "lock without the candidate commit", status)
    cases.append("lock without the candidate commit")
    real = globals()["CARGO_TIMEOUT_S"]
    globals()["CARGO_TIMEOUT_S"] = 0.001
    try:
        code, out, status = fx.build("cargo-timeout", update_dir)
    finally:
        globals()["CARGO_TIMEOUT_S"] = real
    _expect(code == 1 and status == "lock_resolution" and not out.exists()
            and not (out.parent / f".{out.name}.building").exists(), "cargo timeout", status)
    cases.append("cargo timeout")
    record = fx.checkout / "Cargo.toml"
    kept = record.read_bytes()
    real = globals()["changed_crates"]

    def touching(before: bytes, after: bytes) -> list[dict]:
        record.write_bytes(kept + b"# touched\n")
        return real(before, after)
    globals()["changed_crates"] = touching
    try:
        code, out, status = fx.build("touched", update_dir)
    finally:
        globals()["changed_crates"] = real
        record.write_bytes(kept)
    _expect(code == 1 and status == "production_changed" and not out.exists(), "production file changed in the run",
            status)
    cases.append("production file changed in the run")
    broken = shutil.copytree(fx.checkout, fx.root / "broken-checkout")
    (broken / "deny.toml").write_text("[bans\n", encoding="utf-8")
    code, out, status = fx.build("broken-toml", update_dir, checkout=broken)
    _expect(code == 1 and status == "toml_unreadable" and not out.exists(), "checkout TOML unreadable", status)
    cases.append("checkout TOML unreadable")
    # Replay result with unparsable probe-rs/Cargo.toml, ref, report moved
    bad = shutil.copytree(update_dir, edits / "bad-toml")
    index = {"GIT_INDEX_FILE": str(fx.root / "bad-toml.index")}
    updater.git_out(bad / "repo.git", "read-tree", report["result"]["commit"], env=index)
    blob = updater.git_out(bad / "repo.git", "hash-object", "-w", "--stdin", data="[package\n")
    updater.git_out(bad / "repo.git", "update-index", "--cacheinfo", f"100644,{blob},probe-rs/Cargo.toml", env=index)
    tree = updater.git_out(bad / "repo.git", "write-tree", env=index)
    commit = updater.git_out(bad / "repo.git", "commit-tree", tree, "-p", report["result"]["commit"], "-m", "bad",
                             env=updater.IDENTITY)
    updater.git_out(bad / "repo.git", "update-ref", ref, commit)
    edited = json.loads((bad / "report.json").read_bytes())
    edited["result"].update(commit=commit, tree=tree)
    (bad / "report.json").write_bytes(canonical(edited))
    code, out, status = fx.build("bad-toml", bad)
    _expect(code == 1 and status == "version" and not out.exists(), "candidate TOML unreadable", status)
    cases.append("candidate TOML unreadable")
    for name in [*json.loads((candidate / MANIFEST).read_bytes())["files"], MANIFEST]:
        tampered = shutil.copytree(candidate, fx.root / "tampered" / name.replace("/", "-"))
        path = tampered / name
        path.write_bytes(path.read_bytes() + b" ")
        try:
            verify(tampered)
            failed = ""
        except Stop as stop:
            failed = str(stop)
        _expect(failed.startswith(name), "verify names a changed file", (name, failed))
    cases.append("verify names a changed file")
    return cases


def _fork_line_cases(fx: _Fixture) -> list[str]:
    cases = []
    production = fx.checkout / "Cargo.toml"
    text = production.read_text(encoding="utf-8")
    old = fork_revision.fork_revision(production)
    pin = {"rev": "f" * 40, "version": fork_revision.probe_rs_version(production),
           "upstream": fork_revision.upstream_revision(production)}
    probe_line = next(line for line in text.split("\n") if line.startswith("probe-rs = "))
    gdb_line = f'probe-rs-gdb = {{ git = "{fx.URL}", rev = "{old}" }}'
    # Old rev kept in a comment so only the read-back can catch it
    other = f'{gdb_line.replace(old, "e" * 40)}\n# was {old}'
    read_back = "a fork git line does not read back the candidate rev"
    for label, extra, want in (("two fork lines both rewritten", gdb_line, None),
                               ("fork line at another rev", other, read_back)):
        folder = fx.root / "fork-lines" / label.replace(" ", "-")
        checkout, scratch = folder / "checkout", folder / "scratch"
        checkout.mkdir(parents=True)
        scratch.mkdir()
        (checkout / "Cargo.toml").write_text(text.replace(probe_line, f"{probe_line}\n{extra}"), encoding="utf-8")
        try:
            pin_manifest(checkout, scratch, pin)
            got = None
        except Stop as stop:
            got = str(stop) if stop.status == "pin_rewrite" else stop.status
        if want is None:
            _expect(got is None and set(fork_lines(scratch / "Cargo.toml").values()) == {pin["rev"]}
                    and len(fork_lines(scratch / "Cargo.toml")) == 2, label, got)
        else:
            _expect(got == want, label, got)
        cases.append(label)
    return cases


def _report_shape_cases(fx: _Fixture, update_dir: Path) -> list[str]:
    """Stops on a wrong-shape report, and caller env stays out of cargo"""
    cases = []
    tracked = production_hashes(fx.checkout)
    edits = fx.root / "edits"
    array = shutil.copytree(update_dir, edits / "array")
    (array / "report.json").write_text("[]", encoding="utf-8")
    for label, folder in (("report not an object", array),
                          ("report without fork identity digest",
                           _edited(update_dir, edits / "digest", lambda r: r.pop("fork_identity_digest")))):
        code, out, status = fx.build(label.replace(" ", "-"), folder)
        _expect(code == 1 and status == "schema" and not out.exists() and production_hashes(fx.checkout) == tracked,
                label, (code, status))
        cases.append(label)
    caller = {"CARGO_REGISTRY_TOKEN": "token", "CARGO_HOME": str(fx.root / "caller-cargo"),
              "GIT_DIR": str(fx.root / "caller-git")}
    saved = {key: os.environ.get(key) for key in caller}
    os.environ.update(caller)
    try:
        cargo = cargo_env(fx.root, fx.fork, fx.URL)
    finally:
        for key, value in saved.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value
    _expect("CARGO_REGISTRY_TOKEN" not in cargo and "GIT_DIR" not in cargo
            and cargo["CARGO_HOME"] == str(fx.root / "cargo-home"), "caller env filtered", cargo.get("CARGO_HOME"))
    cases.append("caller env filtered")
    return cases


def _approval_cases(fx: _Fixture, approved_dir: Path) -> list[str]:
    """An update of an exact master commit the maintainers approved"""
    cases = []
    report = json.loads((approved_dir / "report.json").read_bytes())
    code, out, status = fx.build("approved", approved_dir)
    manifest = json.loads((out / MANIFEST).read_bytes()) if code == 0 else {}
    _expect(code == 0 and manifest["release_identity"] is None
            and manifest["approval"] == {"commit": fx.release, "where": report["approval"]["where"]}
            and manifest["upstream_commit"] == fx.release and verify(out) == 0, "approved build", (status, manifest))
    cases.append("approved build")
    # Kept master now an unrelated commit
    moved = shutil.copytree(approved_dir, fx.root / "edits" / "master-moved")
    orphan = updater.git_out(moved / "repo.git", "commit-tree", report["upstream"]["tree"], "-m", "elsewhere",
                             env=updater.IDENTITY)
    updater.git_out(moved / "repo.git", "update-ref", updater.UPSTREAM_MASTER, orphan)
    blank = _edited(approved_dir, fx.root / "edits" / "no-where", lambda r: r["approval"].update(where=" "))
    # Edited approval verdict or commit, or release identity beside it
    off = _edited(approved_dir, fx.root / "edits" / "off-master",
                  lambda r: r["approval"].update(verdict="not_on_master"))
    other = _edited(approved_dir, fx.root / "edits" / "other-commit", lambda r: r["approval"].update(commit="0" * 40))
    released = _edited(approved_dir, fx.root / "edits" / "with-release", lambda r: r.update(
        release_identity={"verdict": "good", "principal": "release", "fingerprint": "f" * 40}))
    for label, folder in (("kept master moved off the commit", moved), ("approval names no place", blank),
                          ("approval verdict not on_master", off), ("approval names another commit", other),
                          ("approval beside a release identity", released)):
        code, out, status = fx.build(label.replace(" ", "-"), folder)
        _expect(code == 1 and status == "approval_not_verified" and not out.exists(), label, (code, status))
        cases.append(label)
    return cases


def self_test() -> int:
    updater.check_git_version()
    real_epoch = os.environ.get("SOURCE_DATE_EPOCH")
    with tempfile.TemporaryDirectory(prefix="probe-rs-candidate-self-test-") as raw:
        fx = _Fixture(Path(raw))
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                # A candidate commit time far from the wall clock
                os.environ["SOURCE_DATE_EPOCH"] = str(FIXTURE_EPOCH)
                code, update_dir = fx.run("release", "v1.3.0")
                rev_code, rev_dir = fx.run("rev", fx.release, kind="rev")
                updater.git_out(fx.fork, "push", "-q", str(fx.upstream), f"{fx.release}:refs/heads/master",
                                env=updater.IDENTITY)
                approved_code, approved_dir = fx.run("approved", fx.release, kind="approved",
                                                     approval="approval record, fixture")
                _restore_epoch(real_epoch)
                _expect(code == 0 and rev_code == 0 and approved_code == 0, "updater input",
                        (code, rev_code, approved_code))
                cases, candidate = _happy_cases(fx, update_dir)
                cases += _stop_cases(fx, update_dir, rev_dir, candidate)
                cases += _fork_line_cases(fx)
                cases += _report_shape_cases(fx, update_dir)
                cases += _approval_cases(fx, approved_dir)
        finally:
            _restore_epoch(real_epoch)
    return len(cases)


def _restore_epoch(value: str | None) -> None:
    if value is None:
        os.environ.pop("SOURCE_DATE_EPOCH", None)
    else:
        os.environ["SOURCE_DATE_EPOCH"] = value


FIXTURE_EPOCH = 1700000000


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    commands = parser.add_subparsers(dest="command", required=True)
    run = commands.add_parser("build")
    run.add_argument("--update", type=Path, required=True)
    run.add_argument("--out", type=Path, required=True)
    check = commands.add_parser("verify")
    check.add_argument("folder", type=Path)
    commands.add_parser("self-test")
    args = parser.parse_args(argv)
    try:
        if args.command == "self-test":
            print(f"PROBE-RS CANDIDATE SELF-TEST PASS: {self_test()} cases")
            return 0
        if args.command == "verify":
            return verify(args.folder)
        return build(args.update, args.out)
    except InputError as failure:
        print(f"PROBE-RS CANDIDATE INPUT ERROR: {failure}", file=sys.stderr)
        return 2
    except (Stop, RuntimeError) as failure:
        print(f"PROBE-RS CANDIDATE FAILED: {getattr(failure, 'status', 'self-test')}: {failure}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
