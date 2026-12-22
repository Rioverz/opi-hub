"""Fail-closed architecture cases for sessions and discovery"""
from __future__ import annotations

import re
import tomllib
from pathlib import Path

import hub_contract

from . import rust_source


ROOT = Path(__file__).resolve().parents[3]


# Frozen 1.0 method count (contract change to edit)
FROZEN_METHOD_COUNT = 45


def frozen_count_error(method_count: int) -> str | None:
    """None when method_count is the frozen count, else the mismatch"""
    if method_count != FROZEN_METHOD_COUNT:
        return f"frozen method count {method_count} != {FROZEN_METHOD_COUNT}"
    return None


# Discovery start points (each text must stand in its file as code)
DISCOVERY_ENTRY = (
    ("worker", "opi_spawn::discover_probes(program, held, deadline)"),
    ("protocol", 'pub const DISCOVER_FLAG: &str = "--discover";'),
    ("spawn", ".arg(DISCOVER_FLAG)"),
    ("adapter", "Some(DISCOVER_FLAG)"),
)


def discovery_entry_ok(worker: str, protocol: str, spawn: str, adapter: str) -> bool:
    """Hub reaches discovery only through the opi-spawn --discover launch

    The worker answers that launch. Sources are read with comments stripped"""
    code = {"worker": rust_source.strip_comments(worker), "protocol": rust_source.strip_comments(protocol),
            "spawn": rust_source.strip_comments(spawn), "adapter": rust_source.strip_comments(adapter)}
    return all(needle in code[file] for file, needle in DISCOVERY_ENTRY)


def discovery_entry_mutants_killed(worker: str, protocol: str, spawn: str, adapter: str) -> int:
    """Commented-out mutants built and rejected, 0 if one passed"""
    sources = {"worker": worker, "protocol": protocol, "spawn": spawn, "adapter": adapter}
    mutants = [{**sources, file: rust_source.commented_out(sources[file], needle)}
               for file, needle in DISCOVERY_ENTRY]
    if any(discovery_entry_ok(**mutant) for mutant in mutants):
        return 0
    return len(mutants)


# Every hub impl block, any generics or trait
# Header up to its own opening brace (no brace or semicolon inside)
HUB_IMPL = re.compile(r"\bimpl\b[^{;]*\bSessionHub\b[^{;]*\{")
# opi-hub impl item at line start after attributes and unsafe
# Not an impl Trait in argument position
# header group is the impl from impl on
# Attribute may nest one level of square brackets
HUB_IMPL_ITEM = re.compile(
    r"(?m)^[ \t]*(?:#\[(?:[^\[\]\n]|\[[^\[\]\n]*\])*\][ \t]*)*(?:unsafe[ \t]+)?"
    r"(?P<header>impl\b[^{;]*\bSessionHub\b[^{;]*\{)")
# Calls that reach a worker or discovery
WORKER_IO = (".execute(", ".execute_by(", ".execute_watched_by(", "workers.start(", "discovery.discover")


SESSIONS = "crates/opi-hub/src/sessions.rs"
TEST_DRIVER = "crates/opi-hub/src/sessions/test_driver.rs"
# Sessions tree files that are not opi-hub sources, by exact path
# Tests, test-support doubles, test driver (read by its own rule)
# Same file name anywhere else is a hub source
NOT_HUB_SOURCES = frozenset({
    "crates/opi-hub/src/sessions/tests.rs",
    "crates/opi-hub/src/sessions/long_op/tests.rs",
    "crates/opi-hub/src/sessions/scripted.rs",
    TEST_DRIVER,
})


def hub_sources(tree: dict[str, str]) -> dict[str, str]:
    """The hub's own sources among the sessions tree's files"""
    return {path: text for path, text in tree.items() if path not in NOT_HUB_SOURCES}


def _driver_impl_ok(header: str) -> bool:
    """Hub impl the test driver may hold: a trait impl over a borrow

    The driver impls are over the holder (for &mut TestHub, for &Mutex<TestHub>). An
    inherent impl or a trait impl on the hub itself is a hub method"""
    _, sep, self_type = header.partition(" for ")
    return bool(sep) and self_type.lstrip().startswith("&")


def hub_io_free(sources: dict[str, str], driver: str, outside: dict[str, str] | None = None) -> bool:
    """No hub method, test-only ones included, reaches a worker or discovery

    RPC and the test driver (sessions/test_driver.rs) do that outside the hub
    Reads every impl of the hub in sessions.rs and the sessions/ tree, without
    comments or string contents. The driver is the one place test I/O lives:
    its trait impls over a borrow of the holder do I/O by design, and it may
    hold no other impl of the hub. sessions/tests.rs and the test-support doubles
    (sessions/scripted.rs) are not opi-hub methods and stay out
    outside is the rest of the crate: Rust allows a hub impl in any module, so
    its impl items are read too, as items only, never an impl Trait argument"""
    blocks = []
    for text in sources.values():
        code = rust_source.strip_comments(text, keep_strings=False)
        blocks += [code[match.start():rust_source.item_end(code, match.start())] for match in HUB_IMPL.finditer(code)]
    for text in (outside or {}).values():
        code = rust_source.strip_comments(text, keep_strings=False)
        blocks += [code[match.start("header"):rust_source.item_end(code, match.start("header"))]
                   for match in HUB_IMPL_ITEM.finditer(code)]
    driver_code = rust_source.strip_comments(driver, keep_strings=False)
    no_hub_method_in_driver = all(_driver_impl_ok(match["header"]) for match in HUB_IMPL_ITEM.finditer(driver_code))
    return bool(blocks) and no_hub_method_in_driver and not any(
        call in body for body in blocks for call in WORKER_IO)


def hub_io_mutants_killed(sources: dict[str, str], driver: str, outside: dict[str, str] | None = None) -> int:
    """Planted mutants the case rejects, 0 if one passed or fails to plant

    Mutants: a test-only opi-hub method that reaches a worker, worker start added
    to a production method, a second impl block in another sessions/ file, one
    in a file that only shares a test file's name, a hub method in the test
    driver, an attributed unsafe trait impl on the hub there, an inherent impl
    there whose attribute holds "for &", and one whose attribute holds a "]"
    With outside given, also a hub impl that reaches a worker in rpc.rs"""
    sessions_source = sources.get(SESSIONS, "")
    reserve = "    pub fn reserve(&mut self, probe: &ProbeRecord) -> Result<ProbeReservation, SessionError> {\n"
    if sessions_source.count(reserve) != 1:
        return 0
    bypass = ("    #[cfg(test)]\n    pub(crate) fn status_of_worker(&self, worker: &W) {\n"
              "        let _ = worker.execute(WorkerCommand::Status);\n    }\n\n")
    second_impl = ("impl<W: SessionWorker> SessionHub<W> {\n"
                   "    pub fn status_of(&self, worker: &W) {\n"
                   "        let _ = worker.execute(WorkerCommand::Status);\n    }\n}\n")
    driver_method = ("\nimpl<W: SessionWorker> SessionHub<W> {\n"
                     "    pub(crate) fn discover(&self) {}\n}\n")
    # opi-hub impl in a file that only shares a test file name
    misnamed = hub_sources({**sources, "crates/opi-hub/src/sessions/long_op/scripted.rs": second_impl})
    unsafe_trait_impl = ("\n#[cfg(test)] unsafe impl<W: SessionWorker> Send for "
                         "SessionHub<W> {}\n")
    bracketed_attribute = ("\n#[cfg(all(test, feature = [1]))] impl<W: SessionWorker> "
                           "SessionHub<W> {\n    pub(crate) fn discover(&self) {}\n}\n")
    attribute_for = ("\n#[tag(x for &y)] impl<W: SessionWorker> SessionHub<W> {\n"
                     "    pub(crate) fn discover(&self) {}\n}\n")
    mutants = [({**sources, SESSIONS: sessions_source.replace(reserve, bypass + reserve)}, driver),
               ({**sources, SESSIONS: sessions_source.replace(reserve, reserve + "        let _ = self.workers.start(probe);\n")},
                driver),
               ({**sources, "crates/opi-hub/src/sessions/extra.rs": second_impl}, driver),
               (misnamed, driver),
               (sources, driver + driver_method),
               (sources, driver + unsafe_trait_impl),
               (sources, driver + attribute_for),
               (sources, driver + bracketed_attribute)]
    if outside is not None:
        # opi-hub impl reaching a worker in another module of the crate
        rpc = "crates/opi-hub/src/rpc.rs"
        mutants.append((sources, driver, {**outside, rpc: outside.get(rpc, "") + "\n" + second_impl}))
    if any(hub_io_free(*mutant) for mutant in mutants):
        return 0
    return len(mutants)


# Crate root pub use, not pub crate, and names it exports
PUB_USE = re.compile(r"(?m)^pub use ([^;]+);")
# Where an outside user names the hub crate
# use opi_hub list or opi_hub::Name path (one-name use included)
HUB_LIST = re.compile(r"\bopi_hub::\{([^}]*)\}")
HUB_PATH = re.compile(r"\bopi_hub::(\w+)")


def _exported_names(statement: str) -> set[str]:
    """Names one pub use statement exports: each alias or last segment"""
    items = re.search(r"\{([^}]*)\}", statement)
    parts = items.group(1).split(",") if items else [statement]
    names = set()
    for part in (part.strip() for part in parts):
        if part:
            names.add(part.split(" as ")[1].strip() if " as " in part else part.split("::")[-1].strip())
    return names


def hub_outside_users() -> dict[str, str]:
    """The hub binary, the client tests and the boundary cases that depend on
    opi-hub: every place outside the library that may name its exports"""
    users = {"crates/opi-hub/src/main.rs": (ROOT / "crates/opi-hub/src/main.rs").read_text(encoding="utf-8")}
    client_tests = [ROOT / "crates/opi-client/src/tests.rs", *sorted((ROOT / "crates/opi-client/tests").glob("*.rs"))]
    # Test targets and the module files in their subfolders
    for path in [*sorted((ROOT / "crates/opi-client-test/tests").rglob("*.rs")), *client_tests]:
        users[path.relative_to(ROOT).as_posix()] = path.read_text(encoding="utf-8")
    fixtures = ROOT / "tools/target-boundary-fixtures"
    cases = tomllib.loads((fixtures / "cases.toml").read_text(encoding="utf-8"))["case"]
    for case in cases:
        if "opi-hub" in case.get("deps", []):
            for path in sorted((fixtures / "cases" / case["slug"]).rglob("*.rs")):
                users[path.relative_to(ROOT).as_posix()] = path.read_text(encoding="utf-8")
    return users


def unused_crate_root_exports(lib: str, users: dict[str, str]) -> list[str]:
    """Names lib.rs exports with pub use that no outside user names

    A use counts only as an opi_hub path. Read without comments or
    string contents"""
    code = rust_source.strip_comments(lib, keep_strings=False)
    exported = set().union(*(_exported_names(m.group(1)) for m in PUB_USE.finditer(code)))
    named: set[str] = set()
    for text in users.values():
        text = rust_source.strip_comments(text, keep_strings=False)
        for listed in HUB_LIST.finditer(text):
            named |= _exported_names("{" + listed.group(1) + "}")
        named |= set(HUB_PATH.findall(text))
    return sorted(exported - named)


def crate_root_mutants_killed(lib: str, users: dict[str, str]) -> int:
    """Planted exports the case rejects, 0 if one passed or fails to plant

    Mutants: a dropped name exported again, and a crate-private name made
    public that a client names only in another path (CallError::Transport)"""
    private = "pub(crate) use opi_target_catalog::Transport;\n"
    if lib.count(private) != 1:
        return 0
    mutants = {"Capabilities": lib + "pub use opi_target_catalog::Capabilities;\n",
               "Transport": lib.replace(private, "pub use opi_target_catalog::Transport;\n")}
    if any(name not in unused_crate_root_exports(mutant, users) for name, mutant in mutants.items()):
        return 0
    return len(mutants)


OPERATION = "crates/opi-hub/src/sessions/operation.rs"
# base64 path, engine name or decode call
# Comments, strings and names like decoded_len may still say base64
BASE64_DECODE = (r"\bbase64::", r"\bBASE64\b", r"\.decode(_slice|_vec)?\(")


def operation_decode_free(source: str) -> bool:
    """No image is decoded in operation.rs

    The issue runs under the hub lock, and a decode there costs the whole
    image. The flash job stages the image off the lock and hands the issue
    its length"""
    code = rust_source.strip_comments(source, keep_strings=False)
    return not any(re.search(pattern, code) for pattern in BASE64_DECODE)


def operation_decode_mutants_killed(source: str) -> int:
    """How many planted decodes the case rejects

    0 if one passed, the anchor is missing, or a comment and a string that
    only say base64 fail it"""
    anchor = "fn issued_summary(command: &WorkerCommand, image_bytes: Option<u64>) -> Option<OperationSummary> {\n"
    if source.count(anchor) != 1:
        return 0
    planted = ["    use base64::Engine as _;\n",
               "    let _ = BASE64.len();\n",
               "    let _ = STANDARD.decode(command);\n",
               "    let _ = engine.decode_slice(command, &mut []);\n",
               "    let _ = engine.decode_vec(command, &mut Vec::new());\n"]
    harmless = "    // base64::decode( and BASE64 are not called here.\n    let _ = \"BASE64.decode(\";\n"
    if not operation_decode_free(source.replace(anchor, anchor + harmless)):
        return 0
    if any(operation_decode_free(source.replace(anchor, anchor + line)) for line in planted):
        return 0
    return len(planted)


def stripper_self_test_ok() -> bool:
    try:
        return rust_source.self_test() >= 11
    except AssertionError:
        return False


def cases() -> dict[str, bool | int]:
    """Each case's result, an int being the number of planted mutants killed"""
    # Sessions module tree (sessions.rs and every file under sessions/)
    sessions_source = "\n".join(path.read_text(encoding="utf-8") for path in [
        ROOT / "crates/opi-hub/src/sessions.rs", *sorted((ROOT / "crates/opi-hub/src/sessions").rglob("*.rs"))])
    # opi-hub own sources (tree minus files in NOT_HUB_SOURCES)
    hub_own = hub_sources({path.relative_to(ROOT).as_posix(): path.read_text(encoding="utf-8") for path in [
        ROOT / SESSIONS, *sorted((ROOT / "crates/opi-hub/src/sessions").rglob("*.rs"))]})
    driver = (ROOT / TEST_DRIVER).read_text(encoding="utf-8")
    # Rest of the crate (every module outside the sessions tree)
    crate_rest = {path.relative_to(ROOT).as_posix(): path.read_text(encoding="utf-8")
                  for path in sorted((ROOT / "crates/opi-hub/src").rglob("*.rs"))
                  if path != ROOT / SESSIONS and (ROOT / "crates/opi-hub/src/sessions") not in path.parents}
    lib = (ROOT / "crates/opi-hub/src/lib.rs").read_text(encoding="utf-8")
    users = hub_outside_users()
    coordinator = (ROOT / "crates/opi-hub/src/coordinator.rs").read_text(encoding="utf-8")
    ownership = (ROOT / "crates/opi-hub/src/ownership.rs").read_text(encoding="utf-8")
    worker = (ROOT / "crates/opi-hub/src/worker.rs").read_text(encoding="utf-8")
    protocol = (ROOT / "crates/opi-protocol/src/worker_flags.rs").read_text(encoding="utf-8")
    spawn = (ROOT / "crates/opi-spawn/src/lib.rs").read_text(encoding="utf-8")
    adapter = "\n".join((ROOT / f"crates/opi-probe-rs-worker/src/{name}.rs").read_text(encoding="utf-8") for name in ("lib", "adapter"))
    hub_main = (ROOT / "crates/opi-hub/src/main.rs").read_text(encoding="utf-8")
    contract = hub_contract.load_contract()
    methods = set(hub_contract.method_names(contract))
    frozen_count = frozen_count_error(len(methods))
    notifications = set(hub_contract.notification_names(contract))
    expected_notifications = {
        "session.state_changed", "session.control_changed", "session.operation",
        "flash.progress", "session.target_recovered", "session.subscription_overflowed",
        "hub.stopping",
    }
    return {
        "worker discovery entry": discovery_entry_ok(worker, protocol, spawn, adapter),
        "worker discovery entry kills commented-out mutants": discovery_entry_mutants_killed(
            worker, protocol, spawn, adapter),
        "comment stripper self-test": stripper_self_test_ok(),
        "hub does no worker io outside tests": hub_io_free(hub_own, driver, crate_rest),
        "hub worker io guard kills planted mutants": hub_io_mutants_killed(hub_own, driver, crate_rest),
        "operation counts image length without a decode": operation_decode_free(hub_own[OPERATION]),
        "operation decode guard kills planted decodes": operation_decode_mutants_killed(hub_own[OPERATION]),
        "crate root exports only what outside users name": not unused_crate_root_exports(lib, users),
        "crate root guard kills planted exports": crate_root_mutants_killed(lib, users),
        # Crate path, not protocol fields such as probe_rs_target
        "probe-rs enumeration locality": "Lister::new()" in adapter and ".list_all()" in adapter
        and re.search(r"\bprobe_rs\b", sessions_source) is None,
        "injectable discovery": "trait DiscoverySource" in sessions_source and "ScriptedDiscoverySource" in sessions_source,
        "coordinator authority": "coordinator: ProbeCoordinator" in sessions_source and "HashMap<String, ProbeSession>" in coordinator,
        "lease authority": "leases: LeaseTable" in sessions_source and "owners: HashMap<SessionId, Lease>" in ownership,
        "one runtime worker per session": "worker: W" in sessions_source or "_worker: W" in sessions_source,
        "explicit selection": "AmbiguousSelection" in sessions_source and "select_probe" in sessions_source,
        "frozen method count": frozen_count is None,
        "frozen notification set": notifications == expected_notifications,
        # Library only logs an internal failure, binary ends on it
        "binary exits on internal failure": bool(re.search(r"(?m)^\s*\.exit_on_internal_failure\(\)", hub_main)),
    }

