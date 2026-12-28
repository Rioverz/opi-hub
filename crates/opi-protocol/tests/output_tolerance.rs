//! Outputs keep what a later opi-hub adds, inputs refuse it

use std::collections::{BTreeMap, BTreeSet};

use opi_protocol::{
    Call, DebugHalt, DebugLoadDebugInfo, DebugReadMemory, DebugStackTrace, FlashProgram,
    FlashProgress, FlashVerify, GdbInfo, GetSessionStatus, HubNegotiate, HubStatus, HubStop,
    HubStopping, Lenient, Notice, ProbeList, ProbeTemperature, ProbeVtref, RttRead, RttSubscribe,
    RttUnsubscribe, RttWrite, SemihostingRead, SessionAttach, SessionCapabilities,
    SessionControlChanged, SessionDetach, SessionForceControl, SessionList, SessionOperation,
    SessionStateChanged, SessionSubscribe, SessionSubscriptionOverflowed, SessionTargetRecovered,
    TargetList, TargetResolve, TargetSearch, UploadAppend, UploadCreate, UploadDiscard,
};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Map, Value, json};

include!("support/fixtures.rs");

// Decode a payload as one type and encode it again
type Check = fn(&Value) -> Result<Value, String>;

const UNKNOWN_MEMBER: &str = "from_mars";
const UNKNOWN_WORD: &str = "from_mars_word";

fn read_back<T: Serialize + DeserializeOwned>(payload: &Value) -> Result<Value, String> {
    let read: T = serde_json::from_value(payload.clone()).map_err(|error| error.to_string())?;
    serde_json::to_value(read).map_err(|error| error.to_string())
}

fn result<M: Call>(payload: &Value) -> Result<Value, String> {
    read_back::<M::Result>(payload)
}

fn event<N: Notice>(payload: &Value) -> Result<Value, String> {
    read_back::<N::Params>(payload)
}

fn params<M: Call>(payload: &Value) -> Result<Value, String> {
    read_back::<M::Params>(payload)
}

// Method or notice name, its type and its fixtures (no .json)
#[rustfmt::skip]
const OUTPUTS: &[(&str, Check, &[&str])] = &[
    ("debug.load_debug_info", result::<DebugLoadDebugInfo>, &["res_debug_load_debug_info"]),
    ("debug.read_memory", result::<DebugReadMemory>, &["res_debug_read_memory"]),
    ("debug.stack_trace", result::<DebugStackTrace>, &["res_debug_stack_trace"]),
    ("flash.program", result::<FlashProgram>, &["res_flash_program"]),
    ("flash.verify", result::<FlashVerify>, &["res_flash_verify"]),
    ("gdb.info", result::<GdbInfo>, &["res_gdb_info", "res_gdb_info_enabled"]),
    ("hub.negotiate", result::<HubNegotiate>, &[
        "res_hub_negotiate", "res_hub_negotiate_budgets", "res_hub_negotiate_incompatible",
    ]),
    ("hub.stop", result::<HubStop>, &["res_hub_stop"]),
    ("hub.status", result::<HubStatus>, &[
        "res_hub_status", "res_hub_status_logging_degraded", "res_hub_status_logging_ok",
        "res_hub_status_logging_session_stopped",
    ]),
    ("probe.temperature", result::<ProbeTemperature>, &["res_probe_temperature"]),
    ("probe.vtref", result::<ProbeVtref>, &["res_probe_vtref"]),
    ("rtt.read", result::<RttRead>, &[
        "res_rtt_read", "res_rtt_read_halt_read", "res_rtt_read_raw",
    ]),
    ("rtt.subscribe", result::<RttSubscribe>, &["res_rtt_subscribe"]),
    ("rtt.unsubscribe", result::<RttUnsubscribe>, &["res_rtt_unsubscribe"]),
    ("rtt.write", result::<RttWrite>, &["res_rtt_write"]),
    ("semihosting.read", result::<SemihostingRead>, &["res_semihosting_read"]),
    ("session.attach", result::<SessionAttach>, &[
        "res_session_attach", "res_session_attach_identity_unverified",
        "res_session_attach_core_mismatch",
    ]),
    ("session.capabilities", result::<SessionCapabilities>, &[
        "res_session_capabilities", "res_session_capabilities_counts_unread",
    ]),
    ("session.detach", result::<SessionDetach>, &[
        "res_session_detach", "res_session_detach_reattach_failed",
    ]),
    ("session.force_control", result::<SessionForceControl>, &["res_session_force_control"]),
    ("session.status", result::<GetSessionStatus>, &[
        "res_session_status", "res_session_status_detached", "res_session_status_gdb_door_withheld",
        "res_session_status_gdb_door_withheld_unnamed", "res_session_status_gdb_port_fallback",
        "res_session_status_unknown",
    ]),
    ("session.subscribe", result::<SessionSubscribe>, &["res_session_subscribe_snapshot"]),
    ("target.list", result::<TargetList>, &["res_target_list"]),
    ("target.resolve", result::<TargetResolve>, &["res_target_resolve"]),
    ("target.search", result::<TargetSearch>, &["res_target_search"]),
    ("upload.append", result::<UploadAppend>, &["res_upload_append"]),
    ("upload.create", result::<UploadCreate>, &["res_upload_create"]),
    ("upload.discard", result::<UploadDiscard>, &["res_upload_discard"]),
    ("flash.progress", event::<FlashProgress>, &["ntf_flash_progress"]),
    ("hub.stopping", event::<HubStopping>, &[
        "ntf_hub_stopping_operator", "ntf_hub_stopping_signal", "ntf_hub_stopping_unforced",
    ]),
    ("session.control_changed", event::<SessionControlChanged>, &[
        "ntf_session_control_changed", "ntf_session_control_changed_acquire",
        "ntf_session_control_changed_attach", "ntf_session_control_changed_disconnect",
        "ntf_session_control_changed_loss", "ntf_session_control_changed_release",
    ]),
    ("session.operation", event::<SessionOperation>, &[
        "ntf_session_operation_cancelled", "ntf_session_operation_cancelled_deadline",
        "ntf_session_operation_flash_issued", "ntf_session_operation_flash_result",
        "ntf_session_operation_issued", "ntf_session_operation_read_result",
        "ntf_session_operation_refused", "ntf_session_operation_result",
    ]),
    ("session.state_changed", event::<SessionStateChanged>, &["ntf_session_state_changed"]),
    ("session.subscription_overflowed", event::<SessionSubscriptionOverflowed>, &[
        "ntf_session_subscription_overflowed",
    ]),
    ("session.target_recovered", event::<SessionTargetRecovered>, &[
        "ntf_session_target_recovered",
    ]),
];

// Output fixtures with no type (hub.doctor has no marker)
const UNTYPED: &[&str] = &["res_hub_doctor", "res_hub_doctor_no_device"];

// Enum members whose unknown word makes the reader degrade, not keep it
const DEGRADES: &[(&str, &str)] = &[("hub.stopping", "authority")];

const INPUTS: &[(&str, Check)] = &[
    ("req_debug_halt_timeout", params::<DebugHalt>),
    ("req_debug_load_debug_info", params::<DebugLoadDebugInfo>),
    ("req_debug_read_memory", params::<DebugReadMemory>),
    ("req_debug_stack_trace", params::<DebugStackTrace>),
    ("req_flash_program", params::<FlashProgram>),
    ("req_flash_program_upload", params::<FlashProgram>),
    ("req_flash_program_options", params::<FlashProgram>),
    ("req_flash_verify", params::<FlashVerify>),
    ("req_flash_verify_upload", params::<FlashVerify>),
    ("req_flash_erase_range", params::<opi_protocol::FlashErase>),
    ("req_flash_erase_all", params::<opi_protocol::FlashErase>),
    ("req_gdb_info", params::<GdbInfo>),
    ("req_gdb_info_any_port", params::<GdbInfo>),
    ("req_hub_negotiate", params::<HubNegotiate>),
    ("req_hub_stop_force", params::<HubStop>),
    ("req_probe_temperature", params::<ProbeTemperature>),
    ("req_probe_vtref", params::<ProbeVtref>),
    ("req_rtt_read", params::<RttRead>),
    ("req_rtt_read_raw", params::<RttRead>),
    ("req_rtt_subscribe", params::<RttSubscribe>),
    ("req_rtt_unsubscribe", params::<RttUnsubscribe>),
    ("req_rtt_write", params::<RttWrite>),
    ("req_semihosting_read", params::<SemihostingRead>),
    ("req_session_attach", params::<SessionAttach>),
    ("req_session_attach_observed", params::<SessionAttach>),
    ("req_session_capabilities", params::<SessionCapabilities>),
    ("req_session_detach", params::<SessionDetach>),
    ("req_session_force_control", params::<SessionForceControl>),
    ("req_session_status", params::<GetSessionStatus>),
    ("req_target_resolve", params::<TargetResolve>),
    ("req_target_search", params::<TargetSearch>),
    ("req_upload_append", params::<UploadAppend>),
    ("req_upload_create", params::<UploadCreate>),
    ("req_upload_discard", params::<UploadDiscard>),
];

// Methods that take no params
const NO_PARAMS: &[(&str, Check)] = &[
    ("hub.status", params::<HubStatus>),
    ("target.list", params::<TargetList>),
    ("probe.list", params::<ProbeList>),
    ("session.list", params::<SessionList>),
    ("session.subscribe", params::<SessionSubscribe>),
];

// Fixtures with the prefix, by name without .json
fn fixtures(prefix: &str) -> BTreeMap<String, Value> {
    fixture_files(prefix)
        .into_iter()
        .map(|(name, text)| {
            (
                name.replace(".json", ""),
                serde_json::from_str(&text).unwrap(),
            )
        })
        .collect()
}

// Result or params member of a fixture
fn payload(file: &str, fixture: &Value) -> Value {
    let member = if file.starts_with("res_") {
        "result"
    } else {
        "params"
    };
    fixture[member].clone()
}

// Schema of a method result or of notification params
fn output_schema<'a>(contract: &'a Value, file: &str, name: &str) -> &'a Value {
    let (list, field) = if file.starts_with("res_") {
        ("methods", "result")
    } else {
        ("x-notifications", "params")
    };
    let entry = contract[list]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["name"] == name);
    let schema = &entry.unwrap_or_else(|| panic!("{name} not in the contract"))[field];
    schema.get(0).unwrap_or(schema).get("schema").unwrap()
}

// Pointers in value that the schema places in a string enum set
fn enum_sites(
    schemas: &Map<String, Value>,
    schema: &Value,
    value: &Value,
    pointer: &str,
    sites: &mut BTreeSet<String>,
) {
    if let Some(reference) = schema["$ref"].as_str() {
        let name = reference.rsplit('/').next().unwrap();
        enum_sites(schemas, &schemas[name], value, pointer, sites);
        return;
    }
    for branches in ["oneOf", "anyOf", "allOf"].map(|key| &schema[key]) {
        for branch in branches.as_array().into_iter().flatten() {
            enum_sites(schemas, branch, value, pointer, sites);
        }
    }
    let words = schema["enum"].as_array();
    if value.is_string() && words.is_some_and(|words| words.iter().all(Value::is_string)) {
        sites.insert(pointer.to_owned());
    }
    match value {
        Value::Object(members) => {
            for (name, member) in members {
                if let Some(member_schema) = schema["properties"].get(name) {
                    enum_sites(
                        schemas,
                        member_schema,
                        member,
                        &format!("{pointer}/{name}"),
                        sites,
                    );
                }
            }
        }
        Value::Array(items) => {
            for (index, item) in items.iter().enumerate() {
                enum_sites(
                    schemas,
                    &schema["items"],
                    item,
                    &format!("{pointer}/{index}"),
                    sites,
                );
            }
        }
        _ => {}
    }
}

fn with_unknown_members(value: &mut Value) {
    match value {
        Value::Object(members) => {
            members.values_mut().for_each(with_unknown_members);
            members.insert(UNKNOWN_MEMBER.into(), json!(1));
        }
        Value::Array(items) => items.iter_mut().for_each(with_unknown_members),
        _ => {}
    }
}

// Every output fixture is typed or named as an exception
#[test]
fn every_output_fixture_has_a_type_or_a_named_exception() {
    let mut files: BTreeSet<String> = fixtures("res_").into_keys().collect();
    files.extend(fixtures("ntf_").into_keys());
    let listed: BTreeSet<String> = OUTPUTS
        .iter()
        .flat_map(|(.., files)| files.iter())
        .chain(UNTYPED)
        .map(|file| (*file).to_owned())
        .collect();
    assert_eq!(files, listed);
}

// Unknown member and enum word still read, all failures listed
#[test]
fn every_output_fixture_reads_an_unknown_member_and_an_unknown_enum_word() {
    let contract: Value =
        serde_json::from_str(include_str!("../../../contracts/openrpc.json")).unwrap();
    let schemas = contract["components"]["schemas"].as_object().unwrap();
    let mut all = fixtures("res_");
    all.extend(fixtures("ntf_"));
    let mut failures = Vec::new();
    let mut swapped = BTreeSet::new();
    for (name, check, file) in OUTPUTS
        .iter()
        .flat_map(|(name, check, files)| files.iter().map(move |file| (name, check, file)))
    {
        let payload = payload(file, &all[*file]);
        let mut grown = payload.clone();
        with_unknown_members(&mut grown);
        if let Err(error) = check(&grown) {
            failures.push(format!("{file} with {UNKNOWN_MEMBER} members: {error}"));
        }
        let mut sites = BTreeSet::new();
        enum_sites(
            schemas,
            output_schema(&contract, file, name),
            &payload,
            "",
            &mut sites,
        );
        for site in sites {
            let member = site.rsplit('/').next().unwrap();
            if DEGRADES.contains(&(*name, member)) {
                continue;
            }
            let mut swap = payload.clone();
            *swap.pointer_mut(&site).unwrap() = json!(UNKNOWN_WORD);
            match check(&swap) {
                Ok(written) if written.pointer(&site) == Some(&json!(UNKNOWN_WORD)) => {}
                Ok(written) => failures.push(format!(
                    "{file} {site}: written as {:?}",
                    written.pointer(&site)
                )),
                Err(error) => failures.push(format!("{file} {site}: {error}")),
            }
            swapped.insert(member.to_owned());
        }
    }
    assert!(
        failures.is_empty(),
        "{} failed:\n{}",
        failures.len(),
        failures.join("\n")
    );
    for member in ["stopped", "mode", "transport"] {
        assert!(
            swapped.contains(member),
            "{member} never swapped: {swapped:?}"
        );
    }
}

// Request params refuse a member they do not know
#[test]
fn every_request_fixture_refuses_an_unknown_member() {
    let requests = fixtures("req_");
    let with_params: BTreeSet<&str> = requests
        .iter()
        .filter(|(_, fixture)| {
            fixture
                .get("params")
                .is_some_and(|params| !params.is_null())
        })
        .map(|(file, _)| file.as_str())
        .collect();
    let listed: BTreeSet<&str> = INPUTS.iter().map(|(file, _)| *file).collect();
    assert_eq!(with_params, listed);
    for (file, check) in INPUTS {
        let mut params = requests[*file]["params"].clone();
        assert!(check(&params).is_ok(), "{file}: {:?}", check(&params));
        params
            .as_object_mut()
            .unwrap()
            .insert(UNKNOWN_MEMBER.into(), json!(1));
        assert!(
            check(&params).is_err(),
            "{file}: read with {UNKNOWN_MEMBER}"
        );
    }
}

// Methods without params refuse any params object
#[test]
fn requests_without_params_refuse_an_object() {
    for (method, check) in NO_PARAMS {
        for params in [json!({}), json!({UNKNOWN_MEMBER: 1})] {
            assert!(check(&params).is_err(), "{method}: read {params}");
        }
    }
}

// New stop word, transport or channel mode is kept and written back
#[test]
fn a_new_stop_word_transport_or_channel_mode_is_kept() {
    const NEW_WORD: &str = "synthetic";
    let all = fixtures("res_");
    let mut read = all["res_rtt_read"]["result"].clone();
    read["stopped"] = json!(NEW_WORD);
    let text: <RttRead as Call>::Result = serde_json::from_value(read).unwrap();
    assert_eq!(text.stopped, Lenient::Unknown(NEW_WORD.into()));
    assert_eq!(serde_json::to_value(&text).unwrap()["stopped"], NEW_WORD);

    let mut resolved = all["res_target_resolve"]["result"].clone();
    resolved["transport"] = json!(NEW_WORD);
    let identity: <TargetResolve as Call>::Result = serde_json::from_value(resolved).unwrap();
    assert_eq!(identity.transport, Lenient::Unknown(NEW_WORD.into()));
    assert_eq!(
        serde_json::to_value(&identity).unwrap()["transport"],
        NEW_WORD
    );

    let mut subscribed = all["res_rtt_subscribe"]["result"].clone();
    subscribed["channels"][0]["mode"] = json!(NEW_WORD);
    let channels: <RttSubscribe as Call>::Result = serde_json::from_value(subscribed).unwrap();
    assert_eq!(channels.channels[0].mode, Lenient::Unknown(NEW_WORD.into()));
    assert_eq!(
        serde_json::to_value(&channels).unwrap()["channels"][0]["mode"],
        NEW_WORD
    );
}

// Unread count and core state keep null and word, a newer word stays
#[test]
fn an_unread_count_and_core_state_read_back_as_sent() {
    let all = fixtures("res_");
    let sent = &all["res_session_capabilities_counts_unread"]["result"];
    let read: <SessionCapabilities as Call>::Result = serde_json::from_value(sent.clone()).unwrap();
    assert_eq!(
        (read.hardware_breakpoint_count, read.watchpoint_count),
        (None, None)
    );
    assert_eq!(serde_json::to_value(&read).unwrap(), *sent);
    let mut sent = all["res_session_status_unknown"]["result"].clone();
    let read: <GetSessionStatus as Call>::Result = serde_json::from_value(sent.clone()).unwrap();
    assert_eq!(read.run_state, opi_protocol::RunState::NotRead);
    assert_eq!(serde_json::to_value(&read).unwrap()["run_state"], "unknown");
    sent["run_state"] = json!("synthetic");
    let read: <GetSessionStatus as Call>::Result = serde_json::from_value(sent).unwrap();
    assert_eq!(
        read.run_state,
        opi_protocol::RunState::Unknown("synthetic".into())
    );
}

// Raw bytes read back as sent, and a request without raw does not name it
#[test]
fn raw_rtt_bytes_read_back_and_raw_false_is_not_written() {
    let replies = fixtures("res_");
    for (name, data) in [
        ("res_rtt_read", None),
        ("res_rtt_read_raw", Some(vec![0x61, 0xff])),
    ] {
        let sent = &replies[name]["result"];
        let read: <RttRead as Call>::Result = serde_json::from_value(sent.clone()).unwrap();
        assert_eq!(read.data, data, "{name}");
        assert_eq!(serde_json::to_value(&read).unwrap(), *sent, "{name}");
    }
    let sent = &fixtures("req_")["req_rtt_read_raw"]["params"];
    let mut asked: <RttRead as Call>::Params = serde_json::from_value(sent.clone()).unwrap();
    assert_eq!(serde_json::to_value(&asked).unwrap(), *sent);
    asked.raw = false;
    assert_eq!(serde_json::to_value(&asked).unwrap().get("raw"), None);
}

// Halt whose text was all read: number kept, member absent without one
#[test]
fn a_read_halt_is_kept_and_left_out_when_absent() {
    let all = fixtures("res_");
    for (name, halt) in [("res_rtt_read", None), ("res_rtt_read_halt_read", Some(42))] {
        let sent = &all[name]["result"];
        let read: <RttRead as Call>::Result = serde_json::from_value(sent.clone()).unwrap();
        assert_eq!(read.read_halt_seq, halt, "{name}");
        assert_eq!(serde_json::to_value(&read).unwrap(), *sent, "{name}");
    }
}
