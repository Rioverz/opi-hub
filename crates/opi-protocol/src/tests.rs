use std::time::{Duration, Instant};

use super::*;
use crate::test_support::listed_probe;

#[test]
fn rpc_envelope_round_trips() {
    let request = RpcRequest {
        jsonrpc: JSONRPC_VERSION.into(),
        id: RpcId::Number(7),
        method: "hub.status".into(),
        params: None,
        start_within_ms: None,
    };
    let encoded = serde_json::to_string(&request).unwrap();
    assert_eq!(
        serde_json::from_str::<RpcRequest>(&encoded).unwrap(),
        request
    );
    let explicit_null: RpcRequest =
        serde_json::from_str(r#"{"jsonrpc":"2.0","id":7,"method":"target.list","params":null}"#)
            .unwrap();
    assert_eq!(explicit_null.params, Some(Value::Null));
}

#[test]
fn a_float_in_params_reads_back_exactly_as_sent() {
    let sent: RpcRequest =
        serde_json::from_str(r#"{"id":5,"jsonrpc":"","method":"","params":{"":{"":{"":51e84}}}}"#)
            .unwrap();
    let encoded = serde_json::to_string(&sent).unwrap();
    assert_eq!(serde_json::from_str::<RpcRequest>(&encoded).unwrap(), sent);
    let number = sent.params.as_ref().unwrap()[""][""][""].as_f64().unwrap();
    assert_eq!(number.to_bits(), "51e84".parse::<f64>().unwrap().to_bits());
}

#[test]
fn a_float_past_the_f64_range_in_params_is_number_out_of_range() {
    let error = serde_json::from_str::<RpcRequest>(
        r#"{"jsonrpc":"2.0","id":1,"method":"m","params":{"x":1e400}}"#,
    )
    .unwrap_err();
    assert!(error.is_syntax(), "{error}");
    assert!(
        error.to_string().starts_with("number out of range"),
        "{error}"
    );
}

#[test]
fn worker_envelope_round_trips() {
    let envelope = CommandEnvelope {
        version: WORKER_IPC_VERSION,
        generation: 3,
        request_id: 9,
        body: WorkerCommand::Halt { timeout_ms: 1000 },
    };
    let encoded = serde_json::to_string(&envelope).unwrap();
    assert_eq!(
        serde_json::from_str::<CommandEnvelope>(&encoded).unwrap(),
        envelope
    );
}

// Frozen methods and variants match one to one both ways
// Variant is method name in camel case (route guard reads it back)
#[test]
fn method_variants_are_exactly_the_contract_methods() {
    use std::collections::BTreeSet;
    let contract: BTreeSet<String> = method_names().into_iter().collect();
    let variants: BTreeSet<String> = Method::ALL
        .iter()
        .map(|method| method.name().to_owned())
        .collect();
    assert_eq!(variants.len(), Method::ALL.len(), "a name is written twice");
    let missing: Vec<_> = contract.difference(&variants).collect();
    let extra: Vec<_> = variants.difference(&contract).collect();
    assert!(
        missing.is_empty() && extra.is_empty(),
        "no variant for {missing:?}; not in the contract: {extra:?}"
    );
    for method in Method::ALL {
        assert_eq!(Method::from_name(method.name()), Some(method));
        let camel: String = method
            .name()
            .split(['.', '_'])
            .map(|part| {
                let mut chars = part.chars();
                chars
                    .next()
                    .into_iter()
                    .flat_map(char::to_uppercase)
                    .chain(chars)
                    .collect::<String>()
            })
            .collect();
        assert_eq!(format!("{method:?}"), camel);
        let routed = TARGET_OPERATION_ROUTES
            .iter()
            .any(|(routed, _)| *routed == method);
        assert_eq!(method.route().is_some(), routed, "{method:?}");
    }
    for name in ["", "hub", "HubStatus", "hub.status "] {
        assert_eq!(Method::from_name(name), None, "{name:?}");
    }
    assert_eq!(TARGET_OPERATION_ROUTES.len(), 20);
    assert_eq!(Method::RttWrite.route(), Some("rtt_write"));
}

#[test]
fn a_method_kind_reads_and_writes_as_its_contract_name() {
    for method in Method::ALL {
        let name = method.name();
        assert_eq!(
            serde_json::to_value(Lenient::<Method>::Known(method)).unwrap(),
            serde_json::json!(name)
        );
        assert_eq!(
            serde_json::from_str::<Lenient<Method>>(&format!("\"{name}\"")).unwrap(),
            Lenient::Known(method),
            "{name}"
        );
        assert_eq!(
            serde_json::from_value::<Lenient<Method>>(serde_json::json!(name)).unwrap(),
            Lenient::Known(method),
            "{name}"
        );
    }
    let unknown = Lenient::<Method>::Unknown("debug.teleport".into());
    assert_eq!(
        serde_json::from_str::<Lenient<Method>>("\"debug.teleport\"").unwrap(),
        unknown
    );
    assert_eq!(
        serde_json::from_value::<Lenient<Method>>(serde_json::json!("debug.teleport")).unwrap(),
        unknown
    );
    assert!(serde_json::from_value::<Method>(serde_json::json!("debug.teleport")).is_err());
}

fn schema_strings(value: &Value) -> Vec<String> {
    let mut strings: Vec<String> = value
        .as_array()
        .expect("array")
        .iter()
        .map(|item| item.as_str().expect("string").to_owned())
        .collect();
    strings.sort();
    strings
}

fn wire_names<T: Serialize>(values: &[T]) -> Vec<String> {
    let mut names: Vec<String> = values
        .iter()
        .map(|value| {
            serde_json::to_value(value)
                .unwrap()
                .as_str()
                .unwrap()
                .to_owned()
        })
        .collect();
    names.sort();
    names
}

#[test]
fn target_list_fixture_round_trips_through_the_typed_result() {
    let fixture: Value = serde_json::from_str(include_str!(
        "../../../contracts/fixtures/res_target_list.json"
    ))
    .unwrap();
    let result: TargetListResult = serde_json::from_value(fixture["result"].clone()).unwrap();
    assert_eq!(serde_json::to_value(&result).unwrap(), fixture["result"]);
    assert_eq!(
        encoded_keys(&result),
        schema_properties(&method_result_schema("target.list"))
    );
}

// Sorted encoded keys of value
fn encoded_keys<T: Serialize>(value: &T) -> Vec<String> {
    let mut keys: Vec<String> = serde_json::to_value(value)
        .unwrap()
        .as_object()
        .expect("object")
        .keys()
        .cloned()
        .collect();
    keys.sort();
    keys
}

// Sorted property names of schema object
fn schema_properties(schema: &Value) -> Vec<String> {
    let mut properties: Vec<String> = schema["properties"]
        .as_object()
        .expect("properties")
        .keys()
        .cloned()
        .collect();
    properties.sort();
    properties
}

// Contract method result schema ($ref followed once)
fn method_result_schema(name: &str) -> Value {
    let contract = frozen_openrpc();
    let method = contract["methods"]
        .as_array()
        .unwrap()
        .iter()
        .find(|method| method["name"] == name)
        .unwrap_or_else(|| panic!("{name} is not in the contract"));
    let schema = &method["result"]["schema"];
    match schema["$ref"].as_str() {
        Some(reference) => {
            let name = reference.rsplit('/').next().unwrap();
            contract["components"]["schemas"][name].clone()
        }
        None => schema.clone(),
    }
}

// hub.negotiate fixtures round-trip, unknown member refused
#[test]
fn negotiate_fixtures_round_trip_through_the_typed_messages() {
    let request: Value = serde_json::from_str(include_str!(
        "../../../contracts/fixtures/req_hub_negotiate.json"
    ))
    .unwrap();
    let params: HubNegotiateParams = serde_json::from_value(request["params"].clone()).unwrap();
    assert_eq!(serde_json::to_value(&params).unwrap(), request["params"]);
    let accepted: Value = serde_json::from_str(include_str!(
        "../../../contracts/fixtures/res_hub_negotiate.json"
    ))
    .unwrap();
    let refused: Value = serde_json::from_str(include_str!(
        "../../../contracts/fixtures/res_hub_negotiate_incompatible.json"
    ))
    .unwrap();
    for response in [&accepted, &refused] {
        let result: HubNegotiateResult =
            serde_json::from_value(response["result"].clone()).unwrap();
        assert_eq!(serde_json::to_value(&result).unwrap(), response["result"]);
    }

    let mut extra = request["params"].clone();
    extra["extra"] = true.into();
    assert!(serde_json::from_value::<HubNegotiateParams>(extra).is_err());
    // Keys checked in budgets fixture test, every member set there
    let result: HubNegotiateResult = serde_json::from_value(accepted["result"].clone()).unwrap();
    assert!(result.budgets.is_none());
}

fn budgets_fixture() -> Value {
    serde_json::from_str(include_str!(
        "../../../contracts/fixtures/res_hub_negotiate_budgets.json"
    ))
    .unwrap()
}

// Budgets fixture round-trips with frozen budgets
// Keys of result and each budget type are schema properties
#[test]
fn the_budgets_fixture_validates_and_matches_the_frozen_budgets() {
    let fixture = budgets_fixture();
    let result: HubNegotiateResult = serde_json::from_value(fixture["result"].clone()).unwrap();
    assert_eq!(serde_json::to_value(&result).unwrap(), fixture["result"]);
    assert_eq!(
        fixture["result"]["budgets"],
        serde_json::to_value(HubBounds::FROZEN.budgets()).unwrap()
    );
    assert_eq!(result.budgets, Some(HubBounds::FROZEN.budgets()));
    assert_eq!(
        encoded_keys(&result),
        schema_properties(&method_result_schema("hub.negotiate"))
    );
    let contract = frozen_openrpc();
    let schemas = &contract["components"]["schemas"];
    // A flash idle override sets every flash member
    let overridden = HubBounds {
        deadlines: CommandDeadlines::uniform(Duration::from_secs(1)),
        ..HubBounds::FROZEN
    }
    .budgets();
    let flash = overridden
        .methods
        .iter()
        .find(|budget| budget.method == Method::FlashProgram.into())
        .unwrap();
    assert_eq!(
        encoded_keys(&overridden),
        schema_properties(&schemas["MethodBudgets"])
    );
    assert_eq!(
        encoded_keys(flash),
        schema_properties(&schemas["MethodBudget"])
    );
    assert_eq!(
        encoded_keys(flash.flash.as_ref().unwrap()),
        schema_properties(&schemas["FlashBudget"])
    );
}

// Old client without budgets reads new result
// Newer opi-hub method reads as unknown, writes back unchanged
#[test]
fn an_old_client_reads_a_result_with_budgets() {
    #[derive(Debug, PartialEq, Eq, serde::Deserialize)]
    struct OldNegotiateResult {
        accepted: bool,
        api_version: String,
        min_client_api_version: String,
    }
    let fixture = budgets_fixture();
    assert!(fixture["result"].get("budgets").is_some());
    let old: OldNegotiateResult = serde_json::from_value(fixture["result"].clone()).unwrap();
    let new: HubNegotiateResult = serde_json::from_value(fixture["result"].clone()).unwrap();
    assert_eq!(
        old,
        OldNegotiateResult {
            accepted: new.accepted,
            api_version: new.api_version,
            min_client_api_version: new.min_client_api_version,
        }
    );
    let mut edited = fixture["result"]["budgets"].clone();
    edited["methods"][0]["method"] = "x.newer_method".into();
    let budgets: MethodBudgets = serde_json::from_value(edited.clone()).unwrap();
    assert_eq!(
        serde_json::to_value(&budgets.methods[0].method).unwrap(),
        "x.newer_method"
    );
    assert!(budgets.methods[1].method == Method::ALL[1].into());
    assert_eq!(serde_json::to_value(&budgets).unwrap(), edited);
}

// with_budgets sets the member only on an accepting result
#[test]
fn with_budgets_sets_the_member_only_when_accepted() {
    let budgets = HubBounds::FROZEN.budgets();
    let accepted = HubNegotiateResult::for_client(RPC_API_VERSION).with_budgets(&budgets);
    assert_eq!(accepted.budgets, Some(budgets.clone()));
    let refused = HubNegotiateResult::for_client("9.0.0").with_budgets(&budgets);
    assert!(!refused.accepted);
    assert_eq!(refused.budgets, None);
    assert!(
        serde_json::to_value(&refused)
            .unwrap()
            .get("budgets")
            .is_none()
    );
}

// start_within is set and sent only on an accepting result
#[test]
fn a_negotiate_result_carries_start_within_only_when_accepted() {
    let accepted = HubNegotiateResult::for_client(RPC_API_VERSION).with_start_within();
    assert_eq!(accepted.start_within, Some(true));
    let encoded = serde_json::to_value(&accepted).unwrap();
    assert_eq!(encoded["start_within"], true);
    assert_eq!(
        serde_json::from_value::<HubNegotiateResult>(encoded).unwrap(),
        accepted
    );
    let refused = HubNegotiateResult::for_client("9.0.0").with_start_within();
    assert!(!refused.accepted);
    assert_eq!(refused.start_within, None);
    let encoded = serde_json::to_value(&refused).unwrap();
    assert!(encoded.get("start_within").is_none(), "{encoded}");
    // A result from a hub without the member reads as None
    let old: HubNegotiateResult = serde_json::from_value(serde_json::json!({
        "accepted": true,
        "api_version": RPC_API_VERSION,
        "min_client_api_version": RPC_API_VERSION,
    }))
    .unwrap();
    assert_eq!(old.start_within, None);
}

// start_within_ms survives the wire, absent and null read as None
#[test]
fn a_request_round_trips_its_start_deadline() {
    let request = RpcRequest {
        jsonrpc: JSONRPC_VERSION.into(),
        id: RpcId::Number(3),
        method: "debug.reset".into(),
        params: None,
        start_within_ms: Some(2000),
    };
    let encoded = serde_json::to_value(&request).unwrap();
    assert_eq!(encoded["start_within_ms"], 2000);
    assert_eq!(
        serde_json::from_value::<RpcRequest>(encoded).unwrap(),
        request
    );
    let zero: RpcRequest = serde_json::from_str(
        r#"{"jsonrpc":"2.0","id":3,"method":"debug.reset","start_within_ms":0}"#,
    )
    .unwrap();
    assert_eq!(zero.start_within_ms, Some(0));
    let without = RpcRequest {
        start_within_ms: None,
        ..request
    };
    let encoded = serde_json::to_value(&without).unwrap();
    assert!(encoded.get("start_within_ms").is_none(), "{encoded}");
    let null: RpcRequest = serde_json::from_str(
        r#"{"jsonrpc":"2.0","id":3,"method":"debug.reset","start_within_ms":null}"#,
    )
    .unwrap();
    assert_eq!(null.start_within_ms, None);
}

// Start deadline only on session.detach, debug.*, flash program
// and erase and rtt.write
#[test]
fn honours_start_within_holds_exactly_the_changing_and_debug_methods() {
    for method in Method::ALL {
        let name = method.name();
        let listed = name.starts_with("debug.")
            || [
                "session.detach",
                "flash.program",
                "flash.verify",
                "flash.erase",
                "rtt.write",
            ]
            .contains(&name);
        assert_eq!(honours_start_within(method), listed, "{name}");
    }
}

/// Flash steps the relation samples (none, 1 ms, 30 s, the largest)
const RELATION_STEPS: [Option<Duration>; 4] = [
    None,
    Some(Duration::from_millis(1)),
    Some(Duration::from_secs(30)),
    Some(Duration::from_millis(u32::MAX as u64)),
];

// Each budget plus transport slack is its call bound
// Flash terms give flash call bound at every step
#[test]
fn the_flash_budget_terms_give_the_flash_call_bound() {
    let short = Duration::from_millis(250);
    let stepped = HubBounds {
        deadlines: CommandDeadlines {
            core: short,
            attach: short,
            memory: short,
            short,
            flash_idle: None,
        },
        worker_start: Duration::from_millis(50),
        worker_kill: Duration::from_millis(50),
        clock: TransferClock::NONE,
    };
    let overridden = HubBounds {
        deadlines: CommandDeadlines::uniform(Duration::from_secs(1)),
        ..HubBounds::FROZEN
    };
    let slack = HubBounds::transport_slack();
    for bounds in [HubBounds::FROZEN, stepped, overridden] {
        let budgets = bounds.budgets();
        assert_eq!(budgets.budgets_version, BUDGETS_VERSION);
        assert_eq!(budgets.methods.len(), Method::ALL.len());
        for (budget, method) in budgets.methods.iter().zip(Method::ALL) {
            assert!(budget.method == method.into(), "{method:?}");
            let bound = bounds.call_bound(method);
            assert_eq!(
                budget.budget_ms.map(|ms| Duration::from_millis(ms) + slack),
                bound.map(|bound| bound.limit),
                "{method:?}"
            );
            assert_eq!(
                budget.restarts_on_progress,
                bound.is_some_and(|bound| bound.restarts_on_progress),
                "{method:?}"
            );
            let flash = matches!(
                method,
                Method::FlashProgram | Method::FlashVerify | Method::FlashErase
            );
            assert_eq!(budget.flash.is_some(), flash, "{method:?}");
            for step in RELATION_STEPS {
                assert_eq!(
                    budget.flash_limit(step).map(|limit| limit + slack),
                    flash.then(|| bounds.flash_call_bound(step).limit),
                    "{method:?} at {step:?}"
                );
            }
        }
    }
    assert_eq!(
        HubBounds::FROZEN.flash_call_bound(RELATION_STEPS[3]).limit,
        call_ceiling()
    );
}

// hub.stop takes no params, result needs only sessions
// Fixtures round-trip, unknown result member reads
#[test]
fn hub_stop_fixtures_round_trip_and_the_result_is_the_contracts() {
    let request = fixture(include_str!(
        "../../../contracts/fixtures/req_hub_stop.json"
    ));
    assert_eq!(request["method"], Method::HubStop.name());
    assert!(request.get("params").is_none(), "{request}");
    let response = fixture(include_str!(
        "../../../contracts/fixtures/res_hub_stop.json"
    ));
    let result: HubStopResult = serde_json::from_value(response["result"].clone()).unwrap();
    assert_eq!(
        result,
        HubStopResult {
            sessions: 1,
            cutting: None
        }
    );
    assert_eq!(serde_json::to_value(&result).unwrap(), response["result"]);

    let schema = method_result_schema("hub.stop");
    let forced = HubStopResult {
        cutting: Some(Vec::new()),
        ..result.clone()
    };
    assert_eq!(encoded_keys(&forced), schema_properties(&schema));
    assert_eq!(schema_strings(&schema["required"]), ["sessions"]);
    assert_eq!(schema["additionalProperties"], false);
    assert!(serde_json::from_value::<HubStopResult>(serde_json::json!({})).is_err());
    reads_with_an_extra_member::<HubStopResult>(&response["result"], "HubStopResult");
}

// Operator token read and sent only with force
#[test]
fn hub_stop_params_send_the_operator_token_only_with_force() {
    let request = fixture(include_str!(
        "../../../contracts/fixtures/req_hub_stop_force.json"
    ));
    let params: HubStopParams = serde_json::from_value(request["params"].clone()).unwrap();
    assert!(params.force);
    assert_eq!(
        params.operator_token.as_deref(),
        request["params"]["operator_token"].as_str()
    );
    // Read params back through text writer
    let written = |params: &HubStopParams| {
        serde_json::from_str::<Value>(&serde_json::to_string(params).unwrap()).unwrap()
    };
    assert_eq!(serde_json::to_value(&params).unwrap(), request["params"]);
    assert_eq!(written(&params), request["params"]);

    let forced_alone = HubStopParams {
        force: true,
        operator_token: None,
    };
    assert_eq!(
        serde_json::to_value(&forced_alone).unwrap(),
        serde_json::json!({"force": true})
    );
    assert_eq!(written(&forced_alone), serde_json::json!({"force": true}));
    let unforced = HubStopParams {
        force: false,
        operator_token: Some("ab".repeat(32)),
    };
    assert_eq!(serde_json::to_value(&unforced).unwrap(), Value::Null);
    let read = |value: Value| serde_json::from_value::<HubStopParams>(value).unwrap();
    assert_eq!(read(Value::Null), HubStopParams::default());
    assert_eq!(
        read(serde_json::json!({"operator_token": "ab"})),
        HubStopParams {
            force: false,
            operator_token: Some("ab".into()),
        }
    );
}

// Forced reply lists flashes it cuts, unforced one has no cutting
// Stop cause and force refusal encode as the contract names them
#[test]
fn hub_stop_cutting_stop_cause_and_refusal_encode_as_the_contract_says() {
    let plain = HubStopResult {
        sessions: 2,
        cutting: None,
    };
    assert_eq!(
        serde_json::to_value(&plain).unwrap(),
        serde_json::json!({"sessions": 2})
    );
    let forced = serde_json::json!({
        "sessions": 1,
        "cutting": [{
            "session_id": "sess-7f3b2c9d4e1a4b8c9d0e1f2a3b4c5d6e",
            "probe": {"selector": "stlink:0", "serial": "S1"},
            "target": "STM32F072RB",
            "last_progress": {"stage": "program", "bytes_done": 1024, "total_bytes": 4096}
        }]
    });
    let result: HubStopResult = serde_json::from_value(forced.clone()).unwrap();
    let cut = &result.cutting.as_ref().unwrap()[0];
    assert_eq!(cut.probe.selector, "stlink:0");
    assert_eq!(cut.target.as_deref(), Some("STM32F072RB"));
    assert_eq!(serde_json::to_value(&result).unwrap(), forced);
    let none_cut = HubStopResult {
        sessions: 0,
        cutting: Some(Vec::new()),
    };
    assert_eq!(
        serde_json::to_value(&none_cut).unwrap(),
        serde_json::json!({"sessions": 0, "cutting": []})
    );
    let bare = CutFlash {
        session_id: cut.session_id,
        probe: CutProbe {
            selector: "jlink:0".into(),
            serial: None,
        },
        target: None,
        last_progress: None,
    };
    assert_eq!(
        serde_json::to_value(&bare).unwrap(),
        serde_json::json!({
            "session_id": "sess-7f3b2c9d4e1a4b8c9d0e1f2a3b4c5d6e",
            "probe": {"selector": "jlink:0"}
        })
    );

    let by_call = HubStopCause {
        forced: true,
        caller: StopCaller::Connection {
            connection_id: 4,
            client_id: Some("ci".into()),
        },
        authority: StopAuthority::Holder,
    };
    let encoded = serde_json::json!({
        "forced": true,
        "caller": {"kind": "connection", "connection_id": 4, "client_id": "ci"},
        "authority": "holder"
    });
    assert_eq!(serde_json::to_value(&by_call).unwrap(), encoded);
    assert_eq!(
        serde_json::from_value::<HubStopCause>(encoded).unwrap(),
        by_call
    );
    let by_signal = HubStopCause {
        forced: false,
        caller: StopCaller::Signal,
        authority: StopAuthority::None,
    };
    assert_eq!(
        serde_json::to_value(&by_signal).unwrap(),
        serde_json::json!({"forced": false, "caller": {"kind": "signal"}, "authority": "none"})
    );
    assert_eq!(
        serde_json::to_value(StopAuthority::Operator).unwrap(),
        "operator"
    );
    let refused = fixture(include_str!(
        "../../../contracts/fixtures/err_hub_stop_not_holder.json"
    ));
    let data = &refused["error"]["data"];
    assert_eq!(
        serde_json::from_value::<ForceRefusal>(data["force_refused"].clone()).unwrap(),
        ForceRefusal::NotHolder
    );
    assert_eq!(data["not_held"], data["sessions"]);
    let wrong = fixture(include_str!(
        "../../../contracts/fixtures/err_hub_stop_operator_token.json"
    ));
    assert_eq!(wrong["error"]["code"], -32602);
    assert!(
        wrong["error"]["message"]
            .as_str()
            .unwrap()
            .contains("operator_token"),
        "{wrong}"
    );
}

#[test]
fn target_search_fixtures_round_trip_and_params_are_closed() {
    let request: Value = serde_json::from_str(include_str!(
        "../../../contracts/fixtures/req_target_search.json"
    ))
    .unwrap();
    let params: TargetSearchParams = serde_json::from_value(request["params"].clone()).unwrap();
    assert_eq!(serde_json::to_value(&params).unwrap(), request["params"]);
    let response: Value = serde_json::from_str(include_str!(
        "../../../contracts/fixtures/res_target_search.json"
    ))
    .unwrap();
    let result: TargetListResult = serde_json::from_value(response["result"].clone()).unwrap();
    assert_eq!(serde_json::to_value(&result).unwrap(), response["result"]);

    let parse = |value: Value| serde_json::from_value::<TargetSearchParams>(value);
    assert_eq!(parse(serde_json::json!({"query": ""})).unwrap().query, "");
    for bad in [
        serde_json::json!({}),
        serde_json::json!({"query": null}),
        serde_json::json!({"query": 7}),
        serde_json::json!({"query": ["STM32"]}),
        serde_json::json!({"query": "STM32", "probe": "dap:0"}),
    ] {
        assert!(parse(bad.clone()).is_err(), "{bad}");
    }
}

#[test]
fn session_attach_params_are_closed_and_target_is_optional() {
    let fixture = |text: &str| serde_json::from_str::<Value>(text).unwrap()["params"].clone();
    let parse = |value: Value| serde_json::from_value::<SessionAttachParams>(value);
    let explicit = fixture(include_str!(
        "../../../contracts/fixtures/req_session_attach.json"
    ));
    let params = parse(explicit.clone()).unwrap();
    assert_eq!(serde_json::to_value(&params).unwrap(), explicit);
    let observed = parse(fixture(include_str!(
        "../../../contracts/fixtures/req_session_attach_observed.json"
    )))
    .unwrap();
    assert_eq!(
        observed,
        SessionAttachParams {
            client_id: Some("cli".into()),
            probe: "dap:0".into(),
            target: None,
            transport: None,
            hold: true,
            under_reset: false,
            speed_khz: None,
            semihosting: false,
        }
    );
    let null_target =
        serde_json::json!({"client_id": "c", "probe": "p", "target": null, "transport": null});
    assert_eq!(parse(null_target).unwrap().target, None);
    assert!(
        parse(fixture(include_str!(
            "../../../contracts/fixtures/neg_session_attach_target_type.json"
        )))
        .is_err()
    );
    // Only probe required, client_id absent, null or a label
    for good in [
        serde_json::json!({"probe": "p"}),
        serde_json::json!({"client_id": null, "probe": "p"}),
    ] {
        assert_eq!(parse(good.clone()).unwrap().client_id, None, "{good}");
    }
    for bad in [
        serde_json::json!({"client_id": "c"}),
        serde_json::json!({"client_id": "c", "probe": "p", "target": ["STM32F072RB"]}),
        serde_json::json!({"client_id": "c", "probe": "p", "under_reset": null}),
        serde_json::json!({"client_id": "c", "probe": "p", "transport": "halted"}),
        serde_json::json!({"client_id": "c", "probe": "p", "family": "STM32F0 Series"}),
    ] {
        assert!(parse(bad.clone()).is_err(), "{bad}");
    }
}

// hold sent only when false, so opi-hub without hold takes the attach
// Absent hold reads as holding, boolean only
#[test]
fn session_attach_hold_is_written_only_when_false() {
    let holding = SessionAttachParams {
        client_id: Some("c".into()),
        probe: "p".into(),
        target: None,
        transport: None,
        hold: true,
        under_reset: false,
        speed_khz: None,
        semihosting: false,
    };
    let encoded = serde_json::to_value(&holding).unwrap();
    assert!(encoded.get("hold").is_none(), "{encoded}");
    let watching = SessionAttachParams {
        hold: false,
        ..holding.clone()
    };
    let encoded = serde_json::to_value(&watching).unwrap();
    assert_eq!(encoded["hold"], false, "{encoded}");
    assert_eq!(
        serde_json::from_value::<SessionAttachParams>(encoded).unwrap(),
        watching
    );
    let absent = serde_json::json!({"client_id": "c", "probe": "p"});
    assert_eq!(
        serde_json::from_value::<SessionAttachParams>(absent).unwrap(),
        holding
    );
    for bad in [
        serde_json::json!({"client_id": "c", "probe": "p", "hold": "no"}),
        serde_json::json!({"client_id": "c", "probe": "p", "hold": null}),
        serde_json::json!({"client_id": "c", "probe": "p", "hold": 0}),
    ] {
        assert!(
            serde_json::from_value::<SessionAttachParams>(bad.clone()).is_err(),
            "{bad}"
        );
    }
}

// Speed is 1 to 4294967 kHz, largest whose Hz fit 32 bits
// Null, text, fraction and negative refused, absent reads None unwritten
#[test]
fn session_attach_speed_is_one_to_the_largest_khz_whose_hz_fit_32_bits() {
    let parse = |speed: Value| {
        serde_json::from_value::<SessionAttachParams>(
            serde_json::json!({"probe": "p", "speed_khz": speed}),
        )
    };
    for good in [1, 4000, 4_294_967] {
        assert_eq!(
            parse(Value::from(good)).unwrap().speed_khz,
            Some(good),
            "{good}"
        );
    }
    for bad in [
        Value::from(0),
        Value::from(4_294_968),
        Value::from(-1),
        Value::from("4000"),
        Value::from(4000.5),
        Value::Null,
    ] {
        assert!(parse(bad.clone()).is_err(), "{bad}");
    }
    let absent =
        serde_json::from_value::<SessionAttachParams>(serde_json::json!({"probe": "p"})).unwrap();
    assert_eq!(absent.speed_khz, None);
    let encoded = serde_json::to_value(&absent).unwrap();
    assert!(encoded.get("speed_khz").is_none(), "{encoded}");
    let asked = SessionAttachParams {
        speed_khz: Some(4000),
        ..absent
    };
    let encoded = serde_json::to_value(&asked).unwrap();
    assert_eq!(encoded["speed_khz"], 4000, "{encoded}");
}

// Refused operation with origin kind and error, no id, round-trips
// Older hub operation without time or origin kind round-trips
#[test]
fn a_refused_operation_has_no_id_and_an_older_hubs_operation_has_no_time_or_kind() {
    let refused = fixture(include_str!(
        "../../../contracts/fixtures/ntf_session_operation_refused.json"
    ))["params"]
        .clone();
    let read: SessionOperationParams = serde_json::from_value(refused.clone()).unwrap();
    assert_eq!(read.phase, OperationPhase::Refused);
    assert_eq!(read.operation.operation_id, None);
    assert_eq!(read.operation.kind, Lenient::Known(Method::DebugHalt));
    assert_eq!(read.time_ms, Some(1_710_000_001_000));
    assert_eq!(
        read.origin.as_ref().unwrap().kind,
        Some(Lenient::Known(OwnerKind::Rpc))
    );
    assert!(read.error.is_some());
    assert_eq!(read.error_code, Some(-32011));
    assert_eq!(serde_json::to_value(&read).unwrap(), refused);
    // Unknown member next to error_code still reads
    let mut newer = refused.clone();
    newer["later"] = serde_json::json!(true);
    let read: SessionOperationParams = serde_json::from_value(newer).unwrap();
    assert_eq!(read.error_code, Some(-32011));

    let older = serde_json::json!({
        "event_seq": 10,
        "session_id": FIXTURE_SESSION,
        "operation": {"operation_id": 11, "kind": "debug.halt"},
        "phase": "issued",
        "origin": {"connection_id": 7, "client_id": "cli"},
    });
    let read: SessionOperationParams = serde_json::from_value(older.clone()).unwrap();
    assert_eq!(read.time_ms, None);
    assert_eq!(read.origin.as_ref().unwrap().kind, None);
    assert_eq!(read.operation.operation_id, Some(11));
    assert_eq!(read.error_code, None);
    assert_eq!(serde_json::to_value(&read).unwrap(), older);
}

// GDB label sent only when given, unlabelled call matches fixture
// Closed GDB door address written as null
#[test]
fn gdb_info_writes_its_label_only_when_given_and_a_closed_door_as_null() {
    let session = FIXTURE_SESSION;
    let unnamed = GdbInfoParams {
        session_id: session,
        gdb_client_id: None,
        any_port: false,
    };
    let encoded = serde_json::to_value(&unnamed).unwrap();
    assert!(encoded.get("gdb_client_id").is_none(), "{encoded}");
    assert_eq!(
        encoded,
        fixture(include_str!(
            "../../../contracts/fixtures/req_gdb_info.json"
        ))["params"]
    );
    let named = GdbInfoParams {
        gdb_client_id: Some("x".into()),
        ..unnamed.clone()
    };
    let encoded = serde_json::to_value(&named).unwrap();
    assert_eq!(encoded["gdb_client_id"], "x", "{encoded}");
    assert_eq!(
        serde_json::from_value::<GdbInfoParams>(encoded).unwrap(),
        named
    );
    let null = serde_json::json!({"session_id": session, "gdb_client_id": null});
    assert_eq!(
        serde_json::from_value::<GdbInfoParams>(null).unwrap(),
        unnamed
    );
    let number = serde_json::json!({"session_id": session, "gdb_client_id": 7});
    assert!(serde_json::from_value::<GdbInfoParams>(number).is_err());
    let no_session = serde_json::json!({"gdb_client_id": "x"});
    assert!(serde_json::from_value::<GdbInfoParams>(no_session).is_err());

    let closed = fixture(include_str!(
        "../../../contracts/fixtures/res_gdb_info.json"
    ))["result"]
        .clone();
    let read: GdbInfoResult = serde_json::from_value(closed.clone()).unwrap();
    assert_eq!(
        read,
        GdbInfoResult {
            enabled: false,
            connection_string: None,
        }
    );
    assert_eq!(serde_json::to_value(&read).unwrap(), closed);
    let open = fixture(include_str!(
        "../../../contracts/fixtures/res_gdb_info_enabled.json"
    ))["result"]
        .clone();
    let read: GdbInfoResult = serde_json::from_value(open.clone()).unwrap();
    assert!(read.enabled);
    assert_eq!(read.connection_string.as_deref(), Some("127.0.0.1:50123"));
    assert_eq!(serde_json::to_value(&read).unwrap(), open);
}

#[test]
fn target_catalog_types_match_the_frozen_schema() {
    let contract = frozen_openrpc();
    let schemas = &contract["components"]["schemas"];
    let entry = &schemas["TargetCatalogEntry"];
    let sample = TargetCatalogEntry {
        target: "T".into(),
        family: "F".into(),
        provenance: TargetProvenance::Builtin,
    };
    let encoded = serde_json::to_value(&sample).unwrap();
    let mut keys: Vec<String> = encoded.as_object().unwrap().keys().cloned().collect();
    keys.sort();
    assert_eq!(keys, schema_strings(&entry["required"]));
    let mut properties: Vec<String> = entry["properties"]
        .as_object()
        .unwrap()
        .keys()
        .cloned()
        .collect();
    properties.sort();
    assert_eq!(keys, properties);
    assert_eq!(
        wire_names(&[
            TargetProvenance::Builtin,
            TargetProvenance::User,
            TargetProvenance::OpiCorrection,
        ]),
        schema_strings(&entry["properties"]["provenance"]["enum"])
    );
    assert_eq!(
        wire_names(&[
            TargetTransport::Swd,
            TargetTransport::Jtag,
            TargetTransport::Cjtag,
            TargetTransport::CjtagShort,
        ]),
        schema_strings(&schemas["Transport"]["enum"])
    );
}

// Detect command transport optional, detected reply names both
#[test]
fn detect_ipc_round_trips_and_keeps_transport_optional() {
    let command = WorkerCommand::Detect { transport: None };
    let encoded = serde_json::to_value(&command).unwrap();
    assert_eq!(encoded, serde_json::json!({"command": "detect"}));
    assert_eq!(
        serde_json::from_value::<WorkerCommand>(encoded).unwrap(),
        command
    );
    let reply = WorkerReply::Detected {
        target: "STM32F072RB".into(),
        transport: TargetTransport::Jtag,
    };
    let encoded = serde_json::to_string(&reply).unwrap();
    assert_eq!(
        serde_json::from_str::<WorkerReply>(&encoded).unwrap(),
        reply
    );
    for bad in [
        r#"{"reply":"detected","transport":"swd"}"#,
        r#"{"reply":"detected","target":"STM32F072RB"}"#,
        r#"{"reply":"detected","target":"STM32F072RB","transport":"auto"}"#,
    ] {
        assert!(serde_json::from_str::<WorkerReply>(bad).is_err(), "{bad}");
    }
    let bad = serde_json::json!({"command": "detect", "transport": "auto"});
    assert!(serde_json::from_value::<WorkerCommand>(bad).is_err());
}

// Unproduced values stay out of published contract
// ControlSeized, attaching, lost, watchpoint_not_set, uncertain, failed
#[test]
fn the_contract_carries_none_of_the_values_no_code_produces() {
    // Collect every enum under an outcome or code key
    fn enums<'a>(node: &'a Value, key: &str, found: &mut Vec<&'a Vec<Value>>) {
        match node {
            Value::Object(map) => {
                for (name, child) in map {
                    if name == key
                        && let Some(list) = child["enum"].as_array()
                    {
                        found.push(list);
                    }
                    enums(child, key, found);
                }
            }
            Value::Array(items) => items.iter().for_each(|item| enums(item, key, found)),
            _ => {}
        }
    }
    let openrpc: Value =
        serde_json::from_str(include_str!("../../../contracts/openrpc.json")).unwrap();
    let errors: Value = serde_json::from_str(include_str!(
        "../../../contracts/schemas/errors.schema.json"
    ))
    .unwrap();
    let ipc: Value = serde_json::from_str(include_str!(
        "../../../contracts/schemas/worker-ipc.schema.json"
    ))
    .unwrap();

    let error_codes = openrpc["x-error-codes"].as_array().unwrap();
    assert!(!error_codes.is_empty());
    assert!(
        error_codes
            .iter()
            .all(|entry| entry["code"] != -32026 && entry["name"] != "ControlSeized")
    );
    let error_names = errors["properties"].as_object().unwrap();
    assert!(!error_names.is_empty());
    assert!(!error_names.contains_key("ControlSeized"));
    assert!(error_names.values().all(|code| code["const"] != -32026));

    let schemas = &openrpc["components"]["schemas"];
    assert_eq!(
        schemas["RunState"]["enum"],
        serde_json::json!([
            "detached",
            "running",
            "halted",
            "recovering",
            "locked_up",
            "unknown"
        ])
    );
    assert_eq!(
        schemas["FlashResult"]["properties"]["outcome"]["enum"],
        serde_json::json!(["programmed", "verified", "verify_failed", "erased"])
    );

    for (key, dead) in [
        ("outcome", "uncertain"),
        ("outcome", "failed"),
        ("code", "watchpoint_not_set"),
    ] {
        let mut lists = Vec::new();
        enums(&ipc, key, &mut lists);
        assert!(!lists.is_empty(), "no worker `{key}` enum");
        for list in lists {
            assert!(!list.is_empty());
            assert!(
                !list.iter().any(|value| value == dead),
                "{dead} in a worker `{key}` enum"
            );
        }
    }
    // Inline outcome lists of flash result and operation summary
    // A move to $ref fails here
    let mut lists = Vec::new();
    enums(&openrpc, "outcome", &mut lists);
    assert_eq!(lists.len(), 2, "{lists:?}");
    for list in lists {
        assert!(!list.is_empty());
        assert!(
            !list
                .iter()
                .any(|value| value == "failed" || value == "uncertain"),
            "{list:?}"
        );
    }
}

#[test]
fn detached_replies_carry_the_detach_states() {
    let text = include_str!("../../../contracts/fixtures/worker_reply_detached.json");
    let typed: ReplyEnvelope = serde_json::from_str(text).unwrap();
    assert_eq!(
        typed.body,
        WorkerReply::Detached {
            initial_state: DetachState::Halted,
            resulting_state: DetachState::Unknown,
            reason: Some(WorkerDetachReason::ReleaseNotObserved),
            target_state_uncertain: TargetStateKnowledge::Uncertain,
        }
    );
    assert_eq!(
        serde_json::to_value(&typed).unwrap(),
        serde_json::from_str::<Value>(text).unwrap()
    );
    // hub-only reason does not parse in worker reply
    assert!(
        serde_json::from_str::<ReplyEnvelope>(include_str!(
            "../../../contracts/fixtures/neg_worker_detached_hub_reason.json"
        ))
        .is_err()
    );
}

// Attach transport values round-trip exactly, others do not parse
#[test]
fn an_attach_transport_outside_the_enum_does_not_parse() {
    for (text, transport) in [
        (
            include_str!("../../../contracts/fixtures/worker_cmd_attach.json"),
            TargetTransport::Swd,
        ),
        (
            include_str!("../../../contracts/fixtures/worker_cmd_attach_jtag.json"),
            TargetTransport::Jtag,
        ),
    ] {
        let typed: CommandEnvelope = serde_json::from_str(text).unwrap();
        assert!(
            matches!(&typed.body, WorkerCommand::Attach { transport: found, .. } if *found == Some(transport)),
            "{text}"
        );
        assert_eq!(
            serde_json::to_value(&typed).unwrap(),
            serde_json::from_str::<Value>(text).unwrap()
        );
        assert_eq!(
            Value::from(transport.as_str()),
            serde_json::to_value(transport).unwrap()
        );
    }
    for text in [
        include_str!("../../../contracts/fixtures/neg_worker_cmd_attach_transport_case.json"),
        include_str!("../../../contracts/fixtures/neg_worker_cmd_attach_transport_auto.json"),
    ] {
        assert!(
            serde_json::from_str::<CommandEnvelope>(text).is_err(),
            "{text}"
        );
    }
}

// Image formats and flash regions round-trip
// Lists match OpenRPC contract and worker IPC schema exactly
#[test]
fn image_formats_and_flash_regions_match_the_contract() {
    fn names<T: Serialize>(values: &[T]) -> Value {
        Value::Array(
            values
                .iter()
                .map(|value| serde_json::to_value(value).unwrap())
                .collect(),
        )
    }
    for format in ImageFormat::ALL {
        let wire = serde_json::to_value(format).unwrap();
        assert_eq!(serde_json::from_value::<ImageFormat>(wire).unwrap(), format);
    }
    for region in FlashRegion::ALL {
        let wire = serde_json::to_value(region).unwrap();
        assert_eq!(serde_json::from_value::<FlashRegion>(wire).unwrap(), region);
    }
    let contract = frozen_openrpc();
    let format = contract["methods"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["name"] == "flash.program")
        .unwrap()["params"][0]["schema"]["properties"]["format"]["enum"]
        .clone();
    assert_eq!(format, names(&ImageFormat::ALL));
    assert_eq!(
        contract["components"]["schemas"]["FlashRegionKind"]["enum"],
        names(&FlashRegion::ALL)
    );
    let ipc: Value = serde_json::from_str(include_str!(
        "../../../contracts/schemas/worker-ipc.schema.json"
    ))
    .unwrap();
    let command = |name: &str, field: &str| {
        ipc["$defs"]["command"]["oneOf"]
            .as_array()
            .unwrap()
            .iter()
            .find(|variant| variant["properties"]["command"]["const"] == name)
            .unwrap()["properties"][field]["enum"]
            .clone()
    };
    assert_eq!(command("flash_program", "format"), names(&ImageFormat::ALL));
    assert_eq!(command("flash_erase", "region"), names(&FlashRegion::ALL));
}

// Access widths match OpenRPC and worker IPC lists and round-trip
// Both memory methods and operation summary, others refused
#[test]
fn access_widths_match_the_contract() {
    let widths = [AccessWidth::Bits8, AccessWidth::Bits16, AccessWidth::Bits32];
    let wire = Value::Array(
        widths
            .iter()
            .map(|width| serde_json::to_value(width).unwrap())
            .collect(),
    );
    assert_eq!(wire, serde_json::json!([8, 16, 32]));
    for (width, bytes) in widths.into_iter().zip([1, 2, 4]) {
        assert_eq!(width.bytes(), bytes);
        assert_eq!(width.bits(), bytes * 8);
        assert_eq!(u64::from(width), width.bits());
        assert_eq!(AccessWidth::try_from(width.bits()), Ok(width));
        let text = serde_json::to_value(width).unwrap();
        assert_eq!(serde_json::from_value::<AccessWidth>(text).unwrap(), width);
    }
    for other in [0, 1, 4, 7, 24, 64] {
        assert_eq!(AccessWidth::try_from(other), Err(UnknownAccessWidth(other)));
        let refused = serde_json::from_value::<AccessWidth>(Value::from(other)).unwrap_err();
        assert_eq!(
            refused.to_string(),
            format!("access width {other} is not 8, 16 or 32")
        );
    }
    assert!(serde_json::from_value::<AccessWidth>(Value::from("16")).is_err());
    assert!(serde_json::from_value::<AccessWidth>(Value::Null).is_err());

    let contract = frozen_openrpc();
    for method in ["debug.read_memory", "debug.write_memory"] {
        let schema = contract["methods"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["name"] == method)
            .unwrap()["params"][0]["schema"]
            .clone();
        assert_eq!(
            schema["properties"]["access_width"]["enum"], wire,
            "{method}"
        );
        let required = schema["required"].as_array().cloned().unwrap_or_default();
        assert!(!required.contains(&Value::from("access_width")), "{method}");
    }
    let summary = &contract["components"]["schemas"]["OperationSummary"];
    assert_eq!(summary["properties"]["access_width"]["enum"], wire);
    let required = summary["required"].as_array().cloned().unwrap_or_default();
    assert!(!required.contains(&Value::from("access_width")));
    let ipc: Value = serde_json::from_str(include_str!(
        "../../../contracts/schemas/worker-ipc.schema.json"
    ))
    .unwrap();
    for name in ["read_memory", "write_memory"] {
        let variant = ipc["$defs"]["command"]["oneOf"]
            .as_array()
            .unwrap()
            .iter()
            .find(|variant| variant["properties"]["command"]["const"] == name)
            .unwrap()
            .clone();
        assert_eq!(
            variant["properties"]["access_width"]["enum"], wire,
            "{name}"
        );
        let required = variant["required"].as_array().cloned().unwrap_or_default();
        assert!(!required.contains(&Value::from("access_width")), "{name}");
    }
}

// No width, no access_width key, as in pre-width worker command
// With width the key is the integer
#[test]
fn memory_commands_carry_the_width_only_when_given() {
    let read = |access_width| WorkerCommand::ReadMemory {
        address: 0x2000_0000,
        length: 4,
        access_width,
    };
    let write = |access_width| WorkerCommand::WriteMemory {
        address: 0x2000_0000,
        data: vec![1, 2, 3, 4],
        access_width,
    };
    for command in [read(None), write(None)] {
        let wire = serde_json::to_value(&command).unwrap();
        assert!(wire.get("access_width").is_none(), "{wire}");
        assert_eq!(
            serde_json::from_value::<WorkerCommand>(wire).unwrap(),
            command
        );
    }
    for command in [
        read(Some(AccessWidth::Bits16)),
        write(Some(AccessWidth::Bits16)),
    ] {
        let wire = serde_json::to_value(&command).unwrap();
        assert_eq!(wire["access_width"], Value::from(16), "{wire}");
        assert_eq!(
            serde_json::from_value::<WorkerCommand>(wire).unwrap(),
            command
        );
    }
    let params = DebugReadMemoryParams {
        session_id: FIXTURE_SESSION,
        address: 0x2000_0000,
        length: 4,
        access_width: None,
    };
    assert!(
        serde_json::to_value(&params)
            .unwrap()
            .get("access_width")
            .is_none()
    );
    let params = DebugWriteMemoryParams {
        session_id: FIXTURE_SESSION,
        client_id: Some("cli".into()),
        address: 0x2000_0000,
        data: vec![1, 2],
        access_width: None,
    };
    assert!(
        serde_json::to_value(&params)
            .unwrap()
            .get("access_width")
            .is_none()
    );
}

// Breakpoint kinds and watch accesses round-trip
// Lists match OpenRPC contract and worker IPC schema exactly
#[test]
fn breakpoint_kinds_and_watch_accesses_match_the_contract() {
    fn names<T: Serialize>(values: &[T]) -> Value {
        Value::Array(
            values
                .iter()
                .map(|value| serde_json::to_value(value).unwrap())
                .collect(),
        )
    }
    for kind in BreakpointKind::ALL {
        let wire = serde_json::to_value(kind).unwrap();
        assert_eq!(
            serde_json::from_value::<BreakpointKind>(wire).unwrap(),
            kind
        );
    }
    for access in WatchAccess::ALL {
        let wire = serde_json::to_value(access).unwrap();
        assert_eq!(serde_json::from_value::<WatchAccess>(wire).unwrap(), access);
    }
    let contract = frozen_openrpc();
    let param = |method: &str, name: &str| {
        contract["methods"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["name"] == method)
            .unwrap()["params"][0]["schema"]["properties"][name]["enum"]
            .clone()
    };
    assert_eq!(
        param("debug.set_breakpoint", "kind"),
        names(&BreakpointKind::ALL)
    );
    assert_eq!(
        param("debug.set_watchpoint", "access"),
        names(&WatchAccess::ALL)
    );
    let ipc: Value = serde_json::from_str(include_str!(
        "../../../contracts/schemas/worker-ipc.schema.json"
    ))
    .unwrap();
    let command = |name: &str, field: &str| {
        ipc["$defs"]["command"]["oneOf"]
            .as_array()
            .unwrap()
            .iter()
            .find(|variant| variant["properties"]["command"]["const"] == name)
            .unwrap()["properties"][field]["enum"]
            .clone()
    };
    assert_eq!(
        command("breakpoint_set", "kind"),
        names(&BreakpointKind::ALL)
    );
    assert_eq!(
        command("watchpoint_set", "access"),
        names(&WatchAccess::ALL)
    );
}

// Probe access words match contract
#[test]
fn probe_access_words_match_the_contract() {
    for access in ProbeAccess::ALL {
        let wire = serde_json::to_value(access).unwrap();
        assert_eq!(serde_json::from_value::<ProbeAccess>(wire).unwrap(), access);
    }
    let names: Vec<Value> = ProbeAccess::ALL
        .iter()
        .map(|access| serde_json::to_value(access).unwrap())
        .collect();
    let contract = frozen_openrpc();
    let field = &contract["components"]["schemas"]["ProbeIdentity"]["properties"]["access"];
    assert_eq!(field["enum"], Value::Array(names));
}

// Each worker error code has one wire name (as_str)
// Worker IPC schema lists exactly these on both replies with a code
#[test]
fn worker_error_codes_match_the_contract() {
    let names: Vec<Value> = WorkerErrorCode::ALL
        .iter()
        .map(|code| serde_json::to_value(code).unwrap())
        .collect();
    let distinct: std::collections::BTreeSet<&str> = WorkerErrorCode::ALL
        .iter()
        .map(|code| code.as_str())
        .collect();
    assert_eq!(distinct.len(), WorkerErrorCode::ALL.len());
    for code in WorkerErrorCode::ALL {
        assert_eq!(
            serde_json::to_value(code).unwrap(),
            Value::from(code.as_str())
        );
        assert_eq!(
            serde_json::from_value::<WorkerErrorCode>(Value::from(code.as_str())).unwrap(),
            code
        );
    }
    // ALL in wire-name order, new variant takes its sorted index
    // Wire uses names only, so later indexes may move up
    let position = |code: WorkerErrorCode| match code {
        WorkerErrorCode::AccessFault => 0,
        WorkerErrorCode::AlreadyAttached => 1,
        WorkerErrorCode::AmbiguousMainFlash => 2,
        WorkerErrorCode::BreakpointCleanupFailed => 3,
        WorkerErrorCode::CoreNotHalted => 4,
        WorkerErrorCode::CoreStateUnknown => 5,
        WorkerErrorCode::FlashEraseFailed => 6,
        WorkerErrorCode::FlashFailed => 7,
        WorkerErrorCode::FlashGateRejected => 8,
        WorkerErrorCode::ImageStagingFailed => 9,
        WorkerErrorCode::InvalidDebugInfo => 10,
        WorkerErrorCode::InvalidImageEncoding => 11,
        WorkerErrorCode::InvalidWorkerState => 12,
        WorkerErrorCode::NoDebugInfo => 13,
        WorkerErrorCode::NotAttached => 14,
        WorkerErrorCode::ProbeBusy => 15,
        WorkerErrorCode::ProbeDisconnected => 16,
        WorkerErrorCode::ProbeFailed => 17,
        WorkerErrorCode::ProbeOpenFailed => 18,
        WorkerErrorCode::ProbeSelectionRequired => 19,
        WorkerErrorCode::ReadFailed => 20,
        WorkerErrorCode::RttAmbiguous => 21,
        WorkerErrorCode::RttChannelMissing => 22,
        WorkerErrorCode::RttCorrupted => 23,
        WorkerErrorCode::RttNotAttached => 24,
        WorkerErrorCode::RttNotFound => 25,
        WorkerErrorCode::TargetAttachFailed => 26,
        WorkerErrorCode::TargetLocked => 27,
        WorkerErrorCode::TargetLost => 28,
        WorkerErrorCode::TargetNotDetected => 29,
        WorkerErrorCode::TargetOperationFailed => 30,
        WorkerErrorCode::TransportMismatch => 31,
        WorkerErrorCode::TransportSelectFailed => 32,
        WorkerErrorCode::TransportUnknown => 33,
        WorkerErrorCode::UnsupportedAccessWidth => 34,
        WorkerErrorCode::UnsupportedFlashRegion => 35,
        WorkerErrorCode::UnsupportedOperation => 36,
        WorkerErrorCode::UnsupportedSpeed => 37,
        WorkerErrorCode::WatchpointCleanupFailed => 38,
        WorkerErrorCode::WatchpointRefused => 39,
        WorkerErrorCode::WatchpointUnitsExhausted => 40,
    };
    for (index, code) in WorkerErrorCode::ALL.iter().enumerate() {
        assert_eq!(position(*code), index, "{code:?}");
    }
    let ipc: Value = serde_json::from_str(include_str!(
        "../../../contracts/schemas/worker-ipc.schema.json"
    ))
    .unwrap();
    for reply in ["error", "write_fault", "read_fault"] {
        let variant = ipc["$defs"]["reply"]["oneOf"]
            .as_array()
            .unwrap()
            .iter()
            .find(|variant| variant["properties"]["reply"]["const"] == reply)
            .unwrap();
        assert_eq!(
            variant["properties"]["code"]["enum"],
            Value::Array(names.clone()),
            "{reply}"
        );
    }
}

// Error fixtures round-trip exactly through typed replies
// Unknown code or non-bool certainty does not parse
#[test]
fn typed_error_replies_round_trip_and_reject_what_the_contract_does_not_list() {
    for (text, expected) in [
        (
            include_str!("../../../contracts/fixtures/worker_reply_error.json"),
            WorkerReply::Error {
                code: WorkerErrorCode::TargetOperationFailed,
                message: "child exited during program".into(),
                target_state_uncertain: TargetStateKnowledge::Uncertain,
                flash_unchanged: false,
                verify_effect: None,
            },
        ),
        (
            include_str!("../../../contracts/fixtures/worker_reply_write_fault.json"),
            WorkerReply::WriteFault {
                code: WorkerErrorCode::AccessFault,
                message: "write faulted at 0x20000010".into(),
                target_state_uncertain: TargetStateKnowledge::Known,
                address: 0x2000_0010,
                completed_bytes: 16,
            },
        ),
        (
            include_str!("../../../contracts/fixtures/worker_reply_read_fault.json"),
            WorkerReply::ReadFault {
                code: WorkerErrorCode::AccessFault,
                message: "read faulted at 0x20000400".into(),
                target_state_uncertain: TargetStateKnowledge::Known,
                address: 0x2000_0400,
            },
        ),
    ] {
        let typed: ReplyEnvelope = serde_json::from_str(text).unwrap();
        assert_eq!(typed.body, expected);
        assert_eq!(
            serde_json::to_value(&typed).unwrap(),
            serde_json::from_str::<Value>(text).unwrap()
        );
    }
    let unknown =
        include_str!("../../../contracts/fixtures/neg_worker_reply_error_unknown_code.json");
    assert!(serde_json::from_str::<ReplyEnvelope>(unknown).is_err());
    let mut yes: Value = serde_json::from_str(include_str!(
        "../../../contracts/fixtures/worker_reply_error.json"
    ))
    .unwrap();
    yes["body"]["target_state_uncertain"] = Value::from("yes");
    assert!(serde_json::from_value::<ReplyEnvelope>(yes).is_err());
    assert_eq!(
        TargetStateKnowledge::from(true),
        TargetStateKnowledge::Uncertain
    );
    assert_eq!(
        TargetStateKnowledge::from(false),
        TargetStateKnowledge::Known
    );
    assert!(bool::from(TargetStateKnowledge::Uncertain));
    assert!(!TargetStateKnowledge::Known.is_uncertain());
}

// Below 1.0 peer must match major and minor
// Version must be exactly three numbers
#[test]
fn api_compatibility_follows_the_caret_rule() {
    assert_eq!(RPC_API_VERSION, "0.4.0");
    for (version, compatible) in [
        ("0.4.0", true),
        ("0.4.7", true),
        ("1.0.0", false),
        ("0.5.0", false),
        ("0.3.0", false),
        ("0.2.0", false),
        ("0.1.0", false),
        ("0.0.9", false),
        ("", false),
        ("garbage", false),
        ("0.1", false),
        ("0.1.0.0", false),
        ("0.1.x", false),
        ("0.1.0-rc1", false),
        ("0.+1.0", false),
        ("00.1.0", false),
        ("0.01.0", false),
        ("0.1.01", false),
        ("0.1.00", false),
        (" 0.1.0", false),
    ] {
        assert_eq!(api_compatible(version), compatible, "{version:?}");
    }
}

// Rust enums match generated schema lists exactly
#[test]
fn detach_states_and_reasons_match_the_contract() {
    fn names<T: Serialize>(values: &[T]) -> Vec<Value> {
        values
            .iter()
            .map(|value| serde_json::to_value(value).unwrap())
            .collect()
    }
    let schemas = &frozen_openrpc()["components"]["schemas"];
    let states = [
        DetachState::Running,
        DetachState::Halted,
        DetachState::LockedUp,
        DetachState::Unknown,
    ];
    assert_eq!(schemas["DetachState"]["enum"], Value::Array(names(&states)));
    let worker = [
        WorkerDetachReason::ResumeFailed,
        WorkerDetachReason::StateReadFailed,
        WorkerDetachReason::ReleaseStepFailed,
        WorkerDetachReason::ReleaseNotObserved,
    ];
    let mut reasons: Vec<DetachResultReason> = worker.iter().map(|&reason| reason.into()).collect();
    reasons.extend([
        DetachResultReason::SessionRecovering,
        DetachResultReason::SessionLost,
        DetachResultReason::ReattachFailed,
        DetachResultReason::TransportLoss,
        DetachResultReason::CommandOutcomeUnknown,
        DetachResultReason::OperationCancelled,
        DetachResultReason::OperationTimeout,
        DetachResultReason::WorkerCrashed,
        DetachResultReason::QueueFull,
    ]);
    assert_eq!(
        schemas["DetachResultReason"]["enum"],
        Value::Array(names(&reasons))
    );
    // Worker reason keeps its name in opi-hub vocabulary
    assert_eq!(names(&worker), names(&reasons[..worker.len()]));
    let ipc: Value = serde_json::from_str(include_str!(
        "../../../contracts/schemas/worker-ipc.schema.json"
    ))
    .unwrap();
    let detached = ipc["$defs"]["reply"]["oneOf"]
        .as_array()
        .unwrap()
        .iter()
        .find(|variant| variant["properties"]["reply"]["const"] == "detached")
        .unwrap();
    assert_eq!(
        detached["properties"]["reason"]["enum"],
        Value::Array(names(&worker))
    );
    assert_eq!(
        detached["properties"]["initial_state"]["enum"],
        Value::Array(names(&states))
    );
}

#[test]
fn timing_is_enabled_only_by_an_explicit_one() {
    assert!(timing_enabled_by(Some(std::ffi::OsStr::new("1"))));
    for off in [None, Some(""), Some("0"), Some("true"), Some("yes")] {
        assert!(!timing_enabled_by(off.map(std::ffi::OsStr::new)), "{off:?}");
    }
}

#[test]
fn the_timing_clock_reads_milliseconds_since_the_unix_epoch() {
    let before = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis();
    let clock = timing_clock_ms();
    let after = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis();
    assert!(
        before <= clock && clock <= after,
        "{before} {clock} {after}"
    );
}

#[test]
fn target_resolve_params_are_closed_and_transport_is_optional() {
    let parse = |value: Value| serde_json::from_value::<TargetResolveParams>(value);
    assert_eq!(
        parse(serde_json::json!({"probe": "p"})).unwrap(),
        TargetResolveParams {
            probe: "p".into(),
            transport: None
        }
    );
    assert_eq!(
        parse(serde_json::json!({"probe": "p", "transport": null}))
            .unwrap()
            .transport,
        None
    );
    assert_eq!(
        parse(serde_json::json!({"probe": "p", "transport": "jtag"}))
            .unwrap()
            .transport,
        Some(TargetTransport::Jtag)
    );
    for bad in [
        serde_json::json!({}),
        serde_json::json!({"probe": 7}),
        serde_json::json!({"probe": "p", "transport": "SWD"}),
        serde_json::json!({"probe": "p", "target": "STM32F072RB"}),
    ] {
        assert!(parse(bad.clone()).is_err(), "{bad}");
    }
}

#[test]
fn target_identity_matches_the_frozen_schema() {
    let contract = frozen_openrpc();
    let schemas = &contract["components"]["schemas"];
    let schema = &schemas["TargetIdentity"];
    let sample = TargetIdentity {
        probe_rs_target: "T".into(),
        transport: TargetTransport::Swd.into(),
        provenance: TargetProvenance::User,
        identity_confidence: Some(IdentityConfidence::Explicit),
        identity_warning: Some(IdentityWarning::IdentityUnverified),
    };
    let encoded = serde_json::to_value(&sample).unwrap();
    let mut keys: Vec<String> = encoded.as_object().unwrap().keys().cloned().collect();
    keys.sort();
    let mut properties: Vec<String> = schema["properties"]
        .as_object()
        .unwrap()
        .keys()
        .cloned()
        .collect();
    properties.sort();
    assert_eq!(keys, properties);
    assert_eq!(
        serde_json::from_value::<TargetIdentity>(encoded).unwrap(),
        sample
    );
    assert_eq!(
        wire_names(&[IdentityConfidence::Explicit, IdentityConfidence::Resolved]),
        schema_strings(&schema["properties"]["identity_confidence"]["enum"])
    );
    assert_eq!(
        wire_names(&[
            IdentityWarning::IdentityUnverified,
            IdentityWarning::CoreMismatch
        ]),
        schema_strings(&schema["properties"]["identity_warning"]["enum"])
    );
    for (fixture, warning) in [
        (
            include_str!("../../../contracts/fixtures/res_session_attach.json"),
            None,
        ),
        (
            include_str!("../../../contracts/fixtures/res_session_attach_identity_unverified.json"),
            Some(IdentityWarning::IdentityUnverified),
        ),
    ] {
        let status: Value = serde_json::from_str(fixture).unwrap();
        let target = &status["result"]["status"]["target"];
        let parsed: TargetIdentity = serde_json::from_value(target.clone()).unwrap();
        assert_eq!(parsed.identity_warning, warning);
        assert_eq!(&serde_json::to_value(&parsed).unwrap(), target);
    }
    let mut unknown = serde_json::to_value(&sample).unwrap();
    unknown["identity_warning"] = "unverified".into();
    assert_eq!(
        serde_json::from_value::<TargetIdentity>(unknown)
            .unwrap()
            .identity_warning,
        Some(IdentityWarning::Unknown("unverified".into()))
    );
}

#[test]
fn detect_and_resolve_fixtures_round_trip_through_the_typed_values() {
    let fixture = |text: &str| serde_json::from_str::<Value>(text).unwrap();
    let command = fixture(include_str!(
        "../../../contracts/fixtures/worker_cmd_detect.json"
    ));
    let typed: CommandEnvelope = serde_json::from_value(command.clone()).unwrap();
    assert!(
        matches!(typed.body, WorkerCommand::Detect { .. }),
        "not detect: {typed:?}"
    );
    assert_eq!(serde_json::to_value(&typed).unwrap(), command);
    let reply = fixture(include_str!(
        "../../../contracts/fixtures/worker_reply_detected.json"
    ));
    let typed: ReplyEnvelope = serde_json::from_value(reply.clone()).unwrap();
    assert!(
        matches!(typed.body, WorkerReply::Detected { .. }),
        "not detected: {typed:?}"
    );
    assert_eq!(serde_json::to_value(&typed).unwrap(), reply);
    let request = fixture(include_str!(
        "../../../contracts/fixtures/req_target_resolve.json"
    ));
    let params: TargetResolveParams = serde_json::from_value(request["params"].clone()).unwrap();
    assert_eq!(params.transport, Some(TargetTransport::Swd));
    let response = fixture(include_str!(
        "../../../contracts/fixtures/res_target_resolve.json"
    ));
    let identity: TargetIdentity = serde_json::from_value(response["result"].clone()).unwrap();
    assert_eq!(serde_json::to_value(&identity).unwrap(), response["result"]);
    let negative = fixture(include_str!(
        "../../../contracts/fixtures/neg_target_resolve_transport.json"
    ));
    assert!(serde_json::from_value::<TargetResolveParams>(negative["params"].clone()).is_err());
}

fn worker_fixture(text: &str) -> Value {
    serde_json::from_str(text).unwrap()
}

// Flash words parse only inside contract lists
// Outcome or stage outside its four refused at parse
#[test]
fn flash_outcomes_and_stages_parse_only_inside_the_contract_words() {
    let outcomes = [
        FlashOutcome::Programmed,
        FlashOutcome::Verified,
        FlashOutcome::VerifyFailed,
        FlashOutcome::Erased,
    ];
    assert_eq!(
        wire_names(&outcomes),
        ["erased", "programmed", "verified", "verify_failed"]
    );
    let stages = [
        FlashStage::Fill,
        FlashStage::Erase,
        FlashStage::Program,
        FlashStage::Verify,
    ];
    assert_eq!(wire_names(&stages), ["erase", "fill", "program", "verify"]);
    for outcome in ["completed", "exploded", "failed"] {
        let reply = serde_json::json!({"reply": "flash_result", "bytes_written": 0, "outcome": outcome, "restarted": false});
        assert!(
            serde_json::from_value::<WorkerReply>(reply).is_err(),
            "{outcome}"
        );
    }
    for stage in ["done", "Program"] {
        let reply = serde_json::json!({"reply": "flash_progress", "stage": stage, "bytes_done": 0, "total_bytes": 0});
        assert!(
            serde_json::from_value::<WorkerReply>(reply).is_err(),
            "{stage}"
        );
    }
}

// Flash result restarted member: required boolean
// Fixture reads, missing, null, string or number refused
#[test]
fn a_flash_result_says_whether_the_core_restarted() {
    let fixture = worker_fixture(include_str!(
        "../../../contracts/fixtures/worker_reply_flash_result.json"
    ));
    let reply: ReplyEnvelope = serde_json::from_value(fixture.clone()).unwrap();
    assert_eq!(reply.version, WORKER_IPC_VERSION);
    assert_eq!(
        reply.body,
        WorkerReply::FlashResult {
            bytes_written: 4096,
            outcome: FlashOutcome::Verified,
            restarted: true,
            rtt_control_block: Some(0x2000_0000),
            lowest_address: Some(0x0800_0000),
            warnings: Vec::new(),
            reset_halted: false,
            verify_effect: None,
        }
    );
    assert_eq!(serde_json::to_value(&reply).unwrap(), fixture);
    let body = fixture["body"].clone();
    // No block: member left out, not written as null
    let mut absent = body.clone();
    absent.as_object_mut().unwrap().remove("rtt_control_block");
    let read: WorkerReply = serde_json::from_value(absent.clone()).unwrap();
    assert!(
        matches!(
            read,
            WorkerReply::FlashResult {
                rtt_control_block: None,
                ..
            }
        ),
        "{read:?}"
    );
    assert_eq!(serde_json::to_value(&read).unwrap(), absent);
    for restarted in [false, true] {
        let mut read = body.clone();
        read["restarted"] = restarted.into();
        assert!(
            matches!(
                serde_json::from_value::<WorkerReply>(read),
                Ok(WorkerReply::FlashResult { restarted: got, .. }) if got == restarted
            ),
            "{restarted}"
        );
    }
    let mut missing = body.clone();
    missing.as_object_mut().unwrap().remove("restarted");
    for refused in [
        missing,
        serde_json::json!({"reply": "flash_result", "bytes_written": 0, "outcome": "verified", "restarted": null}),
        serde_json::json!({"reply": "flash_result", "bytes_written": 0, "outcome": "verified", "restarted": "true"}),
        serde_json::json!({"reply": "flash_result", "bytes_written": 0, "outcome": "verified", "restarted": 1}),
    ] {
        assert!(
            serde_json::from_value::<WorkerReply>(refused.clone()).is_err(),
            "{refused}"
        );
    }
}

// Progress, cancel and cancelled fixtures round-trip
// Only progress is interim, sent by the two flash commands only
#[test]
fn progress_and_cancel_fixtures_round_trip() {
    for text in [
        include_str!("../../../contracts/fixtures/worker_reply_flash_progress.json"),
        include_str!("../../../contracts/fixtures/worker_reply_cancel_ack.json"),
        include_str!("../../../contracts/fixtures/worker_reply_cancelled.json"),
    ] {
        let fixture = worker_fixture(text);
        let reply: ReplyEnvelope = serde_json::from_value(fixture.clone()).unwrap();
        assert_eq!(reply.version, WORKER_IPC_VERSION);
        assert_eq!(serde_json::to_value(&reply).unwrap(), fixture);
        assert_eq!(
            reply.body.is_interim(),
            matches!(reply.body, WorkerReply::FlashProgress { .. })
        );
    }
    let flash = |text| serde_json::from_value::<CommandEnvelope>(worker_fixture(text)).unwrap();
    assert!(
        flash(include_str!(
            "../../../contracts/fixtures/worker_cmd_flash_program.json"
        ))
        .body
        .is_flash()
    );
    assert!(
        flash(include_str!(
            "../../../contracts/fixtures/worker_cmd_flash_erase.json"
        ))
        .body
        .is_flash()
    );
    assert!(
        !flash(include_str!(
            "../../../contracts/fixtures/worker_cmd_cancel.json"
        ))
        .body
        .is_flash()
    );
    assert!(
        !flash(include_str!(
            "../../../contracts/fixtures/worker_cmd_read_memory.json"
        ))
        .body
        .is_flash()
    );
}

// GDB range erase and program over erased ranges round-trip
// Program without skip_erase writes no such field
#[test]
fn the_range_erase_and_skip_erase_fixtures_round_trip() {
    let command = |text| {
        let fixture = worker_fixture(text);
        let envelope: CommandEnvelope = serde_json::from_value(fixture.clone()).unwrap();
        assert_eq!(envelope.version, WORKER_IPC_VERSION);
        assert_eq!(serde_json::to_value(&envelope).unwrap(), fixture);
        envelope.body
    };
    let erase = command(include_str!(
        "../../../contracts/fixtures/worker_cmd_flash_erase_range.json"
    ));
    assert_eq!(
        erase,
        WorkerCommand::FlashEraseRange {
            address: 0x0800_0000,
            length: 2048
        }
    );
    assert!(erase.is_flash() && erase.stops_on_cancel() && erase.ends_rtt_handle());
    let skip_erase = |body: &WorkerCommand| match body {
        WorkerCommand::FlashProgram { skip_erase, .. } => *skip_erase,
        other => panic!("{other:?}"),
    };
    let over_erased = command(include_str!(
        "../../../contracts/fixtures/worker_cmd_flash_program_skip_erase.json"
    ));
    assert!(skip_erase(&over_erased));
    let plain = command(include_str!(
        "../../../contracts/fixtures/worker_cmd_flash_program.json"
    ));
    assert!(!skip_erase(&plain));
}

// Memory data is base64 both ways, fixtures round-trip
// Number array or non-base64 string refused
#[test]
fn memory_data_is_base64_on_the_wire() {
    let bytes = vec![0xDE, 0xAD, 0xBE, 0xEF];
    let write = worker_fixture(include_str!(
        "../../../contracts/fixtures/worker_cmd_write_memory.json"
    ));
    let command: CommandEnvelope = serde_json::from_value(write.clone()).unwrap();
    assert!(matches!(&command.body, WorkerCommand::WriteMemory { data, .. } if *data == bytes));
    assert_eq!(serde_json::to_value(&command).unwrap(), write);
    let read = worker_fixture(include_str!(
        "../../../contracts/fixtures/worker_reply_memory.json"
    ));
    let reply: ReplyEnvelope = serde_json::from_value(read.clone()).unwrap();
    assert!(matches!(&reply.body, WorkerReply::Memory { data, .. } if *data == bytes));
    assert_eq!(serde_json::to_value(&reply).unwrap(), read);
    for data in [
        serde_json::json!([222, 173, 190, 239]),
        serde_json::json!("not base64!"),
    ] {
        let mut command = write.clone();
        command["body"]["data"] = data.clone();
        assert!(
            serde_json::from_value::<CommandEnvelope>(command).is_err(),
            "{data}"
        );
        let mut reply = read.clone();
        reply["body"]["data"] = data.clone();
        assert!(
            serde_json::from_value::<ReplyEnvelope>(reply).is_err(),
            "{data}"
        );
    }
}

// Flash idle clock shared by opi-hub and worker runtime
const IDLE: Duration = Duration::from_secs(6);
const REPORT_EVERY: Duration = Duration::from_millis(100);
// Rising flash driven this far past flash class
const FAR_PAST: u32 = 4;

fn clock(sent: Instant) -> IdleClock {
    IdleClock::new(sent, IDLE)
}

#[test]
fn only_forward_progress_moves_the_idle_deadline() {
    let sent = Instant::now();
    let mut clock = clock(sent);
    let at = |ms| sent + Duration::from_millis(ms);
    assert!(clock.report(FlashStage::Fill, 0, at(100)));
    assert!(clock.report(FlashStage::Fill, 1, at(200)));
    assert!(clock.report(FlashStage::Erase, 0, at(300)));
    assert!(clock.report(FlashStage::Erase, 64, at(400)));
    assert_eq!(clock.deadline(), at(400) + IDLE);
    assert!(!clock.report(FlashStage::Erase, 64, at(500)));
    assert!(!clock.report(FlashStage::Erase, 32, at(600)));
    assert_eq!(clock.deadline(), at(400) + IDLE);
    assert!(clock.report(FlashStage::Program, 0, at(700)));
    assert_eq!(clock.deadline(), at(700) + IDLE);
}

#[test]
fn progress_far_past_the_flash_class_never_times_out() {
    let sent = Instant::now();
    let mut clock = clock(sent);
    let mut now = sent;
    let mut bytes = 0;
    while now < sent + IDLE * FAR_PAST {
        now += REPORT_EVERY;
        bytes += 1;
        assert!(clock.report(FlashStage::Program, bytes, now));
        assert_eq!(clock.deadline(), now + IDLE);
    }
}

#[test]
fn with_no_report_the_idle_deadline_runs_from_the_send() {
    let sent = Instant::now();
    assert_eq!(clock(sent).deadline(), sent + IDLE);
}

// Forward rule only: first report, any other stage, more bytes
// Earlier stage counts, same or fewer bytes do not
#[test]
fn only_a_new_stage_or_more_bytes_moves_the_idle_deadline() {
    let start = Instant::now();
    let at = |ms| start + Duration::from_millis(ms);
    let mut clock = IdleClock::new(start, IDLE);
    assert!(
        clock.report(FlashStage::Erase, 8, at(10)),
        "the first report"
    );
    assert!(
        !clock.report(FlashStage::Erase, 8, at(20)),
        "the same bytes"
    );
    assert!(!clock.report(FlashStage::Erase, 4, at(30)), "fewer bytes");
    assert_eq!(clock.deadline(), at(10) + IDLE);
    assert!(clock.report(FlashStage::Erase, 9, at(40)), "one byte more");
    assert!(clock.report(FlashStage::Program, 0, at(50)), "a new stage");
    assert!(
        clock.report(FlashStage::Erase, 0, at(60)),
        "an earlier stage"
    );
    assert_eq!(clock.deadline(), at(60) + IDLE);
    assert!(
        !clock.report(FlashStage::Erase, 0, at(70)),
        "the same again"
    );
    assert_eq!(clock.deadline(), at(60) + IDLE);
}

fn fixture(text: &str) -> Value {
    serde_json::from_str(text).unwrap()
}

include!("../tests/support/fixtures.rs");

// Calls table holds every typed method in table order
// Each marker names its contract method and types
#[test]
fn the_calls_table_holds_every_typed_method_in_table_order() {
    assert_eq!(
        crate::call::CALLS,
        &[
            Method::HubStatus,
            Method::HubNegotiate,
            Method::HubStop,
            Method::TargetList,
            Method::TargetSearch,
            Method::TargetResolve,
            Method::ProbeList,
            Method::ProbeVtref,
            Method::ProbeTemperature,
            Method::SessionAttach,
            Method::SessionDetach,
            Method::SessionList,
            Method::SessionStatus,
            Method::SessionCapabilities,
            Method::SessionSubscribe,
            Method::SessionAcquireControl,
            Method::SessionReleaseControl,
            Method::SessionForceControl,
            Method::DebugHalt,
            Method::DebugRun,
            Method::DebugStep,
            Method::DebugReset,
            Method::DebugResetHalt,
            Method::DebugListRegisters,
            Method::DebugReadRegister,
            Method::DebugWriteRegister,
            Method::DebugReadMemory,
            Method::DebugWriteMemory,
            Method::DebugSetBreakpoint,
            Method::DebugClearBreakpoint,
            Method::DebugSetWatchpoint,
            Method::DebugClearWatchpoint,
            Method::DebugLoadDebugInfo,
            Method::DebugStackTrace,
            Method::FlashProgram,
            Method::FlashVerify,
            Method::FlashErase,
            Method::GdbInfo,
            Method::RttSubscribe,
            Method::RttUnsubscribe,
            Method::RttRead,
            Method::RttWrite,
            Method::UploadCreate,
            Method::UploadAppend,
            Method::UploadDiscard,
            Method::SemihostingRead,
        ]
    );
    for ((method, params, result), name, want_params, want_result) in hub_and_target_calls() {
        assert_eq!(method.name(), name);
        assert_eq!(params, want_params, "{name} params");
        assert_eq!(result, want_result, "{name} result");
    }
    for ((method, params, result), name, want_params, want_result) in session_calls() {
        assert_eq!(method.name(), name);
        assert_eq!(params, want_params, "{name} params");
        assert_eq!(result, want_result, "{name} result");
    }
    for ((method, params, result), name, want_params, want_result) in debug_and_flash_calls() {
        assert_eq!(method.name(), name);
        assert_eq!(params, want_params, "{name} params");
        assert_eq!(result, want_result, "{name} result");
    }
    let (method, params, result) = call_types::<DebugLoadDebugInfo>();
    assert_eq!(method.name(), "debug.load_debug_info");
    assert_eq!(params, std::any::TypeId::of::<DebugLoadDebugInfoParams>());
    assert_eq!(result, std::any::TypeId::of::<DebugLoadDebugInfoResult>());
    let (method, params, result) = call_types::<FlashVerify>();
    assert_eq!(method.name(), "flash.verify");
    assert_eq!(params, std::any::TypeId::of::<FlashVerifyParams>());
    assert_eq!(result, std::any::TypeId::of::<FlashResult>());
    let (method, params, result) = call_types::<GdbInfo>();
    assert_eq!(method.name(), "gdb.info");
    assert_eq!(params, std::any::TypeId::of::<GdbInfoParams>());
    assert_eq!(result, std::any::TypeId::of::<GdbInfoResult>());
    for ((method, params, result), name, want_params, want_result) in rtt_calls() {
        assert_eq!(method.name(), name);
        assert_eq!(params, want_params, "{name} params");
        assert_eq!(result, want_result, "{name} result");
    }
    for ((method, params, result), name, want_params, want_result) in upload_calls() {
        assert_eq!(method.name(), name);
        assert_eq!(params, want_params, "{name} params");
        assert_eq!(result, want_result, "{name} result");
    }
}

fn upload_calls() -> [(CallTypes, &'static str, std::any::TypeId, std::any::TypeId); 3] {
    use std::any::TypeId;
    [
        (
            call_types::<UploadCreate>(),
            "upload.create",
            TypeId::of::<UploadCreateParams>(),
            TypeId::of::<UploadCreated>(),
        ),
        (
            call_types::<UploadAppend>(),
            "upload.append",
            TypeId::of::<UploadAppendParams>(),
            TypeId::of::<UploadAppended>(),
        ),
        (
            call_types::<UploadDiscard>(),
            "upload.discard",
            TypeId::of::<UploadDiscardParams>(),
            TypeId::of::<UploadDiscarded>(),
        ),
    ]
}

fn rtt_calls() -> [(CallTypes, &'static str, std::any::TypeId, std::any::TypeId); 5] {
    use std::any::TypeId;
    [
        (
            call_types::<RttSubscribe>(),
            "rtt.subscribe",
            TypeId::of::<RttSubscribeParams>(),
            TypeId::of::<RttSubscribed>(),
        ),
        (
            call_types::<RttUnsubscribe>(),
            "rtt.unsubscribe",
            TypeId::of::<RttUnsubscribeParams>(),
            TypeId::of::<RttUnsubscribed>(),
        ),
        (
            call_types::<RttRead>(),
            "rtt.read",
            TypeId::of::<RttReadParams>(),
            TypeId::of::<RttText>(),
        ),
        (
            call_types::<RttWrite>(),
            "rtt.write",
            TypeId::of::<RttWriteParams>(),
            TypeId::of::<RttWritten>(),
        ),
        (
            call_types::<SemihostingRead>(),
            "semihosting.read",
            TypeId::of::<SemihostingReadParams>(),
            TypeId::of::<SemihostingText>(),
        ),
    ]
}

type CallTypes = (Method, std::any::TypeId, std::any::TypeId);

fn call_types<C: Call>() -> CallTypes
where
    C::Params: 'static,
    C::Result: 'static,
{
    use std::any::TypeId;
    (
        C::METHOD,
        TypeId::of::<C::Params>(),
        TypeId::of::<C::Result>(),
    )
}

// opi-hub and target rows of calls table
fn hub_and_target_calls() -> [(CallTypes, &'static str, std::any::TypeId, std::any::TypeId); 9] {
    use std::any::TypeId;
    [
        (
            call_types::<HubStatus>(),
            "hub.status",
            TypeId::of::<()>(),
            TypeId::of::<HubStatusResult>(),
        ),
        (
            call_types::<HubNegotiate>(),
            "hub.negotiate",
            TypeId::of::<HubNegotiateParams>(),
            TypeId::of::<HubNegotiateResult>(),
        ),
        (
            call_types::<HubStop>(),
            "hub.stop",
            TypeId::of::<HubStopParams>(),
            TypeId::of::<HubStopResult>(),
        ),
        (
            call_types::<TargetList>(),
            "target.list",
            TypeId::of::<()>(),
            TypeId::of::<TargetListResult>(),
        ),
        (
            call_types::<TargetSearch>(),
            "target.search",
            TypeId::of::<TargetSearchParams>(),
            TypeId::of::<TargetListResult>(),
        ),
        (
            call_types::<TargetResolve>(),
            "target.resolve",
            TypeId::of::<TargetResolveParams>(),
            TypeId::of::<TargetIdentity>(),
        ),
        (
            call_types::<ProbeList>(),
            "probe.list",
            TypeId::of::<()>(),
            TypeId::of::<ProbeListResult>(),
        ),
        (
            call_types::<ProbeVtref>(),
            "probe.vtref",
            TypeId::of::<ProbeVtrefParams>(),
            TypeId::of::<ProbeVtrefResult>(),
        ),
        (
            call_types::<ProbeTemperature>(),
            "probe.temperature",
            TypeId::of::<ProbeVtrefParams>(),
            TypeId::of::<ProbeTemperatureResult>(),
        ),
    ]
}

// Nine session rows of calls table
// Row: marker, contract method, params and result types
fn session_calls() -> [(CallTypes, &'static str, std::any::TypeId, std::any::TypeId); 9] {
    use std::any::TypeId;
    [
        (
            call_types::<SessionAttach>(),
            "session.attach",
            TypeId::of::<SessionAttachParams>(),
            TypeId::of::<SessionAttachResult>(),
        ),
        (
            call_types::<SessionDetach>(),
            "session.detach",
            TypeId::of::<SessionParams>(),
            TypeId::of::<SessionDetachResult>(),
        ),
        (
            call_types::<SessionList>(),
            "session.list",
            TypeId::of::<()>(),
            TypeId::of::<SessionListResult>(),
        ),
        (
            call_types::<GetSessionStatus>(),
            "session.status",
            TypeId::of::<SessionReadParams>(),
            TypeId::of::<SessionStatus>(),
        ),
        (
            call_types::<SessionCapabilities>(),
            "session.capabilities",
            TypeId::of::<SessionReadParams>(),
            TypeId::of::<Capabilities>(),
        ),
        (
            call_types::<SessionSubscribe>(),
            "session.subscribe",
            TypeId::of::<()>(),
            TypeId::of::<SessionSnapshot>(),
        ),
        (
            call_types::<SessionAcquireControl>(),
            "session.acquire_control",
            TypeId::of::<SessionParams>(),
            TypeId::of::<ControlOwner>(),
        ),
        (
            call_types::<SessionReleaseControl>(),
            "session.release_control",
            TypeId::of::<SessionParams>(),
            TypeId::of::<SessionReleaseControlResult>(),
        ),
        (
            call_types::<SessionForceControl>(),
            "session.force_control",
            TypeId::of::<SessionForceControlParams>(),
            TypeId::of::<SessionForceControlResult>(),
        ),
    ]
}

// Sixteen debug and flash rows of calls table
fn debug_and_flash_calls() -> [(CallTypes, &'static str, std::any::TypeId, std::any::TypeId); 16] {
    use std::any::TypeId;
    let ack = TypeId::of::<Ack>();
    [
        (
            call_types::<DebugHalt>(),
            "debug.halt",
            TypeId::of::<DebugHaltParams>(),
            ack,
        ),
        (
            call_types::<DebugRun>(),
            "debug.run",
            TypeId::of::<SessionParams>(),
            ack,
        ),
        (
            call_types::<DebugStep>(),
            "debug.step",
            TypeId::of::<SessionParams>(),
            ack,
        ),
        (
            call_types::<DebugReset>(),
            "debug.reset",
            TypeId::of::<SessionParams>(),
            ack,
        ),
        (
            call_types::<DebugResetHalt>(),
            "debug.reset_halt",
            TypeId::of::<DebugHaltParams>(),
            ack,
        ),
        (
            call_types::<DebugListRegisters>(),
            "debug.list_registers",
            TypeId::of::<SessionReadParams>(),
            TypeId::of::<DebugListRegistersResult>(),
        ),
        (
            call_types::<DebugReadRegister>(),
            "debug.read_register",
            TypeId::of::<DebugReadRegisterParams>(),
            TypeId::of::<RegisterValue>(),
        ),
        (
            call_types::<DebugWriteRegister>(),
            "debug.write_register",
            TypeId::of::<DebugWriteRegisterParams>(),
            ack,
        ),
        (
            call_types::<DebugReadMemory>(),
            "debug.read_memory",
            TypeId::of::<DebugReadMemoryParams>(),
            TypeId::of::<MemoryBlock>(),
        ),
        (
            call_types::<DebugWriteMemory>(),
            "debug.write_memory",
            TypeId::of::<DebugWriteMemoryParams>(),
            ack,
        ),
        (
            call_types::<DebugSetBreakpoint>(),
            "debug.set_breakpoint",
            TypeId::of::<DebugSetBreakpointParams>(),
            ack,
        ),
        (
            call_types::<DebugClearBreakpoint>(),
            "debug.clear_breakpoint",
            TypeId::of::<DebugAddressParams>(),
            ack,
        ),
        (
            call_types::<DebugSetWatchpoint>(),
            "debug.set_watchpoint",
            TypeId::of::<DebugSetWatchpointParams>(),
            ack,
        ),
        (
            call_types::<DebugClearWatchpoint>(),
            "debug.clear_watchpoint",
            TypeId::of::<DebugAddressParams>(),
            ack,
        ),
        (
            call_types::<FlashProgram>(),
            "flash.program",
            TypeId::of::<FlashProgramParams>(),
            TypeId::of::<FlashResult>(),
        ),
        (
            call_types::<FlashErase>(),
            "flash.erase",
            TypeId::of::<FlashEraseParams>(),
            TypeId::of::<FlashResult>(),
        ),
    ]
}

// Value reads as T, the same with an unnamed extra member
fn reads_with_an_extra_member<T>(value: &Value, what: &str)
where
    T: serde::de::DeserializeOwned + PartialEq + std::fmt::Debug,
{
    let plain: T = serde_json::from_value(value.clone()).unwrap();
    let mut extra = value.clone();
    extra["from_mars"] = 1.into();
    let read: T = serde_json::from_value(extra)
        .unwrap_or_else(|error| panic!("{what} with an extra member: {error}"));
    assert_eq!(read, plain, "{what}");
}

#[test]
fn every_result_type_reads_a_member_it_does_not_know() {
    let list = fixture(include_str!(
        "../../../contracts/fixtures/res_target_list.json"
    ));
    reads_with_an_extra_member::<TargetListResult>(&list["result"], "TargetListResult");
    reads_with_an_extra_member::<TargetCatalogEntry>(
        &list["result"]["targets"][2],
        "TargetCatalogEntry",
    );
    let attach = fixture(include_str!(
        "../../../contracts/fixtures/res_session_attach.json"
    ));
    reads_with_an_extra_member::<TargetIdentity>(
        &attach["result"]["status"]["target"],
        "TargetIdentity",
    );
    let negotiate = fixture(include_str!(
        "../../../contracts/fixtures/res_hub_negotiate.json"
    ));
    reads_with_an_extra_member::<HubNegotiateResult>(&negotiate["result"], "HubNegotiateResult");
    for status in [
        include_str!("../../../contracts/fixtures/res_hub_status.json"),
        include_str!("../../../contracts/fixtures/res_hub_status_logging_ok.json"),
        include_str!("../../../contracts/fixtures/res_hub_status_logging_degraded.json"),
    ] {
        reads_with_an_extra_member::<HubStatusResult>(
            &fixture(status)["result"],
            "HubStatusResult",
        );
    }
    reads_with_an_extra_member::<DiscoveryRecord>(
        &serde_json::json!({
            "pid": 4242,
            "endpoint": "wss://127.0.0.1:8391",
            "api_version": "0.1.0",
            "started_at_ms": 1_761_000_000_000_u64,
        }),
        "DiscoveryRecord",
    );
    session_types_read_a_member_they_do_not_know(&attach);
    debug_and_flash_types_read_a_member_they_do_not_know();
    for gdb in [
        include_str!("../../../contracts/fixtures/res_gdb_info.json"),
        include_str!("../../../contracts/fixtures/res_gdb_info_enabled.json"),
    ] {
        reads_with_an_extra_member::<GdbInfoResult>(&fixture(gdb)["result"], "GdbInfoResult");
    }
    let force = fixture(include_str!(
        "../../../contracts/fixtures/res_session_force_control.json"
    ));
    reads_with_an_extra_member::<SessionForceControlResult>(
        &force["result"],
        "SessionForceControlResult",
    );
    reads_with_an_extra_member::<InFlightOperation>(
        &force["result"]["in_flight"],
        "InFlightOperation",
    );
}

// Debug and flash results and progress params read unknown member
fn debug_and_flash_types_read_a_member_they_do_not_know() {
    reads_with_an_extra_member::<Ack>(&serde_json::json!({"ok": true, "operation_id": 7}), "Ack");
    let register = serde_json::json!({"name": "pc", "value": 134_218_000_u64, "available": true});
    reads_with_an_extra_member::<RegisterValue>(&register, "RegisterValue");
    reads_with_an_extra_member::<DebugListRegistersResult>(
        &serde_json::json!({"registers": [register]}),
        "DebugListRegistersResult",
    );
    let memory = fixture(include_str!(
        "../../../contracts/fixtures/res_debug_read_memory.json"
    ));
    reads_with_an_extra_member::<MemoryBlock>(&memory["result"], "MemoryBlock");
    let program = fixture(include_str!(
        "../../../contracts/fixtures/res_flash_program.json"
    ));
    reads_with_an_extra_member::<FlashResult>(&program["result"], "FlashResult");
    let mut erased = program["result"].clone();
    erased["affected_address"] = Value::Null;
    erased["affected_region"] = Value::Null;
    reads_with_an_extra_member::<FlashResult>(&erased, "FlashResult (nothing affected)");
    let progress = fixture(include_str!(
        "../../../contracts/fixtures/ntf_flash_progress.json"
    ));
    reads_with_an_extra_member::<FlashProgressParams>(&progress["params"], "FlashProgressParams");
}

// Session results, nested types and notice params read unknown member
fn session_types_read_a_member_they_do_not_know(attach: &Value) {
    let status = &attach["result"]["status"];
    reads_with_an_extra_member::<SessionAttachResult>(&attach["result"], "SessionAttachResult");
    reads_with_an_extra_member::<SessionStatus>(status, "SessionStatus");
    reads_with_an_extra_member::<SessionProbe>(&status["probe"], "SessionProbe");
    reads_with_an_extra_member::<ControlOwner>(&status["controller"], "ControlOwner");
    reads_with_an_extra_member::<SessionListResult>(
        &serde_json::json!({"sessions": [status.clone()]}),
        "SessionListResult",
    );
    let detached = fixture(include_str!(
        "../../../contracts/fixtures/res_session_status_detached.json"
    ));
    reads_with_an_extra_member::<SessionStatus>(&detached["result"], "SessionStatus (detached)");
    let capabilities = fixture(include_str!(
        "../../../contracts/fixtures/res_session_capabilities.json"
    ));
    reads_with_an_extra_member::<Capabilities>(&capabilities["result"], "Capabilities");
    let snapshot = fixture(include_str!(
        "../../../contracts/fixtures/res_session_subscribe_snapshot.json"
    ));
    reads_with_an_extra_member::<SessionSnapshot>(&snapshot["result"], "SessionSnapshot");
    reads_with_an_extra_member::<SessionEntry>(&snapshot["result"]["sessions"][0], "SessionEntry");
    for detach in [
        include_str!("../../../contracts/fixtures/res_session_detach.json"),
        include_str!("../../../contracts/fixtures/res_session_detach_reattach_failed.json"),
    ] {
        reads_with_an_extra_member::<SessionDetachResult>(
            &fixture(detach)["result"],
            "SessionDetachResult",
        );
    }
    reads_with_an_extra_member::<SessionReleaseControlResult>(
        &serde_json::json!({"released": true}),
        "SessionReleaseControlResult",
    );
    let changed = fixture(include_str!(
        "../../../contracts/fixtures/ntf_session_state_changed.json"
    ));
    reads_with_an_extra_member::<SessionStateChangedParams>(
        &changed["params"],
        "SessionStateChangedParams",
    );
    let seized = fixture(include_str!(
        "../../../contracts/fixtures/ntf_session_control_changed.json"
    ));
    reads_with_an_extra_member::<SessionControlChangedParams>(
        &seized["params"],
        "SessionControlChangedParams",
    );
    for operation in [
        include_str!("../../../contracts/fixtures/ntf_session_operation_issued.json"),
        include_str!("../../../contracts/fixtures/ntf_session_operation_result.json"),
        include_str!("../../../contracts/fixtures/ntf_session_operation_cancelled.json"),
        include_str!("../../../contracts/fixtures/ntf_session_operation_refused.json"),
        include_str!("../../../contracts/fixtures/ntf_session_operation_flash_issued.json"),
        include_str!("../../../contracts/fixtures/ntf_session_operation_flash_result.json"),
        include_str!("../../../contracts/fixtures/ntf_session_operation_read_result.json"),
    ] {
        let params = &fixture(operation)["params"];
        reads_with_an_extra_member::<SessionOperationParams>(params, "SessionOperationParams");
        reads_with_an_extra_member::<OperationEventRef>(&params["operation"], "OperationEventRef");
        reads_with_an_extra_member::<OperationOrigin>(&params["origin"], "OperationOrigin");
        if let Some(summary) = params.get("summary") {
            reads_with_an_extra_member::<OperationSummary>(summary, "OperationSummary");
        }
    }
    let recovered = fixture(include_str!(
        "../../../contracts/fixtures/ntf_session_target_recovered.json"
    ));
    reads_with_an_extra_member::<SessionTargetRecoveredParams>(
        &recovered["params"],
        "SessionTargetRecoveredParams",
    );
    let overflowed = fixture(include_str!(
        "../../../contracts/fixtures/ntf_session_subscription_overflowed.json"
    ));
    let overflowed = &overflowed["params"];
    reads_with_an_extra_member::<SessionSubscriptionOverflowedParams>(
        overflowed,
        "SessionSubscriptionOverflowedParams",
    );
    reads_with_an_extra_member::<LostEvents>(&overflowed["lost"], "LostEvents");
    reads_with_an_extra_member::<MissedInSession>(&overflowed["sessions"][0], "MissedInSession");
    reads_with_an_extra_member::<MissedEvents>(&overflowed["other_sessions"], "MissedEvents");
    // halts member for newer hub stop reason unknown to this build
    reads_with_an_extra_member::<HaltCounts>(&overflowed["sessions"][0]["halts"], "HaltCounts");
    reads_with_an_extra_member::<HaltCounts>(&overflowed["other_sessions"]["halts"], "HaltCounts");
}

// Output enums read unknown value as Unknown, same string back
#[test]
fn an_output_enum_keeps_a_value_it_does_not_know() {
    macro_rules! keeps_unknown {
        // Closed enum read through Lenient
        (Lenient: $($enum:ident),* $(,)?) => {$(
            let read: Lenient<$enum> =
                serde_json::from_value(serde_json::json!("from_mars")).unwrap();
            assert_eq!(read, Lenient::Unknown("from_mars".into()), stringify!($enum));
            assert_eq!(
                serde_json::to_value(&read).unwrap(),
                serde_json::json!("from_mars"),
                stringify!($enum)
            );
        )*};
        ($($enum:ident),* $(,)?) => {$(
            let read: $enum = serde_json::from_value(serde_json::json!("from_mars")).unwrap();
            assert_eq!(read, $enum::Unknown("from_mars".into()), stringify!($enum));
            assert_eq!(
                serde_json::to_value(&read).unwrap(),
                serde_json::json!("from_mars"),
                stringify!($enum)
            );
        )*};
    }
    keeps_unknown!(
        TargetProvenance,
        IdentityConfidence,
        IdentityWarning,
        LogSink,
        SinkStopReason,
        RunState,
        ControlRole,
        OperationPhase,
        DetachOutcome,
        FlashProgressStage,
    );
    keeps_unknown!(
        Lenient: StopReason,
        DetachState,
        DetachResultReason,
        ProbeAccess,
        OwnerKind,
        SessionDetachedReason,
        FlashOutcome,
        FlashRegion,
    );
    // Worker stage fill is unknown to clients
    assert_eq!(
        serde_json::from_value::<FlashProgressStage>(serde_json::json!("fill")).unwrap(),
        FlashProgressStage::Unknown("fill".into())
    );
    // Contract word unknown is a known value, not the fallback
    assert_eq!(
        serde_json::from_value::<Lenient<StopReason>>(serde_json::json!("unknown")).unwrap(),
        Lenient::Known(StopReason::Unknown)
    );
    assert_eq!(
        serde_json::from_value::<Lenient<DetachState>>(serde_json::json!("unknown")).unwrap(),
        Lenient::Known(DetachState::Unknown)
    );
    // Known value reads as itself
    assert_eq!(
        serde_json::from_value::<TargetProvenance>(serde_json::json!("builtin")).unwrap(),
        TargetProvenance::Builtin
    );
    assert_eq!(
        serde_json::from_value::<SinkStopReason>(serde_json::json!("rotation_failed")).unwrap(),
        SinkStopReason::RotationFailed
    );
}
// Summary keeps unknown access width as number, inputs stay strict
#[test]
fn an_operation_summary_keeps_an_access_width_it_does_not_know() {
    let read = |width: Value| {
        serde_json::from_value::<OperationSummary>(
            serde_json::json!({"address": 4096, "length": 8, "access_width": width}),
        )
    };
    for width in [AccessWidth::Bits8, AccessWidth::Bits16, AccessWidth::Bits32] {
        let summary = read(serde_json::json!(width.bits())).unwrap();
        assert_eq!(summary.access_width, Some(Lenient::Known(width)));
        assert_eq!(
            serde_json::to_value(&summary).unwrap()["access_width"],
            serde_json::json!(width.bits())
        );
    }
    let summary = read(serde_json::json!(64)).unwrap();
    assert_eq!(summary.access_width, Some(Lenient::Unknown(64)));
    assert_eq!((summary.address, summary.length), (Some(4096), Some(8)));
    assert_eq!(
        serde_json::to_value(&summary).unwrap()["access_width"],
        serde_json::json!(64)
    );
    assert!(read(serde_json::json!("16")).is_err());
    let mut params = serde_json::to_value(DebugReadMemoryParams {
        session_id: FIXTURE_SESSION,
        address: 4096,
        length: 8,
        access_width: Some(AccessWidth::Bits16),
    })
    .unwrap();
    assert!(serde_json::from_value::<DebugReadMemoryParams>(params.clone()).is_ok());
    params["access_width"] = serde_json::json!(64);
    assert!(serde_json::from_value::<DebugReadMemoryParams>(params).is_err());
}

// Old hub flash outcome failed reads as unknown value
// Flash result and operation summary write the same word back
#[test]
fn a_flash_outcome_failed_from_another_hub_reads_as_unknown() {
    let result: FlashResult = serde_json::from_value(serde_json::json!({
        "operation_id": 7,
        "outcome": "failed",
        "affected_address": null,
        "affected_region": null,
    }))
    .unwrap();
    assert_eq!(result.outcome, Lenient::Unknown("failed".into()));
    assert_eq!(serde_json::to_value(&result).unwrap()["outcome"], "failed");
    let summary: OperationSummary =
        serde_json::from_value(serde_json::json!({"outcome": "failed"})).unwrap();
    assert_eq!(summary.outcome, Some(Lenient::Unknown("failed".into())));
    assert_eq!(serde_json::to_value(&summary).unwrap()["outcome"], "failed");
}

// LogHealth reads its two states
// Other state or unreadable members kept whole and written back
#[test]
fn log_health_keeps_a_state_it_does_not_know_whole() {
    let ok: LogHealth =
        serde_json::from_value(serde_json::json!({"state": "ok", "stopped_sinks": []})).unwrap();
    assert_eq!(
        ok,
        LogHealth::Ok {
            stopped_sinks: vec![]
        }
    );
    let degraded = fixture(include_str!(
        "../../../contracts/fixtures/res_hub_status_logging_degraded.json"
    ));
    let read: LogHealth = serde_json::from_value(degraded["result"]["logging"].clone()).unwrap();
    assert_eq!(
        read,
        LogHealth::Degraded {
            stopped_sinks: vec![StoppedSink {
                sink: LogSink::Hub,
                reason: SinkStopReason::RotationFailed,
            }],
        }
    );
    for unknown in [
        serde_json::json!({"state": "paused", "stopped_sinks": [], "until": 9}),
        serde_json::json!({"state": "ok"}),
    ] {
        let read: LogHealth = serde_json::from_value(unknown.clone()).unwrap();
        assert_eq!(read, LogHealth::Unknown(unknown.clone()));
        assert_eq!(serde_json::to_value(&read).unwrap(), unknown);
    }
}

// Session sink round-trips as session
// New fixture reads as degraded session sink
#[test]
fn the_session_sink_round_trips_and_its_fixture_reads_as_degraded() {
    assert_eq!(
        serde_json::from_value::<LogSink>(serde_json::json!("session")).unwrap(),
        LogSink::Session
    );
    assert_eq!(
        serde_json::to_value(LogSink::Session).unwrap(),
        serde_json::json!("session")
    );
    let stopped = fixture(include_str!(
        "../../../contracts/fixtures/res_hub_status_logging_session_stopped.json"
    ));
    let read: HubStatusResult = serde_json::from_value(stopped["result"].clone()).unwrap();
    assert_eq!(
        read.logging,
        Some(LogHealth::Degraded {
            stopped_sinks: vec![StoppedSink {
                sink: LogSink::Session,
                reason: SinkStopReason::DeletionFailed,
            }],
        })
    );
}

// Params closed, extra member refused
// Params enums refuse unknown values, none has Unknown
#[test]
fn params_refuse_what_they_do_not_know() {
    let mut search = fixture(include_str!(
        "../../../contracts/fixtures/req_target_search.json"
    ))["params"]
        .clone();
    serde_json::from_value::<TargetSearchParams>(search.clone()).unwrap();
    search["from_mars"] = 1.into();
    assert!(serde_json::from_value::<TargetSearchParams>(search).is_err());
    let mut resolve = fixture(include_str!(
        "../../../contracts/fixtures/req_target_resolve.json"
    ))["params"]
        .clone();
    serde_json::from_value::<TargetResolveParams>(resolve.clone()).unwrap();
    resolve["from_mars"] = 1.into();
    assert!(serde_json::from_value::<TargetResolveParams>(resolve).is_err());
    let mut negotiate = fixture(include_str!(
        "../../../contracts/fixtures/req_hub_negotiate.json"
    ))["params"]
        .clone();
    negotiate["from_mars"] = 1.into();
    assert!(serde_json::from_value::<HubNegotiateParams>(negotiate).is_err());
    // Session params
    let mut detach = fixture(include_str!(
        "../../../contracts/fixtures/req_session_detach.json"
    ))["params"]
        .clone();
    serde_json::from_value::<SessionParams>(detach.clone()).unwrap();
    detach["from_mars"] = 1.into();
    assert!(serde_json::from_value::<SessionParams>(detach).is_err());
    let mut read = fixture(include_str!(
        "../../../contracts/fixtures/req_session_status.json"
    ))["params"]
        .clone();
    serde_json::from_value::<SessionReadParams>(read.clone()).unwrap();
    read["from_mars"] = 1.into();
    assert!(serde_json::from_value::<SessionReadParams>(read).is_err());
    let mut force = fixture(include_str!(
        "../../../contracts/fixtures/req_session_force_control.json"
    ))["params"]
        .clone();
    serde_json::from_value::<SessionForceControlParams>(force.clone()).unwrap();
    force["from_mars"] = 1.into();
    assert!(serde_json::from_value::<SessionForceControlParams>(force).is_err());
    let gdb = fixture(include_str!(
        "../../../contracts/fixtures/req_gdb_info.json"
    ))["params"]
        .clone();
    let read = serde_json::from_value::<GdbInfoParams>(gdb.clone()).unwrap();
    assert_eq!(serde_json::to_value(&read).unwrap(), gdb);
    refuses_an_extra_member::<GdbInfoParams>(&gdb, "GdbInfoParams");
    debug_and_flash_params_refuse_a_member_they_do_not_know();

    let from_mars = serde_json::json!("from_mars");
    assert!(serde_json::from_value::<TargetTransport>(from_mars.clone()).is_err());
    assert!(serde_json::from_value::<ForceApproval>(from_mars.clone()).is_err());
    assert!(serde_json::from_value::<BreakpointKind>(from_mars.clone()).is_err());
    assert!(serde_json::from_value::<WatchAccess>(from_mars.clone()).is_err());
    assert!(serde_json::from_value::<ImageFormat>(from_mars.clone()).is_err());
    assert!(serde_json::from_value::<FlashRegion>(from_mars).is_err());
}

// Value reads as T, refused with an unnamed extra member
fn refuses_an_extra_member<T: serde::de::DeserializeOwned>(value: &Value, what: &str) {
    serde_json::from_value::<T>(value.clone()).unwrap_or_else(|error| panic!("{what}: {error}"));
    let mut extra = value.clone();
    extra["from_mars"] = 1.into();
    assert!(serde_json::from_value::<T>(extra).is_err(), "{what}");
}

// Ten debug and flash params types and erase token
fn debug_and_flash_params_refuse_a_member_they_do_not_know() {
    let session = "sess-7f3b2c9d4e1a4b8c9d0e1f2a3b4c5d6e";
    let halt = fixture(include_str!(
        "../../../contracts/fixtures/req_debug_halt_timeout.json"
    ));
    refuses_an_extra_member::<DebugHaltParams>(&halt["params"], "DebugHaltParams");
    refuses_an_extra_member::<DebugReadRegisterParams>(
        &serde_json::json!({"session_id": session, "name": "pc"}),
        "DebugReadRegisterParams",
    );
    refuses_an_extra_member::<DebugWriteRegisterParams>(
        &serde_json::json!({"session_id": session, "client_id": "cli", "name": "r0", "value": 7}),
        "DebugWriteRegisterParams",
    );
    let read = fixture(include_str!(
        "../../../contracts/fixtures/req_debug_read_memory.json"
    ));
    refuses_an_extra_member::<DebugReadMemoryParams>(&read["params"], "DebugReadMemoryParams");
    refuses_an_extra_member::<DebugWriteMemoryParams>(
        &serde_json::json!({"session_id": session, "client_id": "cli", "address": 536_870_912_u64,
            "data": "3q2+7w=="}),
        "DebugWriteMemoryParams",
    );
    refuses_an_extra_member::<DebugSetBreakpointParams>(
        &serde_json::json!({"session_id": session, "client_id": "cli", "address": 134_218_000_u64,
            "kind": "hardware"}),
        "DebugSetBreakpointParams",
    );
    refuses_an_extra_member::<DebugSetWatchpointParams>(
        &serde_json::json!({"session_id": session, "client_id": "cli", "address": 536_870_912_u64,
            "access": "write"}),
        "DebugSetWatchpointParams",
    );
    refuses_an_extra_member::<DebugAddressParams>(
        &serde_json::json!({"session_id": session, "client_id": "cli", "address": 134_218_000_u64}),
        "DebugAddressParams",
    );
    let program = fixture(include_str!(
        "../../../contracts/fixtures/req_flash_program.json"
    ));
    refuses_an_extra_member::<FlashProgramParams>(&program["params"], "FlashProgramParams");
    let token = serde_json::json!({"target": "STM32F072RB", "region": "main"});
    refuses_an_extra_member::<EraseToken>(&token, "EraseToken");
    refuses_an_extra_member::<FlashEraseParams>(
        &serde_json::json!({"session_id": session, "client_id": "cli", "region": "main",
            "erase_token": token}),
        "FlashEraseParams",
    );
}

// ErrorCode matches contract error list by name and number
// Every number maps back, unknown number to Unknown
#[test]
fn error_codes_match_the_contracts_error_list() {
    let contract = frozen_openrpc();
    let listed = contract["x-error-codes"].as_array().unwrap();
    assert_eq!(listed.len(), 26);
    assert_eq!(ErrorCode::ALL.len(), listed.len());
    for entry in listed {
        let number = i32::try_from(entry["code"].as_i64().unwrap()).unwrap();
        let name = entry["name"].as_str().unwrap();
        let known: Vec<ErrorCode> = ErrorCode::ALL
            .into_iter()
            .filter(|code| code.code() == number)
            .collect();
        assert_eq!(known.len(), 1, "{name} {number}");
        decodes_as_the_contract_says(number, listed);
        assert_eq!(ErrorCode::from(number), known[0], "{name}");
    }
    let unknown = ErrorCode::from(-31999);
    assert_eq!(unknown, ErrorCode::Unknown(-31999));
    assert_eq!(unknown.code(), -31999);
}

include!("../tests/support/property_config.rs");

// Number decodes to the code the contract names or to Unknown
fn decodes_as_the_contract_says(number: i32, listed: &[Value]) {
    let decoded = ErrorCode::from(number);
    assert_eq!(decoded.code(), number);
    let rows: Vec<&Value> = listed
        .iter()
        .filter(|row| row["code"].as_i64() == Some(i64::from(number)))
        .collect();
    assert!(rows.len() <= 1, "{number} listed {} times", rows.len());
    match rows.first() {
        Some(row) => assert_eq!(
            format!("{decoded:?}"),
            row["name"].as_str().unwrap(),
            "{number}"
        ),
        None => assert_eq!(decoded, ErrorCode::Unknown(number)),
    }
}

// Draw listed, reserved and any numbers, judge by the contract
#[test]
fn any_number_decodes_to_the_code_the_contract_names_or_unknown() {
    use proptest::prelude::{any, prop, prop_oneof};
    let contract = frozen_openrpc();
    let listed = contract["x-error-codes"].as_array().unwrap();
    let numbers: Vec<i32> = listed
        .iter()
        .map(|row| i32::try_from(row["code"].as_i64().unwrap()).unwrap())
        .collect();
    let drawn = prop_oneof![
        prop::sample::select(numbers),
        -32768..=-32000_i32,
        any::<i32>(),
    ];
    proptest::test_runner::TestRunner::new(property_config())
        .run(&drawn, |number| {
            decodes_as_the_contract_says(number, listed);
            Ok(())
        })
        .unwrap();
}

// Error row: code, reason, condition, action, rule, members, origin
type ReasonRow = (
    i64,
    String,
    Option<String>,
    String,
    String,
    Vec<(String, bool)>,
    Option<String>,
);

fn contract_reason_row(code: i64, row: &Value) -> ReasonRow {
    let mut members: Vec<(String, bool)> = row["members"]
        .as_array()
        .unwrap()
        .iter()
        .map(|member| {
            (
                member["name"].as_str().unwrap().to_owned(),
                member["required"].as_bool().unwrap(),
            )
        })
        .collect();
    members.sort();
    let word = |key: &str| row.get(key).map(|value| value.as_str().unwrap().to_owned());
    (
        code,
        row["reason"].as_str().unwrap().to_owned(),
        word("condition"),
        row["action"].as_str().unwrap().to_owned(),
        row["uncertainty"].as_str().unwrap().to_owned(),
        members,
        word("origin"),
    )
}

fn rust_reason_row(reason: ErrorReason) -> ReasonRow {
    let text = |value: Value| value.as_str().unwrap().to_owned();
    let mut members: Vec<(String, bool)> = reason
        .members()
        .iter()
        .map(|(name, required)| ((*name).to_owned(), *required))
        .collect();
    members.sort();
    let rule = match reason.uncertainty() {
        UncertaintyRule::False => "false",
        UncertaintyRule::True => "true",
        UncertaintyRule::ByKnowledge => "by_knowledge",
    };
    (
        i64::from(reason.code().code()),
        reason.word().to_owned(),
        reason
            .condition()
            .map(|condition| condition.as_str().to_owned()),
        text(serde_json::to_value(reason.action()).unwrap()),
        rule.to_owned(),
        members,
        reason
            .origin()
            .map(|origin| text(serde_json::to_value(origin).unwrap())),
    )
}

// Rows of opi-hub reasons, worker-word rows come from worker code
fn hub_reason_rows() -> Vec<ErrorReason> {
    let mut rows = vec![
        ErrorReason::ParseError,
        ErrorReason::InvalidRequest,
        ErrorReason::MethodNotFound,
        ErrorReason::InvalidParams,
        ErrorReason::InternalError,
        ErrorReason::NoController,
        ErrorReason::NotAttached,
        ErrorReason::UnknownTarget,
        ErrorReason::NegotiationRequired,
        ErrorReason::VersionIncompatible,
        ErrorReason::StaleGeneration,
        ErrorReason::SessionRecovering,
        ErrorReason::ProbeNeedsReplug,
        ErrorReason::WorkerFlashGate,
        ErrorReason::AbortedBeforeCommand,
        ErrorReason::AbortedMayHaveStarted,
        ErrorReason::CancelledNotStarted,
        ErrorReason::CancelledBytesWritten,
        ErrorReason::DeadlineMayHaveRun,
        ErrorReason::DeadlineNoBytesWritten,
        ErrorReason::QueueFull,
        ErrorReason::OriginRejected,
        ErrorReason::FlashResetFailed,
        ErrorReason::TargetLocked,
        ErrorReason::AccessFault,
        ErrorReason::PolicyRefused,
    ];
    for &under in SetupCode::ALL {
        rows.push(ErrorReason::AmbiguousProbe { under });
        for &fault in SetupFault::ALL {
            rows.push(ErrorReason::Setup { under, fault });
        }
    }
    rows.extend(
        HubStateReason::ALL
            .iter()
            .map(|&r| ErrorReason::StateRefusal(r)),
    );
    rows.extend(
        ProbeHeldWord::ALL
            .iter()
            .map(|&w| ErrorReason::ProbeHeld(w)),
    );
    rows.extend(
        DetectionWord::ALL
            .iter()
            .map(|&w| ErrorReason::Detection(DetectionReason::Hub(w))),
    );
    rows.extend(
        FlashGateReason::ALL
            .iter()
            .map(|&r| ErrorReason::FlashGate(r)),
    );
    rows.extend(
        CapabilityWord::ALL
            .iter()
            .map(|&w| ErrorReason::CapabilityUnavailable(w)),
    );
    rows.extend(
        DebugUnit::ALL
            .iter()
            .map(|&u| ErrorReason::UnitsExhausted(u)),
    );
    for &word in WorkerCrashWord::ALL {
        for changes_target in [true, false] {
            rows.push(ErrorReason::WorkerCrashed {
                word,
                changes_target,
            });
        }
    }
    rows
}

// Worker-word row a contract row names by code, None if not one
fn worker_reason(code: i64, word: &str) -> Option<ErrorReason> {
    let worker = *WorkerErrorCode::ALL
        .iter()
        .find(|worker| worker.as_str() == word)?;
    Some(match code {
        -32010 => ErrorReason::WorkerLoss(worker),
        -32012 => ErrorReason::WorkerRefused(worker),
        -32015 => ErrorReason::Detection(DetectionReason::Worker(worker)),
        -32016 => ErrorReason::WorkerOutcomeUnknown(worker),
        -32021 => ErrorReason::WorkerUnavailable(worker),
        _ => return None,
    })
}

// ErrorReason matches contract reason rows both ways
// Worker-word rows give the same row through ErrorReason
#[test]
fn error_reasons_match_the_contract_rows() {
    let contract = frozen_openrpc();
    let mut listed = Vec::new();
    for entry in contract["x-error-codes"].as_array().unwrap() {
        let code = entry["code"].as_i64().unwrap();
        for row in entry["reasons"].as_array().unwrap() {
            listed.push(contract_reason_row(code, row));
        }
    }
    let hub: Vec<ReasonRow> = hub_reason_rows().into_iter().map(rust_reason_row).collect();
    for row in &hub {
        assert!(
            listed.contains(row),
            "opi-hub row not in the contract: {row:?}"
        );
    }
    for row in &listed {
        if hub
            .iter()
            .any(|hub_row| hub_row.0 == row.0 && hub_row.1 == row.1)
        {
            continue;
        }
        let reason = worker_reason(row.0, &row.1)
            .unwrap_or_else(|| panic!("contract row has no ErrorReason: {row:?}"));
        assert_eq!(&rust_reason_row(reason), row);
    }
}

// Each ruled opi-hub refusal gets its ruled action
#[test]
fn each_ruled_hub_refusal_gets_its_ruled_action() {
    let rows = [
        (
            ErrorReason::StateRefusal(HubStateReason::StatusInFlight),
            ErrorAction::RetryLater,
            false,
        ),
        (
            ErrorReason::StateRefusal(HubStateReason::OperationInFlight),
            ErrorAction::RetryLater,
            false,
        ),
        (
            ErrorReason::StateRefusal(HubStateReason::ObserverReadInFlight),
            ErrorAction::RetryLater,
            false,
        ),
        (
            ErrorReason::StateRefusal(HubStateReason::ProbeReserved),
            ErrorAction::RetryLater,
            false,
        ),
        (
            ErrorReason::ProbeHeld(ProbeHeldWord::ProbeReserved),
            ErrorAction::RetryLater,
            false,
        ),
        (
            ErrorReason::StateRefusal(HubStateReason::FlashInProgress),
            ErrorAction::RetryLater,
            false,
        ),
        (
            ErrorReason::StateRefusal(HubStateReason::StaleReservation),
            ErrorAction::Stop,
            false,
        ),
        (
            ErrorReason::StateRefusal(HubStateReason::NoOperationInFlight),
            ErrorAction::Stop,
            false,
        ),
        (
            ErrorReason::StateRefusal(HubStateReason::SessionDetached),
            ErrorAction::Reattach,
            false,
        ),
        (
            ErrorReason::ProbeHeld(ProbeHeldWord::ProbeInSession),
            ErrorAction::FixRequest,
            false,
        ),
        (
            ErrorReason::ProbeNeedsReplug,
            ErrorAction::ReplugProbe,
            true,
        ),
    ];
    for (reason, action, uncertain) in rows {
        assert_eq!(reason.action(), action, "{reason:?}");
        for knowledge in [None, Some(true), Some(false)] {
            assert_eq!(
                reason.uncertain(knowledge),
                uncertain,
                "{reason:?} {knowledge:?}"
            );
        }
    }
}

// by_knowledge row flag is what is known, uncertain when unknown
// true and false rows ignore knowledge
#[test]
fn a_rows_flag_follows_its_uncertainty_rule() {
    let rows = [
        (ErrorReason::InternalError, [true, true, false]),
        (ErrorReason::StaleGeneration, [true, true, true]),
        (ErrorReason::NoController, [false, false, false]),
    ];
    for (reason, flags) in rows {
        for (knowledge, flag) in [None, Some(true), Some(false)].into_iter().zip(flags) {
            assert_eq!(
                reason.uncertain(knowledge),
                flag,
                "{reason:?} {knowledge:?}"
            );
        }
    }
}

// Row data takes code, action, flag and origin from the row
// Other members the caller set are kept
#[test]
fn a_rows_data_takes_its_own_row_members_and_keeps_the_callers_others() {
    let members = RpcErrorData {
        code: Some("internal_error".into()),
        detail: Some("held by another client".into()),
        target_state_uncertain: Some(true),
        since_ms: Some(1_500),
        probe: Some("probe-1".into()),
        action: Some(Lenient::Known(ErrorAction::Retry)),
        origin: Some(Lenient::Known(ErrorOrigin::Worker)),
        ..RpcErrorData::default()
    };
    let expected = RpcErrorData {
        code: Some("no_controller".into()),
        action: Some(Lenient::Known(ErrorAction::AcquireControl)),
        target_state_uncertain: Some(false),
        origin: Some(Lenient::Known(ErrorOrigin::Hub)),
        ..members.clone()
    };
    assert_eq!(
        ErrorReason::NoController.error_data(None, members),
        expected
    );
}

// Old take words do not decode as the strict types
#[test]
fn the_old_take_words_do_not_decode_as_the_strict_types() {
    assert!(serde_json::from_str::<ErrorAction>("\"take_control\"").is_err());
    assert!(serde_json::from_str::<ControlHow>("\"take\"").is_err());
    assert_eq!(
        serde_json::from_str::<ErrorAction>("\"acquire_control\"").unwrap(),
        ErrorAction::AcquireControl
    );
    assert_eq!(
        serde_json::from_str::<ControlHow>("\"acquire\"").unwrap(),
        ControlHow::Acquire
    );
}

// by_knowledge row data carries known flag, uncertain when unknown
#[test]
fn a_by_knowledge_rows_data_carries_the_known_flag() {
    for (knowledge, flag) in [(Some(false), false), (Some(true), true), (None, true)] {
        let data = ErrorReason::InternalError.error_data(knowledge, RpcErrorData::default());
        assert_eq!(data.target_state_uncertain, Some(flag), "{knowledge:?}");
    }
}

// Reset failure members round-trip absent or with typed outcome
// Unknown outcome word reads leniently
#[test]
fn reset_failure_members_round_trip_through_rpc_error_data() {
    let bare = serde_json::json!({"code": "program_reset_failed", "action": "check_target"});
    let read: RpcErrorData = serde_json::from_value(bare.clone()).unwrap();
    assert_eq!((read.outcome.clone(), read.bytes_written), (None, None));
    assert_eq!(serde_json::to_value(&read).unwrap(), bare);
    for (word, outcome) in [
        ("verified", Lenient::Known(FlashOutcome::Verified)),
        ("programmed", Lenient::Known(FlashOutcome::Programmed)),
        ("erased", Lenient::Known(FlashOutcome::Erased)),
        ("half_written", Lenient::Unknown("half_written".into())),
    ] {
        let data = serde_json::json!({"code": "program_reset_failed", "outcome": word, "bytes_written": 4096});
        let read: RpcErrorData = serde_json::from_value(data.clone()).unwrap();
        assert_eq!(read.outcome, Some(outcome), "{word}");
        assert_eq!(read.bytes_written, Some(4096), "{word}");
        assert!(read.other.is_empty(), "{word}: {:?}", read.other);
        assert_eq!(serde_json::to_value(&read).unwrap(), data, "{word}");
    }
}

// Every error fixture data round-trips as RpcErrorData
// Candidates read as typed member, nothing left in other
#[test]
fn error_fixture_data_round_trips_through_rpc_error_data() {
    let fixtures = [
        include_str!("../../../contracts/fixtures/err_command_outcome_unknown.json"),
        include_str!("../../../contracts/fixtures/err_flash_gate_rejected.json"),
        include_str!("../../../contracts/fixtures/err_flash_gate_user_file.json"),
        include_str!("../../../contracts/fixtures/err_32015_not_detected.json"),
        include_str!("../../../contracts/fixtures/err_no_controller.json"),
        include_str!("../../../contracts/fixtures/err_protocol_mismatch.json"),
        include_str!("../../../contracts/fixtures/err_session_attach_target_mismatch.json"),
    ];
    let mut untyped = 0;
    let mut candidates = 0;
    for text in fixtures {
        let error = fixture(text);
        let Some(data) = error["error"].get("data") else {
            continue;
        };
        let read: RpcErrorData = serde_json::from_value(data.clone()).unwrap();
        untyped += usize::from(read.other.contains_key("candidates"));
        candidates += usize::from(read.candidates.is_some());
        assert_eq!(&serde_json::to_value(&read).unwrap(), data);
    }
    assert_eq!(untyped, 0);
    assert_eq!(candidates, 1);
    // Flash gate refusal code reads as mutation gate cause
    let gate = fixture(include_str!(
        "../../../contracts/fixtures/err_flash_gate_rejected.json"
    ));
    assert_eq!(
        serde_json::from_value::<MutationRefusal>(gate["error"]["data"]["code"].clone()).unwrap(),
        MutationRefusal::EraseTokenMismatch
    );
}

// User file refusal fixture reads cause, failing checks and first one
// Unknown check reads leniently, contract lists both members
#[test]
fn the_user_file_refusal_fixture_reads_its_cause_checks_and_check() {
    let error = fixture(include_str!(
        "../../../contracts/fixtures/err_flash_gate_user_file.json"
    ));
    assert_eq!(error["error"]["code"], -32019);
    let data = &error["error"]["data"];
    assert_eq!(
        serde_json::from_value::<MutationRefusal>(data["code"].clone()).unwrap(),
        MutationRefusal::UserFileCheckFailed
    );
    let read: RpcErrorData = serde_json::from_value(data.clone()).unwrap();
    assert_eq!(
        read.checks,
        Some(vec![
            Lenient::Known(UserFileCheck::AlgorithmOutsideRam),
            Lenient::Known(UserFileCheck::SectorsDoNotTile),
        ])
    );
    assert_eq!(
        read.check,
        Some(Lenient::Known(UserFileCheck::AlgorithmOutsideRam))
    );
    assert_eq!(read.target_state_uncertain, Some(false));
    assert!(read.other.is_empty(), "{:?}", read.other);
    assert_eq!(&serde_json::to_value(&read).unwrap(), data);
    let later = serde_json::json!({
        "code": "user_file_check_failed",
        "checks": ["identity_unverified"],
        "check": "identity_unverified",
        "target_state_uncertain": false,
    });
    let read: RpcErrorData = serde_json::from_value(later.clone()).unwrap();
    assert_eq!(
        read.check,
        Some(Lenient::Unknown("identity_unverified".into()))
    );
    assert_eq!(serde_json::to_value(&read).unwrap(), later);
    let listed = schema_properties(&frozen_openrpc()["components"]["schemas"]["RpcErrorData"]);
    for key in ["checks", "check"] {
        assert!(
            listed.contains(&key.to_owned()),
            "{key} is not in RpcErrorData"
        );
    }
    for (check, word) in [
        (UserFileCheck::AlgorithmOutsideRam, "algorithm_outside_ram"),
        (UserFileCheck::RegionsOverlap, "regions_overlap"),
        (UserFileCheck::SectorsDoNotTile, "sectors_do_not_tile"),
    ] {
        assert_eq!(serde_json::to_value(check).unwrap(), word);
    }
}

// Acceptance member round-trips in both params types, absent when none
// Unknown member, unknown check or missing member refused
#[test]
fn the_accept_failed_checks_round_trips_and_is_closed() {
    let accepted = serde_json::json!({
        "target": "MYCHIP",
        "checks": ["algorithm_outside_ram", "regions_overlap", "sectors_do_not_tile"],
    });
    let program = serde_json::json!({
        "session_id": "sess-7f3b2c9d4e1a4b8c9d0e1f2a3b4c5d6e",
        "format": "raw",
        "image": "3q0=",
        "base_address": 0x0800_0000,
        "accept_failed_checks": accepted,
    });
    let erase = serde_json::json!({
        "session_id": "sess-7f3b2c9d4e1a4b8c9d0e1f2a3b4c5d6e",
        "region": "main",
        "accept_failed_checks": accepted,
    });
    let read: FlashProgramParams = serde_json::from_value(program.clone()).unwrap();
    let expected = UserFileAcceptance {
        target: "MYCHIP".into(),
        checks: vec![
            UserFileCheck::AlgorithmOutsideRam,
            UserFileCheck::RegionsOverlap,
            UserFileCheck::SectorsDoNotTile,
        ],
    };
    assert_eq!(read.accept_failed_checks.as_ref(), Some(&expected));
    assert_eq!(serde_json::to_value(&read).unwrap(), program);
    let read: FlashEraseParams = serde_json::from_value(erase.clone()).unwrap();
    assert_eq!(read.accept_failed_checks.as_ref(), Some(&expected));
    assert_eq!(serde_json::to_value(&read).unwrap(), erase);
    let mut plain = erase.clone();
    plain
        .as_object_mut()
        .unwrap()
        .remove("accept_failed_checks");
    let read: FlashEraseParams = serde_json::from_value(plain.clone()).unwrap();
    assert_eq!(read.accept_failed_checks, None);
    assert_eq!(serde_json::to_value(&read).unwrap(), plain);
    for bad in [
        serde_json::json!({"target": "MYCHIP", "checks": [], "file_digest": "00"}),
        serde_json::json!({"target": "MYCHIP", "checks": ["identity_unverified"]}),
        serde_json::json!({"target": "MYCHIP"}),
        serde_json::json!({"checks": []}),
    ] {
        assert!(
            serde_json::from_value::<UserFileAcceptance>(bad.clone()).is_err(),
            "{bad}"
        );
        let mut params = erase.clone();
        params["accept_failed_checks"] = bad.clone();
        assert!(
            serde_json::from_value::<FlashEraseParams>(params).is_err(),
            "erase {bad}"
        );
        let mut params = program.clone();
        params["accept_failed_checks"] = bad.clone();
        assert!(
            serde_json::from_value::<FlashProgramParams>(params).is_err(),
            "program {bad}"
        );
    }
}

// One-shot hold round-trips as one_shot, refusal fixture too
#[test]
fn a_one_shot_hold_reads_and_writes_one_shot() {
    assert_eq!(
        serde_json::to_value(ControlHold::OneShot).unwrap(),
        "one_shot"
    );
    assert_eq!(
        serde_json::from_value::<ControlHold>(serde_json::json!("one_shot")).unwrap(),
        ControlHold::OneShot
    );
    let error = fixture(include_str!(
        "../../../contracts/fixtures/err_no_controller_one_shot.json"
    ));
    let data = &error["error"]["data"];
    let read: RpcErrorData = serde_json::from_value(data.clone()).unwrap();
    assert_eq!(read.hold, Some(Lenient::Known(ControlHold::OneShot)));
    assert_eq!(&serde_json::to_value(&read).unwrap(), data);
}

// Listed probe encodes exactly contract ProbeIdentity members
// Kinds match contract, frame with only required members reads
#[test]
fn probe_identity_matches_the_frozen_schema() {
    let contract = frozen_openrpc();
    let schema = &contract["components"]["schemas"]["ProbeIdentity"];
    let probe = ProbeIdentity {
        selector: "dap:0".into(),
        serial: Some("DAP-0001".into()),
        firmware_version: Some("1.0.0".into()),
        capabilities: vec!["swd".into()],
        kind: ProbeKind::CmsisDap,
        session_id: Some(FIXTURE_SESSION),
        attaching: false,
        access: ProbeAccess::Allowed.into(),
    };
    let keys = encoded_keys(&probe);
    assert_eq!(keys, schema_properties(schema));
    for required in schema_strings(&schema["required"]) {
        assert!(keys.contains(&required), "{required}");
    }
    let encoded = serde_json::to_value(&probe).unwrap();
    assert_eq!(
        serde_json::from_value::<ProbeIdentity>(encoded).unwrap(),
        probe
    );

    let kinds = [
        ProbeKind::CmsisDap,
        ProbeKind::Stlink,
        ProbeKind::Jlink,
        ProbeKind::Blackmagic,
        ProbeKind::Xds110,
        ProbeKind::Ftdi,
        ProbeKind::Wlink,
        ProbeKind::Ch347,
        ProbeKind::TiIcdi,
        ProbeKind::Other,
    ];
    let schema_kinds = schema_strings(&contract["components"]["schemas"]["ProbeKind"]["enum"]);
    assert_eq!(kinds.len(), schema_kinds.len());
    assert_eq!(wire_names(&kinds), schema_kinds);

    let required_only: ProbeIdentity = serde_json::from_value(serde_json::json!({
        "selector": "generic",
        "serial": null,
        "kind": "cmsis_dap",
        "session_id": null,
        "attaching": true,
        "access": "not_checked",
    }))
    .unwrap();
    assert_eq!(
        required_only,
        ProbeIdentity {
            selector: "generic".into(),
            serial: None,
            firmware_version: None,
            capabilities: Vec::new(),
            kind: ProbeKind::CmsisDap,
            session_id: None,
            attaching: true,
            access: ProbeAccess::NotChecked.into(),
        }
    );
}

// Free: unheld, and this user is not known to be refused
#[test]
fn a_probe_is_free_only_unheld_and_openable() {
    let probe = |session_id, attaching, access| ProbeIdentity {
        session_id,
        attaching,
        access,
        ..listed_probe("p", None)
    };
    for (access, openable) in [
        (Lenient::Known(ProbeAccess::Allowed), true),
        (Lenient::Known(ProbeAccess::NotChecked), true),
        (Lenient::Known(ProbeAccess::Denied), false),
        (Lenient::Unknown("future".into()), false),
    ] {
        assert_eq!(probe(None, false, access.clone()).is_free(), openable);
        assert!(!probe(None, true, access.clone()).is_free());
        assert!(!probe(Some(FIXTURE_SESSION), false, access).is_free());
    }
}

fn selectors_named<'a>(name: &str, probes: &'a [ProbeIdentity]) -> Vec<&'a str> {
    probes_named(name, probes)
        .into_iter()
        .map(|probe| probe.selector.as_str())
        .collect()
}

#[test]
fn probe_name_takes_a_selector_over_another_probes_serial() {
    let probes = [listed_probe("x", Some("s1")), listed_probe("y", Some("x"))];
    assert_eq!(selectors_named("x", &probes), ["x"]);
    assert_eq!(
        probes_named("x", probes.to_vec()),
        [listed_probe("x", Some("s1"))]
    );
}

#[test]
fn probe_name_with_no_selector_takes_every_probe_with_that_serial() {
    let probes = [
        listed_probe("a", Some("s")),
        listed_probe("b", Some("s")),
        listed_probe("c", Some("t")),
    ];
    assert_eq!(selectors_named("s", &probes), ["a", "b"]);
}

#[test]
fn probe_name_never_takes_a_probe_without_a_serial() {
    let probes = [listed_probe("a", None)];
    assert!(selectors_named("", &probes).is_empty());
    assert!(selectors_named("z", &probes).is_empty());
    let unnamed = [listed_probe("", None)];
    assert_eq!(selectors_named("", &unnamed), [""]);
}

#[test]
fn probe_name_takes_only_an_exact_selector() {
    let probes = [listed_probe("x", Some("s1"))];
    assert!(selectors_named("x1", &probes).is_empty());
    let longer = [listed_probe("x1", Some("s1"))];
    assert!(selectors_named("x", &longer).is_empty());
}

#[test]
fn probe_name_that_matches_nothing_takes_none() {
    let probes = [listed_probe("a", Some("s"))];
    assert!(selectors_named("q", &probes).is_empty());
}

// Typed pair round-trips fixtures, result encodes contract members
// Params refuse an unnamed member, result reads it
fn typed_pair_round_trips<P, R>(method: &str, request: &str, response: &str)
where
    P: Serialize + serde::de::DeserializeOwned,
    R: Serialize + serde::de::DeserializeOwned + PartialEq + std::fmt::Debug,
{
    let request = fixture(request);
    let params: P = serde_json::from_value(request["params"].clone()).unwrap();
    assert_eq!(serde_json::to_value(&params).unwrap(), request["params"]);
    let response = fixture(response);
    let result: R = serde_json::from_value(response["result"].clone()).unwrap();
    assert_eq!(serde_json::to_value(&result).unwrap(), response["result"]);
    assert_eq!(
        encoded_keys(&result),
        schema_properties(&method_result_schema(method))
    );
    let mut extra = request["params"].clone();
    extra["from_mars"] = 1.into();
    assert!(serde_json::from_value::<P>(extra).is_err(), "{method}");
    reads_with_an_extra_member::<R>(&response["result"], std::any::type_name::<R>());
}

// probe.vtref fixtures round-trip, results encode contract members
// Params refuse unnamed member, results read it
#[test]
fn probe_vtref_fixtures_round_trip_and_params_are_closed() {
    typed_pair_round_trips::<ProbeVtrefParams, ProbeVtrefResult>(
        "probe.vtref",
        include_str!("../../../contracts/fixtures/req_probe_vtref.json"),
        include_str!("../../../contracts/fixtures/res_probe_vtref.json"),
    );
    assert_eq!(
        encoded_keys(&ProbeListResult { probes: Vec::new() }),
        schema_properties(&method_result_schema("probe.list"))
    );
    reads_with_an_extra_member::<ProbeVtrefResult>(
        &serde_json::json!({"target_voltage_mv": 3304}),
        "ProbeVtrefResult",
    );
}

// probe.temperature fixtures round-trip, results encode its members
// Params refuse unnamed member, results read it
#[test]
fn probe_temperature_fixtures_round_trip_and_params_are_closed() {
    typed_pair_round_trips::<ProbeVtrefParams, ProbeTemperatureResult>(
        "probe.temperature",
        include_str!("../../../contracts/fixtures/req_probe_temperature.json"),
        include_str!("../../../contracts/fixtures/res_probe_temperature.json"),
    );
}

// A die below zero reads and writes as a negative value
#[test]
fn a_negative_chip_temperature_round_trips() {
    let value = serde_json::json!({"millicelsius": -5000, "peak_millicelsius": -1250});
    let result: ProbeTemperatureResult = serde_json::from_value(value.clone()).unwrap();
    assert_eq!(result.millicelsius, Some(-5000));
    assert_eq!(result.peak_millicelsius, Some(-1250));
    assert_eq!(serde_json::to_value(&result).unwrap(), value);
}

// Both members are integer or null with no lower bound
#[test]
fn the_probe_temperature_result_has_two_signed_members() {
    let schema = method_result_schema("probe.temperature");
    let properties = schema["properties"].as_object().unwrap();
    let names: Vec<&str> = properties.keys().map(String::as_str).collect();
    assert_eq!(names, ["millicelsius", "peak_millicelsius"]);
    for (name, member) in properties {
        assert_eq!(
            member["type"],
            serde_json::json!(["integer", "null"]),
            "{name}"
        );
        assert!(member.get("minimum").is_none(), "{name}");
    }
}

// Each probe method lists invalid params and transport loss codes
#[test]
fn the_three_probe_methods_list_invalid_params_and_transport_loss() {
    for name in ["probe.list", "probe.vtref", "probe.temperature"] {
        assert_eq!(method_errors(name), vec![-32602, -32010], "{name}");
    }
}

// New kinds read and write as words, unnamed kind stays unknown
// One capability word per protocol, read back
#[test]
fn probe_kinds_and_protocol_words_round_trip() {
    let kinds = [
        (ProbeKind::CmsisDap, "cmsis_dap"),
        (ProbeKind::Stlink, "stlink"),
        (ProbeKind::Jlink, "jlink"),
        (ProbeKind::Blackmagic, "blackmagic"),
        (ProbeKind::Xds110, "xds110"),
        (ProbeKind::Ftdi, "ftdi"),
        (ProbeKind::Wlink, "wlink"),
        (ProbeKind::Ch347, "ch347"),
        (ProbeKind::TiIcdi, "ti_icdi"),
        (ProbeKind::Other, "other"),
    ];
    for (kind, word) in kinds.clone() {
        assert_eq!(serde_json::to_value(&kind).unwrap(), word);
        assert_eq!(
            serde_json::from_value::<ProbeKind>(serde_json::json!(word)).unwrap(),
            kind
        );
    }
    assert_eq!(
        serde_json::from_value::<ProbeKind>(serde_json::json!("future_probe")).unwrap(),
        ProbeKind::Unknown("future_probe".into())
    );

    // Words spelled here once, so a changed word fails this case
    let word_of = |protocol: ProbeProtocol| match protocol {
        ProbeProtocol::CmsisDap => "cmsis-dap",
        ProbeProtocol::Stlink => "stlink",
        ProbeProtocol::Jlink => "jlink",
        ProbeProtocol::Blackmagic => "blackmagic",
        ProbeProtocol::Xds110 => "xds110",
        ProbeProtocol::Ftdi => "ftdi",
        ProbeProtocol::Wlink => "wlink",
        ProbeProtocol::Ch347 => "ch347",
        ProbeProtocol::TiIcdi => "ti-icdi",
    };
    assert_eq!(ProbeProtocol::ALL.len(), 9);
    for protocol in ProbeProtocol::ALL {
        assert_eq!(protocol.capability(), word_of(protocol));
        assert_eq!(
            ProbeProtocol::from_capability(word_of(protocol)),
            Some(protocol)
        );
    }
    for word in ["swd", "", "management"] {
        assert_eq!(ProbeProtocol::from_capability(word), None, "{word:?}");
    }

    let contract = frozen_openrpc();
    let mut words = kinds.map(|(_, word)| word);
    words.sort_unstable();
    assert_eq!(
        schema_strings(&contract["components"]["schemas"]["ProbeKind"]["enum"]),
        words
    );
    let kind = &contract["components"]["schemas"]["ProbeKind"];
    let description = kind["description"].as_str().unwrap();
    assert!(
        description.contains(
            "none of the kinds this contract version names; a later version may name it, so a \
             probe may move from `other` to a named kind and a client must not treat `other` as \
             a fixed identity"
        ),
        "{description}"
    );
}

// Newer hub listing reads, unknown probe kind kept as Unknown
// Unknown member skipped
#[test]
fn a_probe_listing_reads_a_kind_and_a_member_it_does_not_know() {
    let probe = serde_json::json!({
        "selector": "jlink:0",
        "serial": "J-1",
        "firmware_version": null,
        "capabilities": [],
        "kind": "future_probe",
        "session_id": null,
        "attaching": false,
        "access": "allowed",
    });
    let listing = serde_json::json!({"probes": [probe.clone()]});
    let read: ProbeListResult = serde_json::from_value(listing.clone()).unwrap();
    assert_eq!(
        read.probes[0].kind,
        ProbeKind::Unknown("future_probe".into())
    );
    assert_eq!(serde_json::to_value(&read).unwrap(), listing);
    reads_with_an_extra_member::<ProbeIdentity>(&probe, "ProbeIdentity");
    reads_with_an_extra_member::<ProbeListResult>(&listing, "ProbeListResult");
}

// Contract notification params schema
fn notification_params_schema(name: &str) -> Value {
    frozen_openrpc()["x-notifications"]
        .as_array()
        .unwrap()
        .iter()
        .find(|notification| notification["name"] == name)
        .unwrap_or_else(|| panic!("{name} is not in the contract"))["params"][0]["schema"]
        .clone()
}

// Contract method params schema
fn method_params_schema(name: &str) -> Value {
    frozen_openrpc()["methods"]
        .as_array()
        .unwrap()
        .iter()
        .find(|method| method["name"] == name)
        .unwrap_or_else(|| panic!("{name} is not in the contract"))["params"][0]["schema"]
        .clone()
}

// Erasable region of one byte without a name
fn one_byte_region() -> crate::EraseRegion {
    crate::EraseRegion {
        start: 0,
        end: 1,
        name: None,
        erasable: true,
    }
}

// Session results and nested types encode exactly schema properties
// Session probe encodes exactly the SessionProbe members
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one check per session type, read as a list"
)]
fn session_types_encode_the_contracts_properties() {
    let contract = frozen_openrpc();
    let schemas = &contract["components"]["schemas"];
    let detached = fixture(include_str!(
        "../../../contracts/fixtures/res_session_status_detached.json"
    ));
    let mut status: SessionStatus = serde_json::from_value(detached["result"].clone()).unwrap();
    // Stepped session, absent in detached fixture
    status.flash_step_ms = Some(1);
    status.chip_erase_step_ms = Some(1);
    status.erase_all_regions = vec![one_byte_region()];
    // The target has a debug erase sequence, absent in detached fixture
    status.erase_sequence = true;
    // Probe clock, absent in detached fixture
    status.speed_khz = Some(1);
    // Clocked session budgets, absent in detached fixture
    status.call_budgets = Some(HubBounds::FROZEN.budgets());
    // Withheld door, absent in detached fixture
    status.gdb_door_withheld = Some(GdbDoorWithheld {
        port: 3333,
        holder: None,
    });
    // Watchpoint stop, absent in detached fixture
    status.watchpoint_address = Some(0x2000_0000);
    assert_eq!(
        encoded_keys(&status),
        schema_properties(&schemas["SessionStatus"])
    );
    assert_eq!(
        encoded_keys(status.probe.as_ref().unwrap()),
        schema_properties(&schemas["SessionProbe"])
    );
    assert_eq!(
        encoded_keys(status.controller.as_ref().unwrap()),
        schema_properties(&schemas["ControlOwner"])
    );

    let snapshot = fixture(include_str!(
        "../../../contracts/fixtures/res_session_subscribe_snapshot.json"
    ));
    let snapshot: SessionSnapshot = serde_json::from_value(snapshot["result"].clone()).unwrap();
    assert_eq!(
        encoded_keys(&snapshot),
        schema_properties(&schemas["SessionSnapshot"])
    );
    assert_eq!(
        encoded_keys(&snapshot.sessions[0]),
        schema_properties(&schemas["SessionEntry"])
    );
    assert_eq!(
        encoded_keys(&snapshot.sessions[0].capabilities),
        schema_properties(&schemas["Capabilities"])
    );

    let attach = fixture(include_str!(
        "../../../contracts/fixtures/res_session_attach.json"
    ));
    let attach: SessionAttachResult = serde_json::from_value(attach["result"].clone()).unwrap();
    assert_eq!(
        encoded_keys(&attach),
        schema_properties(&method_result_schema("session.attach"))
    );
    let list = SessionListResult {
        sessions: vec![status.clone()],
    };
    assert_eq!(
        encoded_keys(&list),
        schema_properties(&method_result_schema("session.list"))
    );
    assert_eq!(
        encoded_keys(&SessionReleaseControlResult { released: true }),
        schema_properties(&method_result_schema("session.release_control"))
    );
    let force = fixture(include_str!(
        "../../../contracts/fixtures/res_session_force_control.json"
    ));
    let force: SessionForceControlResult = serde_json::from_value(force["result"].clone()).unwrap();
    assert_eq!(
        encoded_keys(&force),
        schema_properties(&method_result_schema("session.force_control"))
    );
    assert_eq!(
        encoded_keys(force.in_flight.as_ref().unwrap()),
        schema_properties(&schemas["InFlightOperation"])
    );
    // Four detach variants share properties
    let detach = fixture(include_str!(
        "../../../contracts/fixtures/res_session_detach.json"
    ));
    let detach: SessionDetachResult = serde_json::from_value(detach["result"].clone()).unwrap();
    for variant in schemas["DetachResult"]["oneOf"].as_array().unwrap() {
        assert_eq!(encoded_keys(&detach), schema_properties(variant));
    }

    let issued = fixture(include_str!(
        "../../../contracts/fixtures/ntf_session_operation_issued.json"
    ));
    let operation: SessionOperationParams =
        serde_json::from_value(issued["params"].clone()).unwrap();
    assert_eq!(
        encoded_keys(&operation.operation),
        schema_properties(&schemas["OperationEventRef"])
    );
    assert_eq!(
        encoded_keys(operation.origin.as_ref().unwrap()),
        schema_properties(&schemas["OperationOrigin"])
    );
    let summary: OperationSummary = serde_json::from_value(full_operation_summary()).unwrap();
    assert_eq!(
        encoded_keys(&summary),
        schema_properties(&schemas["OperationSummary"])
    );
}

// Force reply reads with and without in_flight, old reader too
#[test]
fn a_force_reply_reads_with_and_without_in_flight() {
    let force = fixture(include_str!(
        "../../../contracts/fixtures/res_session_force_control.json"
    ));
    let gdb = ControlOwner {
        role: ControlRole::Controller,
        connection_id: 9,
        client_id: Some("gdb".into()),
        kind: Some(OwnerKind::Gdb.into()),
    };
    let cli = OperationOrigin {
        connection_id: 7,
        client_id: Some("cli".into()),
        kind: Some(OwnerKind::Rpc.into()),
    };
    let read: SessionForceControlResult = serde_json::from_value(force["result"].clone()).unwrap();
    let running = InFlightOperation {
        operation_id: 12,
        kind: Method::FlashProgram.into(),
        origin: Some(cli),
    };
    assert_eq!(read.owner, gdb);
    assert_eq!(read.in_flight, Some(running));
    let old: ControlOwner = serde_json::from_value(force["result"].clone()).unwrap();
    assert_eq!(old, gdb);
    let mut idle = force["result"].clone();
    idle.as_object_mut().unwrap().remove("in_flight");
    let read: SessionForceControlResult = serde_json::from_value(idle).unwrap();
    assert_eq!(read.in_flight, None);
    assert_eq!(
        serde_json::to_value(&read).unwrap(),
        serde_json::to_value(&gdb).unwrap()
    );
}

// Operation summary with every member set
fn full_operation_summary() -> Value {
    serde_json::json!({
        "image_bytes": 57_344, "base_address": 134_217_728_u64, "format": "raw", "region": "main",
        "address": 536_870_912_u64, "length": 4, "data": "AQIDBA==", "outcome": "verified",
        "bytes_written": 57_344, "register": "r0", "value": 305_419_896_u64,
        "breakpoint_kind": "hardware", "access": "write", "stop_reason": "reset", "access_width": 32,
        "watchpoint_address": 536_870_912_u64
    })
}

// Notice fixture params, changed by set, encode schema properties
fn notice_keys<N: Notice>(text: &str, set: impl FnOnce(&mut Value)) {
    let mut params = fixture(text)["params"].clone();
    set(&mut params);
    let read: N::Params = serde_json::from_value(params).unwrap();
    let name = N::NOTIFICATION.name();
    assert_eq!(
        encoded_keys(&read),
        schema_properties(&notification_params_schema(name)),
        "{name}"
    );
}

// Session params and notice params encode exactly contract members
// Every optional member set
#[test]
fn session_params_and_notices_encode_the_contracts_properties() {
    let id = SessionId::from_be_bytes(0x7f3b_2c9d_4e1a_4b8c_9d0e_1f2a_3b4c_5d6e_u128.to_be_bytes());
    let session = SessionParams {
        session_id: id,
        client_id: Some("cli".into()),
    };
    for method in [
        "session.detach",
        "session.acquire_control",
        "session.release_control",
    ] {
        assert_eq!(
            encoded_keys(&session),
            schema_properties(&method_params_schema(method)),
            "{method}"
        );
    }
    let read = SessionReadParams { session_id: id };
    for method in ["session.status", "session.capabilities"] {
        assert_eq!(
            encoded_keys(&read),
            schema_properties(&method_params_schema(method)),
            "{method}"
        );
    }
    let force = SessionForceControlParams {
        session_id: id,
        client_id: Some("gdb".into()),
        approval: ForceApproval::Interactive,
        reason: "bench reset".into(),
    };
    assert_eq!(
        encoded_keys(&force),
        schema_properties(&method_params_schema("session.force_control"))
    );

    notice_keys::<SessionStateChanged>(
        include_str!("../../../contracts/fixtures/ntf_session_state_changed.json"),
        |_| {},
    );
    notice_keys::<SessionControlChanged>(
        include_str!("../../../contracts/fixtures/ntf_session_control_changed.json"),
        |_| {},
    );
    let error = fixture(include_str!(
        "../../../contracts/fixtures/err_no_controller.json"
    ));
    notice_keys::<SessionOperation>(
        include_str!("../../../contracts/fixtures/ntf_session_operation_result.json"),
        |params| {
            params["error"] = error["error"]["data"].clone();
            params["error_code"] = error["error"]["code"].clone();
            params["summary"] = full_operation_summary();
        },
    );
    notice_keys::<SessionTargetRecovered>(
        include_str!("../../../contracts/fixtures/ntf_session_target_recovered.json"),
        |_| {},
    );
    notice_keys::<SessionSubscriptionOverflowed>(
        include_str!("../../../contracts/fixtures/ntf_session_subscription_overflowed.json"),
        |_| {},
    );
}

// Overflow notice nested members encode contract properties
// Every halt reason set
#[test]
fn overflow_members_encode_the_contracts_properties() {
    let id = SessionId::from_be_bytes(0x7f3b_2c9d_4e1a_4b8c_9d0e_1f2a_3b4c_5d6e_u128.to_be_bytes());
    let overflowed = notification_params_schema("session.subscription_overflowed");
    let properties = &overflowed["properties"];
    let all = HaltCounts {
        user_halt: Some(1),
        breakpoint: Some(1),
        watchpoint: Some(1),
        fault: Some(1),
        reset: Some(1),
        step: Some(1),
        unknown: Some(1),
        semihosting_exit: Some(1),
    };
    let lost = LostEvents {
        first_event_seq: 1,
        last_event_seq: 2,
    };
    assert_eq!(encoded_keys(&lost), schema_properties(&properties["lost"]));
    let missed = MissedInSession {
        session_id: id,
        halts: all.clone(),
        recoveries: 0,
    };
    assert_eq!(
        encoded_keys(&missed),
        schema_properties(&properties["sessions"]["items"])
    );
    let other = MissedEvents {
        halts: all.clone(),
        recoveries: 0,
    };
    assert_eq!(
        encoded_keys(&other),
        schema_properties(&properties["other_sessions"])
    );
    assert_eq!(
        encoded_keys(&all),
        schema_properties(&properties["other_sessions"]["properties"]["halts"])
    );
    assert_eq!(
        encoded_keys(&all),
        schema_properties(&properties["sessions"]["items"]["properties"]["halts"])
    );
}

// HaltCounts has one member per contract StopReason word
// Member left out when no halt of that reason missed
#[test]
fn halt_counts_hold_the_contracts_stop_reasons() {
    let contract = frozen_openrpc();
    let reasons = schema_strings(&contract["components"]["schemas"]["StopReason"]["enum"]);
    let all = HaltCounts {
        user_halt: Some(1),
        breakpoint: Some(2),
        watchpoint: Some(3),
        fault: Some(4),
        reset: Some(5),
        step: Some(6),
        unknown: Some(7),
        semihosting_exit: Some(8),
    };
    assert_eq!(encoded_keys(&all), reasons);
    for (reason, count) in serde_json::to_value(&all).unwrap().as_object().unwrap() {
        let stop: StopReason = serde_json::from_value(Value::from(reason.as_str())).unwrap();
        assert_eq!(
            serde_json::to_value(stop).unwrap(),
            Value::from(reason.as_str())
        );
        assert!(count.as_u64().is_some(), "{reason}");
    }
    assert_eq!(
        serde_json::to_value(HaltCounts::default()).unwrap(),
        serde_json::json!({})
    );
    let some = HaltCounts {
        breakpoint: Some(1),
        user_halt: Some(2),
        ..HaltCounts::default()
    };
    assert_eq!(
        serde_json::to_value(&some).unwrap(),
        serde_json::json!({"breakpoint": 1, "user_halt": 2})
    );
}

// Notification names match contract notifications in contract order
// Each name maps back, typed notices cover all
#[test]
fn the_notice_table_holds_the_contracts_notifications() {
    let contract = frozen_openrpc();
    let names: Vec<&str> = contract["x-notifications"]
        .as_array()
        .unwrap()
        .iter()
        .map(|notification| notification["name"].as_str().unwrap())
        .collect();
    let ours: Vec<&str> = Notification::ALL
        .into_iter()
        .map(Notification::name)
        .collect();
    assert_eq!(ours, names);
    for notification in Notification::ALL {
        assert_eq!(
            Notification::from_name(notification.name()),
            Some(notification)
        );
    }
    assert_eq!(Notification::from_name("session.from_mars"), None);
    assert_eq!(crate::call::NOTICES, Notification::ALL.as_slice());
}

// File-only line names, none a contract method or notification
#[test]
fn the_session_file_lines_are_the_five_names_off_the_wire() {
    let names = SessionFileLine::ALL.map(SessionFileLine::name);
    assert_eq!(
        names,
        [
            "log.gap",
            "log.segment",
            "log.rtt",
            "log.read",
            "log.read_repeated",
        ]
    );
    for line in SessionFileLine::ALL {
        assert_eq!(SessionFileLine::from_name(line.name()), Some(line));
        assert_eq!(Method::from_name(line.name()), None, "{}", line.name());
        assert_eq!(
            Notification::from_name(line.name()),
            None,
            "{}",
            line.name()
        );
    }
    assert_eq!(SessionFileLine::from_name("hub.stopping"), None);
    assert_eq!(SessionFileLine::from_name(""), None);
}

// Session output enums hold exactly contract words
#[test]
fn session_enums_hold_the_contracts_words() {
    let contract = frozen_openrpc();
    let schemas = &contract["components"]["schemas"];
    let run_states = [
        RunState::Detached,
        RunState::Running,
        RunState::Halted,
        RunState::Recovering,
        RunState::LockedUp,
        RunState::NotRead,
    ];
    assert_eq!(
        wire_names(&run_states),
        schema_strings(&schemas["RunState"]["enum"])
    );
    let roles = [ControlRole::Controller];
    assert_eq!(
        wire_names(&roles),
        schema_strings(&schemas["ControlOwner"]["properties"]["role"]["enum"])
    );
    let phases = [
        OperationPhase::Issued,
        OperationPhase::Result,
        OperationPhase::Cancelled,
        OperationPhase::Refused,
    ];
    assert_eq!(
        wire_names(&phases),
        schema_strings(
            &notification_params_schema("session.operation")["properties"]["phase"]["enum"]
        )
    );
    let outcomes = [
        DetachOutcome::ReleasedRunning,
        DetachOutcome::ReleasedHalted,
        DetachOutcome::ReleasedLockedUp,
        DetachOutcome::ReleasedUnknown,
    ];
    let mut contract_outcomes: Vec<String> = schemas["DetachResult"]["oneOf"]
        .as_array()
        .unwrap()
        .iter()
        .map(|variant| {
            variant["properties"]["outcome"]["const"]
                .as_str()
                .unwrap()
                .to_owned()
        })
        .collect();
    contract_outcomes.sort();
    assert_eq!(wire_names(&outcomes), contract_outcomes);
    let reasons = [
        SessionDetachedReason::ReattachFailed,
        SessionDetachedReason::IdentityMismatch,
        SessionDetachedReason::CapabilityMismatch,
        SessionDetachedReason::WorkerStartFailed,
        SessionDetachedReason::ProbeNeedsReplug,
    ];
    assert_eq!(
        wire_names(&reasons),
        schema_strings(&schemas["SessionDetachedReason"]["enum"])
    );
}

// Malformed session id error names required form
#[test]
fn a_malformed_session_id_names_the_form_it_needs() {
    let error = "sess-1".parse::<SessionId>().unwrap_err();
    assert_eq!(
        error.to_string(),
        "session id must be sess- followed by 32 lowercase hex digits"
    );
}

// Id from bytes prints them most significant first and parses back
#[test]
fn a_session_id_from_bytes_prints_its_digits_most_significant_first() {
    let mut last = [0u8; 16];
    last[15] = 1;
    let mut first = [0u8; 16];
    first[0] = 1;
    let cases = [
        (last, format!("sess-{}1", "0".repeat(31))),
        (first, format!("sess-01{}", "0".repeat(30))),
    ];
    for (bytes, wire) in cases {
        let id = SessionId::from_be_bytes(bytes);
        assert_eq!(id.to_string(), wire);
        assert_eq!(wire.parse::<SessionId>(), Ok(id));
    }
}

// Id of 31 or 33 digits, or with an uppercase digit, does not parse
#[test]
fn a_session_id_with_31_digits_or_uppercase_does_not_parse() {
    let refused = [
        format!("sess-{}", "1".repeat(31)),
        format!("sess-{}", "1".repeat(33)),
        format!("sess-{}A", "0".repeat(31)),
    ];
    for wire in refused {
        assert_eq!(wire.parse::<SessionId>(), Err(InvalidSessionId), "{wire}");
    }
    let lower = format!("sess-{}a", "0".repeat(31));
    assert!(lower.parse::<SessionId>().is_ok());
}

// Byte arrays differing in first or last byte give different ids
#[test]
fn two_byte_arrays_that_differ_give_two_session_ids() {
    let zero = SessionId::from_be_bytes([0; 16]);
    let mut first = [0u8; 16];
    first[0] = 0x80;
    let mut last = [0u8; 16];
    last[15] = 1;
    let ids = [
        zero,
        SessionId::from_be_bytes(first),
        SessionId::from_be_bytes(last),
    ];
    for (n, id) in ids.iter().enumerate() {
        for other in &ids[n + 1..] {
            assert_ne!(id, other);
            assert_ne!(id.to_string(), other.to_string());
        }
    }
}

// Params with all optional members set encode exactly method params
fn params_keys<T: Serialize>(params: &T, method: &str) {
    assert_eq!(
        encoded_keys(params),
        schema_properties(&method_params_schema(method)),
        "{method}"
    );
}

const FIXTURE_SESSION: SessionId =
    SessionId::from_be_bytes(0x7f3b_2c9d_4e1a_4b8c_9d0e_1f2a_3b4c_5d6e_u128.to_be_bytes());

// Each debug params type encodes its method params
#[test]
fn debug_params_encode_the_contracts_properties() {
    let session_id = FIXTURE_SESSION;
    let client_id = || "cli".to_string();
    let halt = DebugHaltParams {
        session_id,
        client_id: Some(client_id()),
        timeout_ms: Some(1000),
    };
    params_keys(&halt, "debug.halt");
    params_keys(&halt, "debug.reset_halt");
    let session = SessionParams {
        session_id,
        client_id: Some(client_id()),
    };
    for method in ["debug.run", "debug.step", "debug.reset"] {
        params_keys(&session, method);
    }
    params_keys(&SessionReadParams { session_id }, "debug.list_registers");
    let address = DebugAddressParams {
        session_id,
        client_id: Some(client_id()),
        address: 0x0800_0100,
    };
    params_keys(&address, "debug.clear_breakpoint");
    params_keys(&address, "debug.clear_watchpoint");
    params_keys(
        &DebugReadRegisterParams {
            session_id,
            name: "pc".into(),
        },
        "debug.read_register",
    );
    params_keys(
        &DebugWriteRegisterParams {
            session_id,
            client_id: Some(client_id()),
            name: "r0".into(),
            value: 7,
        },
        "debug.write_register",
    );
    params_keys(
        &DebugReadMemoryParams {
            session_id,
            address: 0x2000_0000,
            length: 4,
            access_width: Some(AccessWidth::Bits32),
        },
        "debug.read_memory",
    );
    params_keys(
        &DebugWriteMemoryParams {
            session_id,
            client_id: Some(client_id()),
            address: 0x2000_0000,
            data: vec![0xde, 0xad],
            access_width: Some(AccessWidth::Bits16),
        },
        "debug.write_memory",
    );
    params_keys(
        &DebugSetBreakpointParams {
            session_id,
            client_id: Some(client_id()),
            address: 0x0800_0100,
            kind: BreakpointKind::Hardware,
        },
        "debug.set_breakpoint",
    );
    params_keys(
        &DebugSetWatchpointParams {
            session_id,
            client_id: Some(client_id()),
            address: 0x2000_0000,
            length: Some(4),
            access: WatchAccess::Write,
        },
        "debug.set_watchpoint",
    );
}

#[test]
fn an_erase_token_for_a_verified_session_writes_no_unverified_member() {
    let token = EraseToken {
        erase_all: None,
        target: "STM32F072RB".into(),
        region: FlashRegion::Main,
        identity_unverified: false,
        range: None,
        erase_sequence: false,
    };
    assert_eq!(
        serde_json::to_value(&token).unwrap(),
        serde_json::json!({"target": "STM32F072RB", "region": "main"})
    );
}

// Token for a target names its region, unverified only for that warning
#[test]
fn an_erase_token_for_a_target_is_unverified_only_for_the_unverified_warning() {
    let target = |warning| TargetIdentity {
        probe_rs_target: "STM32F072RB".into(),
        transport: TargetTransport::Swd.into(),
        provenance: TargetProvenance::User,
        identity_confidence: Some(IdentityConfidence::Unknown("guessed".into())),
        identity_warning: warning,
    };
    assert_eq!(
        EraseToken::for_target(&target(None), FlashRegion::Main),
        EraseToken {
            erase_all: None,
            target: "STM32F072RB".into(),
            region: FlashRegion::Main,
            identity_unverified: false,
            range: None,
            erase_sequence: false,
        }
    );
    let range = FlashRange {
        start: 0x0800_0000,
        end: 0x0800_0800,
    };
    assert_eq!(
        EraseToken::for_range(&target(None), range),
        EraseToken {
            range: Some(range),
            ..EraseToken::for_target(&target(None), FlashRegion::Main)
        }
    );
    let unverified = EraseToken::for_target(
        &target(Some(IdentityWarning::IdentityUnverified)),
        FlashRegion::Option,
    );
    assert_eq!(
        unverified,
        EraseToken {
            erase_all: None,
            target: "STM32F072RB".into(),
            region: FlashRegion::Option,
            identity_unverified: true,
            range: None,
            erase_sequence: false,
        }
    );
    assert_eq!(
        serde_json::to_value(&unverified).unwrap(),
        serde_json::json!({"target": "STM32F072RB", "region": "option", "identity_unverified": true})
    );
    assert_eq!(
        EraseToken::for_target(
            &target(Some(IdentityWarning::Unknown("later".into()))),
            FlashRegion::Main
        ),
        EraseToken {
            erase_all: None,
            target: "STM32F072RB".into(),
            region: FlashRegion::Main,
            identity_unverified: false,
            range: None,
            erase_sequence: false,
        }
    );
}

// Flash params and erase token encode contract members
// Debug and flash results and progress params encode properties
#[test]
fn flash_params_and_debug_and_flash_results_encode_the_contracts_properties() {
    let contract = frozen_openrpc();
    let schemas = &contract["components"]["schemas"];
    let token = EraseToken {
        erase_all: Some(Vec::new()),
        target: "STM32F072RB".into(),
        region: FlashRegion::Main,
        identity_unverified: true,
        range: Some(crate::FlashRange { start: 0, end: 1 }),
        erase_sequence: true,
    };
    assert_eq!(
        encoded_keys(&token),
        schema_properties(&method_params_schema("flash.erase")["properties"]["erase_token"])
    );
    let acceptance = UserFileAcceptance {
        target: "MYCHIP".into(),
        checks: vec![UserFileCheck::RegionsOverlap],
    };
    for method in ["flash.program", "flash.erase"] {
        assert_eq!(
            encoded_keys(&acceptance),
            schema_properties(&method_params_schema(method)["properties"]["accept_failed_checks"]),
            "{method}"
        );
    }
    params_keys(
        &FlashProgramParams {
            chip_erase: Some(true),
            erase_token: Some(token.clone()),
            session_id: FIXTURE_SESSION,
            client_id: Some("cli".into()),
            format: ImageFormat::Raw,
            image: Some(vec![0xde, 0xad]),
            upload: Some(UploadId(7)),
            base_address: Some(0x0800_0000),
            verify: Some(true),
            restore_unwritten: Some(true),
            accept_failed_checks: Some(acceptance.clone()),
            preverify: Some(true),
            disable_double_buffering: Some(true),
            skip_sections: vec![".a".into()],
            reset: Some(crate::ResetAfterProgram::Halt),
        },
        "flash.program",
    );
    params_keys(
        &FlashEraseParams {
            erase_all: Some(true),
            session_id: FIXTURE_SESSION,
            client_id: Some("cli".into()),
            region: FlashRegion::Main,
            erase_token: Some(token),
            accept_failed_checks: Some(acceptance),
            start: Some(0),
            end: Some(1),
        },
        "flash.erase",
    );

    let ack = Ack {
        ok: true,
        operation_id: 7,
    };
    assert_eq!(encoded_keys(&ack), schema_properties(&schemas["Ack"]));
    let register = RegisterValue {
        name: "pc".into(),
        value: 0x0800_0110,
        available: true,
    };
    assert_eq!(
        encoded_keys(&register),
        schema_properties(&schemas["RegisterValue"])
    );
    assert_eq!(
        encoded_keys(&DebugListRegistersResult {
            registers: vec![register],
        }),
        schema_properties(&method_result_schema("debug.list_registers"))
    );
    let memory = fixture(include_str!(
        "../../../contracts/fixtures/res_debug_read_memory.json"
    ));
    let memory: MemoryBlock = serde_json::from_value(memory["result"].clone()).unwrap();
    assert_eq!(
        encoded_keys(&memory),
        schema_properties(&schemas["MemoryBlock"])
    );
    let program = fixture(include_str!(
        "../../../contracts/fixtures/res_flash_program.json"
    ));
    let program: FlashResult = serde_json::from_value(program["result"].clone()).unwrap();
    assert_eq!(
        encoded_keys(&program),
        schema_properties(&schemas["FlashResult"])
    );
    notice_keys::<FlashProgress>(
        include_str!("../../../contracts/fixtures/ntf_flash_progress.json"),
        |_| {},
    );
}

// Register without available reads as available, contract default
// Refused hub register reads as written
#[test]
fn a_register_without_available_reads_as_available() {
    let read: RegisterValue =
        serde_json::from_value(serde_json::json!({"name": "pc", "value": 16})).unwrap();
    assert_eq!(
        read,
        RegisterValue {
            name: "pc".into(),
            value: 16,
            available: true,
        }
    );
    let refused: RegisterValue =
        serde_json::from_value(serde_json::json!({"name": "msp", "value": 0, "available": false}))
            .unwrap();
    assert!(!refused.available);
}

// Call bound is longest opi-hub answer plus margin, distinct terms
// None for nine methods whose answer grows with unseen count
#[test]
fn every_method_has_its_call_bound_formula() {
    let ms = Duration::from_millis;
    let bounds = HubBounds {
        deadlines: CommandDeadlines {
            core: ms(3),
            attach: ms(80),
            memory: ms(50),
            short: ms(20),
            flash_idle: None,
        },
        worker_start: ms(9_000),
        worker_kill: ms(110_000),
        clock: TransferClock::NONE,
    };
    let (core, attach, memory, d) = (ms(3), ms(80), ms(50), ms(20));
    let (s, t) = (ms(9_000), ms(110_000));
    // Release bound is the memory value
    let b = memory;
    // Halt and reset halt with the largest timeout, the halt envelope
    let envelope = ms(5_000);
    // Cancel wait, the core ack then one chunk
    let wait = core + crate::bounds::STOP_CHUNK_WAIT;
    let recovery = wait + 3 * s + attach + d + 4 * b + 6 * t;
    // Longest exchange here is the attach class
    let margin = attach + Duration::from_secs(1);
    assert_eq!(bounds.recovery(), recovery);
    assert_eq!(bounds.call_margin(), margin);
    let fixed = |limit| {
        Some(CallBound {
            limit,
            restarts_on_progress: false,
        })
    };
    for method in Method::ALL {
        let expected = match method {
            Method::HubStatus
            | Method::HubNegotiate
            | Method::TargetList
            | Method::TargetSearch
            | Method::SessionCapabilities
            | Method::SessionAcquireControl
            | Method::SessionReleaseControl
            | Method::SessionForceControl
            | Method::GdbInfo
            | Method::RttUnsubscribe
            | Method::UploadCreate
            | Method::UploadAppend
            | Method::UploadDiscard => fixed(d + margin),
            // Two core waits, one per stop decision
            Method::HubStop => fixed(2 * core + margin),
            // Read waits at most its cap, then the margin
            Method::RttRead | Method::SemihostingRead => fixed(Duration::from_secs(10) + margin),
            Method::SessionStatus | Method::DebugReset | Method::RttWrite => {
                fixed(d + recovery + margin)
            }
            Method::DebugHalt | Method::DebugResetHalt => fixed(envelope + recovery + margin),
            // RTT subscribe: exact tries, one short late try, queued
            // exchange at attach class here, then RAM scan
            Method::RttSubscribe => {
                fixed(HubBounds::rtt_scan_budget() + d + attach + memory + recovery + margin)
            }
            // Detach is the release bound
            Method::SessionDetach
            | Method::DebugReadMemory
            | Method::DebugWriteMemory
            | Method::DebugLoadDebugInfo
            | Method::DebugStackTrace => fixed(memory + recovery + margin),
            Method::DebugRun
            | Method::DebugStep
            | Method::DebugReadRegister
            | Method::DebugWriteRegister
            | Method::DebugSetBreakpoint
            | Method::DebugClearBreakpoint
            | Method::DebugSetWatchpoint
            | Method::DebugClearWatchpoint => fixed(core + recovery + margin),
            // Method only, so client no-step idle
            Method::FlashProgram | Method::FlashVerify | Method::FlashErase => Some(CallBound {
                limit: crate::bounds::NO_STEP_FLASH_IDLE + d + recovery + margin,
                restarts_on_progress: true,
            }),
            Method::SessionList
            | Method::SessionSubscribe
            | Method::DebugListRegisters
            | Method::ProbeList
            | Method::HubDoctor
            | Method::ProbeVtref
            | Method::ProbeTemperature
            | Method::TargetResolve
            | Method::SessionAttach => None,
        };
        assert_eq!(bounds.call_bound(method), expected, "{}", method.name());
    }
    let unbounded = Method::ALL
        .into_iter()
        .filter(|method| bounds.call_bound(*method).is_none())
        .count();
    assert_eq!(unbounded, 9);

    // Subscribe queues behind longest exchange, not attach class
    // Memory longest here, so the two terms differ
    let memory_longest = HubBounds {
        deadlines: CommandDeadlines {
            memory: ms(200),
            ..bounds.deadlines
        },
        ..bounds
    };
    let longest = ms(200);
    let recovery = wait + 3 * s + attach + d + 4 * longest + 6 * t;
    let margin = longest + Duration::from_secs(1);
    assert_eq!(
        memory_longest.call_bound(Method::RttSubscribe),
        fixed(HubBounds::rtt_scan_budget() + d + longest + longest + recovery + margin)
    );
}

// Frozen: recovery 114.07 s, margin 17 s, core 134.14 s, short 136.07 s
// memory 147.07 s, flash 142.07 s idle, hub-only 22 s, hub.stop 23.14 s
#[test]
fn the_frozen_bounds_are_the_hubs_own_values() {
    let frozen = HubBounds::FROZEN;
    assert_eq!(frozen.deadlines, CommandDeadlines::FROZEN);
    assert_eq!(frozen.worker_start, WORKER_START_BOUND);
    assert_eq!(frozen.worker_kill, WORKER_KILL_BOUND);
    assert_eq!(frozen.recovery(), Duration::from_millis(114_070));
    assert_eq!(frozen.call_margin(), Duration::from_secs(17));
    let limit = |method| frozen.call_bound(method).unwrap().limit;
    assert_eq!(limit(Method::DebugStep), Duration::from_millis(134_140));
    for method in [
        Method::SessionStatus,
        Method::DebugHalt,
        Method::DebugResetHalt,
        Method::DebugReset,
        Method::RttWrite,
    ] {
        assert_eq!(limit(method), Duration::from_millis(136_070), "{method:?}");
    }
    for method in [
        Method::DebugReadMemory,
        Method::DebugWriteMemory,
        Method::SessionDetach,
    ] {
        assert_eq!(limit(method), Duration::from_millis(147_070), "{method:?}");
    }
    // Subscribe: 60 s scan with exact wait, short 5 s, exchange 16 s
    // memory 16 s for last step, then recovery and margin
    assert_eq!(limit(Method::RttSubscribe), Duration::from_millis(228_070));
    assert_eq!(limit(Method::FlashProgram), Duration::from_millis(142_070));
    assert_eq!(limit(Method::HubStatus), Duration::from_secs(22));
    assert_eq!(limit(Method::HubStop), Duration::from_millis(23_140));
    let budgets = frozen.budgets();
    let flash = budgets
        .methods
        .iter()
        .find(|budget| budget.method == Method::FlashProgram.into())
        .and_then(|budget| budget.flash.clone())
        .unwrap();
    assert_eq!(flash.added_ms, 135_070);
}

fn environment(pairs: &[(&str, &str)]) -> std::collections::BTreeMap<String, std::ffi::OsString> {
    pairs
        .iter()
        .map(|(name, value)| ((*name).to_owned(), (*value).into()))
        .collect()
}

// Discovery file sits in the run dir under its fixed name
#[test]
fn the_discovery_file_of_a_run_dir_is_its_endpoint_json() {
    use std::path::Path;
    assert_eq!(
        discovery_path_in(Path::new("/run/user/1/opi-hub")),
        Path::new("/run/user/1/opi-hub/endpoint.json")
    );
    assert_eq!(
        discovery_path_in(Path::new("C:/a/OPI/Hub")),
        Path::new("C:/a/OPI/Hub/endpoint.json")
    );
}

// Per-user rule keeps paths as given, not made absolute
// Empty variable is unset, error names variables when none set
#[test]
fn hub_paths_follow_the_per_user_rule() {
    use std::path::{Path, PathBuf};
    let paths = |run_dir: &str, log_dir: &str| HubPaths {
        run_dir: PathBuf::from(run_dir),
        log_dir: PathBuf::from(log_dir),
    };
    let for_user = |pairs: &[(&str, &str)], os| HubPaths::for_user(None, &environment(pairs), os);
    let windows = for_user(&[("LOCALAPPDATA", "C:/a")], HostOs::Windows).unwrap();
    assert_eq!(windows, paths("C:/a/OPI/Hub", "C:/a/OPI/Hub/logs"));
    assert_eq!(
        windows.discovery_path(),
        Path::new("C:/a/OPI/Hub/endpoint.json")
    );
    for (pairs, run_dir, log_dir) in [
        (
            &[("XDG_RUNTIME_DIR", "/run/user/1"), ("HOME", "/home/u")][..],
            "/run/user/1/opi-hub",
            "/home/u/.local/state/opi-hub/logs",
        ),
        (
            &[("HOME", "/home/u")][..],
            "/home/u/.local/state/opi-hub/run",
            "/home/u/.local/state/opi-hub/logs",
        ),
        (
            &[
                ("XDG_RUNTIME_DIR", ""),
                ("XDG_STATE_HOME", "/s"),
                ("HOME", "/home/u"),
            ][..],
            "/s/opi-hub/run",
            "/s/opi-hub/logs",
        ),
    ] {
        assert_eq!(
            for_user(pairs, HostOs::Linux).unwrap(),
            paths(run_dir, log_dir),
            "{pairs:?}"
        );
    }
    for (pairs, os, named) in [
        (&[("LOCALAPPDATA", "")][..], HostOs::Windows, "LOCALAPPDATA"),
        (&[][..], HostOs::Linux, "HOME"),
        (
            &[("XDG_RUNTIME_DIR", "/run/user/1"), ("HOME", "")][..],
            HostOs::Linux,
            "HOME",
        ),
    ] {
        let error = for_user(pairs, os).unwrap_err();
        assert!(error.to_string().contains(named), "{pairs:?}: {error}");
    }
    let root = HubPaths::for_user(
        Some(Path::new("relative-root")),
        &environment(&[("LOCALAPPDATA", "C:/a"), ("HOME", "/home/u")]),
        HostOs::Linux,
    )
    .unwrap();
    assert_eq!(root, paths("relative-root", "relative-root/logs"));
}

// A Linux build answers Linux
#[cfg(target_os = "linux")]
#[test]
fn the_current_os_is_linux_on_a_linux_build() {
    assert_eq!(HostOs::current(), HostOs::Linux);
}

// A Windows build answers Windows
#[cfg(windows)]
#[test]
fn the_current_os_is_windows_on_a_windows_build() {
    assert_eq!(HostOs::current(), HostOs::Windows);
}

// A client's state folder never follows OPI_HUB_DATA_DIR
#[test]
fn a_client_default_state_folder_ignores_the_data_root_variable() {
    use std::path::PathBuf;
    let home = [("XDG_STATE_HOME", "/s"), ("HOME", "/home/u")];
    for (os, pairs, expected) in [
        (
            HostOs::Windows,
            &[("LOCALAPPDATA", "C:/a")][..],
            "C:/a/OPI/Hub",
        ),
        (HostOs::Linux, &home[..], "/s/opi-hub"),
        (
            HostOs::Linux,
            &[("HOME", "/home/u")][..],
            "/home/u/.local/state/opi-hub",
        ),
        (HostOs::Unsupported, &home[..], "/s/opi-hub"),
    ] {
        let mut with_root = pairs.to_vec();
        with_root.push(("OPI_HUB_DATA_DIR", "/data"));
        for given in [environment(pairs), environment(&with_root)] {
            let found = HubPaths::default_state_dir(&given, os);
            assert_eq!(found, Ok(PathBuf::from(expected)), "{os:?} {given:?}");
            assert_eq!(found, HubPaths::state_dir(None, &given, os), "{os:?}");
        }
    }
}

// GDB port table folder survives restart, unlike runtime folder
// Windows OPI\Hub, Linux state or --data-dir root, unset vars fail
#[test]
fn the_hub_state_folder_is_the_kept_root_never_the_runtime_folder() {
    use std::path::{Path, PathBuf};
    let state_dir = |pairs: &[(&str, &str)], os| HubPaths::state_dir(None, &environment(pairs), os);
    assert_eq!(
        state_dir(&[("LOCALAPPDATA", "C:/a")], HostOs::Windows).unwrap(),
        PathBuf::from("C:/a/OPI/Hub")
    );
    for (pairs, expected) in [
        (
            &[("XDG_RUNTIME_DIR", "/run/user/1"), ("HOME", "/home/u")][..],
            "/home/u/.local/state/opi-hub",
        ),
        (&[("HOME", "/home/u")][..], "/home/u/.local/state/opi-hub"),
        (
            &[
                ("XDG_RUNTIME_DIR", "/run/user/1"),
                ("XDG_STATE_HOME", "/s"),
                ("HOME", "/home/u"),
            ][..],
            "/s/opi-hub",
        ),
        (
            &[("XDG_STATE_HOME", ""), ("HOME", "/home/u")][..],
            "/home/u/.local/state/opi-hub",
        ),
    ] {
        assert_eq!(
            state_dir(pairs, HostOs::Linux).unwrap(),
            PathBuf::from(expected),
            "{pairs:?}"
        );
    }
    for os in [HostOs::Windows, HostOs::Linux] {
        let environment = environment(&[("LOCALAPPDATA", "C:/a"), ("HOME", "/home/u")]);
        assert_eq!(
            HubPaths::state_dir(Some(Path::new("root")), &environment, os).unwrap(),
            PathBuf::from("root"),
            "{os:?}"
        );
    }
    for (pairs, os, named) in [
        (&[("LOCALAPPDATA", "")][..], HostOs::Windows, "LOCALAPPDATA"),
        (
            &[("XDG_RUNTIME_DIR", "/run/user/1")][..],
            HostOs::Linux,
            "HOME",
        ),
    ] {
        let error = state_dir(pairs, os).unwrap_err();
        assert!(error.to_string().contains(named), "{pairs:?}: {error}");
    }
}

// Cap is on content, so exact cap passes with either line ending
#[test]
fn an_ipc_line_is_refused_over_the_cap_or_not_utf8() {
    let content = vec![b'a'; MAX_IPC_LINE_BYTES];
    for ending in [&b"\n"[..], b"\r\n", b""] {
        let mut bytes = content.clone();
        bytes.extend_from_slice(ending);
        let line = ipc_line(bytes).unwrap();
        assert_eq!(line.len(), MAX_IPC_LINE_BYTES, "{ending:?}");
    }
    for ending in [&b"\n"[..], b"\r\n", b""] {
        let mut bytes = vec![b'a'; MAX_IPC_LINE_BYTES + 1];
        bytes.extend_from_slice(ending);
        assert!(
            matches!(ipc_line(bytes), Err(IpcLineError::TooLong)),
            "{ending:?}"
        );
    }
    assert_eq!(IpcLineError::TooLong.to_string(), "line too long");
    assert_eq!(
        IPC_LINE_READ_LIMIT,
        u64::try_from(MAX_IPC_LINE_BYTES).unwrap() + 2
    );

    let bad = vec![b'{', 0xff, b'}', b'\n'];
    let lines_error = std::io::BufRead::lines(&bad[..])
        .next()
        .unwrap()
        .unwrap_err();
    let error = ipc_line(bad.clone()).unwrap_err();
    let IpcLineError::NotUtf8(cause) = &error else {
        panic!("{error:?}");
    };
    assert_eq!(cause.as_bytes(), &bad[..3]);
    assert_eq!(error.to_string(), lines_error.to_string());
    let source = std::error::Error::source(&error).unwrap();
    assert_eq!(source.to_string(), cause.to_string());
    assert!(std::error::Error::source(&IpcLineError::TooLong).is_none());
}

// RTT command and reply fixtures parse to the typed values and back
#[test]
fn rtt_fixtures_round_trip_through_the_typed_commands_and_replies() {
    let attach = [
        include_str!("../../../contracts/fixtures/worker_cmd_rtt_attach.json"),
        include_str!("../../../contracts/fixtures/worker_cmd_rtt_attach_range.json"),
        include_str!("../../../contracts/fixtures/worker_cmd_rtt_attach_exact.json"),
    ];
    let mut scans = Vec::new();
    for text in attach.into_iter().chain([
        include_str!("../../../contracts/fixtures/worker_cmd_rtt_poll.json"),
        include_str!("../../../contracts/fixtures/worker_cmd_rtt_write.json"),
    ]) {
        let fixture = worker_fixture(text);
        let command: CommandEnvelope = serde_json::from_value(fixture.clone()).unwrap();
        assert_eq!(serde_json::to_value(&command).unwrap(), fixture);
        assert!(!command.body.is_flash(), "{fixture}");
        if let WorkerCommand::RttAttach { scan } = command.body {
            scans.push(scan);
        }
    }
    assert_eq!(scans.len(), 3);
    assert_eq!(scans[0], RttScan::Ram);
    assert!(matches!(scans[1], RttScan::Range(_)), "{scans:?}");
    assert!(matches!(scans[2], RttScan::Exact { .. }), "{scans:?}");
    for text in [
        include_str!("../../../contracts/fixtures/worker_reply_rtt_attached.json"),
        include_str!("../../../contracts/fixtures/worker_reply_rtt_data.json"),
        include_str!("../../../contracts/fixtures/worker_reply_rtt_written.json"),
    ] {
        let fixture = worker_fixture(text);
        let reply: ReplyEnvelope = serde_json::from_value(fixture.clone()).unwrap();
        assert_eq!(serde_json::to_value(&reply).unwrap(), fixture);
        assert!(!reply.body.is_interim(), "{fixture}");
    }
}

// Every RTT negative fixture fails to parse, as schema refuses
#[test]
fn rtt_negative_fixtures_are_refused_by_the_typed_command() {
    for text in [
        include_str!("../../../contracts/fixtures/neg_worker_rtt_poll_zero_bytes.json"),
        include_str!("../../../contracts/fixtures/neg_worker_rtt_poll_over_cap.json"),
        include_str!("../../../contracts/fixtures/neg_worker_rtt_write_over_cap.json"),
        include_str!("../../../contracts/fixtures/neg_worker_rtt_attach_unknown_scan.json"),
        include_str!("../../../contracts/fixtures/neg_worker_rtt_attach_range_reversed.json"),
        include_str!("../../../contracts/fixtures/neg_worker_rtt_attach_range_over_cap.json"),
    ] {
        let fixture = worker_fixture(text);
        assert!(
            serde_json::from_value::<CommandEnvelope>(fixture.clone()).is_err(),
            "{fixture}"
        );
    }
}

// Read length is 1 to the memory block cap, in code and on the wire
#[test]
fn an_rtt_read_length_is_between_one_and_the_block_cap() {
    for bytes in [1, MAX_MEMORY_BLOCK_BYTES] {
        assert_eq!(RttReadBytes::new(bytes).unwrap().get(), bytes);
        let parsed: RttReadBytes = serde_json::from_value(Value::from(bytes)).unwrap();
        assert_eq!(parsed.get(), bytes);
        assert_eq!(serde_json::to_value(parsed).unwrap(), Value::from(bytes));
    }
    for bytes in [0, MAX_MEMORY_BLOCK_BYTES + 1] {
        let error = RttReadBytes::new(bytes).unwrap_err();
        assert_eq!(error, RttReadBytesError(bytes));
        let text = error.to_string();
        assert!(text.contains(&bytes.to_string()), "{text}");
        assert!(text.contains(&MAX_MEMORY_BLOCK_BYTES.to_string()), "{text}");
        assert!(serde_json::from_value::<RttReadBytes>(Value::from(bytes)).is_err());
        let poll = serde_json::json!({"command": "rtt_poll", "channel": 0, "max_bytes": bytes});
        assert!(serde_json::from_value::<WorkerCommand>(poll).is_err());
    }
}

// Write data is 0 to the memory block cap bytes, base64 on the wire
#[test]
fn an_rtt_write_is_at_most_the_block_cap_and_base64_on_the_wire() {
    use base64::Engine as _;
    let engine = base64::engine::general_purpose::STANDARD;
    for length in [0, 1, MAX_MEMORY_BLOCK_BYTES] {
        let bytes: Vec<u8> = (0..length)
            .map(|index| u8::try_from(index % 251).unwrap())
            .collect();
        let data = RttWriteData::new(bytes.clone()).unwrap();
        assert_eq!(data.as_slice(), bytes.as_slice());
        let wire = serde_json::to_value(&data).unwrap();
        assert_eq!(wire, Value::from(engine.encode(&bytes)));
        assert_eq!(serde_json::from_value::<RttWriteData>(wire).unwrap(), data);
    }
    let over = vec![0x55; MAX_MEMORY_BLOCK_BYTES + 1];
    let error = RttWriteData::new(over.clone()).unwrap_err();
    assert_eq!(error, RttWriteDataError(MAX_MEMORY_BLOCK_BYTES + 1));
    let text = error.to_string();
    assert!(
        text.contains(&(MAX_MEMORY_BLOCK_BYTES + 1).to_string()),
        "{text}"
    );
    assert!(text.contains(&MAX_MEMORY_BLOCK_BYTES.to_string()), "{text}");
    let wire = Value::from(engine.encode(&over));
    assert!(serde_json::from_value::<RttWriteData>(wire.clone()).is_err());
    let write = serde_json::json!({"command": "rtt_write", "channel": 0, "data": wire});
    assert!(serde_json::from_value::<WorkerCommand>(write).is_err());
    assert!(serde_json::from_value::<RttWriteData>(Value::from("not base64!")).is_err());
}

// Scan range is not empty and at most the scan cap long
#[test]
fn an_rtt_scan_range_is_not_empty_and_at_most_the_scan_cap() {
    const START: u64 = 0x2000_0000;
    for end in [START + 1, START + MAX_RTT_SCAN_BYTES] {
        let range = RttRange::new(START, end).unwrap();
        assert_eq!((range.start(), range.end()), (START, end));
        let wire = serde_json::to_value(range).unwrap();
        assert_eq!(wire, serde_json::json!({"start": START, "end": end}));
        assert_eq!(serde_json::from_value::<RttRange>(wire).unwrap(), range);
    }
    for (start, end) in [
        (START, START),
        (START, START - 1),
        (START, START + MAX_RTT_SCAN_BYTES + 1),
        (0, u64::MAX),
    ] {
        let error = RttRange::new(start, end).unwrap_err();
        assert_eq!((error.start, error.end), (start, end));
        assert!(
            error.to_string().contains(&format!("{start:#x}")),
            "{error}"
        );
        let wire = serde_json::json!({"start": start, "end": end});
        assert!(serde_json::from_value::<RttRange>(wire).is_err());
    }
}

// Only commands that may restart target or change RAM end RTT handle
// Every command checked from its fixture
#[test]
fn only_commands_that_may_restart_the_target_end_the_rtt_handle() {
    const COMMANDS: usize = 31;
    // Place of each command and whether it ends the handle
    let ends = |command: &WorkerCommand| -> (usize, bool) {
        match command {
            WorkerCommand::Hello { .. } => (0, false),
            WorkerCommand::Attach { .. } => (1, true),
            WorkerCommand::Detach => (2, true),
            WorkerCommand::Halt { .. } => (3, false),
            WorkerCommand::Run => (4, false),
            WorkerCommand::Step => (5, false),
            WorkerCommand::Reset => (6, true),
            WorkerCommand::ResetHalt { .. } => (7, true),
            WorkerCommand::ReadMemory { .. } => (8, false),
            WorkerCommand::WriteMemory { .. } => (9, false),
            WorkerCommand::ReadRegister { .. } => (10, false),
            WorkerCommand::WriteRegister { .. } => (11, false),
            WorkerCommand::ListRegisters => (12, false),
            WorkerCommand::DescribeTarget => (13, false),
            WorkerCommand::BreakpointSet { .. } => (14, false),
            WorkerCommand::BreakpointClear { .. } => (15, false),
            WorkerCommand::WatchpointSet { .. } => (16, false),
            WorkerCommand::WatchpointClear { .. } => (17, false),
            WorkerCommand::FlashProgram { .. } => (18, true),
            WorkerCommand::FlashErase { .. } => (19, true),
            WorkerCommand::Cancel { .. } => (20, false),
            WorkerCommand::Shutdown => (21, false),
            WorkerCommand::Detect { .. } => (22, false),
            WorkerCommand::Status => (23, false),
            WorkerCommand::RttAttach { .. } => (24, false),
            WorkerCommand::RttPoll { .. } => (25, false),
            WorkerCommand::RttWrite { .. } => (26, false),
            WorkerCommand::FlashEraseRange { .. } => (27, true),
            WorkerCommand::LoadDebugInfo { .. } => (28, false),
            WorkerCommand::StackTrace { .. } => (29, false),
            WorkerCommand::FlashVerify { .. } => (30, false),
        }
    };
    let mut seen = [false; COMMANDS];
    for (name, text) in fixture_files("worker_cmd_") {
        let envelope: CommandEnvelope = serde_json::from_str(&text).unwrap();
        let (place, expected) = ends(&envelope.body);
        assert_eq!(envelope.body.ends_rtt_handle(), expected, "{name}");
        seen[place] = true;
    }
    let missing: Vec<usize> = (0..COMMANDS).filter(|place| !seen[*place]).collect();
    assert!(missing.is_empty(), "no worker_cmd fixture for {missing:?}");
}

// Every command is named by its variant name
// Every command checked from its fixture
#[test]
fn every_worker_command_is_named_by_its_variant() {
    const COMMANDS: usize = 31;
    // Place and variant name of each command
    let named = |command: &WorkerCommand| -> (usize, &'static str) {
        match command {
            WorkerCommand::Hello { .. } => (0, "Hello"),
            WorkerCommand::Attach { .. } => (1, "Attach"),
            WorkerCommand::Detach => (2, "Detach"),
            WorkerCommand::Halt { .. } => (3, "Halt"),
            WorkerCommand::Run => (4, "Run"),
            WorkerCommand::Step => (5, "Step"),
            WorkerCommand::Reset => (6, "Reset"),
            WorkerCommand::ResetHalt { .. } => (7, "ResetHalt"),
            WorkerCommand::ReadMemory { .. } => (8, "ReadMemory"),
            WorkerCommand::WriteMemory { .. } => (9, "WriteMemory"),
            WorkerCommand::ReadRegister { .. } => (10, "ReadRegister"),
            WorkerCommand::WriteRegister { .. } => (11, "WriteRegister"),
            WorkerCommand::ListRegisters => (12, "ListRegisters"),
            WorkerCommand::DescribeTarget => (13, "DescribeTarget"),
            WorkerCommand::BreakpointSet { .. } => (14, "BreakpointSet"),
            WorkerCommand::BreakpointClear { .. } => (15, "BreakpointClear"),
            WorkerCommand::WatchpointSet { .. } => (16, "WatchpointSet"),
            WorkerCommand::WatchpointClear { .. } => (17, "WatchpointClear"),
            WorkerCommand::FlashProgram { .. } => (18, "FlashProgram"),
            WorkerCommand::FlashErase { .. } => (19, "FlashErase"),
            WorkerCommand::Cancel { .. } => (20, "Cancel"),
            WorkerCommand::Shutdown => (21, "Shutdown"),
            WorkerCommand::Detect { .. } => (22, "Detect"),
            WorkerCommand::Status => (23, "Status"),
            WorkerCommand::RttAttach { .. } => (24, "RttAttach"),
            WorkerCommand::RttPoll { .. } => (25, "RttPoll"),
            WorkerCommand::RttWrite { .. } => (26, "RttWrite"),
            WorkerCommand::FlashEraseRange { .. } => (27, "FlashEraseRange"),
            WorkerCommand::LoadDebugInfo { .. } => (28, "LoadDebugInfo"),
            WorkerCommand::StackTrace { .. } => (29, "StackTrace"),
            WorkerCommand::FlashVerify { .. } => (30, "FlashVerify"),
        }
    };
    let mut seen = [false; COMMANDS];
    for (name, text) in fixture_files("worker_cmd_") {
        let envelope: CommandEnvelope = serde_json::from_str(&text).unwrap();
        let body = &envelope.body;
        let (place, variant) = named(body);
        let debug = format!("{body:?}");
        let cut = debug.split([' ', '{']).next().unwrap();
        assert_eq!(body.name(), variant, "{name}");
        assert_eq!(body.name(), cut, "{name}");
        seen[place] = true;
    }
    let missing: Vec<usize> = (0..COMMANDS).filter(|place| !seen[*place]).collect();
    assert!(missing.is_empty(), "no worker_cmd fixture for {missing:?}");
}

// RTT attach by RAM or range scan is memory class, exact address short
// Poll and write are short, flash commands take flash idle
#[test]
fn an_rtt_attach_by_scan_is_memory_and_by_address_is_short() {
    let deadlines = CommandDeadlines {
        core: Duration::from_millis(1),
        attach: Duration::from_millis(2),
        memory: Duration::from_millis(4),
        short: Duration::from_millis(5),
        flash_idle: Some(Duration::from_millis(3)),
    };
    let range = serde_json::from_str::<CommandEnvelope>(include_str!(
        "../../../contracts/fixtures/worker_cmd_rtt_attach_range.json"
    ))
    .unwrap()
    .body;
    let exact = serde_json::from_str::<CommandEnvelope>(include_str!(
        "../../../contracts/fixtures/worker_cmd_rtt_attach_exact.json"
    ))
    .unwrap()
    .body;
    assert!(
        matches!(
            range,
            WorkerCommand::RttAttach {
                scan: RttScan::Range(_)
            }
        ),
        "{range:?}"
    );
    assert!(
        matches!(
            exact,
            WorkerCommand::RttAttach {
                scan: RttScan::Exact { .. }
            }
        ),
        "{exact:?}"
    );
    let commands = [
        (
            WorkerCommand::RttAttach { scan: RttScan::Ram },
            DeadlineClass::Memory,
            deadlines.memory,
        ),
        (range, DeadlineClass::Memory, deadlines.memory),
        (exact, DeadlineClass::Short, deadlines.short),
        (
            WorkerCommand::RttPoll {
                channel: 0,
                max_bytes: RttReadBytes::new(1).unwrap(),
            },
            DeadlineClass::Short,
            deadlines.short,
        ),
        (
            WorkerCommand::RttWrite {
                channel: 0,
                data: RttWriteData::new(Vec::new()).unwrap(),
            },
            DeadlineClass::Short,
            deadlines.short,
        ),
    ];
    for (command, class, deadline) in &commands {
        assert_eq!(deadlines.for_command(command), *deadline, "{command:?}");
        assert_eq!(CommandDeadlines::class_of(command), *class, "{command:?}");
    }
    for text in [
        include_str!("../../../contracts/fixtures/worker_cmd_flash_program.json"),
        include_str!("../../../contracts/fixtures/worker_cmd_flash_erase.json"),
    ] {
        let command = serde_json::from_str::<CommandEnvelope>(text).unwrap().body;
        assert_eq!(
            Some(deadlines.for_command(&command)),
            deadlines.flash_idle,
            "{command:?}"
        );
    }
}

// RTT call fixtures read as typed params and replies, unchanged
// Params refuse unknown member, replies read past it
#[test]
fn rtt_call_fixtures_round_trip_through_the_typed_params_and_replies() {
    fn same<T>(value: &Value) -> T
    where
        T: serde::de::DeserializeOwned + serde::Serialize,
    {
        let typed: T = serde_json::from_value(value.clone()).unwrap();
        assert_eq!(serde_json::to_value(&typed).unwrap(), *value);
        typed
    }
    let subscribe = fixture(include_str!(
        "../../../contracts/fixtures/req_rtt_subscribe.json"
    ));
    let params: RttSubscribeParams = same(&subscribe["params"]);
    assert_eq!(
        params.control_block,
        Some(RttControlBlock::Range(
            RttRange::new(0x2000_0000, 0x2000_8000).unwrap()
        ))
    );
    refuses_an_extra_member::<RttSubscribeParams>(&subscribe["params"], "RttSubscribeParams");
    let unsubscribe = fixture(include_str!(
        "../../../contracts/fixtures/req_rtt_unsubscribe.json"
    ));
    same::<RttUnsubscribeParams>(&unsubscribe["params"]);
    refuses_an_extra_member::<RttUnsubscribeParams>(&unsubscribe["params"], "RttUnsubscribeParams");
    let read = fixture(include_str!(
        "../../../contracts/fixtures/req_rtt_read.json"
    ));
    let params: RttReadParams = same(&read["params"]);
    assert_eq!(params.from, RttFrom::Word(RttFromWord::Oldest));
    assert_eq!(params.max_bytes.get(), 4096);
    assert_eq!(params.wait_ms.get(), Duration::from_millis(500));
    refuses_an_extra_member::<RttReadParams>(&read["params"], "RttReadParams");
    let subscribed = fixture(include_str!(
        "../../../contracts/fixtures/res_rtt_subscribe.json"
    ));
    let reply: RttSubscribed = same(&subscribed["result"]);
    assert_eq!(
        (reply.channel, reply.epoch, reply.channels.len()),
        (0, 1, 1)
    );
    reads_with_an_extra_member::<RttSubscribed>(&subscribed["result"], "RttSubscribed");
    let unsubscribed = fixture(include_str!(
        "../../../contracts/fixtures/res_rtt_unsubscribe.json"
    ));
    same::<RttUnsubscribed>(&unsubscribed["result"]);
    reads_with_an_extra_member::<RttUnsubscribed>(&unsubscribed["result"], "RttUnsubscribed");
    let text = fixture(include_str!(
        "../../../contracts/fixtures/res_rtt_read.json"
    ));
    let reply: RttText = same(&text["result"]);
    assert_eq!(reply.stopped, Lenient::Known(RttStopped::Idle));
    reads_with_an_extra_member::<RttText>(&text["result"], "RttText");
    for (text, code) in [
        (
            include_str!("../../../contracts/fixtures/err_rtt_read_not_subscribed.json"),
            "rtt_not_subscribed",
        ),
        (
            include_str!("../../../contracts/fixtures/err_rtt_subscribe_channel_missing.json"),
            "rtt_channel_missing",
        ),
    ] {
        let error = fixture(text);
        assert_eq!(error["error"]["code"], -32012);
        assert_eq!(error["error"]["data"]["code"], code);
    }
    assert_eq!(
        WorkerErrorCode::RttChannelMissing.as_str(),
        "rtt_channel_missing"
    );
}

// Read size 1 to 65536 bytes, wait 0 to 10000 ms, absent wait 0
#[test]
fn rtt_read_size_and_wait_hold_their_bounds_in_new_and_on_the_wire() {
    for bytes in [0, MAX_RTT_READ_BYTES + 1] {
        let error = RttReadLimit::new(bytes).unwrap_err();
        assert!(error.to_string().contains("65536"), "{error}");
        assert!(serde_json::from_value::<RttReadLimit>(serde_json::json!(bytes)).is_err());
    }
    for bytes in [1, MAX_RTT_READ_BYTES] {
        assert_eq!(RttReadLimit::new(bytes).unwrap().get(), bytes);
        let read: RttReadLimit = serde_json::from_value(serde_json::json!(bytes)).unwrap();
        assert_eq!(
            serde_json::to_value(read).unwrap(),
            serde_json::json!(bytes)
        );
    }
    let error = RttWaitMs::new(MAX_RTT_WAIT_MS + 1).unwrap_err();
    assert!(error.to_string().contains("10000"), "{error}");
    assert!(serde_json::from_value::<RttWaitMs>(serde_json::json!(10_001)).is_err());
    for ms in [0, MAX_RTT_WAIT_MS] {
        assert_eq!(RttWaitMs::new(ms).unwrap().ms(), ms);
        let read: RttWaitMs = serde_json::from_value(serde_json::json!(ms)).unwrap();
        assert_eq!(read.get(), Duration::from_millis(ms.into()));
    }
    assert_eq!(RttWaitMs::default().ms(), 0);
    assert_eq!((MAX_RTT_READ_BYTES, MAX_RTT_WAIT_MS), (65_536, 10_000));
}

// Read params: absent wait is 0, refuse idle 0 and null wait
// Refuse unknown or negative from, opi-hub checks idle above wait
#[test]
fn rtt_read_params_refuse_what_the_contract_refuses() {
    let session = "sess-7f3b2c9d4e1a4b8c9d0e1f2a3b4c5d6e";
    let params = |extra: Value| {
        let mut value =
            serde_json::json!({"session_id": session, "channel": 1, "from": 7, "max_bytes": 1});
        for (key, member) in extra.as_object().unwrap() {
            value[key] = member.clone();
        }
        serde_json::from_value::<RttReadParams>(value)
    };
    let plain = params(serde_json::json!({})).unwrap();
    assert_eq!(plain.from, RttFrom::Offset(7));
    assert_eq!(plain.wait_ms.ms(), 0);
    assert_eq!(plain.idle_ms, None);
    assert_eq!(
        params(serde_json::json!({"from": "latest", "idle_ms": 1}))
            .unwrap()
            .from,
        RttFrom::Word(RttFromWord::Latest)
    );
    for refused in [
        serde_json::json!({"idle_ms": 0}),
        serde_json::json!({"wait_ms": null}),
        serde_json::json!({"wait_ms": 10_001}),
        serde_json::json!({"max_bytes": 0}),
        serde_json::json!({"max_bytes": 65_537}),
        serde_json::json!({"from": "newest"}),
        serde_json::json!({"from": -1}),
        serde_json::json!({"channel": -1}),
    ] {
        assert!(params(refused.clone()).is_err(), "{refused}");
    }
    let missing = serde_json::json!({"session_id": session, "channel": 0, "from": 0});
    assert!(serde_json::from_value::<RttReadParams>(missing).is_err());
}

// Control block is an address or non-empty range of at most 16 MiB
// Absent channel 0, absent block tries flashed ELF block then RAM
#[test]
fn an_rtt_control_block_is_one_shape_and_names_its_scan() {
    let session = "sess-7f3b2c9d4e1a4b8c9d0e1f2a3b4c5d6e";
    let block = |value: Value| {
        serde_json::from_value::<RttSubscribeParams>(
            serde_json::json!({"session_id": session, "control_block": value}),
        )
    };
    let start = 0x2000_0000_u64;
    let cap = start + MAX_RTT_SCAN_BYTES;
    assert_eq!(
        block(serde_json::json!({"address": start}))
            .unwrap()
            .control_block,
        Some(RttControlBlock::Exact { address: start })
    );
    let widest = block(serde_json::json!({"start": start, "end": cap})).unwrap();
    assert_eq!(widest.channel, 0);
    for refused in [
        serde_json::json!({"address": start, "start": start, "end": cap}),
        serde_json::json!({"address": start, "end": cap}),
        serde_json::json!({"start": start, "end": start}),
        serde_json::json!({"start": start, "end": start - 1}),
        serde_json::json!({"start": start, "end": cap + 1}),
        serde_json::json!({"start": start}),
        serde_json::json!({}),
    ] {
        assert!(block(refused.clone()).is_err(), "{refused}");
    }
    let plain: RttSubscribeParams =
        serde_json::from_value(serde_json::json!({"session_id": session})).unwrap();
    assert_eq!((plain.channel, plain.control_block), (0, None));
    assert_eq!(RttControlBlock::scan(None), RttScan::Ram);
    assert_eq!(
        RttControlBlock::scan(Some(RttControlBlock::Exact { address: start })),
        RttScan::Exact { address: start }
    );
    let range = RttRange::new(start, cap).unwrap();
    assert_eq!(
        RttControlBlock::scan(Some(RttControlBlock::Range(range))),
        RttScan::Range(range)
    );
    let unsubscribe: RttUnsubscribeParams =
        serde_json::from_value(serde_json::json!({"session_id": session})).unwrap();
    assert_eq!(unsubscribe.channel, 0);
    // Compare range description with scan cap
    let schema = method_params_schema("rtt.subscribe");
    assert_eq!(
        schema["properties"]["control_block"]["oneOf"][1]["description"],
        format!("end above start and at most {MAX_RTT_SCAN_BYTES} bytes past it")
    );
}

// flash.program declares restore_unwritten, boolean, off by default (probe-rs's default)
// The params type writes it only when given and reads it back
#[test]
fn flash_program_declares_restore_unwritten_off_by_default() {
    let member = &method_params_schema("flash.program")["properties"]["restore_unwritten"];
    assert_eq!(member["type"], "boolean", "{member}");
    assert_eq!(member["default"], false, "{member}");
    let mut params = FlashProgramParams {
        chip_erase: None,
        erase_token: None,
        session_id: FIXTURE_SESSION,
        client_id: None,
        format: ImageFormat::Raw,
        image: Some(vec![0xde, 0xad]),
        upload: None,
        base_address: Some(0x0800_0000),
        verify: None,
        restore_unwritten: None,
        accept_failed_checks: None,
        preverify: None,
        disable_double_buffering: None,
        skip_sections: Vec::new(),
        reset: None,
    };
    let absent = serde_json::to_value(&params).unwrap();
    assert_eq!(absent.get("restore_unwritten"), None, "{absent}");
    let read: FlashProgramParams = serde_json::from_value(absent).unwrap();
    assert_eq!(read.restore_unwritten, None);
    params.restore_unwritten = Some(true);
    let given = serde_json::to_value(&params).unwrap();
    assert_eq!(given["restore_unwritten"], true, "{given}");
    let read: FlashProgramParams = serde_json::from_value(given).unwrap();
    assert_eq!(read.restore_unwritten, Some(true));
}

// Contract caps of rtt.read are the protocol constants
#[test]
fn the_rtt_read_contract_caps_are_the_protocol_constants() {
    let openrpc: Value =
        serde_json::from_str(include_str!("../../../contracts/openrpc.json")).unwrap();
    let read = openrpc["methods"]
        .as_array()
        .unwrap()
        .iter()
        .find(|method| method["name"] == "rtt.read")
        .unwrap();
    let members = &read["params"][0]["schema"]["properties"];
    assert_eq!(members["max_bytes"]["minimum"], 1);
    assert_eq!(members["max_bytes"]["maximum"], MAX_RTT_READ_BYTES);
    assert_eq!(members["wait_ms"]["maximum"], MAX_RTT_WAIT_MS);
    assert_eq!(members["wait_ms"]["default"], 0);
    assert_eq!(members["idle_ms"]["minimum"], 1);
    assert_eq!(members["idle_ms"]["maximum"], MAX_RTT_WAIT_MS);
}

// rtt.write fixtures read as the typed params and reply, unchanged
#[test]
fn rtt_write_fixtures_round_trip_through_the_typed_params_and_reply() {
    let write = fixture(include_str!(
        "../../../contracts/fixtures/req_rtt_write.json"
    ));
    let params: RttWriteParams = serde_json::from_value(write["params"].clone()).unwrap();
    assert_eq!(serde_json::to_value(&params).unwrap(), write["params"]);
    assert_eq!((params.channel, params.data.as_slice().len()), (0, 20));
    refuses_an_extra_member::<RttWriteParams>(&write["params"], "RttWriteParams");
    let written = fixture(include_str!(
        "../../../contracts/fixtures/res_rtt_write.json"
    ));
    let reply: RttWritten = serde_json::from_value(written["result"].clone()).unwrap();
    assert_eq!(serde_json::to_value(&reply).unwrap(), written["result"]);
    assert_eq!(
        reply,
        RttWritten {
            channel: 0,
            bytes_written: 16
        }
    );
    reads_with_an_extra_member::<RttWritten>(&written["result"], "RttWritten");
    let refused = fixture(include_str!(
        "../../../contracts/fixtures/err_rtt_write_no_controller.json"
    ));
    assert_eq!(refused["error"]["code"], -32011);
    assert_eq!(refused["error"]["data"]["code"], "no_controller");
    let empty = fixture(include_str!(
        "../../../contracts/fixtures/neg_rtt_write_empty.json"
    ));
    assert_eq!(empty["method"], "rtt.write");
    let params: RttWriteParams = serde_json::from_value(empty["params"].clone()).unwrap();
    assert!(params.data.as_slice().is_empty());
}

// Write params: absent channel 0, data 1 to 16384 bytes kept
// Refuse over cap, bad base64, bad channel, extra or missing
#[test]
fn rtt_write_params_refuse_what_the_contract_refuses() {
    use base64::Engine as _;
    let session = "sess-7f3b2c9d4e1a4b8c9d0e1f2a3b4c5d6e";
    let encode = |len: usize| base64::engine::general_purpose::STANDARD.encode(vec![7_u8; len]);
    let params = |extra: Value| {
        let mut value =
            serde_json::json!({"session_id": session, "client_id": "cli", "data": encode(1)});
        for (key, member) in extra.as_object().unwrap() {
            value[key] = member.clone();
        }
        serde_json::from_value::<RttWriteParams>(value)
    };
    let plain = params(serde_json::json!({})).unwrap();
    assert_eq!((plain.channel, plain.data.as_slice()), (0, &[7_u8][..]));
    let widest = params(serde_json::json!({"data": encode(MAX_MEMORY_BLOCK_BYTES)})).unwrap();
    assert_eq!(widest.data.as_slice().len(), 16_384);
    assert_eq!(
        params(serde_json::json!({"channel": u32::MAX}))
            .unwrap()
            .channel,
        u32::MAX
    );
    for refused in [
        serde_json::json!({"data": encode(MAX_MEMORY_BLOCK_BYTES + 1)}),
        serde_json::json!({"data": "not base64!"}),
        serde_json::json!({"data": null}),
        serde_json::json!({"channel": -1}),
        serde_json::json!({"channel": 4_294_967_296_u64}),
        serde_json::json!({"channel": null}),
        serde_json::json!({"wait_ms": 0}),
    ] {
        assert!(params(refused.clone()).is_err(), "{refused}");
    }
    let missing = serde_json::json!({"session_id": session, "client_id": "cli"});
    assert!(serde_json::from_value::<RttWriteParams>(missing).is_err());
}

// Base64 length of the largest memory block
const MAX_BLOCK_BASE64_LENGTH: usize = MAX_MEMORY_BLOCK_BYTES.div_ceil(3) * 4;

// Contract data of rtt.write is 1 to 16384 bytes, channel default 0
#[test]
fn the_rtt_write_contract_caps_are_the_protocol_constants() {
    let openrpc: Value =
        serde_json::from_str(include_str!("../../../contracts/openrpc.json")).unwrap();
    let write = openrpc["methods"]
        .as_array()
        .unwrap()
        .iter()
        .find(|method| method["name"] == "rtt.write")
        .unwrap();
    let schema = &write["params"][0]["schema"];
    let members = &schema["properties"];
    assert_eq!(members["data"]["minLength"], 4);
    assert_eq!(members["data"]["maxLength"], MAX_BLOCK_BASE64_LENGTH);
    assert_eq!(members["channel"]["default"], 0);
    let required: Vec<&str> = schema["required"]
        .as_array()
        .unwrap()
        .iter()
        .map(|name| name.as_str().unwrap())
        .collect();
    assert!(required.contains(&"data"), "{required:?}");
    assert!(!required.contains(&"channel"), "{required:?}");
}

// Contract data of debug.write_memory is 1 to 16384 bytes
#[test]
fn the_memory_write_contract_takes_1_to_16384_bytes_and_refuses_an_empty_write() {
    let data = &method_params_schema("debug.write_memory")["properties"]["data"];
    assert_eq!(data["minLength"], 4);
    assert_eq!(data["maxLength"], MAX_BLOCK_BASE64_LENGTH);
    assert_eq!(
        data["description"],
        format!("base64-encoded bytes, 1 to {MAX_MEMORY_BLOCK_BYTES} bytes once decoded")
    );
    let empty = fixture(include_str!(
        "../../../contracts/fixtures/neg_debug_write_memory_empty.json"
    ));
    assert_eq!(empty["method"], "debug.write_memory");
    assert_eq!(empty["params"]["data"], "");
}

// Contract speed_khz of session.attach is 1 to MAX_SPEED_KHZ
#[test]
fn the_attach_speed_contract_takes_1_to_max_speed_khz() {
    let speed = &method_params_schema("session.attach")["properties"]["speed_khz"];
    assert_eq!(speed["type"], "integer");
    assert_eq!(speed["minimum"], 1);
    assert_eq!(speed["maximum"], crate::target::MAX_SPEED_KHZ);
}

// Older hub status without flash mark reads None, writes without it
// Mark round-trips as Unix ms, unknown member from newer hub reads
#[test]
fn a_status_without_the_flash_mark_reads_none_and_a_marked_one_round_trips() {
    let detached = fixture(include_str!(
        "../../../contracts/fixtures/res_session_status_detached.json"
    ))["result"]
        .clone();
    let mut older = detached.clone();
    older
        .as_object_mut()
        .unwrap()
        .remove("flash_uncertain_since_ms");
    let read: SessionStatus = serde_json::from_value(older.clone()).unwrap();
    assert_eq!(read.flash_uncertain_since_ms, None);
    let written = serde_json::to_value(&read).unwrap();
    assert!(
        written.get("flash_uncertain_since_ms").is_none(),
        "{written}"
    );

    let mut marked = older.clone();
    marked["flash_uncertain_since_ms"] = 1_710_000_002_000_u64.into();
    let read: SessionStatus = serde_json::from_value(marked.clone()).unwrap();
    assert_eq!(read.flash_uncertain_since_ms, Some(1_710_000_002_000));
    let written = serde_json::to_value(&read).unwrap();
    assert_eq!(written["flash_uncertain_since_ms"], 1_710_000_002_000_u64);

    let mut newer = marked.clone();
    newer["a_member_a_later_hub_adds"] = true.into();
    let read: SessionStatus = serde_json::from_value(newer).unwrap();
    assert_eq!(read.flash_uncertain_since_ms, Some(1_710_000_002_000));
}

// Error data members of uncertain flash round-trip, absent when None
// Older client type without such fields keeps them in other
#[test]
fn flash_error_members_round_trip_and_an_older_client_keeps_them_in_other() {
    // 0.1.0 client error data: named members plus every other kept
    #[derive(serde::Deserialize)]
    struct OlderErrorData {
        code: Option<String>,
        target_state_uncertain: Option<bool>,
        #[serde(flatten)]
        other: serde_json::Map<String, Value>,
    }
    let data = serde_json::json!({
        "code": "worker_crashed",
        "target_state_uncertain": true,
        "next_step": "flash.program",
        "last_progress": {"stage": "program", "bytes_done": 1024, "total_bytes": 4096},
    });
    let read: RpcErrorData = serde_json::from_value(data.clone()).unwrap();
    assert_eq!(read.next_step.as_deref(), Some("flash.program"));
    assert_eq!(
        read.last_progress,
        Some(FlashLastProgress {
            stage: FlashProgressStage::Program,
            bytes_done: 1024,
            total_bytes: 4096,
        })
    );
    assert!(read.other.is_empty(), "{:?}", read.other);
    assert_eq!(serde_json::to_value(&read).unwrap(), data);

    let plain = RpcErrorData {
        code: Some("worker_crashed".into()),
        target_state_uncertain: Some(true),
        ..RpcErrorData::default()
    };
    assert_eq!(
        serde_json::to_value(&plain).unwrap(),
        serde_json::json!({"code": "worker_crashed", "target_state_uncertain": true})
    );

    let older: OlderErrorData = serde_json::from_value(data.clone()).unwrap();
    assert_eq!(older.code.as_deref(), Some("worker_crashed"));
    assert_eq!(older.target_state_uncertain, Some(true));
    assert_eq!(older.other["next_step"], data["next_step"]);
    assert_eq!(older.other["last_progress"], data["last_progress"]);
}

// Contract lists the flash mark and both error members
// Marked status and member-carrying error data encode only listed keys
#[test]
fn the_contract_lists_the_flash_mark_and_the_flash_error_members() {
    let contract = frozen_openrpc();
    let schemas = &contract["components"]["schemas"];
    let mark = &schemas["SessionStatus"]["properties"]["flash_uncertain_since_ms"];
    assert_eq!(mark["type"], "integer", "{mark}");
    assert_eq!(mark["minimum"], 0, "{mark}");
    let required = schema_strings(&schemas["SessionStatus"]["required"]);
    assert!(!required.contains(&"flash_uncertain_since_ms".to_owned()));
    let error = &schemas["RpcErrorData"]["properties"];
    assert_eq!(error["next_step"]["type"], "string");
    // Shared with cutting entries, so error data names it by reference
    let shared = &error["last_progress"]["allOf"][0]["$ref"];
    assert_eq!(
        shared, "#/components/schemas/FlashLastProgress",
        "{}",
        error["last_progress"]
    );
    let last = &schemas["FlashLastProgress"];
    assert_eq!(last["type"], "object", "{last}");
    assert_eq!(last["additionalProperties"], false, "{last}");
    assert_eq!(
        schema_strings(&last["required"]),
        ["bytes_done", "stage", "total_bytes"]
    );
    assert_eq!(
        last["properties"]["stage"]["enum"],
        serde_json::json!(["compare", "erase", "program", "verify"])
    );
    for stage in [
        FlashProgressStage::Erase,
        FlashProgressStage::Program,
        FlashProgressStage::Verify,
    ] {
        let name = serde_json::to_value(&stage).unwrap();
        assert!(
            last["properties"]["stage"]["enum"]
                .as_array()
                .unwrap()
                .contains(&name),
            "{name}"
        );
    }

    let detached = fixture(include_str!(
        "../../../contracts/fixtures/res_session_status_detached.json"
    ));
    let mut status: SessionStatus = serde_json::from_value(detached["result"].clone()).unwrap();
    status.flash_uncertain_since_ms = Some(1_710_000_002_000);
    let listed = schema_properties(&schemas["SessionStatus"]);
    for key in encoded_keys(&status) {
        assert!(listed.contains(&key), "{key} is not in SessionStatus");
    }
    let data = RpcErrorData {
        code: Some("flash_failed".into()),
        target_state_uncertain: Some(true),
        next_step: Some("flash.erase".into()),
        last_progress: Some(FlashLastProgress {
            stage: FlashProgressStage::Erase,
            bytes_done: 0,
            total_bytes: 2048,
        }),
        ..RpcErrorData::default()
    };
    let listed = schema_properties(&schemas["RpcErrorData"]);
    for key in encoded_keys(&data) {
        assert!(listed.contains(&key), "{key} is not in RpcErrorData");
    }
}

// Attach transport absent or null is automatic
// Attached reply must name the transport it used
#[test]
fn an_attach_without_a_transport_is_automatic_and_an_attached_reply_needs_one() {
    let mut command: Value = serde_json::from_str(include_str!(
        "../../../contracts/fixtures/worker_cmd_attach.json"
    ))
    .unwrap();
    for absent in [None, Some(Value::Null)] {
        let body = command["body"].as_object_mut().unwrap();
        match &absent {
            None => body.remove("transport"),
            Some(null) => body.insert("transport".into(), null.clone()),
        };
        let typed: CommandEnvelope = serde_json::from_value(command.clone()).unwrap();
        assert!(
            matches!(
                typed.body,
                WorkerCommand::Attach {
                    transport: None,
                    ..
                }
            ),
            "{absent:?}"
        );
    }
    let mut reply: Value = serde_json::from_str(include_str!(
        "../../../contracts/fixtures/worker_reply_attached.json"
    ))
    .unwrap();
    assert!(serde_json::from_value::<ReplyEnvelope>(reply.clone()).is_ok());
    reply["body"].as_object_mut().unwrap().remove("transport");
    assert!(serde_json::from_value::<ReplyEnvelope>(reply).is_err());
}

// Failed watchpoint clear on attached: fixture round-trips, absent is false
#[test]
fn attached_watchpoints_may_stay_round_trips_and_absent_reads_false() {
    let fixture: Value = serde_json::from_str(include_str!(
        "../../../contracts/fixtures/worker_reply_attached_watchpoints_may_stay.json"
    ))
    .unwrap();
    let mut body = fixture["body"].clone();
    for stays in [true, false] {
        if !stays {
            body.as_object_mut().unwrap().remove("watchpoints_may_stay");
        }
        let reply: WorkerReply = serde_json::from_value(body.clone()).unwrap();
        assert!(
            matches!(reply, WorkerReply::Attached { watchpoints_may_stay, .. } if watchpoints_may_stay == stays),
            "{reply:?}"
        );
        assert_eq!(serde_json::to_value(&reply).unwrap(), body);
    }
}

// Client flash bound: session step idle, short class, recovery, margin
// No step gives method bound from no-step idle, 142.07 s at FROZEN
#[test]
fn the_flash_call_bound_follows_the_session_step() {
    let bounds = HubBounds::FROZEN;
    let d = bounds.deadlines.short;
    let rest = d + bounds.recovery() + bounds.call_margin();
    let step = Duration::from_mins(10);
    let stepped = bounds.flash_call_bound(Some(step));
    let idle = bounds.deadlines.flash_idle_for(Some(step)).unwrap();
    assert!(idle > step, "{idle:?}");
    assert_eq!(stepped.limit, idle + rest);
    assert!(stepped.restarts_on_progress);

    let none = bounds.flash_call_bound(None);
    assert_eq!(none.limit, crate::bounds::NO_STEP_FLASH_IDLE + rest);
    assert_eq!(none.limit, Duration::from_millis(142_070));
    assert!(none.restarts_on_progress);
    for method in [
        Method::FlashProgram,
        Method::FlashVerify,
        Method::FlashErase,
    ] {
        assert_eq!(bounds.call_bound(method), Some(none), "{method:?}");
    }
    assert!(stepped.limit > none.limit);

    // Test override wins over the step, as on the hub
    let fixed = Duration::from_millis(700);
    let overridden = HubBounds {
        deadlines: CommandDeadlines {
            flash_idle: Some(fixed),
            ..bounds.deadlines
        },
        ..bounds
    };
    assert_eq!(
        overridden.flash_call_bound(Some(step)).limit,
        fixed + overridden.deadlines.short + overridden.recovery() + overridden.call_margin()
    );
}

// Stop bound: decision, cancel end, record write, worker stop, replies,
// notice, drain, each from its source at FROZEN and distinct values
#[test]
fn the_hub_stop_bound_is_the_decision_the_cancel_end_the_worker_stop_the_reply_wait_and_the_drain()
{
    let ms = Duration::from_millis;
    let short = HubBounds {
        deadlines: CommandDeadlines {
            core: ms(3),
            attach: ms(40),
            memory: ms(50),
            short: ms(20),
            flash_idle: None,
        },
        worker_start: ms(9_000),
        worker_kill: ms(700),
        clock: TransferClock::NONE,
    };
    for bounds in [HubBounds::FROZEN, short] {
        let release = bounds.deadlines.for_command(&WorkerCommand::Shutdown);
        assert_eq!(
            bounds.stop_bound(),
            bounds.deadlines.core
                + bounds.cancel_end()
                + crate::bounds::STOP_RECORD_WRITE_WAIT
                + bounds.worker_stop()
                + crate::STOP_REPLY_WAIT
                + crate::STOP_NOTICE_WAIT
                + crate::SESSION_LOG_EXIT_WAIT,
            "{bounds:?}"
        );
        // Worker stop waits the cancel wait (core ack, one chunk) first
        assert_eq!(
            bounds.stop_bound(),
            bounds.deadlines.core
                + release
                + crate::bounds::STOP_RECORD_WRITE_WAIT
                + bounds.deadlines.core
                + crate::bounds::STOP_CHUNK_WAIT
                + release
                + bounds.worker_kill
                + crate::STOP_REPLY_WAIT
                + crate::STOP_NOTICE_WAIT
                + crate::SESSION_LOG_EXIT_WAIT,
            "{bounds:?}"
        );
    }
    assert_eq!(
        short.stop_bound(),
        ms(3 + 50 + 3 + 50 + 700)
            + crate::bounds::STOP_RECORD_WRITE_WAIT
            + crate::bounds::STOP_CHUNK_WAIT
            + crate::STOP_REPLY_WAIT
            + crate::STOP_NOTICE_WAIT
            + crate::SESSION_LOG_EXIT_WAIT
    );
    assert_eq!(crate::STOP_NOTICE_WAIT, ms(1_000));
    assert_eq!(crate::bounds::STOP_RECORD_WRITE_WAIT, ms(1_000));
    assert_eq!(HubBounds::FROZEN.stop_bound(), ms(51_140));
    assert_eq!(
        HubBounds::FROZEN.worker_kill,
        crate::bounds::WORKER_KILL_BOUND
    );
}

// Cancel end is the release bound
// Worker stop is the cancel wait, the release bound and the kill bound
#[test]
fn cancel_end_is_the_release_bound_and_worker_stop_adds_the_kill_bound() {
    let ms = Duration::from_millis;
    let short = HubBounds {
        deadlines: CommandDeadlines {
            core: ms(3),
            attach: ms(40),
            memory: ms(50),
            short: ms(20),
            flash_idle: None,
        },
        worker_start: ms(9_000),
        worker_kill: ms(700),
        clock: TransferClock::NONE,
    };
    for bounds in [HubBounds::FROZEN, short] {
        assert_eq!(bounds.cancel_end(), bounds.deadlines.release_bound());
        assert_eq!(
            bounds.worker_stop(),
            bounds.cancel_wait() + bounds.deadlines.release_bound() + bounds.worker_kill
        );
    }
    assert_eq!(short.cancel_end(), ms(50));
    assert_eq!(
        short.worker_stop(),
        ms(3 + 50 + 700) + crate::bounds::STOP_CHUNK_WAIT
    );
    assert_eq!(HubBounds::FROZEN.cancel_end(), ms(16_000));
    assert_eq!(HubBounds::FROZEN.worker_stop(), ms(24_070));
}

// Cancel wait is core ack plus one chunk and recovery holds it once
#[test]
fn the_cancel_wait_is_the_core_ack_and_one_chunk_and_recovery_holds_it_once() {
    let ms = Duration::from_millis;
    let short = HubBounds {
        deadlines: CommandDeadlines {
            core: ms(3),
            attach: ms(40),
            memory: ms(50),
            short: ms(20),
            flash_idle: None,
        },
        worker_start: ms(9_000),
        worker_kill: ms(700),
        clock: TransferClock::NONE,
    };
    for bounds in [HubBounds::FROZEN, short] {
        assert_eq!(
            bounds.cancel_wait(),
            bounds.deadlines.core + crate::bounds::STOP_CHUNK_WAIT,
            "{bounds:?}"
        );
        let without = HubBounds {
            deadlines: CommandDeadlines {
                core: Duration::ZERO,
                ..bounds.deadlines
            },
            ..bounds
        };
        assert_eq!(
            bounds.recovery().checked_sub(without.recovery()),
            Some(bounds.deadlines.core),
            "{bounds:?}"
        );
        assert!(bounds.recovery() >= bounds.cancel_wait(), "{bounds:?}");
    }
    assert_eq!(crate::bounds::STOP_CHUNK_WAIT, ms(2_000));
    assert_eq!(HubBounds::FROZEN.cancel_wait(), ms(5_070));
    assert_eq!(short.cancel_wait(), ms(2_003));
}

// Older hub status without flash step reads None, writes without it
// Step round-trips in ms, contract lists it as optional
#[test]
fn a_status_without_the_flash_step_reads_none_and_a_stepped_one_round_trips() {
    let stepped = fixture(include_str!(
        "../../../contracts/fixtures/res_session_status.json"
    ))["result"]
        .clone();
    let read: SessionStatus = serde_json::from_value(stepped.clone()).unwrap();
    let step = stepped["flash_step_ms"].as_u64().unwrap();
    assert_eq!(read.flash_step_ms.map(u64::from), Some(step));
    let written = serde_json::to_value(&read).unwrap();
    assert_eq!(written["flash_step_ms"], step);

    let mut older = stepped.clone();
    older.as_object_mut().unwrap().remove("flash_step_ms");
    let read: SessionStatus = serde_json::from_value(older).unwrap();
    assert_eq!(read.flash_step_ms, None);
    let written = serde_json::to_value(&read).unwrap();
    assert!(written.get("flash_step_ms").is_none(), "{written}");

    let contract = frozen_openrpc();
    let schema = &contract["components"]["schemas"]["SessionStatus"];
    let member = &schema["properties"]["flash_step_ms"];
    assert_eq!(member["type"], "integer", "{member}");
    assert_eq!(member["minimum"], 0, "{member}");
    assert_eq!(member["maximum"], u32::MAX, "{member}");
    let required = schema_strings(&schema["required"]);
    assert!(!required.contains(&"flash_step_ms".to_owned()));
}

// Margin over the probe timeout
const HALT_MARGIN: Duration = Duration::from_millis(250);

// Every driver core is the halt wait plus its transfer plus the margin
#[test]
fn each_driver_core_is_the_halt_wait_plus_its_transfer_plus_the_margin() {
    let ms = Duration::from_millis;
    let drivers = [
        (Some(ProbeProtocol::CmsisDap), 2250),
        (Some(ProbeProtocol::Stlink), 3070),
        (Some(ProbeProtocol::Jlink), 1750),
        (Some(ProbeProtocol::Blackmagic), 3070),
        (Some(ProbeProtocol::Xds110), 3070),
        (Some(ProbeProtocol::Ftdi), 3070),
        (Some(ProbeProtocol::Wlink), 3070),
        (Some(ProbeProtocol::Ch347), 3070),
        (Some(ProbeProtocol::TiIcdi), 3070),
        (None, 3070),
    ];
    for (driver, core_ms) in drivers {
        let core = CommandDeadlines::for_driver(driver).core;
        assert_eq!(core, ms(core_ms), "{driver:?}");
        assert_eq!(
            core,
            ms(DEFAULT_HALT_TIMEOUT_MS) + CommandDeadlines::probe_transfer(driver) + HALT_MARGIN,
            "{driver:?}"
        );
    }
    let largest = ProbeProtocol::ALL
        .into_iter()
        .map(|protocol| CommandDeadlines::probe_transfer(Some(protocol)))
        .max()
        .unwrap();
    assert_eq!(CommandDeadlines::probe_transfer(None), largest);
    // Hub-wide core is the largest a session can get
    assert_eq!(
        CommandDeadlines::FROZEN.core,
        CommandDeadlines::for_driver(None).core
    );
    for protocol in ProbeProtocol::ALL {
        let deadlines = CommandDeadlines::for_driver(Some(protocol));
        assert!(
            deadlines.core <= CommandDeadlines::FROZEN.core,
            "{protocol:?}"
        );
        assert_eq!(deadlines.attach, CommandDeadlines::FROZEN.attach);
        assert_eq!(deadlines.memory, CommandDeadlines::FROZEN.memory);
        assert_eq!(deadlines.short, CommandDeadlines::FROZEN.short);
        assert_eq!(deadlines.flash_idle, None);
    }
}

// A halt deadline grows with its timeout up to five seconds
#[test]
fn a_halt_deadline_grows_with_its_timeout_up_to_five_seconds() {
    let ms = Duration::from_millis;
    let five = ms(5000);
    let drivers = [
        Some(ProbeProtocol::CmsisDap),
        Some(ProbeProtocol::Stlink),
        Some(ProbeProtocol::Jlink),
        None,
    ];
    for driver in drivers {
        let deadlines = CommandDeadlines::for_driver(driver);
        let transfer = CommandDeadlines::probe_transfer(driver);
        assert_eq!(deadlines.short, five);
        for timeout_ms in [0, 1000, 3000, 4750] {
            let halt = deadlines.for_command(&WorkerCommand::Halt { timeout_ms });
            let expected = deadlines
                .core
                .max((ms(timeout_ms) + transfer + HALT_MARGIN).min(five));
            assert_eq!(halt, expected, "{driver:?} halt {timeout_ms}");
            let reset_halt = deadlines.for_command(&WorkerCommand::ResetHalt { timeout_ms });
            assert_eq!(reset_halt, five, "{driver:?} reset_halt {timeout_ms}");
        }
        let halt = |timeout_ms| deadlines.for_command(&WorkerCommand::Halt { timeout_ms });
        assert_eq!(halt(0), deadlines.core, "{driver:?}");
        assert_eq!(halt(4750), five, "{driver:?}");
        assert_eq!(halt(u64::MAX), five, "{driver:?}");
    }
    // Transfer counts: jlink halt of 3 s is 3.75 s, cmsis-dap 4.25 s
    let halt_3s = |driver| {
        CommandDeadlines::for_driver(Some(driver))
            .for_command(&WorkerCommand::Halt { timeout_ms: 3000 })
    };
    assert_eq!(halt_3s(ProbeProtocol::Jlink), ms(3750));
    assert_eq!(halt_3s(ProbeProtocol::CmsisDap), ms(4250));
    assert_eq!(halt_3s(ProbeProtocol::Stlink), five);
}

// Every command takes its class value at FROZEN, each driver and a table
// of distinct classes, halts carry own timeout in envelope tests
#[test]
fn every_command_takes_its_class_value_under_frozen_and_each_driver() {
    let ms = Duration::from_millis;
    let expected_class = |command: &WorkerCommand| match command {
        WorkerCommand::Halt { .. }
        | WorkerCommand::Run
        | WorkerCommand::Step
        | WorkerCommand::ReadRegister { .. }
        | WorkerCommand::WriteRegister { .. }
        | WorkerCommand::ListRegisters
        | WorkerCommand::DescribeTarget
        | WorkerCommand::BreakpointSet { .. }
        | WorkerCommand::BreakpointClear { .. }
        | WorkerCommand::WatchpointSet { .. }
        | WorkerCommand::WatchpointClear { .. }
        | WorkerCommand::Cancel { .. } => DeadlineClass::Core,
        WorkerCommand::Attach { .. } | WorkerCommand::Detect { .. } => DeadlineClass::Attach,
        WorkerCommand::ReadMemory { .. }
        | WorkerCommand::WriteMemory { .. }
        | WorkerCommand::LoadDebugInfo { .. }
        | WorkerCommand::StackTrace { .. } => DeadlineClass::Memory,
        WorkerCommand::RttAttach { scan } => match scan {
            RttScan::Ram | RttScan::Range(_) => DeadlineClass::Memory,
            RttScan::Exact { .. } => DeadlineClass::Short,
        },
        WorkerCommand::Detach | WorkerCommand::Shutdown => DeadlineClass::Release,
        WorkerCommand::Hello { .. }
        | WorkerCommand::Status
        | WorkerCommand::Reset
        | WorkerCommand::ResetHalt { .. }
        | WorkerCommand::RttPoll { .. }
        | WorkerCommand::RttWrite { .. } => DeadlineClass::Short,
        WorkerCommand::FlashProgram { .. }
        | WorkerCommand::FlashVerify { .. }
        | WorkerCommand::FlashErase { .. }
        | WorkerCommand::FlashEraseRange { .. } => DeadlineClass::Flash,
    };
    // Frozen values, provisional until measured
    let frozen = CommandDeadlines::FROZEN;
    assert_eq!(frozen.attach, ms(16_000));
    assert_eq!(frozen.memory, ms(16_000));
    assert_eq!(frozen.short, ms(5_000));
    assert_eq!(frozen.release_bound(), ms(16_000));
    assert_eq!(frozen.flash_idle, None);
    let distinct = CommandDeadlines {
        core: ms(1),
        attach: ms(2),
        memory: ms(3),
        short: ms(4),
        flash_idle: None,
    };
    let mut tables = vec![frozen, distinct];
    tables.extend(ProbeProtocol::ALL.map(|protocol| CommandDeadlines::for_driver(Some(protocol))));
    tables.push(CommandDeadlines::for_driver(None));
    let value = |deadlines: &CommandDeadlines, class| match class {
        DeadlineClass::Core => deadlines.core,
        DeadlineClass::Attach => deadlines.attach,
        // Release is the memory value, flash with no idle too
        DeadlineClass::Memory | DeadlineClass::Release | DeadlineClass::Flash => deadlines.memory,
        DeadlineClass::Short => deadlines.short,
    };
    let mut classes = std::collections::BTreeSet::new();
    let mut checked = 0;
    for (name, text) in fixture_files("worker_cmd_") {
        let command = serde_json::from_str::<CommandEnvelope>(&text).unwrap().body;
        let class = expected_class(&command);
        assert_eq!(CommandDeadlines::class_of(&command), class, "{name}");
        classes.insert(class.to_string());
        checked += 1;
        if matches!(
            command,
            WorkerCommand::Halt { .. } | WorkerCommand::ResetHalt { .. }
        ) {
            continue;
        }
        for deadlines in &tables {
            assert_eq!(
                deadlines.for_command(&command),
                value(deadlines, class),
                "{name} {deadlines:?}"
            );
        }
    }
    // Every command has a fixture, counted in the RTT handle test
    assert!(checked >= 30, "{checked}");
    let names: Vec<&str> = classes.iter().map(String::as_str).collect();
    assert_eq!(
        names,
        ["attach", "core", "flash", "memory", "release", "short"]
    );
}

// Release bound is the memory value, stop bounds follow it
#[test]
fn the_release_bound_is_the_memory_value_and_the_stop_bounds_follow() {
    let ms = Duration::from_millis;
    let distinct = CommandDeadlines {
        core: ms(1),
        attach: ms(2),
        memory: ms(3),
        short: ms(4),
        flash_idle: Some(ms(5)),
    };
    for deadlines in [
        CommandDeadlines::FROZEN,
        distinct,
        CommandDeadlines::for_driver(Some(ProbeProtocol::CmsisDap)),
    ] {
        assert_eq!(deadlines.release_bound(), deadlines.memory, "{deadlines:?}");
        let bounds = HubBounds {
            deadlines,
            ..HubBounds::FROZEN
        };
        assert_eq!(bounds.cancel_end(), deadlines.memory, "{deadlines:?}");
        assert_eq!(
            bounds.worker_stop(),
            bounds.cancel_wait() + deadlines.memory + bounds.worker_kill,
            "{deadlines:?}"
        );
    }
    let frozen = HubBounds::FROZEN;
    assert_eq!(frozen.deadlines.release_bound(), ms(16_000));
    assert_eq!(frozen.cancel_end(), ms(16_000));
    assert_eq!(frozen.worker_stop(), ms(24_070));
    assert_eq!(frozen.stop_bound(), ms(51_140));
}

// Halt and reset halt stay inside the 5 s envelope at every driver
// 4750 ms, the largest a client may ask, gives exactly the envelope
#[test]
fn halts_and_reset_halts_stay_inside_the_envelope() {
    let ms = Duration::from_millis;
    let envelope = ms(5_000);
    let mut tables: Vec<CommandDeadlines> = ProbeProtocol::ALL
        .map(|protocol| CommandDeadlines::for_driver(Some(protocol)))
        .to_vec();
    tables.push(CommandDeadlines::for_driver(None));
    for deadlines in tables {
        for timeout_ms in [0, 1000, 4750] {
            for command in [
                WorkerCommand::Halt { timeout_ms },
                WorkerCommand::ResetHalt { timeout_ms },
            ] {
                let deadline = deadlines.for_command(&command);
                assert!(deadline <= envelope, "{command:?} {deadlines:?}");
                if timeout_ms == 4750 {
                    assert_eq!(deadline, envelope, "{command:?} {deadlines:?}");
                }
            }
        }
    }
}

// Envelope caps reset halt in slow short class and halt in slow core
// Fast table keeps a halt at its own request plus margin
#[test]
fn a_slow_short_class_is_capped_at_the_envelope() {
    let ms = Duration::from_millis;
    let envelope = ms(5_000);
    let slow = CommandDeadlines {
        short: ms(8_000),
        ..CommandDeadlines::FROZEN
    };
    for timeout_ms in [0, 1000, 4750] {
        assert_eq!(
            slow.for_command(&WorkerCommand::ResetHalt { timeout_ms }),
            envelope,
            "{timeout_ms}"
        );
    }
    // Cap skips commands with no timeout of their own
    assert_eq!(slow.for_command(&WorkerCommand::Reset), ms(8_000));
    assert_eq!(slow.for_command(&WorkerCommand::Status), ms(8_000));
    let slow_core = CommandDeadlines {
        core: ms(8_000),
        ..CommandDeadlines::FROZEN
    };
    assert_eq!(
        slow_core.for_command(&WorkerCommand::Halt { timeout_ms: 0 }),
        envelope
    );
    let fast = CommandDeadlines::uniform(ms(100));
    assert_eq!(
        fast.for_command(&WorkerCommand::ResetHalt { timeout_ms: 1000 }),
        ms(1000) + HALT_MARGIN
    );
}

// Halt maximum is the envelope less the probe timeout margin
#[test]
fn the_halt_maximum_is_the_envelope_less_the_margin() {
    let envelope = crate::deadlines::HALT_ENVELOPE;
    assert_eq!(envelope, Duration::from_secs(5));
    let maximum = Duration::from_millis(max_halt_timeout_ms());
    assert_eq!(maximum + HALT_MARGIN, envelope);
    assert_eq!(max_halt_timeout_ms(), 4750);
    assert!(DEFAULT_HALT_TIMEOUT_MS < max_halt_timeout_ms());
}

// Call margin is the longest non-flash class plus 1 s slack
// Long flash idle does not move it
#[test]
fn the_call_margin_is_the_longest_non_flash_class_plus_the_slack() {
    let ms = Duration::from_millis;
    let slack = HubBounds::transport_slack();
    assert_eq!(slack, ms(1_000));
    let base = CommandDeadlines {
        core: ms(10),
        attach: ms(20),
        memory: ms(30),
        short: ms(40),
        flash_idle: Some(Duration::from_hours(1)),
    };
    let longest = ms(900);
    let tables = [
        CommandDeadlines {
            core: longest,
            ..base
        },
        CommandDeadlines {
            attach: longest,
            ..base
        },
        CommandDeadlines {
            memory: longest,
            ..base
        },
        CommandDeadlines {
            short: longest,
            ..base
        },
    ];
    for deadlines in tables {
        let bounds = HubBounds {
            deadlines,
            ..HubBounds::FROZEN
        };
        assert_eq!(bounds.call_margin(), longest + slack, "{deadlines:?}");
    }
    let frozen = HubBounds::FROZEN;
    let classes = [
        frozen.deadlines.core,
        frozen.deadlines.attach,
        frozen.deadlines.memory,
        frozen.deadlines.release_bound(),
        frozen.deadlines.short,
    ];
    let longest = classes.into_iter().max().unwrap();
    assert!(longest >= frozen.deadlines.memory);
    assert_eq!(frozen.call_margin(), longest + slack);
    assert_eq!(frozen.call_margin(), ms(17_000));
}

// Methods that take the display label, by contract name
const LABELLED_METHODS: [&str; 25] = [
    "session.attach",
    "session.detach",
    "session.acquire_control",
    "session.release_control",
    "session.force_control",
    "debug.halt",
    "debug.run",
    "debug.step",
    "debug.reset",
    "debug.reset_halt",
    "debug.write_register",
    "debug.write_memory",
    "debug.set_breakpoint",
    "debug.clear_breakpoint",
    "debug.set_watchpoint",
    "debug.clear_watchpoint",
    "debug.load_debug_info",
    "debug.stack_trace",
    "flash.program",
    "flash.verify",
    "flash.erase",
    "rtt.write",
    "upload.create",
    "upload.append",
    "upload.discard",
];

// client_id is an optional string or null on every labelled method
// and attach requires only its probe
#[test]
fn every_labelled_method_takes_an_optional_string_or_null_client_id() {
    for name in LABELLED_METHODS {
        let schema = method_params_schema(name);
        assert_eq!(
            schema["properties"]["client_id"],
            serde_json::json!({"type": ["string", "null"]}),
            "{name}"
        );
        let required = schema_strings(&schema["required"]);
        assert!(
            !required.contains(&"client_id".to_owned()),
            "{name}: {required:?}"
        );
    }
    assert_eq!(
        schema_strings(&method_params_schema("session.attach")["required"]),
        ["probe"]
    );
    let labelled: Vec<String> = frozen_openrpc()["methods"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|method| method["params"][0]["schema"]["properties"]["client_id"].is_object())
        .map(|method| method["name"].as_str().unwrap().to_owned())
        .collect();
    let mut expected: Vec<String> = LABELLED_METHODS
        .iter()
        .map(|name| (*name).to_owned())
        .collect();
    let mut labelled = labelled;
    expected.sort();
    labelled.sort();
    assert_eq!(labelled, expected);
}

// No current operation member and no OperationRef in the contract
#[test]
fn the_contract_names_no_current_operation_and_no_operation_ref() {
    let text = include_str!("../../../contracts/openrpc.json");
    assert!(!text.contains("current_operation"));
    assert!(!text.contains("OperationRef"));
    let schemas = &frozen_openrpc()["components"]["schemas"];
    assert!(
        schemas["SessionStatus"]["properties"]
            .get("current_operation")
            .is_none()
    );
    assert!(schemas.get("OperationRef").is_none());
}

// Status from an older hub with current_operation null still reads
#[test]
fn a_status_from_an_older_hub_with_current_operation_null_still_reads() {
    let mut status = fixture(include_str!(
        "../../../contracts/fixtures/res_session_status.json"
    ))["result"]
        .clone();
    let expected: SessionStatus = serde_json::from_value(status.clone()).unwrap();
    status["current_operation"] = Value::Null;
    let older: SessionStatus = serde_json::from_value(status).unwrap();
    assert_eq!(older, expected);
    assert!(
        serde_json::to_value(&older)
            .unwrap()
            .get("current_operation")
            .is_none()
    );
}

// Role enum has one value, unknown role reads as unknown
#[test]
fn control_role_has_no_observer_and_reads_observer_as_unknown() {
    let schemas = &frozen_openrpc()["components"]["schemas"];
    assert_eq!(
        schemas["ControlOwner"]["properties"]["role"]["enum"],
        serde_json::json!(["controller"])
    );
    let owner: ControlOwner = serde_json::from_value(serde_json::json!({
        "role": "observer", "connection_id": 7, "client_id": null
    }))
    .unwrap();
    assert_eq!(owner.role, ControlRole::Unknown("observer".into()));
    let owner: ControlOwner = serde_json::from_value(serde_json::json!({
        "role": "controller", "connection_id": 7, "client_id": "a"
    }))
    .unwrap();
    assert_eq!(owner.role, ControlRole::Controller);
}

// Param type: client_id absent or null reads None, None writes nothing
// Label reads and writes back as sent
fn assert_optional_label<T>(name: &str, base: Value)
where
    T: serde::de::DeserializeOwned + Serialize + PartialEq + std::fmt::Debug,
{
    assert!(base.get("client_id").is_none(), "{name}");
    let absent: T =
        serde_json::from_value(base.clone()).unwrap_or_else(|error| panic!("{name}: {error}"));
    let mut with_null = base.clone();
    with_null["client_id"] = Value::Null;
    let null: T =
        serde_json::from_value(with_null).unwrap_or_else(|error| panic!("{name}: {error}"));
    assert_eq!(null, absent, "{name}");
    let written = serde_json::to_value(&absent).unwrap();
    assert!(written.get("client_id").is_none(), "{name}: {written}");
    let mut labelled = base;
    labelled["client_id"] = Value::from("x");
    let read: T =
        serde_json::from_value(labelled).unwrap_or_else(|error| panic!("{name}: {error}"));
    assert_ne!(read, absent, "{name}");
    assert_eq!(
        serde_json::to_value(&read).unwrap()["client_id"],
        "x",
        "{name}"
    );
}

#[test]
fn every_labelled_param_type_reads_an_absent_or_null_client_id_as_none_and_writes_none_as_nothing()
{
    let session = "sess-7f3b2c9d4e1a4b8c9d0e1f2a3b4c5d6e";
    let with = |extra: Value| {
        let mut base = serde_json::json!({"session_id": session});
        base.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        base
    };
    assert_optional_label::<SessionAttachParams>(
        "SessionAttachParams",
        serde_json::json!({"probe": "p"}),
    );
    assert_optional_label::<RttWriteParams>(
        "RttWriteParams",
        with(serde_json::json!({"data": "aGk="})),
    );
    assert_optional_label::<SessionParams>("SessionParams", with(serde_json::json!({})));
    assert_optional_label::<SessionForceControlParams>(
        "SessionForceControlParams",
        with(serde_json::json!({"approval": "interactive", "reason": "bench"})),
    );
    assert_optional_label::<DebugHaltParams>("DebugHaltParams", with(serde_json::json!({})));
    assert_optional_label::<DebugWriteRegisterParams>(
        "DebugWriteRegisterParams",
        with(serde_json::json!({"name": "r0", "value": 1})),
    );
    assert_optional_label::<DebugWriteMemoryParams>(
        "DebugWriteMemoryParams",
        with(serde_json::json!({"address": 536_870_912_u64, "data": "3q2+7w=="})),
    );
    assert_optional_label::<DebugSetBreakpointParams>(
        "DebugSetBreakpointParams",
        with(serde_json::json!({"address": 134_217_728_u64, "kind": "hardware"})),
    );
    assert_optional_label::<DebugSetWatchpointParams>(
        "DebugSetWatchpointParams",
        with(serde_json::json!({"address": 536_870_912_u64, "access": "write"})),
    );
    assert_optional_label::<DebugAddressParams>(
        "DebugAddressParams",
        with(serde_json::json!({"address": 134_217_728_u64})),
    );
    assert_optional_label::<FlashProgramParams>(
        "FlashProgramParams",
        with(serde_json::json!({"format": "elf", "image": "3q2+7w=="})),
    );
    assert_optional_label::<FlashEraseParams>(
        "FlashEraseParams",
        with(serde_json::json!({"region": "main"})),
    );
}

// RAM regions on attached: fixture round-trips, absent reads as none
// Empty or reversed region refused
#[test]
fn attached_ram_regions_round_trip_and_an_empty_region_is_refused() {
    let fixture: serde_json::Value = serde_json::from_str(include_str!(
        "../../../contracts/fixtures/worker_reply_attached.json"
    ))
    .unwrap();
    let body = fixture["body"].clone();
    let reply: WorkerReply = serde_json::from_value(body.clone()).unwrap();
    let WorkerReply::Attached { ram_regions, .. } = &reply else {
        panic!("expected Attached, got {reply:?}");
    };
    assert!(!ram_regions.is_empty());
    assert_eq!(serde_json::to_value(&reply).unwrap(), body);
    for (start, end) in [
        (0x2000_0000_u64, 0x2000_0000_u64),
        (0x2000_1000, 0x2000_0000),
    ] {
        let mut bad = body.clone();
        bad["ram_regions"] = serde_json::json!([{"start": start, "end": end}]);
        assert!(
            serde_json::from_value::<WorkerReply>(bad).is_err(),
            "{start:#x}..{end:#x}"
        );
    }
    let mut absent = body;
    absent.as_object_mut().unwrap().remove("ram_regions");
    let WorkerReply::Attached { ram_regions, .. } = serde_json::from_value(absent).unwrap() else {
        unreachable!();
    };
    assert!(ram_regions.is_empty());
}

#[test]
fn families_file_names_are_exactly_prefix_hash_suffix() {
    // sha256 of no bytes
    let digest = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    let mut sha256 = [0u8; 32];
    for (byte, pair) in sha256.iter_mut().zip(digest.as_bytes().chunks(2)) {
        *byte = u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap();
    }
    let name = families_file_name(&sha256);
    assert_eq!(name, format!("target-families-{digest}.bin"));
    assert_eq!(families_file_digest(&name), Some(digest));
    for other in [
        "target-families-E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855.bin",
        "target-families-e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b85.bin",
        "target-families-e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b8555.bin",
        "target-families-e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855.bin.tmp",
        "x-target-families-e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855.bin",
        "target-families-g3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855.bin",
        "hub.lock",
    ] {
        assert_eq!(families_file_digest(other), None, "{other}");
    }
}

#[test]
fn session_file_names_round_trip_current_and_rolled() {
    let session = FIXTURE_SESSION;
    for (segment, name) in [
        (None, format!("1700000000000-{session}.jsonl")),
        (Some(1), format!("1700000000000-{session}.jsonl.1")),
        (Some(12), format!("1700000000000-{session}.jsonl.12")),
    ] {
        let file = SessionFileName {
            start: 1_700_000_000_000,
            session,
            segment,
        };
        assert_eq!(file.to_string(), name);
        assert_eq!(SessionFileName::parse(&name), Some(file), "{name}");
    }
}

#[test]
fn a_session_file_name_the_hub_never_writes_is_refused() {
    let session = FIXTURE_SESSION;
    for name in [
        format!("1-{session}.jsonl.0"),
        format!("1-{session}.jsonl.x"),
        format!("1-{session}.jsonl."),
        format!("1-{session}"),
        format!("1-{session}.json"),
        format!("x1-{session}.jsonl"),
        format!("-{session}.jsonl"),
        format!("+1-{session}.jsonl"),
        format!("1-{session}.jsonl.+1"),
        "1-sess-1.jsonl".to_owned(),
    ] {
        assert_eq!(SessionFileName::parse(&name), None, "{name}");
    }
}

#[test]
fn a_leading_zero_segment_reads_as_its_number() {
    let session = FIXTURE_SESSION;
    let file = SessionFileName::parse(&format!("5-{session}.jsonl.01")).unwrap();
    assert_eq!(file.segment, Some(1));
}

#[test]
fn a_segment_header_writes_the_frozen_member_order_and_reads_back() {
    let target = TargetIdentity {
        probe_rs_target: "STM32F072RBTx".into(),
        transport: TargetTransport::Jtag.into(),
        provenance: TargetProvenance::Builtin,
        identity_confidence: Some(IdentityConfidence::Resolved),
        identity_warning: Some(IdentityWarning::IdentityUnverified),
    };
    // Files of 0.10.0 also have connection_state, which reads as nothing
    let probe: SessionProbe = serde_json::from_value(serde_json::json!({
        "selector": "0d28:0204:DAP-0001", "serial": "DAP-0001", "kind": "cmsis_dap",
        "connection_state": "in_use",
    }))
    .unwrap();
    let header = SegmentHeader {
        session_id: FIXTURE_SESSION,
        first_event_seq: 7,
        values: true,
        target: Some(target.clone()),
        probe: Some(probe.clone()),
        format: SESSION_FILE_FORMAT,
    };
    let text = serde_json::to_string(&header).unwrap();
    let expected = format!(
        r#"{{"session_id":"{}","first_event_seq":7,"values":true,"target":{},"probe":{},"format":2}}"#,
        FIXTURE_SESSION,
        serde_json::to_string(&target).unwrap(),
        serde_json::to_string(&probe).unwrap(),
    );
    assert_eq!(text, expected);
    assert_eq!(
        serde_json::from_str::<SegmentHeader>(&text).unwrap(),
        header
    );
}

#[test]
fn a_segment_header_without_target_or_probe_writes_null() {
    let header = SegmentHeader {
        session_id: FIXTURE_SESSION,
        first_event_seq: 0,
        values: false,
        target: None,
        probe: None,
        format: SESSION_FILE_FORMAT,
    };
    let expected = format!(
        r#"{{"session_id":"{FIXTURE_SESSION}","first_event_seq":0,"values":false,"target":null,"probe":null,"format":2}}"#
    );
    assert_eq!(serde_json::to_string(&header).unwrap(), expected);
}

// Unknown member ignored, old header with first_seq no longer reads
#[test]
fn a_segment_header_with_an_unknown_member_reads_and_the_old_header_does_not() {
    let later = format!(
        r#"{{"session_id":"{FIXTURE_SESSION}","first_event_seq":3,"values":false,"target":null,"probe":null,"format":1,"later":true}}"#
    );
    let header = serde_json::from_str::<SegmentHeader>(&later).unwrap();
    assert_eq!((header.first_event_seq, header.format), (3, 1));
    let before = format!(
        r#"{{"session_id":"{FIXTURE_SESSION}","first_seq":3,"values":false,"target":null,"probe":null}}"#
    );
    let error = serde_json::from_str::<SegmentHeader>(&before).unwrap_err();
    assert!(error.to_string().contains("first_event_seq"), "{error}");
}

// Header without format reads as format 1, per CONTRACTS section 10
#[test]
fn a_segment_header_without_format_reads_as_format_1() {
    let without_format = format!(
        r#"{{"session_id":"{FIXTURE_SESSION}","first_event_seq":3,"values":false,"target":null,"probe":null}}"#
    );
    let header = serde_json::from_str::<SegmentHeader>(&without_format).unwrap();
    assert_eq!(header.format, 1);
}

fn stop_cause(forced: bool, caller: StopCaller, authority: StopAuthority) -> HubStopCause {
    HubStopCause {
        forced,
        caller,
        authority,
    }
}

// hub.stopping fixtures read as typed params and encode back the same
// Params closed in the contract: stop is the cause schema, both required
#[test]
fn hub_stopping_fixtures_round_trip_and_the_params_are_the_contracts() {
    let id = SessionId::from_be_bytes(0x7f3b_2c9d_4e1a_4b8c_9d0e_1f2a_3b4c_5d6e_u128.to_be_bytes());
    let connection = |connection_id, client_id: &str| StopCaller::Connection {
        connection_id,
        client_id: Some(client_id.into()),
    };
    let cases = [
        (
            include_str!("../../../contracts/fixtures/ntf_hub_stopping_operator.json"),
            HubStoppingParams {
                stop: stop_cause(true, connection(7, "cli"), StopAuthority::Operator),
                sessions: vec![id],
            },
        ),
        (
            include_str!("../../../contracts/fixtures/ntf_hub_stopping_unforced.json"),
            HubStoppingParams {
                stop: stop_cause(false, connection(9, "gdb"), StopAuthority::None),
                sessions: vec![id],
            },
        ),
        (
            include_str!("../../../contracts/fixtures/ntf_hub_stopping_signal.json"),
            HubStoppingParams {
                stop: stop_cause(false, StopCaller::Signal, StopAuthority::None),
                sessions: Vec::new(),
            },
        ),
    ];
    for (text, expected) in cases {
        let notice = fixture(text);
        assert_eq!(notice["method"], "hub.stopping");
        let params: HubStoppingParams = serde_json::from_value(notice["params"].clone()).unwrap();
        assert_eq!(params, expected);
        assert_eq!(serde_json::to_value(&params).unwrap(), notice["params"]);
        reads_with_an_extra_member::<HubStoppingParams>(&notice["params"], "HubStoppingParams");
        notice_keys::<HubStopping>(text, |_| {});
    }
    assert_eq!(HubStopping::NOTIFICATION, Notification::HubStopping);
    assert_eq!(Notification::HubStopping.name(), "hub.stopping");
    assert_eq!(Notification::ALL.last(), Some(&Notification::HubStopping));
    assert_eq!(Notification::ALL.len(), 7);

    let schema = notification_params_schema("hub.stopping");
    assert_eq!(schema["additionalProperties"], false);
    let mut required = schema_strings(&schema["required"]);
    required.sort();
    assert_eq!(required, ["sessions", "stop"]);
    assert_eq!(
        schema["properties"]["stop"]["$ref"],
        "#/components/schemas/HubStopCause"
    );
    assert_eq!(schema["properties"]["sessions"]["type"], "array");
    assert_eq!(
        schema["properties"]["sessions"]["items"]["$ref"],
        "#/components/schemas/SessionId"
    );
    for missing in ["stop", "sessions"] {
        let mut params = fixture(cases_text_operator())["params"].clone();
        params.as_object_mut().unwrap().remove(missing);
        assert!(
            serde_json::from_value::<HubStoppingParams>(params).is_err(),
            "{missing}"
        );
    }
}

fn cases_text_operator() -> &'static str {
    include_str!("../../../contracts/fixtures/ntf_hub_stopping_operator.json")
}

// One rendering of a stop cause for every caller and authority
// Audit line, GDB notice and client error all print it
#[test]
fn a_stop_cause_renders_its_force_caller_and_authority() {
    let named = StopCaller::Connection {
        connection_id: 7,
        client_id: Some("cli".into()),
    };
    let unnamed = StopCaller::Connection {
        connection_id: 12,
        client_id: None,
    };
    let authorities = [
        (StopAuthority::Operator, "operator"),
        (StopAuthority::Holder, "holder"),
        (StopAuthority::None, "none"),
    ];
    for forced in [true, false] {
        for (authority, word) in authorities {
            for (caller, text) in [
                (named.clone(), "connection 7 (cli)"),
                (unnamed.clone(), "connection 12 (-)"),
                (StopCaller::Signal, "signal"),
            ] {
                assert_eq!(
                    stop_cause(forced, caller, authority).to_string(),
                    format!("forced={forced} by {text} authority={word}")
                );
            }
        }
    }
    let spaced = StopCaller::Connection {
        connection_id: 3,
        client_id: Some("ci job (nightly)".into()),
    };
    assert_eq!(
        stop_cause(true, spaced, StopAuthority::Holder).to_string(),
        "forced=true by connection 3 (ci job (nightly)) authority=holder"
    );
}

// Each user file check enum in frozen API: UserFileCheck::ALL words
// In order, identity_mismatch last
#[test]
fn every_contract_check_enum_is_the_user_file_check_list() {
    fn check_enums(value: &Value, found: &mut Vec<Vec<String>>) {
        match value {
            Value::Object(members) => {
                if let Some(Value::Array(words)) = members.get("enum")
                    && words.iter().any(|word| word == "sectors_do_not_tile")
                {
                    found.push(
                        words
                            .iter()
                            .map(|word| word.as_str().unwrap().to_owned())
                            .collect(),
                    );
                }
                for member in members.values() {
                    check_enums(member, found);
                }
            }
            Value::Array(items) => {
                for item in items {
                    check_enums(item, found);
                }
            }
            _ => {}
        }
    }
    let words: Vec<String> = UserFileCheck::ALL
        .iter()
        .map(|check| {
            serde_json::to_value(check)
                .unwrap()
                .as_str()
                .unwrap()
                .to_owned()
        })
        .collect();
    assert_eq!(
        words,
        [
            "algorithm_outside_ram",
            "regions_overlap",
            "sectors_do_not_tile",
        ]
    );
    let mut found = Vec::new();
    check_enums(&frozen_openrpc(), &mut found);
    assert!(found.len() >= 3, "{found:?}");
    for listed in found {
        assert_eq!(listed, words);
    }
}

// Each error fixture reads back equal and names a row of the error table
#[test]
fn every_error_fixture_round_trips_and_names_a_row_of_the_error_table() {
    let rows = hub_reason_rows();
    let mut read = 0;
    for (name, text) in fixture_files("err_") {
        let error = fixture(&text);
        let number = error["error"]["code"]
            .as_i64()
            .and_then(|code| i32::try_from(code).ok())
            .unwrap_or_else(|| panic!("{name}: no i32 code"));
        let data = &error["error"]["data"];
        let typed: RpcErrorData =
            serde_json::from_value(data.clone()).unwrap_or_else(|error| panic!("{name}: {error}"));
        assert_eq!(&serde_json::to_value(&typed).unwrap(), data, "{name}");
        assert!(
            !matches!(ErrorCode::from(number), ErrorCode::Unknown(_)),
            "{name}: {number}"
        );
        let word = typed
            .code
            .as_deref()
            .unwrap_or_else(|| panic!("{name}: no code"));
        let named = rows
            .iter()
            .any(|row| row.code().code() == number && row.word() == word)
            || worker_reason(i64::from(number), word).is_some();
        assert!(named, "{name}: {number} {word} names no row");
        read += 1;
    }
    assert!(read > 0, "no err_ fixture");
}

// Warning text pinned: named region, unnamed by range, address order
// Empty chunk, boot chunk or no listed region add nothing
#[test]
fn outside_boot_warning_lines_name_the_clipped_range_and_the_region() {
    const TAIL: &str = ", outside boot flash; OPI cannot tell from probe-rs data whether this region is \
                        one-time-programmable or protection";
    let data = 0x0810_0000..0x0811_0000;
    let spare = 0x0900_0000..0x0900_1000;
    let regions = [(spare.clone(), None), (data.clone(), Some("DATA"))];
    assert_eq!(
        outside_boot_warnings(
            &[0x080F_FFF8..0x0810_0008, 0x0900_0010..0x0900_0011],
            &regions
        ),
        [
            format!("image bytes 0x08100000-0x08100007 go to DATA{TAIL}"),
            format!("image bytes 0x09000010-0x09000010 go to region 0x09000000..0x09001000{TAIL}"),
        ]
    );
    let empty = 0x0810_0000..0x0810_0000;
    let boot = 0x0800_0000..0x0800_0100;
    let in_data = 0x0810_0000..0x0810_0010;
    assert!(outside_boot_warnings(std::slice::from_ref(&empty), &regions).is_empty());
    assert!(outside_boot_warnings(std::slice::from_ref(&boot), &regions).is_empty());
    assert!(outside_boot_warnings(std::slice::from_ref(&in_data), &[]).is_empty());
    assert!(outside_boot_warnings(&[], &regions).is_empty());
}

// any_port written only when true, read back, matching its fixture
#[test]
fn gdb_info_sends_any_port_only_when_true() {
    let plain = GdbInfoParams {
        session_id: FIXTURE_SESSION,
        gdb_client_id: None,
        any_port: false,
    };
    let encoded = serde_json::to_value(&plain).unwrap();
    assert!(encoded.get("any_port").is_none(), "{encoded}");
    let any = GdbInfoParams {
        any_port: true,
        ..plain
    };
    let encoded = serde_json::to_value(&any).unwrap();
    assert_eq!(encoded["any_port"], true, "{encoded}");
    assert_eq!(
        serde_json::from_value::<GdbInfoParams>(encoded.clone()).unwrap(),
        any
    );
    assert_eq!(
        encoded,
        fixture(include_str!(
            "../../../contracts/fixtures/req_gdb_info_any_port.json"
        ))["params"]
    );
}

// Scaled wait rows: RAM scanned on an H743 and a 4 MiB part
const H743_SCAN_BYTES: u64 = 1_081_344;
const FOUR_MIB_SCAN_BYTES: u64 = 4 * 1024 * 1024;
// Row clocks: none, then falling
const ROW_CLOCKS: [Option<u32>; 5] = [None, Some(1000), Some(400), Some(100), Some(10)];

// Bytes x cost / f ms rounded up, zero with no clock
fn on_the_wire(bytes: u64, speed_khz: Option<u32>) -> Duration {
    speed_khz.map_or(Duration::ZERO, |khz| {
        let cost = crate::deadlines::TRANSFER_COST_KHZ_MS_PER_BYTE;
        Duration::from_millis((bytes * cost).div_ceil(u64::from(khz)))
    })
}

// Memory class, stop chunk and scan budget follow clock above floors
#[test]
fn the_scaled_waits_follow_the_clock_above_their_floors() {
    let floor = HubBounds::FROZEN;
    let memory_bytes = crate::deadlines::MEMORY_EXCHANGE_BYTES;
    let chunk_bytes = WRITE_CHUNK_BYTES;
    for speed_khz in ROW_CLOCKS {
        let clock = TransferClock {
            speed_khz,
            scan_bytes: H743_SCAN_BYTES,
        };
        let scaled = floor.at_clock(clock);
        let memory = floor
            .deadlines
            .memory
            .max(on_the_wire(memory_bytes, speed_khz));
        assert_eq!(scaled.deadlines.memory, memory, "{speed_khz:?}");
        let chunk = crate::bounds::STOP_CHUNK_WAIT.max(on_the_wire(chunk_bytes, speed_khz));
        assert_eq!(
            scaled.cancel_wait(),
            floor.deadlines.core + chunk,
            "{speed_khz:?}"
        );
        for bytes in [H743_SCAN_BYTES, FOUR_MIB_SCAN_BYTES] {
            let scan = HubBounds::rtt_scan_budget().max(on_the_wire(bytes, speed_khz));
            assert_eq!(
                HubBounds::rtt_scan_budget_at(speed_khz, bytes),
                scan,
                "{speed_khz:?} {bytes}"
            );
        }
    }
    // Floor values at no clock and at 1000 kHz
    for speed_khz in [None, Some(1000)] {
        let scaled = floor.at_clock(TransferClock {
            speed_khz,
            scan_bytes: H743_SCAN_BYTES,
        });
        assert_eq!(scaled.deadlines, floor.deadlines, "{speed_khz:?}");
        assert_eq!(scaled.cancel_wait(), floor.cancel_wait(), "{speed_khz:?}");
        let scan = HubBounds::rtt_scan_budget_at(speed_khz, H743_SCAN_BYTES);
        assert_eq!(scan, HubBounds::rtt_scan_budget(), "{speed_khz:?}");
    }
    let four_mib = HubBounds::rtt_scan_budget_at(Some(1000), FOUR_MIB_SCAN_BYTES);
    assert!(four_mib > HubBounds::rtt_scan_budget(), "{four_mib:?}");
    // 0 kHz is no clock
    assert_eq!(floor.deadlines.at_clock(Some(0)), floor.deadlines);
}

// Transfer cost: twice the largest measured per byte, rounded up
#[test]
fn the_transfer_cost_is_29_khz_ms_per_byte() {
    assert_eq!(crate::deadlines::TRANSFER_COST_KHZ_MS_PER_BYTE, 29);
}

// Worker chunk the stop wait covers
#[test]
fn the_write_chunk_is_1024_bytes() {
    assert_eq!(WRITE_CHUNK_BYTES, 1024);
}

// Memory class exchange: one 64 KiB scan step and 15 byte ID tail
#[test]
fn the_memory_exchange_is_65551_bytes() {
    assert_eq!(crate::deadlines::MEMORY_EXCHANGE_BYTES, 65551);
}

// Scaling bounds already scaled to a clock changes nothing
#[test]
fn scaling_scaled_bounds_again_changes_nothing() {
    for speed_khz in ROW_CLOCKS {
        let clock = TransferClock {
            speed_khz,
            scan_bytes: FOUR_MIB_SCAN_BYTES,
        };
        let once = HubBounds::FROZEN.at_clock(clock);
        assert_eq!(once.at_clock(clock), once, "{speed_khz:?}");
        let deadlines = CommandDeadlines::FROZEN.at_clock(speed_khz);
        assert_eq!(deadlines.at_clock(speed_khz), deadlines, "{speed_khz:?}");
    }
}

// debug.load_debug_info params carry ELF as base64, client optional
// Missing ELF, non-base64 ELF and extra member refused
#[test]
fn debug_info_load_params_read_base64_and_refuse_bad_shapes() {
    let request = fixture(include_str!(
        "../../../contracts/fixtures/req_debug_load_debug_info.json"
    ));
    refuses_an_extra_member::<DebugLoadDebugInfoParams>(
        &request["params"],
        "DebugLoadDebugInfoParams",
    );
    let session = "sess-7f3b2c9d4e1a4b8c9d0e1f2a3b4c5d6e";
    let bare = serde_json::json!({"session_id": session, "elf": "f0VMRgEBAQClpaWl"});
    let read: DebugLoadDebugInfoParams = serde_json::from_value(bare).unwrap();
    assert_eq!(read.client_id, None);
    assert_eq!(
        read.elf.as_deref(),
        Some(&b"\x7fELF\x01\x01\x01\x00\xa5\xa5\xa5\xa5"[..])
    );
    assert!(read.upload.is_none());
    assert_eq!(read.session_id.to_string(), session);
    let written = serde_json::to_value(&read).unwrap();
    assert_eq!(written["elf"], "f0VMRgEBAQClpaWl", "{written}");
    let named = serde_json::json!({"session_id": session, "client_id": "cli", "elf": "AA=="});
    let read: DebugLoadDebugInfoParams = serde_json::from_value(named).unwrap();
    assert_eq!(read.client_id.as_deref(), Some("cli"));
    assert_eq!(read.elf, Some(vec![0]));
    // Neither elf nor upload is the hub's refusal (-32602), not the type's
    for bad in [
        serde_json::json!({"elf": "AA=="}),
        serde_json::json!({"session_id": session, "elf": "AA!A"}),
        serde_json::json!({"session_id": session, "elf": [0, 1]}),
    ] {
        assert!(
            serde_json::from_value::<DebugLoadDebugInfoParams>(bad.clone()).is_err(),
            "{bad}"
        );
    }
}

// Load result, worker command, reply and code keep their wire names
// Method has its name, is no target operation route
#[test]
fn debug_info_load_result_command_reply_and_code_round_trip() {
    let result = fixture(include_str!(
        "../../../contracts/fixtures/res_debug_load_debug_info.json"
    ));
    let read: DebugLoadDebugInfoResult = serde_json::from_value(result["result"].clone()).unwrap();
    assert_eq!(read.elf_bytes, 94448);
    assert_eq!(serde_json::to_value(&read).unwrap(), result["result"]);
    reads_with_an_extra_member::<DebugLoadDebugInfoResult>(
        &result["result"],
        "DebugLoadDebugInfoResult",
    );

    let text = include_str!("../../../contracts/fixtures/worker_cmd_load_debug_info.json");
    let typed: CommandEnvelope = serde_json::from_str(text).unwrap();
    assert_eq!(
        typed.body,
        WorkerCommand::LoadDebugInfo {
            elf_path: "/srv/opi/state/images/.tmpQ7r2Lw".into()
        }
    );
    assert_eq!(typed.version, WORKER_IPC_VERSION);
    assert_eq!(
        serde_json::to_value(&typed).unwrap(),
        serde_json::from_str::<Value>(text).unwrap()
    );

    let text = include_str!("../../../contracts/fixtures/worker_reply_debug_info_loaded.json");
    let typed: ReplyEnvelope = serde_json::from_str(text).unwrap();
    assert_eq!(
        typed.body,
        WorkerReply::DebugInfoLoaded { elf_bytes: 94448 }
    );
    assert_eq!(
        serde_json::to_value(&typed).unwrap(),
        serde_json::from_str::<Value>(text).unwrap()
    );

    assert_eq!(
        serde_json::to_value(WorkerErrorCode::InvalidDebugInfo).unwrap(),
        "invalid_debug_info"
    );
    assert_eq!(Method::DebugLoadDebugInfo.name(), "debug.load_debug_info");
    assert_eq!(
        Method::from_name("debug.load_debug_info"),
        Some(Method::DebugLoadDebugInfo)
    );
    assert_eq!(Method::DebugLoadDebugInfo.route(), None);
}

// debug.stack_trace params: max_frames and client optional
#[test]
fn stack_trace_params_write_only_the_members_given() {
    let request = fixture(include_str!(
        "../../../contracts/fixtures/req_debug_stack_trace.json"
    ));
    refuses_an_extra_member::<DebugStackTraceParams>(&request["params"], "DebugStackTraceParams");
    let session = "sess-7f3b2c9d4e1a4b8c9d0e1f2a3b4c5d6e";
    for sent in [
        serde_json::json!({"session_id": session}),
        serde_json::json!({"session_id": session, "client_id": "cli", "max_frames": 256}),
    ] {
        let read: DebugStackTraceParams = serde_json::from_value(sent.clone()).unwrap();
        assert_eq!(read.max_frames, sent.get("max_frames").map(|_| 256));
        assert_eq!(serde_json::to_value(&read).unwrap(), sent);
    }
    assert!(serde_json::from_value::<DebugStackTraceParams>(serde_json::json!({})).is_err());
}

// Result, worker command, reply and code keep their wire names
#[test]
fn stack_trace_result_command_reply_and_code_round_trip() {
    let frames = serde_json::json!([
        {"function": "leaf", "pc": 134_218_020, "inlined": true,
            "location": {"file": "/src/a.c", "line": 4, "column": 1}},
        {"function": "mid", "pc": 2, "inlined": false, "location": {"file": "/src/a.c"}},
        {"function": "main", "pc": u64::MAX, "inlined": false}
    ]);
    let result = serde_json::json!({"frames": frames, "truncated": true});
    let read: DebugStackTraceResult = serde_json::from_value(result.clone()).unwrap();
    assert_eq!(read.frames.len(), 3);
    assert_eq!(read.frames[2].location, None);
    assert_eq!(serde_json::to_value(&read).unwrap(), result);
    let sent = fixture(include_str!(
        "../../../contracts/fixtures/res_debug_stack_trace.json"
    ));
    reads_with_an_extra_member::<DebugStackTraceResult>(&sent["result"], "DebugStackTraceResult");

    let command = WorkerCommand::StackTrace { max_frames: 64 };
    let text = serde_json::json!({"command": "stack_trace", "max_frames": 64});
    assert_eq!(serde_json::to_value(&command).unwrap(), text);
    assert_eq!(
        serde_json::from_value::<WorkerCommand>(text).unwrap(),
        command
    );
    let reply = WorkerReply::StackTrace {
        frames: read.frames,
        truncated: true,
    };
    let text = serde_json::json!({"reply": "stack_trace", "frames": frames, "truncated": true});
    assert_eq!(serde_json::to_value(&reply).unwrap(), text);
    assert_eq!(serde_json::from_value::<WorkerReply>(text).unwrap(), reply);

    assert_eq!(
        serde_json::to_value(WorkerErrorCode::NoDebugInfo).unwrap(),
        "no_debug_info"
    );
    let (method, params, result) = call_types::<DebugStackTrace>();
    assert_eq!(method.name(), "debug.stack_trace");
    assert_eq!(params, std::any::TypeId::of::<DebugStackTraceParams>());
    assert_eq!(result, std::any::TypeId::of::<DebugStackTraceResult>());
    assert_eq!(Method::from_name("debug.stack_trace"), Some(method));
    assert_eq!(method.route(), None);
}

// Text over the limit ends in the marker inside it, no split character
#[test]
fn a_cut_text_ends_in_the_marker_within_its_limit() {
    const LIMIT: usize = 32;
    let room = LIMIT - CUT_MARKER.len();
    let at_limit = "a".repeat(LIMIT);
    assert_eq!(cut_text(at_limit.clone(), LIMIT), at_limit);
    assert_eq!(
        cut_text("a".repeat(LIMIT + 1), LIMIT),
        format!("{}{CUT_MARKER}", "a".repeat(room))
    );
    for at in room - 3..=room {
        let text = format!("{}\u{20ac}{}", "a".repeat(at), "b".repeat(LIMIT));
        let whole = if at + 3 <= room { at + 3 } else { at };
        let cut = cut_text(text.clone(), LIMIT);
        assert_eq!(cut, format!("{}{CUT_MARKER}", &text[..whole]), "{at}");
    }
}

// Upload id is a bare integer on the wire; each upload params and result
// type writes exactly its contract members, params refuse an extra one
#[test]
fn upload_params_and_results_write_their_contract_members_and_the_id_as_a_bare_integer() {
    assert_eq!(serde_json::to_value(UploadId(7)).unwrap(), 7);
    let read: UploadId = serde_json::from_value(serde_json::json!(7)).unwrap();
    assert_eq!(read.0, 7);
    assert!(serde_json::from_value::<UploadId>(serde_json::json!("7")).is_err());
    params_keys(
        &UploadCreateParams {
            client_id: Some("cli".into()),
        },
        "upload.create",
    );
    let append = UploadAppendParams {
        upload_id: UploadId(7),
        offset: 4,
        data: vec![0xde, 0xad, 0xbe, 0xef],
        client_id: Some("cli".into()),
    };
    params_keys(&append, "upload.append");
    let written = serde_json::to_value(&append).unwrap();
    assert_eq!(
        written,
        serde_json::json!({"upload_id": 7, "offset": 4, "data": "3q2+7w==", "client_id": "cli"})
    );
    params_keys(
        &UploadDiscardParams {
            upload_id: UploadId(7),
            client_id: Some("cli".into()),
        },
        "upload.discard",
    );
    refuses_an_extra_member::<UploadCreateParams>(&serde_json::json!({}), "UploadCreateParams");
    refuses_an_extra_member::<UploadAppendParams>(&written, "UploadAppendParams");
    refuses_an_extra_member::<UploadDiscardParams>(
        &serde_json::json!({"upload_id": 7}),
        "UploadDiscardParams",
    );
    for bad in [
        serde_json::json!({"upload_id": 7, "offset": 0, "data": "AA!A"}),
        serde_json::json!({"upload_id": 7, "offset": -1, "data": "AA=="}),
        serde_json::json!({"upload_id": 7, "data": "AA=="}),
        serde_json::json!({"offset": 0, "data": "AA=="}),
    ] {
        assert!(
            serde_json::from_value::<UploadAppendParams>(bad.clone()).is_err(),
            "{bad}"
        );
    }
    for (keys, method) in [
        (
            encoded_keys(&UploadCreated {
                upload_id: UploadId(7),
            }),
            "upload.create",
        ),
        (encoded_keys(&UploadAppended { length: 8 }), "upload.append"),
        (
            encoded_keys(&UploadDiscarded {
                upload_id: UploadId(7),
            }),
            "upload.discard",
        ),
    ] {
        assert_eq!(
            keys,
            schema_properties(&method_result_schema(method)),
            "{method}"
        );
    }
    assert_eq!(
        serde_json::to_value(UploadAppended { length: 8 }).unwrap(),
        serde_json::json!({"length": 8})
    );
}

// Program and load params read either the bytes or an upload and write
// back only the member they hold
#[test]
fn program_and_load_params_round_trip_the_bytes_or_the_upload_alone() {
    let session = "sess-7f3b2c9d4e1a4b8c9d0e1f2a3b4c5d6e";
    let by_upload = serde_json::json!({"session_id": session, "format": "raw",
        "base_address": 0x0800_0000, "upload": 7});
    let read: FlashProgramParams = serde_json::from_value(by_upload.clone()).unwrap();
    assert_eq!(read.image, None);
    assert_eq!(read.upload.as_ref().map(|upload| upload.0), Some(7));
    assert_eq!(serde_json::to_value(&read).unwrap(), by_upload);
    let inline = serde_json::json!({"session_id": session, "format": "raw",
        "base_address": 0x0800_0000, "image": "3q0="});
    let read: FlashProgramParams = serde_json::from_value(inline.clone()).unwrap();
    assert_eq!(read.image, Some(vec![0xde, 0xad]));
    assert!(read.upload.is_none());
    assert_eq!(serde_json::to_value(&read).unwrap(), inline);
    refuses_an_extra_member::<FlashProgramParams>(&by_upload, "FlashProgramParams");

    let by_upload = serde_json::json!({"session_id": session, "upload": 7});
    let read: DebugLoadDebugInfoParams = serde_json::from_value(by_upload.clone()).unwrap();
    assert_eq!(read.elf, None);
    assert_eq!(read.upload.as_ref().map(|upload| upload.0), Some(7));
    assert_eq!(serde_json::to_value(&read).unwrap(), by_upload);
    let inline = serde_json::json!({"session_id": session, "elf": "AA=="});
    let read: DebugLoadDebugInfoParams = serde_json::from_value(inline.clone()).unwrap();
    assert!(read.upload.is_none());
    assert_eq!(serde_json::to_value(&read).unwrap(), inline);
    refuses_an_extra_member::<DebugLoadDebugInfoParams>(&by_upload, "DebugLoadDebugInfoParams");
    params_keys(
        &DebugLoadDebugInfoParams {
            session_id: FIXTURE_SESSION,
            client_id: Some("cli".into()),
            elf: Some(vec![0x7f]),
            upload: Some(UploadId(7)),
        },
        "debug.load_debug_info",
    );
    // Neither member is required: the hub asks for exactly one
    for (method, members) in [
        ("flash.program", ["image", "upload"]),
        ("debug.load_debug_info", ["elf", "upload"]),
    ] {
        let required = schema_strings(&method_params_schema(method)["required"]);
        for member in members {
            assert!(
                !required.contains(&member.to_owned()),
                "{method}: {required:?}"
            );
        }
    }
    for bad in [
        serde_json::json!({"session_id": session, "upload": "7"}),
        serde_json::json!({"session_id": session, "upload": -1}),
    ] {
        assert!(
            serde_json::from_value::<DebugLoadDebugInfoParams>(bad.clone()).is_err(),
            "{bad}"
        );
    }
}

// A piece is 1 MiB, as a full upload.append request it fits one message
// with room to spare, and a connection may hold four uploads
#[test]
fn a_whole_upload_piece_request_fits_one_message() {
    use base64::Engine as _;
    // JSON around the piece's text the client may add (method, ids, label)
    const REQUEST_ROOM_BYTES: usize = 4096;
    assert_eq!(UPLOAD_PIECE_BYTES, 1024 * 1024);
    let piece_text = UPLOAD_PIECE_BYTES.div_ceil(3) * 4;
    assert!(piece_text + REQUEST_ROOM_BYTES <= MAX_REQUEST_MESSAGE_BYTES);
    let piece = vec![0xff_u8; UPLOAD_PIECE_BYTES];
    assert_eq!(
        base64::engine::general_purpose::STANDARD
            .encode(&piece)
            .len(),
        piece_text
    );
    let params = UploadAppendParams {
        upload_id: UploadId(u64::MAX),
        offset: u64::MAX,
        data: piece,
        client_id: Some("opi-client".into()),
    };
    let request = serde_json::json!({"jsonrpc": "2.0", "id": u64::MAX,
        "method": Method::UploadAppend.name(), "params": params});
    assert!(request.to_string().len() + REQUEST_ROOM_BYTES / 2 <= MAX_REQUEST_MESSAGE_BYTES);
    assert_eq!(MAX_OPEN_UPLOADS, 4);
}

// Worker attach option absent reads false and is written only when true
#[test]
fn the_worker_attach_option_is_absent_unless_true() {
    let attach = |semihosting| WorkerCommand::Attach {
        target: None,
        transport: None,
        under_reset: false,
        speed_khz: None,
        semihosting,
        client_running: false,
    };
    for on in [false, true] {
        let wire = serde_json::to_value(attach(on)).unwrap();
        let member = wire.get("semihosting").cloned();
        assert_eq!(member, on.then_some(serde_json::Value::Bool(true)));
        let back: WorkerCommand = serde_json::from_value(wire).unwrap();
        assert_eq!(back, attach(on));
    }
}

// Report bytes are base64, not UTF-8, and a success exit has no code
#[test]
fn a_semihosting_report_carries_raw_bytes_and_the_exit_status() {
    let failed = SemihostingExit {
        success: false,
        reason: Some(0x20026),
        exit_status: Some(7),
        subcode: None,
    };
    let success = SemihostingExit {
        success: true,
        reason: None,
        exit_status: None,
        subcode: None,
    };
    for (exit, exit_wire) in [
        (success, serde_json::json!({"success": true})),
        (
            failed,
            serde_json::json!({"success": false, "reason": 0x20026, "exit_status": 7}),
        ),
    ] {
        let status = WorkerReply::Status {
            run_state: WorkerRunState::Halted,
            stop_reason: Some(StopReason::SemihostingExit),
            reset_seen: false,
            semihosting: Some(SemihostingReport {
                pieces: vec![SemihostingPiece {
                    stream: SemihostingStream::Stderr,
                    bytes: vec![0xff, b'a'],
                }],
                calls: 1,
                unsupported: 0,
                exit: Some(exit),
            }),
            watchpoints: Vec::new(),
        };
        let wire = serde_json::to_value(&status).unwrap();
        let report = &wire["semihosting"];
        assert_eq!(
            report["pieces"][0],
            serde_json::json!({"stream": "stderr", "bytes": "/2E="})
        );
        assert_eq!(report["exit"], exit_wire);
        let back: WorkerReply = serde_json::from_value(wire).unwrap();
        assert_eq!(back, status);
    }
}

// Attach option absent reads false and is written only when true
#[test]
fn the_semihosting_attach_option_is_absent_unless_true() {
    let off: SessionAttachParams =
        serde_json::from_value(serde_json::json!({"probe": "p"})).unwrap();
    assert!(!off.semihosting);
    let text = serde_json::to_value(&off).unwrap();
    assert!(text.get("semihosting").is_none(), "{text}");
    let on: SessionAttachParams =
        serde_json::from_value(serde_json::json!({"probe": "p", "semihosting": true})).unwrap();
    assert!(on.semihosting);
    assert_eq!(serde_json::to_value(&on).unwrap()["semihosting"], true);
}

// Read params take the from forms of rtt.read, no unknown member
#[test]
fn semihosting_read_params_take_from_forms_and_refuse_unknown_members() {
    const SESSION: &str = "sess-7f3b2c9d4e1a4b8c9d0e1f2a3b4c5d6e";
    for from in [
        serde_json::json!(7),
        serde_json::json!("oldest"),
        serde_json::json!("latest"),
    ] {
        let params: SemihostingReadParams = serde_json::from_value(serde_json::json!({
            "session_id": SESSION, "from": from, "max_bytes": 64
        }))
        .unwrap_or_else(|error| panic!("{from}: {error}"));
        let back = serde_json::to_value(&params).unwrap();
        assert_eq!(back["from"], from);
    }
    for bad in [
        serde_json::json!({"session_id": SESSION, "from": 0, "max_bytes": 64, "channel": 0}),
        serde_json::json!({"session_id": SESSION, "from": 0, "max_bytes": 0}),
        serde_json::json!({"session_id": SESSION, "from": 0, "max_bytes": 65537}),
        serde_json::json!({"session_id": SESSION, "from": "newest", "max_bytes": 64}),
    ] {
        assert!(
            serde_json::from_value::<SemihostingReadParams>(bad.clone()).is_err(),
            "{bad}"
        );
    }
}

// Result reads both streams, an exit, and an unknown stream leniently
#[test]
fn semihosting_text_reads_streams_exit_and_unknown_values() {
    let text: SemihostingText = serde_json::from_value(serde_json::json!({
        "text": "hi\n", "stream": "stderr", "next": 3, "lost": 0, "unsupported": 2,
        "exit": {"success": false, "reason": 131_073, "exit_status": 4},
        "stopped": "idle"
    }))
    .unwrap();
    assert_eq!(text.stream.known(), Some(&SemihostingStream::Stderr));
    let exit = text.exit.unwrap();
    assert!(!exit.success);
    assert_eq!(exit.exit_status, Some(4));
    assert_eq!(exit.subcode, None);
    let later: SemihostingText = serde_json::from_value(serde_json::json!({
        "text": "", "stream": "stdlog", "next": 0, "lost": 0, "unsupported": 0, "stopped": "later"
    }))
    .unwrap();
    assert!(later.stream.known().is_none());
    assert!(later.exit.is_none());
}

// New members are optional and off by default, params without them read as before
#[test]
fn flash_options_are_declared_optional_and_absent_by_default() {
    let program = method_params_schema("flash.program");
    for member in ["preverify", "disable_double_buffering"] {
        let schema = &program["properties"][member];
        assert_eq!(schema["type"], "boolean", "{member}: {schema}");
        assert_eq!(schema["default"], false, "{member}: {schema}");
    }
    let sections = &program["properties"]["skip_sections"];
    assert_eq!(sections["type"], "array", "{sections}");
    assert_eq!(sections["items"]["type"], "string", "{sections}");
    let reset = &program["properties"]["reset"];
    assert_eq!(reset["enum"], serde_json::json!(["run", "halt"]), "{reset}");
    assert_eq!(reset["default"], "run", "{reset}");
    let erase = method_params_schema("flash.erase");
    for member in ["start", "end"] {
        assert!(erase["properties"][member].is_object(), "{member}");
    }
    assert_eq!(erase["properties"].get("restore_unwritten"), None);
    assert_eq!(
        program["required"],
        serde_json::json!(["session_id", "format"])
    );
    assert_eq!(
        erase["required"],
        serde_json::json!(["session_id", "region"])
    );

    let old = serde_json::json!({"session_id": FIXTURE_SESSION, "region": "main",
                                 "erase_token": {"target": "STM32F072RB", "region": "main"}});
    let read: FlashEraseParams = serde_json::from_value(old.clone()).unwrap();
    assert_eq!((read.start, read.end), (None, None));
    assert_eq!(read.erase_token.as_ref().unwrap().range, None);
    assert_eq!(serde_json::to_value(&read).unwrap(), old);
    let old = serde_json::json!({"session_id": FIXTURE_SESSION, "format": "raw", "image": "3q0="});
    let read: FlashProgramParams = serde_json::from_value(old.clone()).unwrap();
    assert_eq!(read.preverify, None);
    assert_eq!(read.disable_double_buffering, None);
    assert!(read.skip_sections.is_empty());
    assert_eq!(read.reset, None);
    assert_eq!(serde_json::to_value(&read).unwrap(), old);
}

// Full erase params, token list and status members are optional
// Absent they read as before and are not written
#[test]
fn chip_erase_members_are_optional_and_absent_by_default() {
    let program = method_params_schema("flash.program");
    let erase = method_params_schema("flash.erase");
    for (params, member) in [(&program, "chip_erase"), (&erase, "erase_all")] {
        let schema = &params["properties"][member];
        assert_eq!(schema["type"], "boolean", "{member}: {schema}");
        assert_eq!(schema["default"], false, "{member}: {schema}");
    }
    assert_eq!(
        program["required"],
        serde_json::json!(["session_id", "format"])
    );
    assert_eq!(
        erase["required"],
        serde_json::json!(["session_id", "region"])
    );
    let old = serde_json::json!({"session_id": FIXTURE_SESSION, "region": "main",
                                 "erase_token": {"target": "STM32F072RB", "region": "main"}});
    let read: FlashEraseParams = serde_json::from_value(old.clone()).unwrap();
    assert_eq!(read.erase_all, None);
    assert_eq!(read.erase_token.as_ref().unwrap().erase_all, None);
    assert_eq!(serde_json::to_value(&read).unwrap(), old);
    let old = serde_json::json!({"session_id": FIXTURE_SESSION, "format": "raw", "image": "3q0="});
    let read: FlashProgramParams = serde_json::from_value(old.clone()).unwrap();
    assert_eq!(read.chip_erase, None);
    assert!(read.erase_token.is_none());
    assert_eq!(serde_json::to_value(&read).unwrap(), old);
}

// flash_unchanged rides an error reply only when true; an old worker's
// error without it reads as flash that may have changed
#[test]
fn an_error_reply_carries_flash_unchanged_only_when_true() {
    let old = serde_json::json!({"reply": "error", "code": "flash_failed",
                                 "message": "m", "target_state_uncertain": true});
    let read: WorkerReply = serde_json::from_value(old.clone()).unwrap();
    let WorkerReply::Error {
        flash_unchanged, ..
    } = &read
    else {
        panic!("not an error reply: {read:?}");
    };
    assert!(!flash_unchanged);
    assert_eq!(serde_json::to_value(&read).unwrap(), old);
    let mut unchanged = old;
    unchanged["flash_unchanged"] = true.into();
    let read: WorkerReply = serde_json::from_value(unchanged.clone()).unwrap();
    assert!(matches!(
        read,
        WorkerReply::Error {
            flash_unchanged: true,
            ..
        }
    ));
    assert_eq!(serde_json::to_value(&read).unwrap(), unchanged);
}

// Only a full erase and a chip erase program are timed by the chip step
#[test]
fn only_full_and_chip_erases_erase_the_chip() {
    let read = |body: serde_json::Value| serde_json::from_value::<WorkerCommand>(body).unwrap();
    let erase = serde_json::json!({"command": "flash_erase", "region": "main",
                                   "authorize_destructive": true});
    assert!(!read(erase.clone()).erases_chip());
    let mut ranged = erase.clone();
    ranged["range"] = serde_json::json!({"start": 0, "end": 1});
    assert!(!read(ranged).erases_chip());
    let mut full = erase;
    full["erase_all"] = true.into();
    assert!(read(full).erases_chip());
}

// down_channels is optional: a reply without it reads as None
// and an empty list stays one
#[test]
fn rtt_down_channels_may_be_absent_or_empty() {
    let schema = method_result_schema("rtt.subscribe");
    let member = &schema["properties"]["down_channels"];
    assert_eq!(member["type"], "array", "{schema}");
    let required = schema["required"].as_array().unwrap();
    assert!(
        !required.iter().any(|name| name == "down_channels"),
        "{schema}"
    );
    let older = serde_json::json!({"channel": 0, "epoch": 1, "channels": [
        {"number": 0, "name": "Terminal", "size": 1024, "mode": "skip"}]});
    let read: RttSubscribed = serde_json::from_value(older.clone()).unwrap();
    assert_eq!(read.down_channels, None);
    assert_eq!(serde_json::to_value(&read).unwrap(), older);
    let mut empty = older;
    empty["down_channels"] = serde_json::json!([]);
    let read: RttSubscribed = serde_json::from_value(empty.clone()).unwrap();
    assert_eq!(read.down_channels, Some(Vec::new()));
    assert_eq!(serde_json::to_value(&read).unwrap(), empty);
}

// Lenient error data drops only the members that do not read alone,
// and says a member was dropped; data that is no object reads as None
#[test]
fn lenient_error_data_drops_only_its_bad_members() {
    use serde_json::json;
    let good = json!({"code": "x", "action": "stop", "target_state_uncertain": false});
    let whole: RpcErrorData = serde_json::from_value(good.clone()).unwrap();
    assert_eq!(
        RpcErrorData::read_lenient(&good),
        Some((whole.clone(), false))
    );
    let mut bad = good.clone();
    bad["address"] = json!("bad");
    assert_eq!(
        RpcErrorData::read_lenient(&bad),
        Some((whole.clone(), true))
    );
    bad["completed_bytes"] = json!("many");
    assert_eq!(
        RpcErrorData::read_lenient(&bad),
        Some((whole.clone(), true))
    );
    // A known member of the wrong type is dropped like any other
    let wrong_code = json!({"code": 5, "action": "stop", "target_state_uncertain": false});
    let (read, dropped) = RpcErrorData::read_lenient(&wrong_code).unwrap();
    assert!(dropped);
    assert_eq!(read.code, None);
    assert_eq!(read.action, Some(Lenient::Known(ErrorAction::Stop)));
    assert_eq!(read.target_state_uncertain, Some(false));
    for not_an_object in [json!("text"), json!([1])] {
        assert_eq!(RpcErrorData::read_lenient(&not_an_object), None);
    }
}
