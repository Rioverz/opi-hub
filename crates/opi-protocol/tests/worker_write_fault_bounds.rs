use opi_protocol::WorkerReply;
use serde_json::{Value, json};

fn write_fault(field: &str, value: Value) -> Value {
    let mut body = json!({
        "reply": "write_fault", "code": "access_fault", "message": "m",
        "target_state_uncertain": false, "address": 4096, "completed_bytes": 8
    });
    body[field] = value;
    body
}

// Address and byte count take any u64 and nothing else
// Failure fields refuse values of the wrong type
#[test]
fn a_write_fault_takes_every_u64_and_refuses_every_other_value() {
    for field in ["address", "completed_bytes"] {
        for good in [json!(0), json!(u64::MAX)] {
            let decoded = serde_json::from_value::<WorkerReply>(write_fault(field, good.clone()));
            let Ok(WorkerReply::WriteFault {
                address,
                completed_bytes,
                ..
            }) = decoded
            else {
                panic!("{field}={good}: {decoded:?}");
            };
            let taken = if field == "address" {
                address
            } else {
                completed_bytes
            };
            assert_eq!(Some(taken), good.as_u64(), "{field}");
        }
        let past_u64: Value = serde_json::from_str("18446744073709551616").unwrap();
        for bad in [
            past_u64,
            json!(100.0),
            json!(true),
            json!([]),
            json!([8]),
            json!({}),
        ] {
            assert!(
                serde_json::from_value::<WorkerReply>(write_fault(field, bad.clone())).is_err(),
                "{field}={bad}"
            );
        }
    }
    for (field, bad) in [
        ("code", json!(1)),
        ("code", Value::Null),
        ("message", json!(false)),
        ("message", Value::Null),
        ("target_state_uncertain", json!("false")),
        ("target_state_uncertain", json!(0)),
        ("target_state_uncertain", Value::Null),
    ] {
        assert!(
            serde_json::from_value::<WorkerReply>(write_fault(field, bad.clone())).is_err(),
            "{field}={bad}"
        );
    }
}
