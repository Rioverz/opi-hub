use opi_protocol::{ReplyEnvelope, TargetStateKnowledge, WorkerErrorCode, WorkerReply};
use serde_json::{Value, json};

fn fixture(name: &str) -> Value {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../contracts/fixtures")
        .join(name);
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

// Write fault reply: failure fields, chunk start and bytes accepted
#[test]
fn a_write_fault_reply_round_trips_its_five_fields() {
    let fault = WorkerReply::WriteFault {
        code: WorkerErrorCode::AccessFault,
        message: "write faulted at 0x20000010".into(),
        target_state_uncertain: TargetStateKnowledge::Known,
        address: 0x2000_0010,
        completed_bytes: 16,
    };
    let body = json!({
        "reply": "write_fault", "code": "access_fault",
        "message": "write faulted at 0x20000010", "target_state_uncertain": false,
        "address": 0x2000_0010_u32, "completed_bytes": 16
    });
    assert_eq!(serde_json::to_value(&fault).unwrap(), body);
    assert_eq!(serde_json::from_value::<WorkerReply>(body).unwrap(), fault);
    let positive = fixture("worker_reply_write_fault.json");
    let decoded: ReplyEnvelope = serde_json::from_value(positive.clone()).unwrap();
    assert_eq!(decoded.body, fault);
    assert_eq!(serde_json::to_value(&decoded).unwrap(), positive);
}

// Refuse missing field or negative or non-integer count or address
#[test]
fn a_write_fault_missing_or_with_a_negative_or_non_integer_field_does_not_decode() {
    let good = json!({
        "reply": "write_fault", "code": "access_fault", "message": "m",
        "target_state_uncertain": false, "address": 4096, "completed_bytes": 8
    });
    assert!(serde_json::from_value::<WorkerReply>(good.clone()).is_ok());
    for field in [
        "code",
        "message",
        "target_state_uncertain",
        "address",
        "completed_bytes",
    ] {
        let mut missing = good.clone();
        missing.as_object_mut().unwrap().remove(field);
        assert!(
            serde_json::from_value::<WorkerReply>(missing).is_err(),
            "{field} missing"
        );
    }
    for field in ["address", "completed_bytes"] {
        for bad in [json!(-1), json!(1.5), json!("16"), Value::Null] {
            let mut body = good.clone();
            body[field] = bad.clone();
            assert!(
                serde_json::from_value::<WorkerReply>(body).is_err(),
                "{field}={bad}"
            );
        }
    }
    let negative = fixture("neg_worker_write_fault_negative_bytes.json");
    assert!(serde_json::from_value::<ReplyEnvelope>(negative).is_err());
}
