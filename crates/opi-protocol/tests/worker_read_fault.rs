use opi_protocol::{ReplyEnvelope, TargetStateKnowledge, WorkerErrorCode, WorkerReply};
use serde_json::{Value, json};

fn fixture(name: &str) -> Value {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../contracts/fixtures")
        .join(name);
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

// Read fault reply: three failure fields and chunk start address
// No byte count, a read is all or nothing
#[test]
fn a_read_fault_reply_round_trips_its_four_fields() {
    let fault = WorkerReply::ReadFault {
        code: WorkerErrorCode::AccessFault,
        message: "read faulted at 0x20000400".into(),
        target_state_uncertain: TargetStateKnowledge::Known,
        address: 0x2000_0400,
    };
    let body = json!({
        "reply": "read_fault", "code": "access_fault",
        "message": "read faulted at 0x20000400", "target_state_uncertain": false,
        "address": 0x2000_0400_u32
    });
    assert_eq!(serde_json::to_value(&fault).unwrap(), body);
    assert_eq!(serde_json::from_value::<WorkerReply>(body).unwrap(), fault);
    let positive = fixture("worker_reply_read_fault.json");
    let decoded: ReplyEnvelope = serde_json::from_value(positive.clone()).unwrap();
    assert_eq!(decoded.body, fault);
    assert_eq!(serde_json::to_value(&decoded).unwrap(), positive);
    assert!(positive["body"].get("completed_bytes").is_none());
}

// Refuse missing field or negative or non-integer address
#[test]
fn a_read_fault_missing_or_with_a_negative_or_non_integer_address_does_not_decode() {
    let good = json!({
        "reply": "read_fault", "code": "access_fault", "message": "m",
        "target_state_uncertain": false, "address": 4096
    });
    assert!(serde_json::from_value::<WorkerReply>(good.clone()).is_ok());
    for field in ["code", "message", "target_state_uncertain", "address"] {
        let mut missing = good.clone();
        missing.as_object_mut().unwrap().remove(field);
        assert!(
            serde_json::from_value::<WorkerReply>(missing).is_err(),
            "{field} missing"
        );
    }
    for bad in [json!(-1), json!(1.5), json!("4096"), Value::Null] {
        let mut body = good.clone();
        body["address"] = bad.clone();
        assert!(
            serde_json::from_value::<WorkerReply>(body).is_err(),
            "address={bad}"
        );
    }
    let negative = fixture("neg_worker_read_fault_negative_address.json");
    assert!(serde_json::from_value::<ReplyEnvelope>(negative).is_err());
}
