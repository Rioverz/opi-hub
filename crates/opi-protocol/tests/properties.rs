use opi_protocol::{
    AccessWidth, CommandEnvelope, JSONRPC_VERSION, RpcError, RpcId, RpcNotification, RpcRequest,
    RpcResponse, WorkerCommand,
};
use proptest::prelude::*;
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Map, Value};

const MAX_WRITE_BYTES: usize = 64;

include!("support/property_config.rs");

fn read_back<T: Serialize + DeserializeOwned>(sent: &T) -> T {
    serde_json::from_str(&serde_json::to_string(sent).unwrap()).unwrap()
}

fn id() -> impl Strategy<Value = RpcId> {
    prop_oneof![
        any::<i64>().prop_map(RpcId::Number),
        ".*".prop_map(RpcId::String),
    ]
}

fn method() -> impl Strategy<Value = String> {
    "[a-z_]{1,12}(\\.[a-z_]{1,12}){0,2}"
}

// Any JSON value but null, which reads back as absent
fn value() -> impl Strategy<Value = Value> {
    let leaf = prop_oneof![
        any::<bool>().prop_map(Value::from),
        any::<i64>().prop_map(Value::from),
        // JSON has no NaN or infinity
        any::<f64>()
            .prop_filter("finite", |x| x.is_finite())
            .prop_map(Value::from),
        ".*".prop_map(Value::from),
    ];
    leaf.prop_recursive(3, 24, 4, |inner| {
        prop_oneof![
            prop::collection::vec(inner.clone(), 0..4).prop_map(Value::Array),
            prop::collection::btree_map(".*", inner, 0..4)
                .prop_map(|members| Value::Object(members.into_iter().collect::<Map<_, _>>())),
        ]
    })
}

fn error() -> impl Strategy<Value = RpcError> {
    (any::<i32>(), ".*", prop::option::of(value())).prop_map(|(code, message, data)| RpcError {
        code,
        message,
        data,
    })
}

fn access_width() -> impl Strategy<Value = Option<AccessWidth>> {
    prop::option::of(prop_oneof![
        Just(AccessWidth::Bits8),
        Just(AccessWidth::Bits16),
        Just(AccessWidth::Bits32),
    ])
}

fn scalar_command() -> impl Strategy<Value = WorkerCommand> {
    prop_oneof![
        any::<u64>().prop_map(|timeout_ms| WorkerCommand::Halt { timeout_ms }),
        (any::<u64>(), any::<usize>(), access_width()).prop_map(
            |(address, length, access_width)| WorkerCommand::ReadMemory {
                address,
                length,
                access_width,
            }
        ),
        (
            any::<u64>(),
            prop::collection::vec(any::<u8>(), 0..=MAX_WRITE_BYTES),
            access_width(),
        )
            .prop_map(|(address, data, access_width)| WorkerCommand::WriteMemory {
                address,
                data,
                access_width,
            }),
        any::<u64>().prop_map(|target_request_id| WorkerCommand::Cancel { target_request_id }),
    ]
}

proptest! {
    #![proptest_config(property_config())]

    // Params kept apart as absent or null or a value
    #[test]
    fn a_request_reads_back_as_sent_with_params_absent_null_or_a_value(
        id in id(),
        method in method(),
        params in prop_oneof![Just(None), Just(Some(Value::Null)), value().prop_map(Some)],
    ) {
        let sent = RpcRequest { jsonrpc: JSONRPC_VERSION.into(), id, method, params, start_within_ms: None };
        prop_assert_eq!(read_back(&sent), sent);
    }

    // Result and error each absent or present
    #[test]
    fn a_response_reads_back_as_sent(
        id in id(),
        result in prop::option::of(value()),
        error in prop::option::of(error()),
    ) {
        let sent = RpcResponse { jsonrpc: JSONRPC_VERSION.into(), id, result, error };
        prop_assert_eq!(read_back(&sent), sent);
    }

    // Any code with data absent or a value
    #[test]
    fn an_error_reads_back_as_sent(sent in error()) {
        prop_assert_eq!(read_back(&sent), sent);
    }

    // Params absent or a value
    #[test]
    fn a_notification_reads_back_as_sent(
        method in method(),
        params in prop::option::of(value()),
    ) {
        let sent = RpcNotification { jsonrpc: JSONRPC_VERSION.into(), method, params };
        prop_assert_eq!(read_back(&sent), sent);
    }

    // Halt and memory read and write and cancel with any numbers
    #[test]
    fn scalar_worker_commands_read_back_as_sent(
        version in any::<u16>(),
        generation in any::<u64>(),
        request_id in any::<u64>(),
        body in scalar_command(),
    ) {
        let sent = CommandEnvelope { version, generation, request_id, body };
        prop_assert_eq!(read_back(&sent), sent);
    }
}
