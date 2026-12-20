//! A start after a killed opi-hub checks its record, logs it and serves
use std::io::Read;

use common::{TestHome, data_args, dial_hub, hub_log, recorded_endpoint};
use opi_test_dial::reply_to;

mod common;

// Killed hub port held by a program that closes on TLS hello
// Next start logs it once, goes on and answers hub.status
#[tokio::test]
async fn a_start_after_a_killed_hub_logs_what_holds_its_port_and_serves_the_next_client() {
    let test = TestHome::create();
    let data = test.path("data");
    let first = test.started(&data_args(&data), &[]);
    let killed = recorded_endpoint(&data);
    drop(first);
    let address = killed.strip_prefix("wss://").unwrap();
    let program = std::net::TcpListener::bind(address).unwrap();
    std::thread::spawn(move || {
        while let Ok((mut stream, _)) = program.accept() {
            let _ = stream.read(&mut [0; 1024]);
        }
    });
    let _second = test.started(&data_args(&data), &[]);
    let log = hub_log(&data);
    let line = format!(
        "opi-hub: the recorded listener at {killed} did not complete a secure connection; this start goes on"
    );
    assert_eq!(
        log.lines().filter(|logged| logged.ends_with(&line)).count(),
        1,
        "{log}"
    );
    let endpoint = recorded_endpoint(&data);
    assert_ne!(endpoint, killed);
    let mut socket = dial_hub(&data, &endpoint).await;
    let status = reply_to(&mut socket, 1, "hub.status", None).await;
    assert_eq!(status["result"]["endpoint"], endpoint.as_str(), "{status}");
}
