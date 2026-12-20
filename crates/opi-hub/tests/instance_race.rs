//! Two opi-hub started at once on one data folder: one serves
use std::time::{Duration, Instant};

use common::{DIAL_WAIT, TestHome, data_args, dial_hub, recorded};
use opi_protocol::DISCOVERY_FILE;
use opi_test_dial::reply_to;

mod common;

// Rounds of the start race, each in a fresh home
const HUB_RACE_ROUNDS: usize = 10;

// Survivor record poll (record published before READY)
const RECORD_POLL: Duration = Duration::from_millis(10);

// Stderr of a start refused by the live instance lock
const LOCK_REFUSALS: [&str; 2] = [
    "another opi-hub instance is responsive at",
    "holds the instance lock but is starting or not answering hub.status",
];

// Each round one start exits 1 on the instance lock, the other serves
// and names itself in the record and in hub.status
#[tokio::test]
async fn two_hubs_started_at_once_leave_one_serving() {
    for round in 0..HUB_RACE_ROUNDS {
        let test = TestHome::create();
        let data = test.path("data");
        let mut hubs = test.spawn_two(&data_args(&data));
        let (loser, refused) = opi_spawn::first_exit(&mut hubs).unwrap();
        let stderr = String::from_utf8_lossy(&refused.stderr);
        assert_eq!(refused.status_code, Some(1), "round {round}: {stderr}");
        assert!(
            LOCK_REFUSALS.iter().any(|text| stderr.contains(text)),
            "round {round}: {stderr}"
        );
        let survivor = &hubs[1 - loser];
        let by = Instant::now() + DIAL_WAIT;
        while !data.join(DISCOVERY_FILE).exists() {
            assert!(Instant::now() < by, "round {round}: no record");
            tokio::time::sleep(RECORD_POLL).await;
        }
        let record = recorded(&data);
        assert_eq!(record.pid, survivor.id(), "round {round}");
        let mut socket = dial_hub(&data, &record.endpoint).await;
        let status = reply_to(&mut socket, 1, "hub.status", None).await;
        assert_eq!(
            status["result"]["endpoint"],
            record.endpoint.as_str(),
            "round {round}: {status}"
        );
    }
}
