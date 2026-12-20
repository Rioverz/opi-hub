//! opi-hub reads its config file from the data folder at start
use common::{TestHome, data_args, hub_log};

mod common;

// Refuse before lock, bind or log, so no hub.log
#[test]
fn a_config_file_with_an_unknown_key_refuses_the_start_naming_the_file_and_key() {
    let test = TestHome::create();
    let data = test.path("data");
    std::fs::create_dir(&data).unwrap();
    let file = data.join("hub-config.json");
    std::fs::write(
        &file,
        r#"{"logging": {"session_files": {"max_totall_bytes": 10737418240}}}"#,
    )
    .unwrap();
    let stderr = test.refused(&data_args(&data), &[]);
    assert!(
        stderr.contains(&format!(
            "opi-hub: {}: unknown key logging.session_files.max_totall_bytes",
            std::path::absolute(&file).unwrap().display()
        )),
        "{stderr}"
    );
    assert!(!data.join("logs").join("hub.log").exists(), "{stderr}");
}

// First start makes the data folder (default), second reads the file
#[test]
fn a_start_with_a_config_file_states_its_budget_and_file_in_the_hub_log() {
    let test = TestHome::create();
    let data = test.path("data");
    drop(test.started(&data_args(&data), &[]));
    let file = std::path::absolute(data.join("hub-config.json")).unwrap();
    std::fs::write(
        &file,
        r#"{"logging": {"session_files": {"max_total_bytes": 10737418240}}}"#,
    )
    .unwrap();
    let _hub = test.started(&data_args(&data), &[]);
    let log = hub_log(&data);
    let lines = |text: &str| log.lines().filter(|line| line.ends_with(text)).count();
    assert_eq!(
        lines("opi-hub: session files kept under 2147483648 bytes in total (default)"),
        1,
        "{log}"
    );
    assert_eq!(
        lines(&format!(
            "opi-hub: session files kept under 10737418240 bytes in total (from {})",
            file.display()
        )),
        1,
        "{log}"
    );
}
