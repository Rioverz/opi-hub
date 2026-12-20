use std::sync::Arc;

use super::WarnCounts;

const STLINK: &str = "probe_rs::probe::stlink";
const SECRET: &str = "opi-secret-0x2000_1234";

// Site text of a call site in this file
fn site(line: u32) -> String {
    format!("{}@{line}", module_path!())
}

#[test]
fn probe_rs_warnings_are_counted_by_site_without_their_fields() {
    let counts = Arc::new(WarnCounts::default());
    // Lines of the two warn call sites below
    let first = line!() + 4;
    let second = line!() + 5;
    tracing::subscriber::with_default(Arc::clone(&counts), || {
        for _ in 0..3 {
            tracing::warn!(target: STLINK, secret = SECRET, "{SECRET}");
        }
        tracing::warn!(target: STLINK, secret = SECRET, "{SECRET}");
        tracing::info!(target: STLINK, secret = SECRET, "{SECRET}");
        tracing::warn!(target: "nusb", secret = SECRET, "{SECRET}");
    });
    let tail = counts.take_tail().unwrap();
    assert_eq!(
        tail,
        format!(
            " probe_warns=4 warn_sites={}x3,{}x1",
            site(first),
            site(second)
        )
    );
    assert!(!tail.contains(SECRET), "{tail}");
    assert_eq!(counts.take_tail(), None);
}

#[test]
fn the_tail_names_the_four_most_raised_sites_and_counts_all() {
    let counts = Arc::new(WarnCounts::default());
    let mut lines = [0; 5];
    tracing::subscriber::with_default(Arc::clone(&counts), || {
        // Raised 2, 5, 1, 4 and 3 times, in that site order
        for (index, times) in [2, 5, 1, 4, 3].into_iter().enumerate() {
            for _ in 0..times {
                lines[index] = match index {
                    0 => (tracing::warn!(target: STLINK, "a"), line!()).1,
                    1 => (tracing::warn!(target: STLINK, "b"), line!()).1,
                    2 => (tracing::warn!(target: STLINK, "c"), line!()).1,
                    3 => (tracing::warn!(target: STLINK, "d"), line!()).1,
                    _ => (tracing::warn!(target: STLINK, "e"), line!()).1,
                };
            }
        }
    });
    assert_eq!(
        counts.take_tail().unwrap(),
        format!(
            " probe_warns=15 warn_sites={}x5,{}x4,{}x3,{}x2",
            site(lines[1]),
            site(lines[3]),
            site(lines[4]),
            site(lines[0])
        )
    );
}

#[test]
fn an_error_and_a_bare_probe_rs_target_count_and_a_debug_or_a_lookalike_does_not() {
    let counts = Arc::new(WarnCounts::default());
    let lines = tracing::subscriber::with_default(Arc::clone(&counts), || {
        tracing::debug!(target: STLINK, "debug");
        tracing::trace!(target: STLINK, "trace");
        tracing::warn!(target: "probers", "lookalike");
        [
            (tracing::error!(target: STLINK, "error"), line!()).1,
            (tracing::warn!(target: "probe_rs", "bare"), line!()).1,
        ]
    });
    let mut sites = [site(lines[0]), site(lines[1])];
    sites.sort();
    assert_eq!(
        counts.take_tail().unwrap(),
        format!(" probe_warns=2 warn_sites={}x1,{}x1", sites[0], sites[1])
    );
}

#[test]
fn sites_with_equal_counts_come_out_in_site_text_order() {
    let counts = Arc::new(WarnCounts::default());
    let mut lines = [0; 3];
    tracing::subscriber::with_default(Arc::clone(&counts), || {
        for _ in 0..2 {
            lines[0] = (tracing::warn!(target: STLINK, "a"), line!()).1;
            lines[1] = (tracing::warn!(target: STLINK, "b"), line!()).1;
            lines[2] = (tracing::warn!(target: STLINK, "c"), line!()).1;
        }
    });
    // Ties go by site text
    let mut expected: Vec<String> = lines
        .iter()
        .map(|&line| format!("{}x2", site(line)))
        .collect();
    expected.sort();
    assert_eq!(
        counts.take_tail().unwrap(),
        format!(" probe_warns=6 warn_sites={}", expected.join(","))
    );
}
