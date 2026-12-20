// Fixed seed so a failing case comes back on every run
const PROPERTY_SEED: u64 = 566;
const PROPERTY_CASES: u32 = 256;

fn property_config() -> proptest::test_runner::Config {
    proptest::test_runner::Config {
        cases: PROPERTY_CASES,
        failure_persistence: None,
        rng_seed: proptest::test_runner::RngSeed::Fixed(PROPERTY_SEED),
        ..proptest::test_runner::Config::default()
    }
}
