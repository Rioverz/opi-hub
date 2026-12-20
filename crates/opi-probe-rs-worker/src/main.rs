//! hub-started probe-rs worker (sole opener of probes and debug USB)

fn main() -> Result<(), Box<dyn std::error::Error>> {
    opi_probe_rs_worker::run_main()
}
