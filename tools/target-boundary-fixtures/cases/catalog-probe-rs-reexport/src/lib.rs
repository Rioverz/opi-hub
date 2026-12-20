use opi_target_catalog::probe_rs::config::Registry;

pub fn alternate() -> Registry {
    Registry::from_builtin_families()
}
