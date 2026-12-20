use opi_hub::probe_rs::config::Registry;

pub fn alternate() -> Registry {
    Registry::from_builtin_families()
}
