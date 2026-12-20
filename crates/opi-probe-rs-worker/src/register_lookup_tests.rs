use super::find_register;
use probe_rs::architecture::arm::core::registers::cortex_m::CORTEX_M_WITH_FP_CORE_REGISTERS;

fn id_of(name: &str) -> Option<String> {
    find_register(&CORTEX_M_WITH_FP_CORE_REGISTERS, name)
        .map(|register| format!("{:?}", register.id()))
}

#[test]
fn names_and_architectural_roles_resolve_exactly() {
    // Core names resolve in any case (ABI aliases never take them)
    assert_eq!(id_of("r1"), id_of("R1"));
    assert_ne!(id_of("r1"), id_of("R0"));
    assert_ne!(id_of("r2"), id_of("R1"));
    // Architectural roles resolve to their register
    assert_eq!(id_of("pc"), id_of("PC"));
    assert!(id_of("pc").is_some());
    assert_eq!(id_of("sp"), id_of("SP"));
    assert_eq!(id_of("lr"), id_of("LR"));
    assert!(id_of("msp").is_some() && id_of("psp").is_some() && id_of("psr").is_some());
    assert_ne!(id_of("msp"), id_of("psp"));
    // ABI aliases and shared FPU role are not names
    assert_eq!(id_of("a1"), None);
    assert_eq!(id_of("fpu"), None);
    assert_eq!(id_of("nope"), None);
    // FPU registers resolve by own names only
    assert!(id_of("s0").is_some());
    assert_ne!(id_of("s0"), id_of("s1"));
}
