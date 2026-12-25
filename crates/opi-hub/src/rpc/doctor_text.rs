//! hub.doctor finding texts, per host OS

use opi_protocol::{HostOs, ProbeProtocol};

use super::*;

pub(super) const NO_DEVICE_ADVICE: &str = "No debug probe is connected.";
pub(super) const HELD_ADVICE: &str = "A probe is connected but held by a session in this opi-hub: detach that \
                                      session or use it, then retry.";
const PERMISSION_ADVICE: &str = "A probe is connected but cannot be opened: check the udev rules or driver permissions, then reconnect it.";
const BUSY_ADVICE: &str = "A probe is connected but open in another program, or this user has no access to it: \
                           close that program or check the device's access rights, then retry.";
const BACKEND_ADVICE: &str =
    "The probe backend or USB driver failed: reinstall the probe's driver and reconnect it.";
const AMBIGUOUS_ADVICE: &str =
    "The probe backend reported an ambiguous probe set: reconnect the probes and retry.";
const ZADIG_ADVICE: &str = "A probe is connected but its USB interface is probably not on the WinUSB driver: bind \
                            it with Zadig (https://zadig.akeo.ie): Options, List All Devices, pick the probe's \
                            debug interface, choose WinUSB, Install Driver. Rebinding can stop other debug tools \
                            that use the vendor's driver. Then reconnect the probe and run opi doctor again.";
const STLINK_DRIVER_ADVICE: &str = "An ST-LINK is connected but Windows cannot use its debug interface: install or \
                                    reinstall ST's ST-LINK USB driver. That driver already uses WinUSB, so nothing \
                                    else is needed. Then reconnect the probe and run opi doctor again.";

// OPI udev rule (packaging/linux), printed by the Linux permission text
const UDEV_RULES: &str = include_str!("../../../../packaging/linux/60-opi.rules");

/// Doctor branch that decided a blocked finding
#[derive(Clone, Copy)]
pub(super) enum Origin {
    /// First listed probe's state
    Listed,
    /// First listed probe's state, an ST-LINK
    ListedStlink,
    /// Discovery itself failed (worker start, deadline or exit included)
    Discovery,
}

impl Origin {
    /// Origin for a first listed probe of this protocol
    pub(super) fn listed(protocol: Option<ProbeProtocol>) -> Self {
        match protocol {
            Some(ProbeProtocol::Stlink) => Self::ListedStlink,
            Some(ProbeProtocol::CmsisDap | ProbeProtocol::Jlink) | None => Self::Listed,
        }
    }
}

/// Finding kind and message for a blocked doctor outcome on `host`
pub(super) fn finding(
    error: &DiscoveryFailure,
    origin: Origin,
    host: HostOs,
) -> (&'static str, String) {
    let advice = match error {
        DiscoveryFailure::NoDevice => NO_DEVICE_ADVICE.to_owned(),
        DiscoveryFailure::Permission(_) => permission_advice(host),
        DiscoveryFailure::Busy(_) => BUSY_ADVICE.to_owned(),
        DiscoveryFailure::Backend(_) => driver_advice(origin, host).to_owned(),
        // Driver fault (bare discovery selects nothing)
        DiscoveryFailure::AmbiguousSelection { .. } => AMBIGUOUS_ADVICE.to_owned(),
    };
    let kind = match error {
        DiscoveryFailure::AmbiguousSelection { .. } => "driver",
        other => discovery_code(other),
    };
    (kind, advice)
}

// Permission advice with udev rule (only Linux reports denied probe)
fn permission_advice(host: HostOs) -> String {
    match host {
        HostOs::Linux => format!(
            "A probe is connected but this user cannot open it: it needs the OPI udev rule.\n\
             An admin installs the rule, then unplugs and replugs the probe:\n\
             \n\
             sudo tee /etc/udev/rules.d/60-opi.rules > /dev/null <<'EOF'\n\
             {UDEV_RULES}EOF\n\
             sudo udevadm control --reload\n\
             sudo udevadm trigger\n\
             \n\
             A user at the desktop seat needs nothing more. A user on SSH or a service user also joins the \
             plugdev group: sudo usermod -aG plugdev <user>, with <user> the account that runs OPI, then that \
             user logs in again. Debian and Ubuntu have that group; other distributions may need to create it \
             first (sudo groupadd plugdev).\n\
             The rule covers the ST-LINK V2, V2-1 and V3 and the Raspberry Pi Debug Probe. Any other \
             probe needs its vendor's udev rule or probe-rs's documented rules (the probe \
             setup page on probe.rs).\n\
             Then unplug and replug the probe and run opi doctor again."
        ),
        HostOs::Windows | HostOs::Unsupported => PERMISSION_ADVICE.to_owned(),
    }
}

// Zadig or ST's driver only for listed Windows probe in error, not a worker fault
fn driver_advice(origin: Origin, host: HostOs) -> &'static str {
    match (origin, host) {
        (Origin::Listed, HostOs::Windows) => ZADIG_ADVICE,
        (Origin::ListedStlink, HostOs::Windows) => STLINK_DRIVER_ADVICE,
        (Origin::Discovery, HostOs::Windows) | (_, HostOs::Linux | HostOs::Unsupported) => {
            BACKEND_ADVICE
        }
    }
}

#[cfg(test)]
mod tests;
