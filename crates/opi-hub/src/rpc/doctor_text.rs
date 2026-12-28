//! hub.doctor finding texts, per host OS

use opi_protocol::HostOs;

use super::*;

pub(super) const NO_DEVICE_ADVICE: &str = "No debug probe is connected.";
pub(super) const HELD_ADVICE: &str = "A probe is connected but held by a session in this opi-hub: detach that \
                                      session or use it, then retry.";
const BUSY_ADVICE: &str = "A probe is connected but open in another program, or this user has no access to it: \
                           close that program or check the device's access rights, then retry.";
const BACKEND_ADVICE: &str =
    "The probe backend or USB driver failed: reinstall the probe's driver and reconnect it.";
const AMBIGUOUS_ADVICE: &str =
    "The probe backend reported an ambiguous probe set: reconnect the probes and retry.";
// OPI udev rule (packaging/linux), printed by the Linux permission text
const UDEV_RULES: &str = include_str!("../../../../packaging/linux/60-opi.rules");

/// Finding kind and message for a blocked doctor outcome on `host`
pub(super) fn finding(error: &DiscoveryFailure, host: HostOs) -> (&'static str, String) {
    let advice = match error {
        DiscoveryFailure::NoDevice => NO_DEVICE_ADVICE.to_owned(),
        DiscoveryFailure::Permission(_) => permission_advice("A probe", host),
        DiscoveryFailure::Busy(_) => BUSY_ADVICE.to_owned(),
        DiscoveryFailure::Backend(_) => BACKEND_ADVICE.to_owned(),
        // Driver fault (bare discovery selects nothing)
        DiscoveryFailure::AmbiguousSelection { .. } => AMBIGUOUS_ADVICE.to_owned(),
    };
    let kind = match error {
        DiscoveryFailure::AmbiguousSelection { .. } => "driver",
        other => discovery_code(other),
    };
    (kind, advice)
}

/// One permission finding per denied probe, the full advice in the first only
pub(super) fn denied<'a>(
    selectors: impl Iterator<Item = &'a str>,
    host: HostOs,
) -> impl Iterator<Item = (&'static str, String)> {
    selectors.enumerate().map(move |(index, selector)| {
        let probe = format!("Probe {selector}");
        let advice = if index == 0 {
            permission_advice(&probe, host)
        } else {
            format!(
                "{probe} is connected but this user cannot open it either: the fix above applies."
            )
        };
        ("permission", advice)
    })
}

// Permission advice with udev rule (only Linux reports denied probe)
fn permission_advice(probe: &str, host: HostOs) -> String {
    match host {
        HostOs::Linux => format!(
            "{probe} is connected but this user cannot open it: it needs a udev rule.\n\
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
        HostOs::Windows | HostOs::Unsupported => format!(
            "{probe} is connected but cannot be opened: check the udev rules or driver permissions, then reconnect it."
        ),
    }
}

#[cfg(test)]
mod tests;
