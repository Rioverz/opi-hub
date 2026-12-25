//! Probe list and claim (--discover), selection, --target-info
use nusb::MaybeFuture;
use opi_protocol::TargetStateKnowledge::Known;
use opi_protocol::{
    HostOs, PROBE_SELECTOR_FLAG, ProbeProtocol, SKIP_SELECTOR_FLAG, WorkerErrorCode, WorkerReply,
};
use probe_rs::probe::cmsisdap::CmsisDapFactory;
use probe_rs::probe::jlink::JLinkFactory;
use probe_rs::probe::list::{Accessibility, Lister};
use probe_rs::probe::stlink::StLinkFactory;
use probe_rs::probe::{DebugProbeInfo, ProbeTransport, UsbProbeInfo};

use crate::failure::error_text;
use crate::families::TargetRegistry;

// Windows ERROR_ACCESS_DENIED (claim of interface held elsewhere)
const WINDOWS_ACCESS_DENIED: u32 = 5;

// Linux ENOENT (nusb listing on host without /sys/bus/usb/devices)
const LINUX_NO_SUCH_FILE: u32 = 2;

// Interface probe-rs opens on an ST-LINK (its listing names none)
const STLINK_INTERFACE: u8 = 0;

// Select listed probe this worker was started for (exactly one)
pub(crate) fn select_one(
    listed: Vec<DebugProbeInfo>,
    selector: Option<&str>,
) -> Result<DebugProbeInfo, Box<WorkerReply>> {
    let mut probes: Vec<_> = listed
        .into_iter()
        .filter(|probe| {
            stable_selector(probe)
                .is_some_and(|stable| selector.is_none_or(|selector| stable == selector))
        })
        .collect();
    if probes.len() != 1 {
        return Err(Box::new(error_text(
            WorkerErrorCode::ProbeSelectionRequired,
            format!("expected exactly one probe, found {}", probes.len()),
            Known,
        )));
    }
    Ok(probes.remove(0))
}

// USB fields of probe or None
pub(crate) fn usb_probe(probe: &DebugProbeInfo) -> Option<&UsbProbeInfo> {
    match &probe.transport {
        ProbeTransport::Usb(usb) => Some(usb),
        ProbeTransport::Tcp(_) | ProbeTransport::Unix(_) | ProbeTransport::Device(_) => None,
    }
}

// Selector of USB probe or None
pub(crate) fn stable_selector(probe: &DebugProbeInfo) -> Option<String> {
    usb_probe(probe).map(usb_selector)
}

fn usb_selector(probe: &UsbProbeInfo) -> String {
    format!(
        "usb:{:04x}:{:04x}:{}:{}",
        probe.vendor_id,
        probe.product_id,
        probe.serial_number.as_deref().unwrap_or("-"),
        probe
            .interface
            .map_or_else(|| "-".into(), |value| value.to_string()),
    )
}

/// Debug protocol probe-rs reports for this probe (None for other types)
pub(crate) fn probe_protocol(probe: &DebugProbeInfo) -> Option<ProbeProtocol> {
    if probe.is_probe_type::<CmsisDapFactory>() {
        Some(ProbeProtocol::CmsisDap)
    } else if probe.is_probe_type::<StLinkFactory>() {
        Some(ProbeProtocol::Stlink)
    } else if probe.is_probe_type::<JLinkFactory>() {
        Some(ProbeProtocol::Jlink)
    } else {
        None
    }
}

pub(crate) fn discover(held: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let host = UsbHost::current();
    let listed = Lister::new().list_all_with_access();
    // Only Windows and Linux claim (only they need nusb listing)
    let usb: Vec<nusb::DeviceInfo> = if host == UsbHost::Other {
        Vec::new()
    } else {
        match nusb::list_devices().wait() {
            Ok(devices) => devices.collect(),
            // Host with no USB bus lists no devices
            Err(failure) if listing_has_no_bus(host, failure.kind(), failure.os_error()) => {
                Vec::new()
            }
            // opi-hub logs this text as message (other failure is driver fault)
            Err(failure) => {
                return Err(format!(
                    "USB device listing failed (os error {})",
                    failure.os_error().unwrap_or_default()
                )
                .into());
            }
        }
    };
    let records: Vec<_> = listed
        .iter()
        .filter_map(|item| {
            let probe = &item.info;
            let usb_info = usb_probe(probe)?;
            let selector = usb_selector(usb_info);
            let interface = claimed_interface(host, item.accessibility, probe, &selector, held);
            let connection_state = match interface {
                Some(interface) => claim(host, usb_info, interface, &usb),
                None => listed_state(item.accessibility),
            };
            Some(serde_json::json!({
                "selector": selector,
                "serial": usb_info.serial_number,
                "firmware": null,
                "capabilities": probe_protocol(probe)
                    .map(ProbeProtocol::capability)
                    .into_iter()
                    .collect::<Vec<_>>(),
                "connection_state": connection_state,
            }))
        })
        .collect();
    println!("{}", serde_json::to_string(&records)?);
    Ok(())
}

// Values of every --skip-selector flag
pub(crate) fn skipped_selectors(args: &[String]) -> Vec<String> {
    args.windows(2)
        .filter(|pair| pair[0] == SKIP_SELECTOR_FLAG)
        .map(|pair| pair[1].clone())
        .collect()
}

// Value of first --probe-selector flag, if any
pub(crate) fn probe_selector(args: &[String]) -> Option<String> {
    args.windows(2)
        .find(|pair| pair[0] == PROBE_SELECTOR_FLAG)
        .map(|pair| pair[1].clone())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum UsbHost {
    Windows,
    Linux,
    Other,
}

impl UsbHost {
    // Build OS as opi-protocol names it
    fn current() -> Self {
        match HostOs::current() {
            HostOs::Windows => Self::Windows,
            HostOs::Linux => Self::Linux,
            HostOs::Unsupported => Self::Other,
        }
    }
}

// Interface to claim for busy and driver check (accessible, unheld probe)
// CMSIS-DAP bulk, and ST-LINK on Windows (only there the driver can be wrong)
// HID-only probe never opened (HID allows second opener, proves nothing)
pub(crate) fn claimed_interface(
    host: UsbHost,
    access: Accessibility,
    probe: &DebugProbeInfo,
    selector: &str,
    held: &[String],
) -> Option<u8> {
    let claimable = host != UsbHost::Other
        && matches!(access, Accessibility::Accessible)
        && !held.iter().any(|probe| probe == selector);
    let usb = usb_probe(probe)?;
    let interface = if probe.is_probe_type::<CmsisDapFactory>() {
        usb.interface.filter(|_| !usb.is_hid_interface)
    } else if host == UsbHost::Windows && probe.is_probe_type::<StLinkFactory>() {
        Some(STLINK_INTERFACE)
    } else {
        None
    };
    interface.filter(|_| claimable)
}

// What tells one USB device from another
#[derive(Debug, Clone, Copy)]
pub(crate) struct UsbIdentity<'a> {
    pub(crate) vendor_id: u16,
    pub(crate) product_id: u16,
    // Bus and address
    pub(crate) location: Option<(&'a str, u8)>,
    pub(crate) serial: Option<&'a str>,
}

// Whether device is the listed probe
// Location first: the listing rewrites short ST-LINK serials as hex
pub(crate) fn is_listed_probe(probe: UsbIdentity<'_>, device: UsbIdentity<'_>) -> bool {
    probe.vendor_id == device.vendor_id
        && probe.product_id == device.product_id
        && match probe.location {
            Some(_) => probe.location == device.location,
            None => probe.serial == device.serial,
        }
}

// Claim probe interface and release at once (no transfer, no retry)
// Probe matching more than one USB device is not claimed
pub(crate) fn claim(
    host: UsbHost,
    probe: &UsbProbeInfo,
    interface: u8,
    usb: &[nusb::DeviceInfo],
) -> &'static str {
    let listed = UsbIdentity {
        vendor_id: probe.vendor_id,
        product_id: probe.product_id,
        location: probe
            .usb_location
            .as_ref()
            .map(|(bus_id, address)| (bus_id.as_str(), *address)),
        serial: probe.serial_number.as_deref(),
    };
    let mut devices = usb.iter().filter(|device| {
        let device = UsbIdentity {
            vendor_id: device.vendor_id(),
            product_id: device.product_id(),
            location: Some((device.bus_id(), device.device_address())),
            serial: device.serial_number(),
        };
        is_listed_probe(listed, device)
    });
    let (Some(device), None) = (devices.next(), devices.next()) else {
        return listed_state(Accessibility::Accessible);
    };
    let outcome = device
        .open()
        .wait()
        .and_then(|device| device.claim_interface(interface).wait().map(drop));
    claimed_state(
        host,
        outcome.map_err(|failure| (failure.kind(), failure.os_error())),
    )
}

// Discovery state for claim result
pub(crate) fn claimed_state(
    host: UsbHost,
    outcome: Result<(), (nusb::ErrorKind, Option<u32>)>,
) -> &'static str {
    match (host, outcome) {
        (_, Ok(())) => "available",
        // Busy: Windows access denied (USB probes granted to every user)
        // Busy: Linux EBUSY (no-access user lists as permission_denied)
        (UsbHost::Windows, Err((nusb::ErrorKind::Other, Some(WINDOWS_ACCESS_DENIED))))
        | (UsbHost::Linux, Err((nusb::ErrorKind::Busy, _))) => "busy",
        // Other failure is driver fault (opi-hub lists it as error)
        _ => "disconnected",
    }
}

// Failed USB listing that means no USB bus (empty, not driver fault)
pub(crate) fn listing_has_no_bus(
    host: UsbHost,
    kind: nusb::ErrorKind,
    os_error: Option<u32>,
) -> bool {
    match host {
        // Kind Other with ENOENT (nusb NotFound is configs and interfaces)
        UsbHost::Linux => kind == nusb::ErrorKind::Other && os_error == Some(LINUX_NO_SUCH_FILE),
        // Windows os error 2 means something else
        UsbHost::Windows | UsbHost::Other => false,
    }
}

// Discovery state from listing access
// Only Linux sees denied probe (elsewhere all list accessible)
pub(crate) fn listed_state(access: Accessibility) -> &'static str {
    match access {
        Accessibility::Accessible => "available",
        Accessibility::PermissionDenied => "permission_denied",
    }
}

pub(crate) fn target_info(
    name: &str,
    registry: &TargetRegistry,
) -> Result<(), Box<dyn std::error::Error>> {
    let target = registry.get(name)?;
    let nvm_regions: Vec<_> = target
        .memory_map
        .iter()
        .filter_map(|region| region.as_nvm_region())
        .map(|region| {
            serde_json::json!({
                "name": region.name,
                "start": region.range.start,
                "end": region.range.end,
                "is_alias": region.is_alias,
            })
        })
        .collect();
    let ram_regions: Vec<_> = target
        .memory_map
        .iter()
        .filter_map(|region| region.as_ram_region())
        .map(|region| {
            serde_json::json!({
                "name": region.name,
                "start": region.range.start,
                "end": region.range.end,
                "is_alias": region.is_alias,
                "cores": region.cores,
            })
        })
        .collect();
    let cores: Vec<_> = target
        .cores
        .iter()
        .map(|core| serde_json::json!({ "name": core.name, "type": core.core_type }))
        .collect();
    println!(
        "{}",
        serde_json::to_string(&serde_json::json!({
            "target": target.name,
            "nvm_regions": nvm_regions,
            "ram_regions": ram_regions,
            "cores": cores,
        }))?
    );
    Ok(())
}
