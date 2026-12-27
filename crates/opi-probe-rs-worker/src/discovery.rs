//! Probe list (--discover), selection, --target-info
use nusb::MaybeFuture;
use opi_protocol::TargetStateKnowledge::Known;
use opi_protocol::{HostOs, PROBE_SELECTOR_FLAG, ProbeProtocol, WorkerErrorCode, WorkerReply};
use probe_rs::probe::blackmagic::BlackMagicProbeFactory;
use probe_rs::probe::ch347::Ch347Factory;
use probe_rs::probe::cmsisdap::CmsisDapFactory;
use probe_rs::probe::ftdi::FtdiProbeFactory;
use probe_rs::probe::jlink::JLinkFactory;
use probe_rs::probe::list::{Accessibility, Lister};
use probe_rs::probe::stlink::StLinkFactory;
use probe_rs::probe::ti_icdi::IcdiFactory;
use probe_rs::probe::wlink::WchLinkFactory;
use probe_rs::probe::xds110::Xds110Factory;
use probe_rs::probe::{DebugProbeInfo, ProbeTransport, UsbProbeInfo};

use crate::failure::error_text;
use crate::families::TargetRegistry;

// Linux ENOENT (nusb listing on host without /sys/bus/usb/devices)
const LINUX_NO_SUCH_FILE: u32 = 2;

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
    } else if probe.is_probe_type::<BlackMagicProbeFactory>() {
        Some(ProbeProtocol::Blackmagic)
    } else if probe.is_probe_type::<Xds110Factory>() {
        Some(ProbeProtocol::Xds110)
    } else if probe.is_probe_type::<FtdiProbeFactory>() {
        Some(ProbeProtocol::Ftdi)
    } else if probe.is_probe_type::<WchLinkFactory>() {
        Some(ProbeProtocol::Wlink)
    } else if probe.is_probe_type::<Ch347Factory>() {
        Some(ProbeProtocol::Ch347)
    } else if probe.is_probe_type::<IcdiFactory>() {
        Some(ProbeProtocol::TiIcdi)
    } else {
        None
    }
}

// Print the probes the system lists, none opened
pub(crate) fn discover() -> Result<(), Box<dyn std::error::Error>> {
    let host = HostOs::current();
    let listed = Lister::new().list_all_with_access();
    if host != HostOs::Unsupported {
        let outcome = nusb::list_devices().wait().map(drop);
        usb_listing(
            host,
            outcome.map_err(|failure| (failure.kind(), failure.os_error())),
        )?;
    }
    let records: Vec<_> = listed
        .iter()
        .filter_map(|item| {
            let probe = &item.info;
            let usb_info = usb_probe(probe)?;
            Some(serde_json::json!({
                "selector": usb_selector(usb_info),
                "serial": usb_info.serial_number,
                "firmware": null,
                "capabilities": probe_protocol(probe)
                    .map(ProbeProtocol::capability)
                    .into_iter()
                    .collect::<Vec<_>>(),
                "connection_state": listed_state(item.accessibility),
            }))
        })
        .collect();
    println!("{}", serde_json::to_string(&records)?);
    Ok(())
}

// Value of first --probe-selector flag, if any
pub(crate) fn probe_selector(args: &[String]) -> Option<String> {
    args.windows(2)
        .find(|pair| pair[0] == PROBE_SELECTOR_FLAG)
        .map(|pair| pair[1].clone())
}

// Refuse a failed USB listing (probe-rs only warns and lists no probe)
pub(crate) fn usb_listing(
    host: HostOs,
    outcome: Result<(), (nusb::ErrorKind, Option<u32>)>,
) -> Result<(), String> {
    match outcome {
        Ok(()) => Ok(()),
        // Host with no USB bus lists no devices
        Err((kind, os_error)) if listing_has_no_bus(host, kind, os_error) => Ok(()),
        // opi-hub logs this text as message (other failure is driver fault)
        Err((_, os_error)) => Err(format!(
            "USB device listing failed (os error {})",
            os_error.unwrap_or_default()
        )),
    }
}

// Failed USB listing that means no USB bus (empty, not driver fault)
pub(crate) fn listing_has_no_bus(
    host: HostOs,
    kind: nusb::ErrorKind,
    os_error: Option<u32>,
) -> bool {
    match host {
        // Kind Other with ENOENT (nusb NotFound is configs and interfaces)
        HostOs::Linux => kind == nusb::ErrorKind::Other && os_error == Some(LINUX_NO_SUCH_FILE),
        // Windows os error 2 means something else
        HostOs::Windows | HostOs::Unsupported => false,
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
