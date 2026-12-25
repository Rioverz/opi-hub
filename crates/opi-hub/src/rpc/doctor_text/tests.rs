use super::*;

const HOSTS: [HostOs; 3] = [HostOs::Linux, HostOs::Windows, HostOs::Unsupported];
const ORIGINS: [Origin; 2] = [Origin::Listed, Origin::Discovery];
const DETAIL: &str = "detail-from-discovery";

// Rule file as on disk (not the include_str! copy)
fn rule_file() -> String {
    let path =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../packaging/linux/60-opi.rules");
    std::fs::read_to_string(&path).unwrap_or_else(|error| panic!("{}: {error}", path.display()))
}

fn ambiguous() -> DiscoveryFailure {
    DiscoveryFailure::AmbiguousSelection {
        name: DETAIL.into(),
        candidates: vec![DETAIL.into()],
    }
}

fn every_failure() -> [DiscoveryFailure; 5] {
    [
        DiscoveryFailure::NoDevice,
        DiscoveryFailure::Permission(DETAIL.into()),
        DiscoveryFailure::Busy(DETAIL.into()),
        DiscoveryFailure::Backend(DETAIL.into()),
        ambiguous(),
    ]
}

#[test]
fn linux_permission_text_carries_the_rule_and_its_commands() {
    let rule = rule_file();
    for origin in ORIGINS {
        let (kind, message) = finding(
            &DiscoveryFailure::Permission(DETAIL.into()),
            origin,
            HostOs::Linux,
        );
        assert_eq!(kind, "permission");
        assert!(message.contains(&rule), "{message}");
        assert!(
            message.contains(&format!("<<'EOF'\n{rule}EOF\n")),
            "{message}"
        );
        for command in [
            "sudo tee /etc/udev/rules.d/60-opi.rules",
            "sudo udevadm control --reload",
            "sudo udevadm trigger",
            "sudo usermod -aG plugdev",
            "sudo groupadd plugdev",
            "opi doctor",
        ] {
            assert!(message.contains(command), "{command}: {message}");
        }
        assert!(!message.contains("$USER"), "{message}");
        assert!(message.ends_with('.'), "{message}");
    }
}

#[test]
fn the_rule_file_is_the_opi_rule() {
    let rule = rule_file();
    assert!(!rule.trim().is_empty());
    assert!(rule.contains("374b"), "{rule}");
    assert!(rule.contains("2e8a"), "{rule}");
    assert_eq!(rule, UDEV_RULES);
}

#[test]
fn only_linux_permission_text_carries_the_rule() {
    for host in [HostOs::Windows, HostOs::Unsupported] {
        for origin in ORIGINS {
            let (kind, message) =
                finding(&DiscoveryFailure::Permission(DETAIL.into()), origin, host);
            assert_eq!(kind, "permission");
            assert_eq!(message, PERMISSION_ADVICE);
            for udev_line in ["SUBSYSTEM==", "sudo tee", "udevadm"] {
                assert!(!message.contains(udev_line), "{udev_line}: {message}");
            }
        }
    }
}

#[test]
fn windows_text_for_a_listed_probe_in_error_names_zadig() {
    let (kind, message) = finding(
        &DiscoveryFailure::Backend(DETAIL.into()),
        Origin::Listed,
        HostOs::Windows,
    );
    assert_eq!(kind, "driver");
    for phrase in [
        "Zadig",
        "WinUSB",
        "debug interface",
        "other debug tools",
        "opi doctor",
    ] {
        assert!(message.contains(phrase), "{phrase}: {message}");
    }
    let lower = message.to_lowercase();
    for forbidden in ["install st", "reinstall"] {
        assert!(!lower.contains(forbidden), "{forbidden}: {message}");
    }
}

#[test]
fn every_other_driver_text_is_todays() {
    let backend = DiscoveryFailure::Backend(DETAIL.into());
    let ambiguous_failure = ambiguous();
    for host in HOSTS {
        for origin in ORIGINS {
            if matches!((origin, host), (Origin::Listed, HostOs::Windows)) {
                continue;
            }
            assert_eq!(
                finding(&backend, origin, host),
                ("driver", BACKEND_ADVICE.to_owned())
            );
        }
        for origin in ORIGINS {
            assert_eq!(
                finding(&ambiguous_failure, origin, host),
                ("driver", AMBIGUOUS_ADVICE.to_owned())
            );
        }
    }
}

#[test]
fn every_finding_keeps_its_kind_and_ends_with_a_full_stop_on_every_host() {
    for host in HOSTS {
        for origin in ORIGINS {
            for failure in every_failure() {
                let (kind, message) = finding(&failure, origin, host);
                let expected = match failure {
                    DiscoveryFailure::NoDevice => "no_device",
                    DiscoveryFailure::Permission(_) => "permission",
                    DiscoveryFailure::Busy(_) => "busy_device",
                    DiscoveryFailure::Backend(_) | DiscoveryFailure::AmbiguousSelection { .. } => {
                        "driver"
                    }
                };
                assert_eq!(kind, expected, "{failure:?}");
                assert!(message.ends_with('.'), "{failure:?}: {message}");
                assert!(!message.contains(DETAIL), "{failure:?}: {message}");
            }
        }
    }
}

// Approved Windows text for a listed ST-LINK in error
const STLINK_TEXT: &str = "An ST-LINK is connected but Windows cannot use its debug interface: install or \
                           reinstall ST's ST-LINK USB driver. That driver already uses WinUSB, so nothing else \
                           is needed. Then reconnect the probe and run opi doctor again.";

#[test]
fn windows_text_for_a_listed_stlink_in_error_names_st_s_driver_not_zadig() {
    let (kind, message) = finding(
        &DiscoveryFailure::Backend(DETAIL.into()),
        Origin::ListedStlink,
        HostOs::Windows,
    );
    assert_eq!(kind, "driver");
    assert_eq!(message, STLINK_TEXT);
    assert!(!message.contains("Zadig"), "{message}");
}

#[test]
fn a_listed_stlink_gets_todays_text_off_windows_and_for_every_other_failure() {
    for host in [HostOs::Linux, HostOs::Unsupported] {
        assert_eq!(
            finding(
                &DiscoveryFailure::Backend(DETAIL.into()),
                Origin::ListedStlink,
                host
            ),
            ("driver", BACKEND_ADVICE.to_owned())
        );
    }
    for host in HOSTS {
        for failure in every_failure() {
            if matches!(
                (&failure, host),
                (DiscoveryFailure::Backend(_), HostOs::Windows)
            ) {
                continue;
            }
            assert_eq!(
                finding(&failure, Origin::ListedStlink, host),
                finding(&failure, Origin::Listed, host),
                "{failure:?} {host:?}"
            );
        }
    }
}

#[test]
fn only_an_stlink_listing_has_the_stlink_origin() {
    use opi_protocol::ProbeProtocol;
    assert!(matches!(
        Origin::listed(Some(ProbeProtocol::Stlink)),
        Origin::ListedStlink
    ));
    for protocol in [
        Some(ProbeProtocol::CmsisDap),
        Some(ProbeProtocol::Jlink),
        None,
    ] {
        assert!(
            matches!(Origin::listed(protocol), Origin::Listed),
            "{protocol:?}"
        );
    }
}
