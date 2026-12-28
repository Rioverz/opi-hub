use super::*;

const HOSTS: [HostOs; 3] = [HostOs::Linux, HostOs::Windows, HostOs::Unsupported];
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
    let (kind, message) = finding(&DiscoveryFailure::Permission(DETAIL.into()), HostOs::Linux);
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
        let (kind, message) = finding(&DiscoveryFailure::Permission(DETAIL.into()), host);
        assert_eq!(kind, "permission");
        assert_eq!(
            message,
            "A probe is connected but cannot be opened: check the udev rules or driver permissions, then reconnect it."
        );
        for udev_line in ["SUBSYSTEM==", "sudo tee", "udevadm"] {
            assert!(!message.contains(udev_line), "{udev_line}: {message}");
        }
    }
}

// Same advice as for an unnamed probe, given once
#[test]
fn denied_probes_are_named_and_only_the_first_gets_the_advice() {
    for host in HOSTS {
        let advice = finding(&DiscoveryFailure::Permission(DETAIL.into()), host).1;
        let opening = match host {
            HostOs::Linux => {
                "Probe p is connected but this user cannot open it: it needs a udev rule.\n"
            }
            HostOs::Windows | HostOs::Unsupported => {
                "Probe p is connected but cannot be opened: check the udev rules or driver permissions, then reconnect it."
            }
        };
        let later = |selector| {
            format!(
                "Probe {selector} is connected but this user cannot open it either: the fix above applies."
            )
        };
        let findings: Vec<_> = denied(["p", "q", "r"].into_iter(), host).collect();
        assert!(findings[0].1.starts_with(opening), "{findings:?}");
        let expected = [
            advice.replacen("A probe", "Probe p", 1),
            later("q"),
            later("r"),
        ];
        assert_eq!(findings, expected.map(|message| ("permission", message)));
        assert_eq!(denied(std::iter::empty(), host).count(), 0);
    }
}

#[test]
fn the_driver_texts_are_the_same_on_every_host() {
    let backend = DiscoveryFailure::Backend(DETAIL.into());
    for host in HOSTS {
        for (failure, advice) in [(&backend, BACKEND_ADVICE), (&ambiguous(), AMBIGUOUS_ADVICE)] {
            assert_eq!(finding(failure, host), ("driver", advice.to_owned()));
        }
    }
}

#[test]
fn every_finding_keeps_its_kind_and_ends_with_a_full_stop_on_every_host() {
    for host in HOSTS {
        for failure in every_failure() {
            let (kind, message) = finding(&failure, host);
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
