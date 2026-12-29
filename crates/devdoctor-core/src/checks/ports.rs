use crate::{
    catalog::FindingCode,
    checks::docker::ComposePortState,
    model::{Confidence, Finding, FindingSpec, Severity},
    port_ownership::OwnershipResult,
    probe::Probe,
};

pub(crate) fn conflicting_compose_ports(
    configured_ports: &[u16],
    active_compose_ports: &[u16],
    mut listener_busy: impl FnMut(u16) -> bool,
) -> Vec<u16> {
    configured_ports
        .iter()
        .copied()
        .filter(|port| !active_compose_ports.contains(port) && listener_busy(*port))
        .collect()
}

pub(crate) fn port_findings(
    configured_ports: &[u16],
    compose_ports: &ComposePortState,
    probe: &dyn Probe,
) -> Vec<Finding> {
    conflicting_compose_ports(configured_ports, &compose_ports.active_ports, |port| {
        probe.tcp_busy(port)
    })
    .into_iter()
    .map(|port| {
        port_finding_with_ownership_and_compose_state(
            port,
            probe.tcp_owners(port),
            compose_ports.incomplete,
        )
    })
    .collect()
}

#[cfg(test)]
pub(crate) fn port_finding_with_ownership(port: u16, ownership: OwnershipResult) -> Finding {
    port_finding_with_ownership_and_compose_state(port, ownership, false)
}

pub(crate) fn port_finding_with_ownership_and_compose_state(
    port: u16,
    ownership: OwnershipResult,
    compose_incomplete: bool,
) -> Finding {
    let mut evidence = vec![format!("port={port}")];
    match ownership {
        OwnershipResult::Owners(owners) if owners.is_empty() => {
            evidence.push("owner=not_identified".into());
        }
        OwnershipResult::Owners(owners) => {
            for owner in owners {
                evidence.push(format!(
                    "owner_pid={},process_name={},executable_path_available={}",
                    owner.pid,
                    owner.process_name.as_deref().unwrap_or("unknown"),
                    owner.executable_path.is_some()
                ));
            }
        }
        OwnershipResult::PermissionDenied => evidence.push("owner=permission_denied".into()),
        OwnershipResult::Unsupported => evidence.push("owner=unsupported_platform".into()),
        OwnershipResult::Unavailable => evidence.push("owner=unavailable".into()),
    }
    let confidence = if compose_incomplete {
        evidence.push("compose_state=incomplete".into());
        Confidence::Suspected
    } else {
        Confidence::Confirmed
    };
    Finding::new(FindingSpec {
        code: FindingCode::PortConflict,
        severity: Severity::Error,
        title: "Host port is occupied",
        component: "Ports",
        explanation: &format!("TCP port {port} accepts a local connection."),
        evidence,
        confidence,
        recommendation: "Stop the conflicting service or change the Compose host port.",
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        checks::docker::parse_docker_compose_output, port_ownership::PortOwner, probe::MockProbe,
    };

    #[test]
    fn own_running_compose_port_is_not_a_conflict_but_external_and_free_ports_are_distinguished() {
        let running = r#"{"Service":"db","State":"running","Health":"healthy","Publishers":[{"URL":"0.0.0.0","PublishedPort":15432,"Protocol":"tcp"}]}"#;
        let (_, active_ports) = parse_docker_compose_output(running);
        assert!(conflicting_compose_ports(&[15432], &active_ports, |_| true).is_empty());

        let stopped = r#"{"Service":"db","State":"exited","Health":"","Publishers":null}"#;
        let (_, active_ports) = parse_docker_compose_output(stopped);
        assert_eq!(
            conflicting_compose_ports(&[15432], &active_ports, |_| true),
            vec![15432]
        );
        assert!(conflicting_compose_ports(&[15432], &active_ports, |_| false).is_empty());
    }

    #[test]
    fn ownership_fallbacks_preserve_port_conflicts() {
        for ownership in [
            OwnershipResult::PermissionDenied,
            OwnershipResult::Unsupported,
            OwnershipResult::Unavailable,
            OwnershipResult::Owners(vec![PortOwner {
                pid: 42,
                process_name: None,
                executable_path: None,
            }]),
        ] {
            let finding = port_finding_with_ownership(5432, ownership);
            assert_eq!(finding.code, "PORT-CONFLICT-001");
            assert_eq!(finding.severity, Severity::Error);
            assert!(finding.evidence.iter().any(|item| item == "port=5432"));
        }
    }

    #[test]
    fn port_findings_never_serialize_full_process_executable_paths() {
        let finding = port_finding_with_ownership(
            15432,
            OwnershipResult::Owners(vec![PortOwner {
                pid: 4242,
                process_name: Some("postgres.exe".into()),
                executable_path: Some(r"C:\Private\User\postgres.exe".into()),
            }]),
        );
        let json = serde_json::to_string(&finding).unwrap();
        assert!(
            json.contains(
                "owner_pid=4242,process_name=postgres.exe,executable_path_available=true"
            )
        );
        assert!(!json.contains("C:\\Private"));
        assert!(!json.contains("User\\postgres.exe"));
    }

    #[test]
    fn port_findings_report_busy_non_compose_port_via_probe() {
        let probe = MockProbe {
            busy_ports: vec![8080],
            owners: OwnershipResult::Owners(vec![PortOwner {
                pid: 77,
                process_name: Some("node".into()),
                executable_path: None,
            }]),
            ..Default::default()
        };
        let findings = port_findings(
            &[8080, 9090],
            &ComposePortState {
                active_ports: vec![9090],
                incomplete: false,
            },
            &probe,
        );
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].code, "PORT-CONFLICT-001");
        assert!(findings[0].evidence.iter().any(|e| e == "port=8080"));
    }
}
