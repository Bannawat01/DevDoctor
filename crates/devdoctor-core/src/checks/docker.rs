use crate::{
    catalog::FindingCode,
    model::{Confidence, Finding, FindingSpec, Project, Severity},
    probe::{COMPOSE_PS_OUTPUT_LIMIT, CommandOutcome, Probe},
    redact::redact_text,
};
use std::{net::IpAddr, path::Path};

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct ComposePortState {
    pub active_ports: Vec<u16>,
    pub incomplete: bool,
}

pub(crate) fn docker_findings(
    path: &Path,
    project: &Project,
    probe: &dyn Probe,
) -> (Vec<Finding>, ComposePortState) {
    if !project.stack.iter().any(|s| s == "Docker") {
        return (Vec::new(), ComposePortState::default());
    }
    let mut findings = Vec::new();
    let mut active_compose_ports = ComposePortState::default();
    if probe.run("docker", &["--version"], None).is_none() {
        findings.push(Finding::new(FindingSpec {
            code: FindingCode::DockerEngineUnavailable,
            severity: Severity::Warning,
            title: "Docker engine unavailable",
            component: "Docker",
            explanation: "Compose configuration exists but Docker engine could not be queried.",
            evidence: Vec::new(),
            confidence: Confidence::Suspected,
            recommendation: "Start Docker Desktop or verify permissions.",
        }));
    } else if !docker_context_is_local(probe) {
        findings.push(Finding::new(FindingSpec {
            code: FindingCode::DockerRemoteContext,
            severity: Severity::Info,
            title: "Remote Docker context was not inspected",
            component: "Docker",
            explanation: "The selected Docker endpoint is not local, so DevDoctor skipped daemon and service inspection.",
            evidence: Vec::new(),
            confidence: Confidence::Confirmed,
            recommendation: "Select a local Docker context if you want DevDoctor to inspect local Compose services.",
        }));
    } else if probe
        .run("docker", &["info", "--format", "{{.ServerVersion}}"], None)
        .is_none()
    {
        findings.push(Finding::new(FindingSpec {
            code: FindingCode::DockerEngineUnavailable,
            severity: Severity::Warning,
            title: "Docker engine unavailable",
            component: "Docker",
            explanation: "Compose configuration exists but Docker engine could not be queried.",
            evidence: Vec::new(),
            confidence: Confidence::Suspected,
            recommendation: "Start Docker Desktop or verify permissions.",
        }));
    } else {
        let (service_findings, published_ports) = docker_compose_diagnostics(path, probe);
        findings.extend(service_findings);
        active_compose_ports = published_ports;
    }
    (findings, active_compose_ports)
}

fn docker_compose_diagnostics(path: &Path, probe: &dyn Probe) -> (Vec<Finding>, ComposePortState) {
    let outcome = probe.run_unredacted(
        "docker",
        &["compose", "ps", "--all", "--format", "json"],
        Some(path),
        COMPOSE_PS_OUTPUT_LIMIT,
    );
    let (output, incomplete) = match outcome {
        CommandOutcome::Success(output) => (output, false),
        CommandOutcome::Truncated(output) => (output, true),
        CommandOutcome::TimedOut => {
            return (
                Vec::new(),
                ComposePortState {
                    active_ports: Vec::new(),
                    incomplete: true,
                },
            );
        }
        CommandOutcome::Failed => return (Vec::new(), ComposePortState::default()),
    };
    let (findings, published_ports) = parse_docker_compose_output(&output);
    let local_ports = if docker_context_is_local(probe) {
        ComposePortState {
            active_ports: published_ports,
            incomplete,
        }
    } else {
        ComposePortState::default()
    };
    (findings, local_ports)
}

pub(crate) fn docker_compose_active_ports(path: &Path, probe: &dyn Probe) -> ComposePortState {
    if !docker_context_is_local(probe) {
        return ComposePortState::default();
    }
    let outcome = probe.run_unredacted(
        "docker",
        &["compose", "ps", "--all", "--format", "json"],
        Some(path),
        COMPOSE_PS_OUTPUT_LIMIT,
    );
    let (output, incomplete) = match outcome {
        CommandOutcome::Success(output) => (output, false),
        CommandOutcome::Truncated(output) => (output, true),
        CommandOutcome::TimedOut => {
            return ComposePortState {
                active_ports: Vec::new(),
                incomplete: true,
            };
        }
        CommandOutcome::Failed => return ComposePortState::default(),
    };
    ComposePortState {
        active_ports: parse_docker_compose_output(&output).1,
        incomplete,
    }
}

pub(crate) fn parse_docker_compose_output(output: &str) -> (Vec<Finding>, Vec<u16>) {
    let mut findings = Vec::new();
    let mut published_ports = Vec::new();
    for line in output.lines() {
        let Ok(container) = serde_json::from_str::<serde_json::Value>(line) else {
            continue;
        };
        let service = container
            .get("Service")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default()
            .trim();
        let state = container
            .get("State")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase();
        let health = container
            .get("Health")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase();
        let exit_code = container
            .get("ExitCode")
            .and_then(serde_json::Value::as_i64);
        if service.is_empty() {
            continue;
        }
        if state == "exited" && exit_code == Some(0) {
            continue;
        }
        if state == "running" {
            if let Some(publishers) = container
                .get("Publishers")
                .and_then(serde_json::Value::as_array)
            {
                for publisher in publishers {
                    let protocol = publisher
                        .get("Protocol")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or_default();
                    let bind_address = publisher
                        .get("URL")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or_default();
                    let Some(port) = publisher
                        .get("PublishedPort")
                        .and_then(serde_json::Value::as_u64)
                        .and_then(|port| u16::try_from(port).ok())
                    else {
                        continue;
                    };
                    if protocol.eq_ignore_ascii_case("tcp")
                        && is_loopback_reachable_bind(bind_address)
                        && !published_ports.contains(&port)
                    {
                        published_ports.push(port);
                    }
                }
            }
            if health != "unhealthy" {
                continue;
            }
        }
        let detail = if health.is_empty() {
            redact_text(&format!("state={state}"))
        } else {
            redact_text(&format!("state={state},health={health}"))
        };
        let mut evidence = vec![redact_text(&format!("service={service}")), detail];
        if state == "exited"
            && let Some(code) = exit_code
        {
            evidence.push(format!("exit_code={code}"));
        }
        findings.push(Finding::new(FindingSpec {
            code: FindingCode::DockerServiceUnhealthy,
            severity: Severity::Warning,
            title: "Docker service is not healthy",
            component: "Docker",
            explanation: "A Compose service is not in a healthy running state.",
            evidence,
            confidence: Confidence::Confirmed,
            recommendation: "Inspect the service logs and configuration; DevDoctor does not restart containers.",
        }));
    }
    (findings, published_ports)
}

fn docker_context_is_local(probe: &dyn Probe) -> bool {
    let endpoint = if let Some(host) = probe.env_var("DOCKER_HOST").filter(|host| !host.is_empty())
    {
        Some(host)
    } else if let Some(context) = probe
        .env_var("DOCKER_CONTEXT")
        .filter(|context| !context.is_empty())
    {
        probe.run(
            "docker",
            &[
                "context",
                "inspect",
                "--format",
                "{{.Endpoints.docker.Host}}",
                context.as_str(),
            ],
            None,
        )
    } else {
        let context = probe.run("docker", &["context", "show"], None);
        let Some(context) = context else {
            return false;
        };
        probe.run(
            "docker",
            &[
                "context",
                "inspect",
                "--format",
                "{{.Endpoints.docker.Host}}",
                context.as_str(),
            ],
            None,
        )
    };
    endpoint.as_deref().is_some_and(is_local_docker_endpoint)
}

fn is_local_docker_endpoint(endpoint: &str) -> bool {
    if endpoint.starts_with("npipe://") || endpoint.starts_with("unix://") {
        return true;
    }
    let Some(authority) = endpoint
        .strip_prefix("tcp://")
        .map(|url| url.split('/').next().unwrap_or(""))
    else {
        return false;
    };
    let host = if authority.starts_with('[') {
        authority
            .split_once(']')
            .map(|(host, _)| host.trim_start_matches('['))
            .unwrap_or_default()
    } else {
        authority
            .rsplit_once(':')
            .map(|(host, _)| host)
            .unwrap_or_default()
    };
    host.eq_ignore_ascii_case("localhost")
        || host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

fn is_loopback_reachable_bind(address: &str) -> bool {
    let trimmed = address.trim().trim_matches(['[', ']']);
    trimmed == "0.0.0.0"
        || trimmed == "::"
        || trimmed.eq_ignore_ascii_case("localhost")
        || trimmed.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::probe::MockProbe;

    #[test]
    fn docker_compose_parser_reports_service_states_and_running_tcp_ports() {
        let output = concat!(
            r#"{"Service":"db","State":"running","Health":"healthy","Publishers":[{"URL":"0.0.0.0","PublishedPort":15432,"Protocol":"tcp"}]}"#,
            "\n",
            r#"{"Service":"api","State":"exited","Health":"","Publishers":null}"#,
            "\n",
            r#"{"Service":"worker","State":"running","Health":"unhealthy","Publishers":[{"URL":"127.0.0.1","PublishedPort":18080,"Protocol":"tcp"}]}"#,
            "\n",
            r#"{"Service":"web","State":"starting","Health":"","Publishers":null}"#,
            "\n",
            r#"{"Service":"cache","State":"created","Health":"","Publishers":null}"#,
            "\n",
            r#"{"Service":"other","State":"running","Health":"","Publishers":[{"URL":"192.0.2.10","PublishedPort":19000,"Protocol":"tcp"},{"URL":"0.0.0.0","PublishedPort":19001,"Protocol":"udp"}]}"#,
            "\nmalformed\n"
        );
        let (findings, active_ports) = parse_docker_compose_output(output);
        assert_eq!(findings.len(), 4);
        assert!(findings.iter().all(|f| f.code == "DOCKER-SERVICE-001"));
        assert!(findings[0].evidence.iter().any(|e| e == "service=api"));
        assert!(findings[1].evidence.iter().any(|e| e == "service=worker"));
        assert!(findings[2].evidence.iter().any(|e| e == "service=web"));
        assert!(findings[3].evidence.iter().any(|e| e == "service=cache"));
        assert_eq!(active_ports, vec![15432, 18080]);
    }

    #[test]
    fn only_local_docker_contexts_suppress_local_port_conflicts() {
        assert!(is_local_docker_endpoint("npipe:////./pipe/docker_engine"));
        assert!(is_local_docker_endpoint("unix:///var/run/docker.sock"));
        assert!(is_local_docker_endpoint("tcp://localhost:2375"));
        assert!(is_local_docker_endpoint("tcp://127.0.0.1:2375"));
        assert!(!is_local_docker_endpoint("tcp://192.0.2.10:2375"));
        assert!(!is_local_docker_endpoint("ssh://docker.example"));
    }

    #[test]
    fn compose_port_suppression_requires_a_loopback_reachable_tcp_bind() {
        assert!(is_loopback_reachable_bind("0.0.0.0"));
        assert!(is_loopback_reachable_bind("127.0.0.1"));
        assert!(is_loopback_reachable_bind("localhost"));
        assert!(is_loopback_reachable_bind("::"));
        assert!(is_loopback_reachable_bind("[::]"));
        assert!(is_loopback_reachable_bind("::1"));
        assert!(is_loopback_reachable_bind("[::1]"));
        assert!(!is_loopback_reachable_bind("192.0.2.10"));
        assert!(!is_loopback_reachable_bind("2001:db8::1"));
    }

    #[test]
    fn remote_docker_context_emits_info_and_skips_daemon_queries() {
        let mut probe =
            MockProbe::default().with_output("docker", &["--version"], Some("Docker 27.0.0"));
        probe
            .env_vars
            .insert("DOCKER_HOST".into(), "tcp://192.0.2.10:2375".into());
        let project = Project {
            stack: vec!["Docker".into()],
            ..Default::default()
        };
        let (findings, ports) = docker_findings(Path::new("."), &project, &probe);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].code, "DOCKER-REMOTE-001");
        assert!(ports.active_ports.is_empty());
        assert!(!ports.incomplete);
    }

    #[test]
    fn docker_host_takes_precedence_over_local_docker_context() {
        let mut probe = MockProbe::default()
            .with_output("docker", &["--version"], Some("Docker 27.0.0"))
            .with_output(
                "docker",
                &[
                    "context",
                    "inspect",
                    "--format",
                    "{{.Endpoints.docker.Host}}",
                    "default",
                ],
                Some("unix:///var/run/docker.sock"),
            )
            .with_output(
                "docker",
                &["info", "--format", "{{.ServerVersion}}"],
                Some("27.0.0"),
            )
            .with_output(
                "docker",
                &["compose", "ps", "--all", "--format", "json"],
                Some(""),
            );
        probe
            .env_vars
            .insert("DOCKER_CONTEXT".into(), "default".into());
        probe
            .env_vars
            .insert("DOCKER_HOST".into(), "tcp://192.0.2.10:2375".into());
        let project = Project {
            stack: vec!["Docker".into()],
            ..Default::default()
        };

        let (findings, ports) = docker_findings(Path::new("."), &project, &probe);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].code, "DOCKER-REMOTE-001");
        assert!(ports.active_ports.is_empty());
        assert!(!ports.incomplete);
        assert!(
            probe.calls.borrow().iter().all(|(prog, args)| {
                !(prog == "docker"
                    && args
                        .first()
                        .is_some_and(|arg| arg == "info" || arg == "compose"))
            }),
            "docker info / compose must not be called when DOCKER_HOST is remote: {:?}",
            probe.calls.borrow()
        );

        probe.calls.borrow_mut().clear();
        let active_ports = docker_compose_active_ports(Path::new("."), &probe);
        assert!(active_ports.active_ports.is_empty());
        assert!(!active_ports.incomplete);
        assert!(
            probe.calls.borrow().iter().all(|(prog, args)| {
                !(prog == "docker" && args.first().is_some_and(|arg| arg == "compose"))
            }),
            "docker compose must not be called when DOCKER_HOST is remote: {:?}",
            probe.calls.borrow()
        );
    }

    #[test]
    fn exited_zero_container_is_not_unhealthy_while_nonzero_and_missing_exit_code_report_evidence()
    {
        let output = concat!(
            r#"{"Service":"migrate","State":"exited","ExitCode":0,"Health":"","Publishers":null}"#,
            "\n",
            r#"{"Service":"worker","State":"exited","ExitCode":137,"Health":"","Publishers":null}"#,
            "\n",
            r#"{"Service":"legacy","State":"exited","Health":"","Publishers":null}"#,
            "\n",
            r#"{"Service":"api","State":"running","ExitCode":0,"Health":"unhealthy","Publishers":null}"#,
        );
        let (findings, _) = parse_docker_compose_output(output);
        assert_eq!(findings.len(), 3, "findings={findings:?}");
        assert_eq!(
            findings[2].evidence,
            ["service=api", "state=running,health=unhealthy"],
            "a running container has no meaningful exit code"
        );
        assert!(
            !findings
                .iter()
                .any(|f| f.evidence.iter().any(|e| e == "service=migrate")),
            "ExitCode=0 container must not trigger DOCKER-SERVICE-001: {findings:?}"
        );
        let worker = findings
            .iter()
            .find(|f| f.evidence.iter().any(|e| e == "service=worker"))
            .expect("expected worker finding");
        assert!(
            worker.evidence.iter().any(|e| e == "exit_code=137"),
            "expected exit_code=137 in {:?}",
            worker.evidence
        );
        let legacy = findings
            .iter()
            .find(|f| f.evidence.iter().any(|e| e == "service=legacy"))
            .expect("expected legacy finding");
        assert!(
            !legacy.evidence.iter().any(|e| e.starts_with("exit_code=")),
            "missing ExitCode must not fabricate exit_code=: {:?}",
            legacy.evidence
        );
    }
}
