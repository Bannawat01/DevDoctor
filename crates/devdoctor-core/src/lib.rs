mod catalog;
mod checks;
mod model;
mod port_ownership;
mod probe;
mod project;
mod redact;

pub use catalog::{FindingCode, explain};
pub use checks::rust::{linker_diagnostic, resolve_executable};
pub use model::{Confidence, Finding, Project, Report, Severity};
pub use port_ownership::{OwnershipResult, PortOwner, lookup_tcp_owners};
pub use project::detect_project;
pub use redact::{redact_text, redacted_env};

use checks::{
    docker::{docker_compose_active_ports, docker_findings},
    env::environment_findings,
    go::go_findings,
    node::node_domain_findings,
    ports::port_findings,
    python::python_findings,
    rust::rust_findings,
};
use probe::{Probe, SystemProbe};
use project::detect_project_with_env;
use std::path::Path;

pub(crate) fn diagnose_with_probe(path: &Path, probe: &dyn Probe) -> Report {
    let project = detect_project_with_env(path, &|key| probe.env_var(key));
    let mut findings = rust_findings(path, &project, probe);
    findings.extend(node_domain_findings(path, &project, probe));
    findings.extend(go_findings(&project, probe));
    findings.extend(python_findings(path, &project, probe));
    let (docker_items, active_compose_ports) = docker_findings(path, &project, probe);
    findings.extend(docker_items);
    findings.extend(port_findings(
        &project.compose_ports,
        &active_compose_ports,
        probe,
    ));
    findings.extend(environment_findings(path, &project, probe));
    Report { project, findings }
}

/// Run all read-only diagnostics for a local project directory.
///
/// ```
/// let dir = tempfile::tempdir().unwrap();
/// let report = devdoctor_core::diagnose(dir.path());
/// assert!(report.findings.is_empty());
/// ```
pub fn diagnose(path: &Path) -> Report {
    diagnose_with_probe(path, &SystemProbe)
}

/// Run only Rust toolchain and PATH linker diagnostics.
pub fn diagnose_rust(path: &Path) -> Report {
    let project = detect_project(path);
    let findings = rust_findings(path, &project, &SystemProbe);
    Report { project, findings }
}

/// Run only Node.js toolchain, manifest, lockfile, and dependency diagnostics.
pub fn diagnose_node(path: &Path) -> Report {
    let project = detect_project(path);
    let findings = node_domain_findings(path, &project, &SystemProbe);
    Report { project, findings }
}

/// Run only Go toolchain diagnostics.
pub fn diagnose_go(path: &Path) -> Report {
    let project = detect_project(path);
    let findings = go_findings(&project, &SystemProbe);
    Report { project, findings }
}

/// Run only Python interpreter and virtual environment diagnostics.
pub fn diagnose_python(path: &Path) -> Report {
    let project = detect_project(path);
    let findings = python_findings(path, &project, &SystemProbe);
    Report { project, findings }
}

/// Run only toolchain diagnostics (Rust, Node, Go, Python) without Docker, port, or environment checks.
pub fn diagnose_toolchain(path: &Path) -> Report {
    let project = detect_project(path);
    let mut findings = rust_findings(path, &project, &SystemProbe);
    findings.extend(node_domain_findings(path, &project, &SystemProbe));
    findings.extend(go_findings(&project, &SystemProbe));
    findings.extend(python_findings(path, &project, &SystemProbe));
    Report { project, findings }
}

/// Run only Docker engine, context, and Compose service health diagnostics.
pub fn diagnose_docker(path: &Path) -> Report {
    let project = detect_project(path);
    let (findings, _) = docker_findings(path, &project, &SystemProbe);
    Report { project, findings }
}

/// Run only diagnostics whose findings describe environment configuration or local database/cache endpoints.
///
/// ```
/// let dir = tempfile::tempdir().unwrap();
/// std::fs::write(dir.path().join(".env.example"), "API_KEY=\n").unwrap();
/// let report = devdoctor_core::diagnose_environment(dir.path());
/// assert_eq!(report.findings[0].code, "ENV-MISSING-001");
/// ```
pub fn diagnose_environment(path: &Path) -> Report {
    let project = detect_project(path);
    let findings = environment_findings(path, &project, &SystemProbe);
    Report { project, findings }
}

pub(crate) fn diagnose_ports_with_probe(path: &Path, probe: &dyn Probe) -> Report {
    let project = detect_project_with_env(path, &|key| probe.env_var(key));
    let compose_ports = docker_compose_active_ports(path, probe);
    let findings = port_findings(&project.compose_ports, &compose_ports, probe);
    Report { project, findings }
}

/// Run only diagnostics whose findings describe configured host ports.
pub fn diagnose_ports(path: &Path) -> Report {
    diagnose_ports_with_probe(path, &SystemProbe)
}

#[cfg(test)]
mod tests {
    use super::*;
    use probe::MockProbe;
    use std::fs;
    use tempfile::tempdir;

    #[test]
    fn diagnose_spawns_rustc_and_node_at_most_once_per_run() {
        let d = tempdir().unwrap();
        fs::write(d.path().join("Cargo.toml"), "[package]\nname='x'\n").unwrap();
        fs::write(
            d.path().join("package.json"),
            r#"{"engines":{"node":">=18"}}"#,
        )
        .unwrap();
        let probe = MockProbe::default()
            .with_output(
                "rustc",
                &["-vV"],
                Some("rustc 1.85.0\nhost: x86_64-unknown-linux-gnu\n"),
            )
            .with_output("cargo", &["--version"], Some("cargo 1.85.0"))
            .with_output("node", &["--version"], Some("v20.11.0"));

        let report = diagnose_with_probe(d.path(), &probe);
        assert_eq!(probe.call_count("rustc"), 1);
        assert_eq!(probe.call_count("cargo"), 1);
        assert_eq!(probe.call_count("node"), 1);
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.code == "RUST-TOOLCHAIN-OK")
        );
    }

    #[test]
    fn compose_ports_and_database_mismatch_are_deterministic() {
        let d = tempdir().unwrap();
        fs::write(
            d.path().join("compose.yml"),
            "services:\n  db:\n    ports:\n      - \"15432:5432\"\n",
        )
        .unwrap();
        fs::write(
            d.path().join(".env"),
            "DATABASE_URL=postgres://u:p@127.0.0.1:65432/db\n",
        )
        .unwrap();
        let r = diagnose_with_probe(d.path(), &MockProbe::default());
        assert_eq!(r.project.compose_db_ports, vec![15432]);
        assert!(r.findings.iter().any(|f| f.code == "ENV-DATABASE-001"));
        assert!(r.findings.iter().any(|f| f.code == "POSTGRES-CONNECT-001"));
        let json = serde_json::to_string(&r).unwrap();
        assert!(!json.contains(":p@"));
    }

    #[test]
    fn domain_diagnostics_return_only_the_requested_findings() {
        let d = tempdir().unwrap();
        fs::write(d.path().join("Cargo.toml"), "[package]\nname='x'").unwrap();
        fs::write(d.path().join(".env.example"), "TOKEN=\n").unwrap();
        let environment = diagnose_environment(d.path());
        assert_eq!(environment.findings.len(), 1);
        assert_eq!(environment.findings[0].code, "ENV-MISSING-001");
        assert!(diagnose_ports(d.path()).findings.is_empty());
    }

    #[test]
    fn domain_helpers_stay_scoped_to_their_own_checks() {
        let d = tempdir().unwrap();
        fs::write(d.path().join("Cargo.toml"), "[package]\nname='mixed'").unwrap();
        fs::write(d.path().join(".env.example"), "TOKEN=\n").unwrap();

        let toolchain = diagnose_toolchain(d.path());
        assert!(
            toolchain
                .findings
                .iter()
                .any(|f| f.code.starts_with("RUST-TOOLCHAIN-"))
        );
        assert!(
            !toolchain
                .findings
                .iter()
                .any(|f| f.code == "ENV-MISSING-001")
        );

        let rust = diagnose_rust(d.path());
        assert!(
            rust.findings
                .iter()
                .any(|f| f.code.starts_with("RUST-TOOLCHAIN-"))
        );
        assert!(!rust.findings.iter().any(|f| f.code == "ENV-MISSING-001"));

        assert!(diagnose_node(d.path()).findings.is_empty());
        assert!(diagnose_docker(d.path()).findings.is_empty());

        let node_dir = tempdir().unwrap();
        fs::write(node_dir.path().join("package.json"), "{invalid").unwrap();
        fs::write(node_dir.path().join(".env.example"), "TOKEN=\n").unwrap();
        let node = diagnose_node(node_dir.path());
        assert!(node.findings.iter().any(|f| f.code == "NODE-CONFIG-001"));
        assert!(!node.findings.iter().any(|f| f.code == "ENV-MISSING-001"));
    }

    #[test]
    fn port_diagnostics_detect_an_occupied_configured_port() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let d = tempdir().unwrap();
        fs::write(
            d.path().join("compose.yml"),
            format!("services:\n  app:\n    ports:\n      - \"{port}:80\"\n"),
        )
        .unwrap();
        let report = diagnose_ports(d.path());
        assert_eq!(report.findings.len(), 1);
        assert_eq!(report.findings[0].code, "PORT-CONFLICT-001");
        drop(listener);
    }

    #[cfg(any(windows, target_os = "linux"))]
    #[test]
    fn occupied_port_reports_current_process_owner() {
        let first = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let second = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        for listener in [&first, &second] {
            let port = listener.local_addr().unwrap().port();
            match lookup_tcp_owners(port) {
                OwnershipResult::Owners(owners) => assert!(
                    owners.iter().any(|owner| owner.pid == std::process::id()),
                    "expected current process owner for port {port}, got {owners:?}"
                ),
                other => panic!("ownership lookup unavailable on supported platform: {other:?}"),
            }
        }
        assert!(
            matches!(lookup_tcp_owners(0), OwnershipResult::Owners(owners) if owners.is_empty())
        );
    }

    #[cfg(any(windows, target_os = "linux"))]
    #[test]
    fn occupied_ipv6_port_reports_current_process_owner() {
        let Ok(listener) = std::net::TcpListener::bind("[::1]:0") else {
            return;
        };
        let port = listener.local_addr().unwrap().port();
        match lookup_tcp_owners(port) {
            OwnershipResult::Owners(owners) => assert!(
                owners.iter().any(|owner| owner.pid == std::process::id()),
                "expected current process owner for IPv6 port {port}, got {owners:?}"
            ),
            other => panic!("IPv6 ownership lookup unavailable on supported platform: {other:?}"),
        }
        let d = tempdir().unwrap();
        fs::write(
            d.path().join("compose.yml"),
            format!("services:\n  app:\n    ports:\n      - \"{port}:80\"\n"),
        )
        .unwrap();
        let report = diagnose_ports(d.path());
        let expected_owner = format!("owner_pid={}", std::process::id());
        assert!(report.findings.iter().any(|f| {
            f.code == "PORT-CONFLICT-001"
                && f.evidence
                    .iter()
                    .any(|item| item.starts_with(&expected_owner))
        }));
        drop(listener);
    }

    #[test]
    fn incomplete_compose_output_marks_port_conflicts_suspected_across_doctor_and_ports() {
        use probe::CommandOutcome;

        let d = tempdir().unwrap();
        fs::write(
            d.path().join("compose.yml"),
            "services:\n  db:\n    ports:\n      - \"15432:5432\"\n  api:\n    ports:\n      - \"18080:8080\"\n",
        )
        .unwrap();

        let make_probe = |outcome: CommandOutcome| {
            let mut probe = MockProbe::default()
                .with_output("docker", &["--version"], Some("Docker 27.0.0"))
                .with_output(
                    "docker",
                    &["info", "--format", "{{.ServerVersion}}"],
                    Some("27.0.0"),
                )
                .with_outcome(
                    "docker",
                    &["compose", "ps", "--all", "--format", "json"],
                    outcome,
                );
            probe
                .env_vars
                .insert("DOCKER_HOST".into(), "unix:///var/run/docker.sock".into());
            probe.busy_ports = vec![15432, 18080];
            probe
        };

        // TimedOut: both busy ports are suspected with compose_state=incomplete.
        let timed_out_probe = make_probe(CommandOutcome::TimedOut);
        for report in [
            diagnose_with_probe(d.path(), &timed_out_probe),
            diagnose_ports_with_probe(d.path(), &timed_out_probe),
        ] {
            let conflicts: Vec<_> = report
                .findings
                .iter()
                .filter(|f| f.code == "PORT-CONFLICT-001")
                .collect();
            assert_eq!(conflicts.len(), 2);
            for conflict in conflicts {
                assert_eq!(conflict.severity, Severity::Error);
                assert_eq!(conflict.confidence, Confidence::Suspected);
                assert!(
                    conflict
                        .evidence
                        .iter()
                        .any(|e| e == "compose_state=incomplete")
                );
            }
        }

        // Truncated: complete line keeps 15432 active; missing 18080 is suspected + incomplete.
        let truncated_output = r#"{"Service":"db","State":"running","Health":"healthy","Publishers":[{"URL":"0.0.0.0","PublishedPort":15432,"Protocol":"tcp"}]}"#;
        let truncated_probe = make_probe(CommandOutcome::Truncated(truncated_output.into()));
        for report in [
            diagnose_with_probe(d.path(), &truncated_probe),
            diagnose_ports_with_probe(d.path(), &truncated_probe),
        ] {
            let conflicts: Vec<_> = report
                .findings
                .iter()
                .filter(|f| f.code == "PORT-CONFLICT-001")
                .collect();
            assert_eq!(conflicts.len(), 1);
            assert!(conflicts[0].evidence.iter().any(|e| e == "port=18080"));
            assert_eq!(conflicts[0].severity, Severity::Error);
            assert_eq!(conflicts[0].confidence, Confidence::Suspected);
            assert!(
                conflicts[0]
                    .evidence
                    .iter()
                    .any(|e| e == "compose_state=incomplete")
            );
        }

        // Failed: preserves existing confirmed behavior without compose_state=incomplete.
        let failed_probe = make_probe(CommandOutcome::Failed);
        for report in [
            diagnose_with_probe(d.path(), &failed_probe),
            diagnose_ports_with_probe(d.path(), &failed_probe),
        ] {
            let conflicts: Vec<_> = report
                .findings
                .iter()
                .filter(|f| f.code == "PORT-CONFLICT-001")
                .collect();
            assert_eq!(conflicts.len(), 2);
            for conflict in conflicts {
                assert_eq!(conflict.severity, Severity::Error);
                assert_eq!(conflict.confidence, Confidence::Confirmed);
                assert!(
                    !conflict
                        .evidence
                        .iter()
                        .any(|e| e == "compose_state=incomplete")
                );
            }
        }
    }

    #[cfg(not(any(windows, target_os = "linux")))]
    #[test]
    fn unsupported_platform_ownership_is_explicit() {
        assert_eq!(lookup_tcp_owners(1), OwnershipResult::Unsupported);
    }
}
