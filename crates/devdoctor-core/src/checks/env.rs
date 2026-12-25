use crate::{
    catalog::FindingCode,
    model::{Confidence, Finding, FindingSpec, Project, Severity},
    probe::Probe,
    project::parse_url_host_port,
};
use std::{
    net::{IpAddr, SocketAddr},
    path::Path,
};

pub(crate) fn environment_findings(
    path: &Path,
    project: &Project,
    probe: &dyn Probe,
) -> Vec<Finding> {
    let mut findings = Vec::new();
    if !project.env_example.is_empty() && !path.join(".env").is_file() {
        findings.push(Finding::new(FindingSpec {
            code: FindingCode::EnvMissing,
            severity: Severity::Warning,
            title: ".env file is missing",
            component: "Environment",
            explanation: ".env.example declares variables but .env is absent.",
            evidence: project.env_example.clone(),
            confidence: Confidence::Confirmed,
            recommendation: "Create .env from .env.example without committing secrets.",
        }));
    }
    if let Some(url) = &project.database_url {
        let endpoint = parse_url_host_port(url);
        if let Some((host, port)) = endpoint.as_ref()
            && local_database_addresses(host, *port).is_some()
            && !project.compose_db_ports.is_empty()
            && !project.compose_db_ports.contains(port)
        {
            findings.push(Finding::new(FindingSpec {
                code: FindingCode::EnvDatabaseMismatch,
                severity: Severity::Warning,
                title: "DATABASE_URL port does not match Compose",
                component: "PostgreSQL",
                explanation: "The configured database URL uses a host port not published by Compose.",
                evidence: vec![
                    format!("configured_port={port}"),
                    format!("compose_ports={:?}", project.compose_db_ports),
                ],
                confidence: Confidence::Confirmed,
                recommendation: "Align DATABASE_URL with the published PostgreSQL host port.",
            }));
        }
        if let Some((host, port)) = endpoint
            && local_database_reachable(&host, port, |addr| probe.tcp_connect(addr)) == Some(false)
        {
            findings.push(Finding::new(FindingSpec {
                code: FindingCode::PostgresConnectFailed,
                severity: Severity::Warning,
                title: "PostgreSQL endpoint is unreachable",
                component: "PostgreSQL",
                explanation: "A read-only TCP connectivity check could not reach the configured local endpoint.",
                evidence: vec![format!("host={host}"), format!("port={port}")],
                confidence: Confidence::Confirmed,
                recommendation: "Start the database or correct the redacted endpoint configuration.",
            }));
        }
    }
    findings
}

fn local_database_addresses(host: &str, port: u16) -> Option<Vec<SocketAddr>> {
    let host = host.trim_matches(['[', ']']);
    if host.eq_ignore_ascii_case("localhost") || host == "0.0.0.0" {
        return Some(vec![
            SocketAddr::from(([127, 0, 0, 1], port)),
            SocketAddr::from(([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1], port)),
        ]);
    }
    let ip = host.parse::<IpAddr>().ok()?;
    ip.is_loopback().then(|| vec![SocketAddr::new(ip, port)])
}

fn local_database_reachable(
    host: &str,
    port: u16,
    mut connect: impl FnMut(SocketAddr) -> bool,
) -> Option<bool> {
    let addresses = local_database_addresses(host, port)?;
    Some(addresses.into_iter().any(&mut connect))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{probe::MockProbe, project::detect_project};
    use std::fs;
    use tempfile::tempdir;

    #[test]
    fn remote_database_hosts_are_never_resolved_or_probed() {
        assert_eq!(
            local_database_reachable("db.example.invalid", 5432, |_| {
                panic!("remote endpoint must not be probed")
            }),
            None
        );
        let d = tempdir().unwrap();
        fs::write(
            d.path().join(".env"),
            "DATABASE_URL=postgres://user:secret@db.example.invalid:5432/app?token=query-secret\n",
        )
        .unwrap();
        let project = detect_project(d.path());
        let findings = environment_findings(d.path(), &project, &MockProbe::default());
        assert!(findings.iter().all(|f| f.code != "POSTGRES-CONNECT-001"));
        let json = serde_json::to_string(&findings).unwrap();
        assert!(!json.contains("secret"));
        assert!(!json.contains("query-secret"));
    }

    #[test]
    fn localhost_tries_both_loopback_families_without_dns() {
        let mut attempted = Vec::new();
        assert_eq!(
            local_database_reachable("localhost", 5432, |address| {
                attempted.push(address);
                address.is_ipv6()
            }),
            Some(true)
        );
        assert_eq!(attempted.len(), 2);
        assert!(attempted[0].ip().is_ipv4());
        assert!(attempted[1].ip().is_ipv6());
        assert_eq!(local_database_reachable("192.0.2.10", 5432, |_| true), None);
    }

    #[test]
    fn default_port_mismatch_and_unreachable_database_are_reported() {
        let d = tempdir().unwrap();
        fs::write(
            d.path().join("compose.yml"),
            "services:\n  db:\n    ports:\n      - \"15432:5432\"\n",
        )
        .unwrap();
        fs::write(
            d.path().join(".env"),
            "DATABASE_URL=postgres://u:p@localhost/db\n",
        )
        .unwrap();
        let project = detect_project(d.path());
        let findings = environment_findings(d.path(), &project, &MockProbe::default());
        assert!(findings.iter().any(|f| f.code == "ENV-DATABASE-001"));
        assert!(findings.iter().any(|f| f.code == "POSTGRES-CONNECT-001"));
    }
}
