use crate::{
    catalog::FindingCode,
    model::{Confidence, Finding, FindingSpec, Project, Severity},
    probe::Probe,
    project::{ConfigReadError, parse_env_entries, parse_url_host_port, read_config},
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
    let env_path = path.join(".env");
    let example_path = path.join(".env.example");
    if example_path.is_file()
        && let Err(error) = read_config(&example_path)
    {
        findings.push(unreadable_env_finding(".env.example", error));
    }
    if !project.env_example.is_empty() && !env_path.is_file() {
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
    } else if env_path.is_file() {
        match read_config(&env_path) {
            Ok(content) => findings.extend(env_entry_findings(&content, project)),
            Err(error) => findings.push(unreadable_env_finding(".env", error)),
        }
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
    if let Some(url) = &project.redis_url
        && let Some((host, port)) = parse_url_host_port(url)
        && local_database_reachable(&host, port, |addr| probe.tcp_connect(addr)) == Some(false)
    {
        findings.push(Finding::new(FindingSpec {
            code: FindingCode::RedisConnectFailed,
            severity: Severity::Warning,
            title: "Redis endpoint is unreachable",
            component: "Redis",
            explanation: "A read-only TCP connectivity check could not reach the configured local Redis endpoint.",
            evidence: vec![format!("host={host}"), format!("port={port}")],
            confidence: Confidence::Confirmed,
            recommendation: "Start Redis or correct the redacted REDIS_URL endpoint configuration.",
        }));
    }
    findings
}

fn env_entry_findings(content: &str, project: &Project) -> Vec<Finding> {
    let mut findings = Vec::new();
    let entries = parse_env_entries(content);
    if !project.env_example.is_empty() {
        let mut missing_keys = Vec::new();
        for key in &project.env_example {
            if !entries.iter().any(|(present, _)| present == key) && !missing_keys.contains(key) {
                missing_keys.push(key.clone());
            }
        }
        if !missing_keys.is_empty() {
            findings.push(Finding::new(FindingSpec {
                    code: FindingCode::EnvVarMissing,
                    severity: Severity::Warning,
                    title: "Required .env variable is missing",
                    component: "Environment",
                    explanation: ".env is present but omits one or more keys declared in .env.example.",
                    evidence: missing_keys,
                    confidence: Confidence::Confirmed,
                    recommendation: "Add the missing variable keys from .env.example to .env without committing secrets.",
                }));
        }
    }
    let mut placeholder_keys = Vec::new();
    for (key, value) in &entries {
        if is_placeholder_value(value) {
            let item = format!("key={key}");
            if !placeholder_keys.contains(&item) {
                placeholder_keys.push(item);
            }
        }
    }
    if !placeholder_keys.is_empty() {
        findings.push(Finding::new(FindingSpec {
                code: FindingCode::EnvPlaceholderValue,
                severity: Severity::Warning,
                title: ".env contains placeholder values",
                component: "Environment",
                explanation: "One or more .env variables still appear to hold placeholder values; values are withheld.",
                evidence: placeholder_keys,
                confidence: Confidence::Suspected,
                recommendation: "Replace placeholder values in .env with real local configuration without committing secrets.",
            }));
    }
    findings
}

fn unreadable_env_finding(file: &str, error: ConfigReadError) -> Finding {
    Finding::new(FindingSpec {
        code: FindingCode::EnvUnreadable,
        severity: Severity::Warning,
        title: "Environment file could not be read",
        component: "Environment",
        explanation: "The file is not readable UTF-8 text, so its variables were not checked.",
        evidence: vec![format!("file={file}"), format!("reason={}", error.reason())],
        confidence: Confidence::Confirmed,
        recommendation: "Check file permissions and save the file as UTF-8. Windows PowerShell 5.1 redirection can write UTF-16.",
    })
}

fn is_placeholder_value(value: &str) -> bool {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return false;
    }
    if trimmed.starts_with('<') && trimmed.ends_with('>') && trimmed.len() > 2 {
        return true;
    }
    let lower = trimmed.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "changeme"
            | "change_me"
            | "change-me"
            | "replace_me"
            | "replace-me"
            | "replaceme"
            | "todo"
            | "tbd"
            | "fixme"
            | "placeholder"
            | "example"
            | "xxx"
            | "xxxx"
    ) {
        return true;
    }
    if lower.starts_with("your_")
        || lower.starts_with("your-")
        || lower.starts_with("your ")
        || lower.ends_with("_here")
        || lower.ends_with("-here")
    {
        return true;
    }
    [
        "changeme",
        "change_me",
        "change-me",
        "replace_me",
        "replace-me",
    ]
    .iter()
    .any(|token| lower.contains(token))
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

    #[test]
    fn missing_env_keys_emit_env_var_001_without_env_missing_001() {
        let d = tempdir().unwrap();
        fs::write(
            d.path().join(".env.example"),
            "DB_HOST=\nAPI_KEY=\nEXTRA_KEY=\nEXTRA_KEY=\n",
        )
        .unwrap();
        fs::write(d.path().join(".env"), "export DB_HOST=localhost\n").unwrap();
        let project = detect_project(d.path());
        let findings = environment_findings(d.path(), &project, &MockProbe::default());
        assert!(!findings.iter().any(|f| f.code == "ENV-MISSING-001"));
        let missing = findings
            .iter()
            .find(|f| f.code == "ENV-VAR-001")
            .expect("expected ENV-VAR-001");
        assert_eq!(missing.evidence, vec!["API_KEY", "EXTRA_KEY"]);
    }

    #[test]
    fn placeholder_env_values_emit_env_placeholder_001_without_leaking_values() {
        let d = tempdir().unwrap();
        fs::write(
            d.path().join(".env"),
            concat!(
                "A=CHANGE_ME\n",
                "B=your_api_key_here\n",
                "C=<insert-token>\n",
                "DATABASE_URL=postgres://user:replace_me@remote.example.invalid:5432/db\n",
                "E=TODO\n",
            ),
        )
        .unwrap();
        let project = detect_project(d.path());
        let findings = environment_findings(d.path(), &project, &MockProbe::default());
        let placeholder = findings
            .iter()
            .find(|f| f.code == "ENV-PLACEHOLDER-001")
            .expect("expected ENV-PLACEHOLDER-001");
        assert_eq!(
            placeholder.evidence,
            vec!["key=A", "key=B", "key=C", "key=DATABASE_URL", "key=E"]
        );
        let json = serde_json::to_string(&findings).unwrap();
        for secret in [
            "CHANGE_ME",
            "your_api_key_here",
            "<insert-token>",
            "replace_me",
            "TODO",
        ] {
            assert!(
                !json.contains(secret),
                "placeholder value leaked into JSON: {secret}"
            );
        }
    }

    #[test]
    fn non_placeholder_env_values_do_not_false_positive() {
        let d = tempdir().unwrap();
        fs::write(
            d.path().join(".env"),
            concat!(
                "ENDPOINT=https://api.example.invalid\n",
                "OPTIONAL=\n",
                "TOKEN=real-token-123\n",
            ),
        )
        .unwrap();
        let project = detect_project(d.path());
        let findings = environment_findings(d.path(), &project, &MockProbe::default());
        assert!(!findings.iter().any(|f| f.code == "ENV-PLACEHOLDER-001"));
    }

    #[test]
    fn local_redis_unreachable_emits_finding_and_remote_redis_is_skipped() {
        let local = tempdir().unwrap();
        fs::write(
            local.path().join(".env"),
            "REDIS_URL=redis://default:pw@127.0.0.1/0\n",
        )
        .unwrap();
        let project = detect_project(local.path());
        let findings = environment_findings(local.path(), &project, &MockProbe::default());
        assert!(findings.iter().any(|f| f.code == "REDIS-CONNECT-001"));
        assert!(!serde_json::to_string(&findings).unwrap().contains("pw"));

        let remote = tempdir().unwrap();
        fs::write(
            remote.path().join(".env"),
            "REDIS_URL=rediss://default:redis-pass@cache.example.invalid:6380/0\n",
        )
        .unwrap();
        let remote_project = detect_project(remote.path());
        let remote_findings =
            environment_findings(remote.path(), &remote_project, &MockProbe::default());
        assert!(
            !remote_findings
                .iter()
                .any(|f| f.code == "REDIS-CONNECT-001")
        );
        assert!(
            !serde_json::to_string(&remote_project)
                .unwrap()
                .contains("redis-pass")
        );
    }

    #[test]
    fn unreadable_env_files_emit_env_read_001_instead_of_missing_keys() {
        let utf16 = |text: &str, big_endian: bool| -> Vec<u8> {
            std::iter::once(0xfeff_u16)
                .chain(text.encode_utf16())
                .flat_map(|unit| {
                    if big_endian {
                        unit.to_be_bytes()
                    } else {
                        unit.to_le_bytes()
                    }
                })
                .collect()
        };
        let text = "API_KEY=FAKE-SECRET\n";
        for (bytes, reason) in [
            (utf16(text, false), "reason=utf16"),
            (utf16(text, true), "reason=utf16"),
            (utf16(text, false)[2..].to_vec(), "reason=utf16"),
            (b"API_KEY=FAKE-SECRET\xff\n".to_vec(), "reason=not_utf8"),
        ] {
            let d = tempdir().unwrap();
            fs::write(d.path().join(".env.example"), "API_KEY=\n").unwrap();
            fs::write(d.path().join(".env"), bytes).unwrap();
            let project = detect_project(d.path());
            let findings = environment_findings(d.path(), &project, &MockProbe::default());
            assert_eq!(findings.len(), 1, "{findings:?}");
            assert_eq!(findings[0].code, "ENV-READ-001");
            assert_eq!(findings[0].evidence, ["file=.env", reason]);
            assert!(!format!("{findings:?}").contains("FAKE-SECRET"));
        }

        let example = tempdir().unwrap();
        fs::write(example.path().join(".env.example"), utf16(text, false)).unwrap();
        let project = detect_project(example.path());
        let findings = environment_findings(example.path(), &project, &MockProbe::default());
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert_eq!(findings[0].code, "ENV-READ-001");
        assert_eq!(findings[0].evidence[0], "file=.env.example");
    }

    #[test]
    fn only_the_effective_duplicate_value_is_checked_for_placeholders() {
        for (content, expected) in [
            ("API_KEY=changeme\nAPI_KEY=real\n", false),
            ("API_KEY=real\nAPI_KEY=changeme\n", true),
        ] {
            let d = tempdir().unwrap();
            fs::write(d.path().join(".env"), content).unwrap();
            let project = detect_project(d.path());
            let findings = environment_findings(d.path(), &project, &MockProbe::default());
            assert_eq!(
                findings.iter().any(|f| f.code == "ENV-PLACEHOLDER-001"),
                expected
            );
        }
    }
}
