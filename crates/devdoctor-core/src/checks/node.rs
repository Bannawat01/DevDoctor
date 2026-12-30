use crate::{
    catalog::FindingCode,
    model::{Confidence, Finding, FindingSpec, Project, Severity},
    probe::Probe,
    project::read_config,
};
use std::path::Path;

pub(crate) fn node_domain_findings(
    path: &Path,
    project: &Project,
    probe: &dyn Probe,
) -> Vec<Finding> {
    if !project.stack.iter().any(|s| s == "Node") {
        return Vec::new();
    }
    let mut findings = Vec::new();
    let detected_version = probe.run("node", &["--version"], None);
    if detected_version.is_none() {
        findings.push(Finding::new(FindingSpec {
            code: FindingCode::NodeToolchainUnavailable,
            severity: Severity::Warning,
            title: "Node.js unavailable",
            component: "Node",
            explanation: "package.json was detected but node was not found.",
            evidence: Vec::new(),
            confidence: Confidence::Confirmed,
            recommendation: "Install Node.js or use the project's documented runtime.",
        }));
    }
    findings.extend(node_findings_with_version(
        path,
        detected_version.as_deref(),
    ));
    findings
}

fn node_findings_with_version(path: &Path, detected_version: Option<&str>) -> Vec<Finding> {
    let Ok(text) = read_config(&path.join("package.json")) else {
        return Vec::new();
    };
    let Ok(package) = serde_json::from_str::<serde_json::Value>(&text) else {
        return vec![Finding::new(FindingSpec {
            code: FindingCode::NodeConfigInvalid,
            severity: Severity::Warning,
            title: "package.json is invalid",
            component: "Node",
            explanation: "The detected package manifest is not valid JSON.",
            evidence: vec!["file=package.json".into()],
            confidence: Confidence::Confirmed,
            recommendation: "Fix package.json syntax before running the project.",
        })];
    };
    let mut findings = Vec::new();
    if let Some(required) = package
        .get("engines")
        .and_then(|value| value.get("node"))
        .and_then(serde_json::Value::as_str)
        && let Some(actual) = detected_version.and_then(parse_node_version)
        && !node_version_satisfies(actual, required)
    {
        findings.push(Finding::new(FindingSpec {
            code: FindingCode::NodeEngineMismatch,
            severity: Severity::Warning,
            title: "Node.js version does not satisfy engines",
            component: "Node",
            explanation: "The installed Node.js version does not satisfy package.json engines.node.",
            evidence: vec![
                format!("required={required}"),
                format!("detected={}.{}.{}", actual.0, actual.1, actual.2),
            ],
            confidence: Confidence::Confirmed,
            recommendation: "Use a Node.js version that satisfies package.json engines.node.",
        }));
    }

    let locks = [
        ("package-lock.json", "npm"),
        ("npm-shrinkwrap.json", "npm"),
        ("pnpm-lock.yaml", "pnpm"),
        ("yarn.lock", "yarn"),
        ("bun.lock", "bun"),
        ("bun.lockb", "bun"),
    ]
    .into_iter()
    .filter(|(file, _)| path.join(file).is_file())
    .collect::<Vec<_>>();

    if locks.len() > 1 {
        findings.push(Finding::new(FindingSpec {
            code: FindingCode::NodeMultipleLockfiles,
            severity: Severity::Warning,
            title: "Multiple Node lockfiles detected",
            component: "Node",
            explanation: "More than one package manager lockfile is present.",
            evidence: locks
                .iter()
                .map(|(file, _)| format!("lockfile={file}"))
                .collect(),
            confidence: Confidence::Confirmed,
            recommendation: "Keep only the lockfile for the package manager used by this project.",
        }));
    }

    if let Some(declared) = package
        .get("packageManager")
        .and_then(serde_json::Value::as_str)
        .and_then(|value| value.split('@').next())
        && !locks.is_empty()
        && !locks.iter().any(|(_, manager)| *manager == declared)
    {
        findings.push(Finding::new(FindingSpec {
            code: FindingCode::NodePmMismatch,
            severity: Severity::Warning,
            title: "Node package manager does not match lockfile",
            component: "Node",
            explanation: "package.json declares a package manager different from the detected lockfile.",
            evidence: vec![
                format!("declared={declared}"),
                format!(
                    "lockfiles={}",
                    locks
                        .iter()
                        .map(|(_, manager)| *manager)
                        .collect::<Vec<_>>()
                        .join(",")
                ),
            ],
            confidence: Confidence::Confirmed,
            recommendation: "Use the package manager declared by package.json or update the lockfile.",
        }));
    }

    let has_pnp = path.join(".pnp.cjs").is_file() || path.join(".pnp.mjs").is_file();
    if !locks.is_empty()
        && !path.join("node_modules").is_dir()
        && !has_pnp
        && !has_hoisted_node_modules(path)
    {
        findings.push(Finding::new(FindingSpec {
            code: FindingCode::NodeDepsMissing,
            severity: Severity::Warning,
            title: "Node dependencies are not present",
            component: "Node",
            explanation: "A lockfile exists but node_modules is absent; dependencies were not inspected or installed.",
            evidence: vec![format!("package_manager={}", locks[0].1)],
            confidence: Confidence::Suspected,
            recommendation: "Install dependencies using the project package manager; DevDoctor never runs install scripts.",
        }));
    }
    findings
}

fn has_hoisted_node_modules(path: &Path) -> bool {
    let mut current = path.parent();
    for _ in 0..3 {
        let Some(ancestor) = current else {
            break;
        };
        let is_workspace = ancestor.join("package.json").is_file()
            || ancestor.join("pnpm-workspace.yaml").is_file();
        if is_workspace && ancestor.join("node_modules").is_dir() {
            return true;
        }
        current = ancestor.parent();
    }
    false
}

fn parse_node_version(version: &str) -> Option<(u64, u64, u64)> {
    let (major, minor, patch) = parse_version_parts(version)?;
    Some((major, minor.unwrap_or(0), patch.unwrap_or(0)))
}

fn parse_version_parts(raw: &str) -> Option<(u64, Option<u64>, Option<u64>)> {
    let cleaned = raw
        .trim()
        .trim_start_matches('v')
        .split(['-', '+'])
        .next()?;
    let mut parts = cleaned.split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = match parts.next() {
        Some(p) if is_wildcard(p) => None,
        Some(p) => Some(p.parse::<u64>().ok()?),
        None => None,
    };
    let patch = match parts.next() {
        Some(p) if is_wildcard(p) => None,
        Some(p) => Some(p.parse::<u64>().ok()?),
        None => None,
    };
    Some((major, minor, patch))
}

fn is_wildcard(token: &str) -> bool {
    token == "*" || token.eq_ignore_ascii_case("x")
}

fn node_version_satisfies(actual: (u64, u64, u64), constraint: &str) -> bool {
    let trimmed = constraint.trim();
    if trimmed.is_empty() || is_wildcard(trimmed) {
        return true;
    }
    trimmed
        .split("||")
        .any(|branch| matches_and_branch(actual, branch))
}

fn matches_and_branch(actual: (u64, u64, u64), branch: &str) -> bool {
    let tokens = tokenize_comparators(branch);
    if tokens.is_empty() {
        return true;
    }
    tokens
        .into_iter()
        .all(|comp| matches_comparator(actual, &comp))
}

fn tokenize_comparators(branch: &str) -> Vec<String> {
    let raw: Vec<&str> = branch.split_whitespace().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < raw.len() {
        let token = raw[i];
        if i + 2 < raw.len()
            && raw[i + 1] == "-"
            && !matches!(token, ">=" | "<=" | ">" | "<" | "=" | "^" | "~" | "-")
        {
            out.push(format!(">={token}"));
            out.push(format!("<={}", raw[i + 2]));
            i += 3;
        } else if matches!(token, ">=" | "<=" | ">" | "<" | "=" | "^" | "~") && i + 1 < raw.len() {
            out.push(format!("{token}{}", raw[i + 1]));
            i += 2;
        } else {
            out.push(token.to_string());
            i += 1;
        }
    }
    out
}

fn matches_comparator(actual: (u64, u64, u64), comp: &str) -> bool {
    let comp = comp.trim();
    if comp.is_empty() || is_wildcard(comp) {
        return true;
    }
    if let Some(rest) = comp.strip_prefix(">=") {
        let Some((major, minor, patch)) = parse_version_parts(rest) else {
            return true;
        };
        return actual >= (major, minor.unwrap_or(0), patch.unwrap_or(0));
    }
    if let Some(rest) = comp.strip_prefix("<=") {
        let Some((major, minor, patch)) = parse_version_parts(rest) else {
            return true;
        };
        let upper = match (minor, patch) {
            (None, _) => (major, u64::MAX, u64::MAX),
            (Some(m), None) => (major, m, u64::MAX),
            (Some(m), Some(p)) => (major, m, p),
        };
        return actual <= upper;
    }
    if let Some(rest) = comp.strip_prefix('>') {
        let Some((major, minor, patch)) = parse_version_parts(rest) else {
            return true;
        };
        let lower = match (minor, patch) {
            (None, _) => (major.saturating_add(1), 0, 0),
            (Some(m), None) => (major, m.saturating_add(1), 0),
            (Some(m), Some(p)) => return actual > (major, m, p),
        };
        return actual >= lower;
    }
    if let Some(rest) = comp.strip_prefix('<') {
        let Some((major, minor, patch)) = parse_version_parts(rest) else {
            return true;
        };
        return actual < (major, minor.unwrap_or(0), patch.unwrap_or(0));
    }
    if let Some(rest) = comp.strip_prefix('^') {
        let Some((major, minor, patch)) = parse_version_parts(rest) else {
            return true;
        };
        let min = (major, minor.unwrap_or(0), patch.unwrap_or(0));
        let max = if major > 0 {
            (major.saturating_add(1), 0, 0)
        } else if let Some(m) = minor.filter(|&m| m > 0) {
            (0, m.saturating_add(1), 0)
        } else if let Some(p) = patch {
            (0, 0, p.saturating_add(1))
        } else if minor.is_some() {
            (0, 1, 0)
        } else {
            (1, 0, 0)
        };
        return actual >= min && actual < max;
    }
    if let Some(rest) = comp.strip_prefix('~') {
        let Some((major, minor, patch)) = parse_version_parts(rest) else {
            return true;
        };
        let min = (major, minor.unwrap_or(0), patch.unwrap_or(0));
        let max = match minor {
            None => (major.saturating_add(1), 0, 0),
            Some(m) => (major, m.saturating_add(1), 0),
        };
        return actual >= min && actual < max;
    }
    let exact = comp.strip_prefix('=').unwrap_or(comp);
    let Some((major, minor, patch)) = parse_version_parts(exact) else {
        return true;
    };
    match (minor, patch) {
        (None, _) => actual.0 == major,
        (Some(m), None) => actual.0 == major && actual.1 == m,
        (Some(m), Some(p)) => actual == (major, m, p),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::probe::MockProbe;
    use std::fs;
    use tempfile::tempdir;

    #[test]
    fn node_version_parser_handles_common_forms() {
        assert_eq!(parse_node_version("v20.11.1"), Some((20, 11, 1)));
        assert_eq!(parse_node_version("18.19"), Some((18, 19, 0)));
        assert_eq!(parse_node_version("22"), Some((22, 0, 0)));
        assert_eq!(parse_node_version("not-a-version"), None);
    }

    #[test]
    fn node_engine_matcher_supports_ranges_wildcards_and_compound_specs() {
        assert!(node_version_satisfies((20, 11, 1), ">=18"));
        assert!(!node_version_satisfies((16, 20, 0), ">=18"));
        assert!(node_version_satisfies((20, 11, 1), "^20.10.0"));
        assert!(!node_version_satisfies((21, 0, 0), "^20.10.0"));
        assert!(node_version_satisfies((20, 11, 5), "~20.11.0"));
        assert!(!node_version_satisfies((20, 12, 0), "~20.11.0"));
        assert!(node_version_satisfies((20, 5, 0), "20.x"));
        assert!(node_version_satisfies((20, 5, 0), "20.*"));
        assert!(!node_version_satisfies((22, 0, 0), "20.x"));
        assert!(node_version_satisfies((20, 11, 1), "18.x || 20.x"));
        assert!(node_version_satisfies((20, 11, 1), ">= 18 < 22"));
        assert!(!node_version_satisfies((22, 0, 0), ">=18 <22"));
        assert!(node_version_satisfies((20, 0, 0), "20"));
    }

    #[test]
    fn node_engine_matcher_supports_hyphen_ranges() {
        let cases = [
            ("18 - 22", true, true, false),
            ("18.0.0 - 22.17.0", true, false, false),
            ("18 - 22.18", true, true, false),
            ("18.x - 20.x", true, false, false),
            ("v18 - v22", true, true, false),
            ("16 - 18 || 20 - 22", true, true, false),
            ("20 - 21", false, false, false),
        ];
        for (spec, expect_18, expect_22_18, expect_23) in cases {
            assert_eq!(
                node_version_satisfies((18, 0, 0), spec),
                expect_18,
                "spec={spec:?} version=18.0.0"
            );
            assert_eq!(
                node_version_satisfies((22, 18, 0), spec),
                expect_22_18,
                "spec={spec:?} version=22.18.0"
            );
            assert_eq!(
                node_version_satisfies((23, 0, 0), spec),
                expect_23,
                "spec={spec:?} version=23.0.0"
            );
        }
    }

    #[test]
    fn node_diagnostics_are_safe_for_invalid_manifests_and_lockfiles() {
        let d = tempdir().unwrap();
        fs::write(d.path().join("package.json"), "{ invalid").unwrap();
        assert_eq!(
            node_findings_with_version(d.path(), Some("v20.11.0"))[0].code,
            "NODE-CONFIG-001"
        );

        fs::write(d.path().join("package.json"), "{}").unwrap();
        fs::write(d.path().join("package-lock.json"), "{}").unwrap();
        fs::write(d.path().join("pnpm-lock.yaml"), "lockfileVersion: 9").unwrap();
        let findings = node_findings_with_version(d.path(), Some("v20.11.0"));
        assert!(findings.iter().any(|f| f.code == "NODE-PM-001"));
        assert!(findings.iter().any(|f| f.code == "NODE-DEPS-001"));
    }

    #[test]
    fn node_package_manager_mismatch_emits_distinct_code_without_duplicates() {
        let d = tempdir().unwrap();
        fs::write(
            d.path().join("package.json"),
            r#"{"packageManager":"pnpm@9.0.0"}"#,
        )
        .unwrap();
        fs::write(d.path().join("package-lock.json"), "{}").unwrap();
        let findings = node_findings_with_version(d.path(), Some("v20.11.0"));
        assert!(findings.iter().any(|f| f.code == "NODE-PM-002"));
        assert!(!findings.iter().any(|f| f.code == "NODE-PM-001"));

        // Multiple lockfiles where one matches packageManager: emit NODE-PM-001 once, no NODE-PM-002.
        fs::write(d.path().join("pnpm-lock.yaml"), "lockfileVersion: 9").unwrap();
        let findings = node_findings_with_version(d.path(), Some("v20.11.0"));
        assert_eq!(
            findings.iter().filter(|f| f.code == "NODE-PM-001").count(),
            1
        );
        assert!(!findings.iter().any(|f| f.code == "NODE-PM-002"));
    }

    #[test]
    fn node_recognizes_bun_lockfiles_and_avoids_pnp_or_monorepo_false_positives() {
        let bun = tempdir().unwrap();
        fs::write(
            bun.path().join("package.json"),
            r#"{"packageManager":"bun@1.1.0"}"#,
        )
        .unwrap();
        fs::write(bun.path().join("bun.lock"), "{}").unwrap();
        let findings = node_findings_with_version(bun.path(), Some("v20.11.0"));
        assert!(!findings.iter().any(|f| f.code == "NODE-PM-002"));
        assert!(findings.iter().any(|f| f.code == "NODE-DEPS-001"));

        let pnp = tempdir().unwrap();
        fs::write(pnp.path().join("package.json"), "{}").unwrap();
        fs::write(pnp.path().join("yarn.lock"), "").unwrap();
        fs::write(pnp.path().join(".pnp.cjs"), "").unwrap();
        let findings = node_findings_with_version(pnp.path(), Some("v20.11.0"));
        assert!(!findings.iter().any(|f| f.code == "NODE-DEPS-001"));

        let workspace = tempdir().unwrap();
        fs::write(workspace.path().join("package.json"), "{}").unwrap();
        fs::create_dir(workspace.path().join("node_modules")).unwrap();
        let pkg = workspace.path().join("packages").join("app");
        fs::create_dir_all(&pkg).unwrap();
        fs::write(pkg.join("package.json"), "{}").unwrap();
        fs::write(pkg.join("package-lock.json"), "{}").unwrap();
        let findings = node_findings_with_version(&pkg, Some("v20.11.0"));
        assert!(!findings.iter().any(|f| f.code == "NODE-DEPS-001"));
    }

    #[test]
    fn node_domain_spawns_node_once_per_run() {
        let d = tempdir().unwrap();
        fs::write(
            d.path().join("package.json"),
            r#"{"engines":{"node":">=20"}}"#,
        )
        .unwrap();
        let probe = MockProbe::default().with_output("node", &["--version"], Some("v18.19.0"));
        let project = Project {
            stack: vec!["Node".into()],
            ..Default::default()
        };
        let findings = node_domain_findings(d.path(), &project, &probe);
        assert_eq!(probe.call_count("node"), 1);
        assert!(findings.iter().any(|f| f.code == "NODE-ENGINE-001"));
    }
}
