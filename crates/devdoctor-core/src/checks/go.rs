use crate::{
    catalog::FindingCode,
    model::{Confidence, Finding, FindingSpec, Project, Severity},
    probe::Probe,
};

pub(crate) fn go_findings(project: &Project, probe: &dyn Probe) -> Vec<Finding> {
    if !project.stack.iter().any(|s| s == "Go") {
        return Vec::new();
    }
    if let Some(version) = probe.run("go", &["version"], None) {
        vec![Finding::new(FindingSpec {
            code: FindingCode::GoToolchainOk,
            severity: Severity::Info,
            title: "Go toolchain available",
            component: "Go",
            explanation: version.trim(),
            evidence: Vec::new(),
            confidence: Confidence::Confirmed,
            recommendation: "No action required.",
        })]
    } else {
        vec![Finding::new(FindingSpec {
            code: FindingCode::GoToolchainUnavailable,
            severity: Severity::Error,
            title: "Go toolchain unavailable",
            component: "Go",
            explanation: "go.mod was detected but the go executable was not found.",
            evidence: vec!["go was not found".into()],
            confidence: Confidence::Confirmed,
            recommendation: "Install Go and ensure `go` is on PATH.",
        })]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::probe::MockProbe;

    #[test]
    fn go_check_reports_available_and_spawns_once() {
        let probe =
            MockProbe::default().with_output("go", &["version"], Some("go version go1.24.0"));
        let project = Project {
            stack: vec!["Go".into()],
            ..Default::default()
        };
        let findings = go_findings(&project, &probe);
        assert_eq!(probe.call_count("go"), 1);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].code, "GO-TOOLCHAIN-OK");
        assert_eq!(findings[0].explanation, "go version go1.24.0");
    }

    #[test]
    fn go_check_reports_missing_toolchain() {
        let probe = MockProbe::default().with_output("go", &["version"], None);
        let project = Project {
            stack: vec!["Go".into()],
            ..Default::default()
        };
        let findings = go_findings(&project, &probe);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].code, "GO-TOOLCHAIN-001");
        assert_eq!(findings[0].severity, Severity::Error);
    }
}
