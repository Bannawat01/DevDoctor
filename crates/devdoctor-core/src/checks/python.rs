use crate::{
    catalog::FindingCode,
    model::{Confidence, Finding, FindingSpec, Project, Severity},
    probe::Probe,
};
use std::path::Path;

pub(crate) fn python_findings(path: &Path, project: &Project, probe: &dyn Probe) -> Vec<Finding> {
    if !project.stack.iter().any(|s| s == "Python") {
        return Vec::new();
    }
    let mut findings = Vec::new();
    let version = probe
        .run("python3", &["--version"], None)
        .or_else(|| probe.run("python", &["--version"], None));
    if let Some(version) = version {
        findings.push(Finding::new(FindingSpec {
            code: FindingCode::PythonToolchainOk,
            severity: Severity::Info,
            title: "Python interpreter available",
            component: "Python",
            explanation: version.trim(),
            evidence: Vec::new(),
            confidence: Confidence::Confirmed,
            recommendation: "No action required.",
        }));
    } else {
        findings.push(Finding::new(FindingSpec {
            code: FindingCode::PythonToolchainUnavailable,
            severity: Severity::Warning,
            title: "Python interpreter unavailable",
            component: "Python",
            explanation: "A Python project manifest was detected but neither python3 nor python was found.",
            evidence: vec!["python3/python was not found".into()],
            confidence: Confidence::Confirmed,
            recommendation: "Install Python 3 and ensure `python3` or `python` is on PATH.",
        }));
    }

    let has_local_venv = [".venv", "venv", ".virtualenv"]
        .iter()
        .any(|dir| path.join(dir).is_dir());
    let has_active_venv = probe
        .env_var("VIRTUAL_ENV")
        .is_some_and(|val| !val.trim().is_empty());
    if !has_local_venv && !has_active_venv {
        findings.push(Finding::new(FindingSpec {
            code: FindingCode::PythonVenvMissing,
            severity: Severity::Info,
            title: "Python virtual environment not detected",
            component: "Python",
            explanation: "No local .venv/venv/.virtualenv directory or active VIRTUAL_ENV was detected.",
            evidence: Vec::new(),
            confidence: Confidence::Suspected,
            recommendation: "Create or activate a local virtual environment (for example .venv) for isolated Python dependencies.",
        }));
    }
    findings
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::probe::MockProbe;
    use std::fs;
    use tempfile::tempdir;

    #[test]
    fn python_check_prefers_python3_and_detects_local_venv() {
        let d = tempdir().unwrap();
        fs::create_dir(d.path().join(".venv")).unwrap();
        let probe =
            MockProbe::default().with_output("python3", &["--version"], Some("Python 3.13.1"));
        let project = Project {
            stack: vec!["Python".into()],
            ..Default::default()
        };
        let findings = python_findings(d.path(), &project, &probe);
        assert_eq!(probe.call_count("python3"), 1);
        assert_eq!(probe.call_count("python"), 0);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].code, "PYTHON-TOOLCHAIN-OK");
    }

    #[test]
    fn python_check_falls_back_to_python_and_notes_missing_venv() {
        let d = tempdir().unwrap();
        let probe = MockProbe::default()
            .with_output("python3", &["--version"], None)
            .with_output("python", &["--version"], Some("Python 3.12.7"));
        let project = Project {
            stack: vec!["Python".into()],
            ..Default::default()
        };
        let findings = python_findings(d.path(), &project, &probe);
        assert!(findings.iter().any(|f| f.code == "PYTHON-TOOLCHAIN-OK"));
        assert!(findings.iter().any(|f| f.code == "PYTHON-VENV-001"));
    }

    #[test]
    fn python_check_respects_active_virtual_env_and_missing_interpreter() {
        let d = tempdir().unwrap();
        let mut probe = MockProbe::default()
            .with_output("python3", &["--version"], None)
            .with_output("python", &["--version"], None);
        probe.env_vars.insert("VIRTUAL_ENV".into(), "active".into());
        let project = Project {
            stack: vec!["Python".into()],
            ..Default::default()
        };
        let findings = python_findings(d.path(), &project, &probe);
        assert!(findings.iter().any(|f| f.code == "PYTHON-TOOLCHAIN-001"));
        assert!(!findings.iter().any(|f| f.code == "PYTHON-VENV-001"));
    }
}
