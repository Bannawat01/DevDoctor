use crate::{
    catalog::FindingCode,
    model::{Confidence, Finding, FindingSpec, Project, Severity},
    probe::Probe,
    redact::sanitize_path,
};
use std::path::Path;

pub fn resolve_executable(path_entries: &[String], names: &[&str]) -> Vec<String> {
    path_entries
        .iter()
        .flat_map(|entry| {
            names
                .iter()
                .map(move |name| Path::new(entry).join(name).display().to_string())
        })
        .filter(|candidate| Path::new(candidate).is_file())
        .collect()
}

pub fn linker_diagnostic(
    host: &str,
    path_entries: &[String],
    rustc_linker: Option<&str>,
) -> Option<Finding> {
    if !host.contains("windows") {
        return None;
    }
    let candidates = resolve_executable(path_entries, &["link.exe"]);
    let first = candidates.first()?;
    let lower = first.to_ascii_lowercase().replace('\\', "/");
    let suspicious =
        lower.contains("git/usr/bin") || lower.contains("mingw") || lower.contains("msys");
    let mismatch = rustc_linker.is_some_and(|l| l.eq_ignore_ascii_case("gnu")) && !suspicious;
    if suspicious || mismatch {
        Some(Finding::new(FindingSpec {
            code: FindingCode::RustLinkerSuspicious,
            severity: Severity::Warning,
            title: "Suspicious Windows linker resolution",
            component: "PATH",
            explanation: "The first link.exe candidate may not match the Rust target toolchain.",
            evidence: vec![
                format!("first_candidate={}", sanitize_path(first)),
                format!(
                    "candidates={:?}",
                    candidates
                        .iter()
                        .map(|path| sanitize_path(path))
                        .collect::<Vec<_>>()
                ),
                format!("target_linker={rustc_linker:?}"),
            ],
            confidence: Confidence::Suspected,
            recommendation: "Use a matching MSVC or GNU developer environment and verify PATH order.",
        }))
    } else {
        None
    }
}

fn infer_target_linker(target: &str) -> Option<&'static str> {
    let lower = target.to_ascii_lowercase();
    if lower.contains("gnu") {
        Some("gnu")
    } else if lower.contains("msvc") {
        Some("msvc")
    } else {
        None
    }
}

pub(crate) fn rust_findings(project: &Project, probe: &dyn Probe) -> Vec<Finding> {
    if !project.stack.iter().any(|s| s == "Rust") {
        return Vec::new();
    }
    let mut findings = Vec::new();
    if let Some(verbose_version) = probe.run("rustc", &["-vV"], None) {
        let summary = verbose_version
            .lines()
            .next()
            .unwrap_or(&verbose_version)
            .trim();
        findings.push(Finding::new(FindingSpec {
            code: FindingCode::RustToolchainOk,
            severity: Severity::Info,
            title: "Rust compiler available",
            component: "Rust",
            explanation: summary,
            evidence: Vec::new(),
            confidence: Confidence::Confirmed,
            recommendation: "No action required.",
        }));
        let target = verbose_version
            .lines()
            .find_map(|line| line.strip_prefix("host: "))
            .unwrap_or("");
        let target_linker = infer_target_linker(target);
        if let Some(item) = linker_diagnostic(target, &probe.env_path_entries(), target_linker) {
            findings.push(item);
        }
    } else {
        findings.push(Finding::new(FindingSpec {
            code: FindingCode::RustToolchainUnavailable,
            severity: Severity::Error,
            title: "Rust compiler unavailable",
            component: "Rust",
            explanation: "Cargo projects require rustc.",
            evidence: vec!["rustc was not found".into()],
            confidence: Confidence::Confirmed,
            recommendation: "Install Rust with rustup; DevDoctor does not install it.",
        }));
    }

    if probe.run("cargo", &["--version"], None).is_none() {
        findings.push(Finding::new(FindingSpec {
            code: FindingCode::RustCargoUnavailable,
            severity: Severity::Error,
            title: "Cargo unavailable",
            component: "Rust",
            explanation: "Cargo projects require cargo to build and inspect dependencies.",
            evidence: vec!["cargo was not found".into()],
            confidence: Confidence::Confirmed,
            recommendation: "Install Cargo with rustup; DevDoctor does not install it.",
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
    fn linker_shadowing_requires_real_candidate() {
        let d = tempdir().unwrap();
        let git = d.path().join("Git").join("usr").join("bin");
        fs::create_dir_all(&git).unwrap();
        fs::write(git.join("link.exe"), "fake").unwrap();
        let finding = linker_diagnostic(
            "x86_64-pc-windows-msvc",
            &[git.display().to_string()],
            Some("msvc"),
        )
        .unwrap();
        assert_eq!(finding.code, "RUST-LINKER-001");
        assert!(
            linker_diagnostic(
                "x86_64-unknown-linux-gnu",
                &[git.display().to_string()],
                Some("gnu")
            )
            .is_none()
        );
    }

    #[test]
    fn rust_check_spawns_rustc_once_and_wires_gnu_linker_mismatch() {
        let d = tempdir().unwrap();
        let msvc = d.path().join("MSVC").join("bin");
        fs::create_dir_all(&msvc).unwrap();
        fs::write(msvc.join("link.exe"), "fake").unwrap();

        let mut probe = MockProbe::default()
            .with_output(
                "rustc",
                &["-vV"],
                Some("rustc 1.85.0 (test)\nbinary: rustc\nhost: x86_64-pc-windows-gnu\n"),
            )
            .with_output("cargo", &["--version"], Some("cargo 1.85.0"));
        probe.path_entries = vec![msvc.display().to_string()];

        let project = Project {
            stack: vec!["Rust".into()],
            ..Default::default()
        };
        let findings = rust_findings(&project, &probe);
        assert_eq!(probe.call_count("rustc"), 1);
        assert_eq!(probe.call_count("cargo"), 1);
        assert!(
            findings
                .iter()
                .any(|f| f.code == "RUST-TOOLCHAIN-OK" && f.explanation == "rustc 1.85.0 (test)")
        );
        let linker = findings
            .iter()
            .find(|f| f.code == "RUST-LINKER-001")
            .expect("expected GNU/MSVC mismatch warning");
        assert!(
            linker
                .evidence
                .iter()
                .any(|item| item == "target_linker=Some(\"gnu\")")
        );
    }

    #[test]
    fn missing_cargo_emits_rust_cargo_001() {
        let probe = MockProbe::default()
            .with_output(
                "rustc",
                &["-vV"],
                Some("rustc 1.85.0\nhost: x86_64-unknown-linux-gnu\n"),
            )
            .with_output("cargo", &["--version"], None);
        let project = Project {
            stack: vec!["Rust".into()],
            ..Default::default()
        };
        let findings = rust_findings(&project, &probe);
        assert!(findings.iter().any(|f| f.code == "RUST-CARGO-001"));
    }
}
