use crate::{
    catalog::FindingCode,
    model::{Confidence, Finding, FindingSpec, Project, Severity},
    probe::Probe,
    project::read_config,
    redact::sanitize_path,
};
use std::{
    fs,
    path::{Path, PathBuf},
};

#[derive(Debug, Clone, PartialEq, Eq)]
enum ToolchainFileState {
    None,
    /// Safe to run in the project. `None` means the file keeps the default channel.
    Safe(Option<String>),
    UnsafeCustomOrInvalid,
}

fn is_safe_channel_name(channel: &str) -> bool {
    !channel.is_empty()
        && channel != "."
        && channel != ".."
        && channel
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

fn parse_toml_toolchain(text: &str) -> ToolchainFileState {
    let Ok(value) = toml::from_str::<toml::Value>(text) else {
        return ToolchainFileState::UnsafeCustomOrInvalid;
    };
    if value.get("path").is_some() {
        return ToolchainFileState::UnsafeCustomOrInvalid;
    }
    let Some(toolchain) = value.get("toolchain").and_then(toml::Value::as_table) else {
        return ToolchainFileState::UnsafeCustomOrInvalid;
    };
    if toolchain.contains_key("path") {
        return ToolchainFileState::UnsafeCustomOrInvalid;
    }
    match toolchain.get("channel") {
        Some(toml::Value::String(channel)) if is_safe_channel_name(channel) => {
            ToolchainFileState::Safe(Some(channel.clone()))
        }
        None if ["components", "targets", "profile"]
            .iter()
            .any(|key| toolchain.contains_key(*key)) =>
        {
            ToolchainFileState::Safe(None)
        }
        _ => ToolchainFileState::UnsafeCustomOrInvalid,
    }
}

fn inspect_toolchain_file(file: &Path, is_toml: bool) -> ToolchainFileState {
    let Ok(text) = read_config(file) else {
        return ToolchainFileState::UnsafeCustomOrInvalid;
    };
    if is_toml {
        return parse_toml_toolchain(&text);
    }
    if let Ok(value) = toml::from_str::<toml::Value>(&text)
        && value.get("toolchain").is_some()
    {
        return parse_toml_toolchain(&text);
    }
    let trimmed = text.trim();
    if !trimmed.contains(['\r', '\n']) && is_safe_channel_name(trimmed) {
        ToolchainFileState::Safe(Some(trimmed.to_string()))
    } else {
        ToolchainFileState::UnsafeCustomOrInvalid
    }
}

fn has_any_toolchain_file(dir: &Path) -> bool {
    ["rust-toolchain.toml", "rust-toolchain"]
        .into_iter()
        .any(|name| fs::symlink_metadata(dir.join(name)).is_ok_and(|meta| !meta.is_dir()))
}

/// Find the toolchain file that applies to a project.
///
/// The parents of a linked directory (Windows junction or symlink) differ from the parents of
/// its target. On Windows rustup follows the path as given, elsewhere the resolved one, so both
/// must be safe before anything runs in the project.
fn detect_project_toolchain_file(project_path: &Path) -> ToolchainFileState {
    let (Ok(given), Ok(resolved)) = (
        std::path::absolute(project_path),
        project_path.canonicalize(),
    ) else {
        return ToolchainFileState::UnsafeCustomOrInvalid;
    };
    let given = nearest_toolchain_file(&given);
    let resolved = nearest_toolchain_file(&resolved);
    if given == ToolchainFileState::UnsafeCustomOrInvalid
        || resolved == ToolchainFileState::UnsafeCustomOrInvalid
    {
        ToolchainFileState::UnsafeCustomOrInvalid
    } else if cfg!(windows) {
        given
    } else {
        resolved
    }
}

fn nearest_toolchain_file(start: &Path) -> ToolchainFileState {
    for dir in start.ancestors() {
        let toml_path = dir.join("rust-toolchain.toml");
        let legacy_path = dir.join("rust-toolchain");
        let has_toml = fs::symlink_metadata(&toml_path).is_ok_and(|meta| !meta.is_dir());
        let has_legacy = fs::symlink_metadata(&legacy_path).is_ok_and(|meta| !meta.is_dir());
        if !has_toml && !has_legacy {
            continue;
        }
        let toml_state = has_toml.then(|| inspect_toolchain_file(&toml_path, true));
        let legacy_state = has_legacy.then(|| inspect_toolchain_file(&legacy_path, false));
        if matches!(toml_state, Some(ToolchainFileState::UnsafeCustomOrInvalid))
            || matches!(
                legacy_state,
                Some(ToolchainFileState::UnsafeCustomOrInvalid)
            )
        {
            return ToolchainFileState::UnsafeCustomOrInvalid;
        }
        if let Some(state) = toml_state.or(legacy_state) {
            return state;
        }
    }
    ToolchainFileState::None
}

fn neutral_command_dir(project_path: &Path) -> PathBuf {
    let project_canon = project_path.canonicalize().ok();
    let mut candidates = Vec::new();
    let temp = std::env::temp_dir();
    if let Ok(canon) = temp.canonicalize() {
        candidates.push(canon);
    }
    candidates.push(temp);
    #[cfg(windows)]
    {
        if let Some(sys_root) = std::env::var_os("SystemRoot") {
            candidates.push(PathBuf::from(sys_root));
        }
        candidates.push(PathBuf::from("C:\\"));
    }
    #[cfg(not(windows))]
    {
        candidates.push(PathBuf::from("/"));
    }
    for candidate in candidates {
        if !candidate.is_dir() {
            continue;
        }
        let canon = candidate
            .canonicalize()
            .unwrap_or_else(|_| candidate.clone());
        let inside_project = project_canon
            .as_ref()
            .is_some_and(|project| canon.starts_with(project));
        if !inside_project && !canon.ancestors().any(has_any_toolchain_file) {
            return candidate;
        }
    }
    std::env::temp_dir()
}

fn parse_rustup_version(output: &str) -> Option<(u64, u64, u64)> {
    let version = output
        .lines()
        .next()?
        .trim()
        .strip_prefix("rustup ")?
        .split_whitespace()
        .next()?;
    let mut parts = version.split(['.', '-', '+']);
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next()?.parse().ok()?;
    let patch = parts.next()?.parse().ok()?;
    Some((major, minor, patch))
}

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
    let host_lower = host.to_ascii_lowercase();
    if !host_lower.contains("windows")
        || host_lower.contains("gnu")
        || rustc_linker.is_some_and(|l| l.eq_ignore_ascii_case("gnu"))
    {
        return None;
    }
    let candidates = resolve_executable(path_entries, &["link.exe"]);
    let first = candidates.first()?;
    let lower = first.to_ascii_lowercase().replace('\\', "/");
    let suspicious =
        lower.contains("git/usr/bin") || lower.contains("mingw") || lower.contains("msys");
    if suspicious {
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

pub(crate) fn rust_findings(path: &Path, project: &Project, probe: &dyn Probe) -> Vec<Finding> {
    if !project.stack.iter().any(|s| s == "Rust") {
        return Vec::new();
    }
    let toolchain_state = detect_project_toolchain_file(path);
    let neutral_dir = matches!(
        toolchain_state,
        ToolchainFileState::UnsafeCustomOrInvalid | ToolchainFileState::Safe(_)
    )
    .then(|| neutral_command_dir(path));

    let (exec_dir, custom_not_executed, safe_channel) = match &toolchain_state {
        ToolchainFileState::None => (path, false, None),
        ToolchainFileState::UnsafeCustomOrInvalid => {
            (neutral_dir.as_deref().unwrap_or(path), true, None)
        }
        ToolchainFileState::Safe(channel) => {
            let neutral = neutral_dir.as_deref().unwrap_or(path);
            let rustup_allows_project = match probe.run("rustup", &["--version"], Some(neutral)) {
                None => true,
                Some(version) => parse_rustup_version(&version).is_some_and(|v| v >= (1, 28, 1)),
            };
            if rustup_allows_project {
                (path, false, Some(channel.as_deref().unwrap_or("default")))
            } else {
                (neutral, false, None)
            }
        }
    };

    let mut findings = Vec::new();
    if let Some(verbose_version) = probe.run("rustc", &["-vV"], Some(exec_dir)) {
        let summary = verbose_version
            .lines()
            .next()
            .unwrap_or(&verbose_version)
            .trim();
        let evidence = if custom_not_executed {
            vec!["project_toolchain=custom_path_not_executed".into()]
        } else {
            Vec::new()
        };
        findings.push(Finding::new(FindingSpec {
            code: FindingCode::RustToolchainOk,
            severity: Severity::Info,
            title: "Rust compiler available",
            component: "Rust",
            explanation: summary,
            evidence,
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
    } else if let (Some(channel), Some(neutral)) = (safe_channel, neutral_dir.as_deref())
        && probe.run("rustc", &["-vV"], Some(neutral)).is_some()
    {
        findings.push(Finding::new(FindingSpec {
            code: FindingCode::RustToolchainUnavailable,
            severity: Severity::Error,
            title: "Project Rust toolchain unavailable",
            component: "Rust",
            explanation: "The Rust toolchain declared by the project is not installed or not usable.",
            evidence: vec![format!("project_toolchain={channel}")],
            confidence: Confidence::Confirmed,
            recommendation: "Install the declared toolchain with `rustup toolchain install` or update the project toolchain file; DevDoctor does not install toolchains.",
        }));
        return findings;
    } else {
        let mut evidence = vec!["rustc was not found".into()];
        if custom_not_executed {
            evidence.push("project_toolchain=custom_path_not_executed".into());
        }
        findings.push(Finding::new(FindingSpec {
            code: FindingCode::RustToolchainUnavailable,
            severity: Severity::Error,
            title: "Rust compiler unavailable",
            component: "Rust",
            explanation: "Cargo projects require rustc.",
            evidence,
            confidence: Confidence::Confirmed,
            recommendation: "Install Rust with rustup; DevDoctor does not install it.",
        }));
    }

    if probe.run("cargo", &["--version"], Some(exec_dir)).is_none() {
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
    fn rust_check_spawns_rustc_once_and_skips_linker_warning_on_gnu_host() {
        let d = tempdir().unwrap();
        let msvc = d.path().join("MSVC").join("bin");
        let git = d.path().join("Git").join("usr").join("bin");
        fs::create_dir_all(&msvc).unwrap();
        fs::create_dir_all(&git).unwrap();
        fs::write(msvc.join("link.exe"), "fake").unwrap();
        fs::write(git.join("link.exe"), "fake").unwrap();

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
        let findings = rust_findings(d.path(), &project, &probe);
        assert_eq!(probe.call_count("rustc"), 1);
        assert_eq!(probe.call_count("cargo"), 1);
        assert!(
            findings
                .iter()
                .any(|f| f.code == "RUST-TOOLCHAIN-OK" && f.explanation == "rustc 1.85.0 (test)")
        );
        assert!(
            !findings.iter().any(|f| f.code == "RUST-LINKER-001"),
            "GNU host must not emit RUST-LINKER-001: {findings:?}"
        );
        assert!(
            linker_diagnostic(
                "x86_64-pc-windows-gnu",
                &[git.display().to_string()],
                Some("gnu")
            )
            .is_none()
        );
    }

    #[test]
    fn custom_toolchain_path_in_toml_runs_in_neutral_dir_and_adds_evidence() {
        let d = tempdir().unwrap();
        fs::write(d.path().join("Cargo.toml"), "[package]\nname='x'\n").unwrap();
        fs::write(
            d.path().join("rust-toolchain.toml"),
            "[toolchain]\npath = \"/opt/custom-rust\"\n",
        )
        .unwrap();

        let probe = MockProbe::default()
            .with_output(
                "rustc",
                &["-vV"],
                Some("rustc 1.99.1\nhost: x86_64-unknown-linux-gnu\n"),
            )
            .with_output("cargo", &["--version"], Some("cargo 1.99.1"));

        let report = crate::diagnose_with_probe(d.path(), &probe);
        let project_canon = d.path().canonicalize().ok();
        for tool in ["rustc", "cargo"] {
            let calls = probe.calls_for(tool);
            assert!(!calls.is_empty(), "expected {tool} call");
            for (_, dir) in calls {
                let dir = dir.expect("custom toolchain must pass an explicit neutral dir");
                assert_ne!(dir, d.path(), "{tool} ran in project dir");
                if let (Some(pc), Ok(dc)) = (&project_canon, dir.canonicalize()) {
                    assert!(!dc.starts_with(pc), "{tool} ran under project dir");
                }
            }
        }
        assert!(
            report
                .findings
                .iter()
                .flat_map(|f| &f.evidence)
                .any(|item| item == "project_toolchain=custom_path_not_executed"),
            "expected custom_path_not_executed evidence: {:?}",
            report.findings
        );
    }

    #[test]
    fn custom_toolchain_in_ancestor_legacy_and_invalid_files_use_neutral_dir() {
        let legacy_path = ["C:", "custom", "rust"].join("\\");
        let cases = [
            (
                "ancestor_toml",
                true,
                "rust-toolchain.toml",
                "[toolchain]\npath = \"/opt/custom-rust\"\n".to_string(),
            ),
            ("legacy_file", false, "rust-toolchain", legacy_path),
            (
                "invalid_toml",
                false,
                "rust-toolchain.toml",
                "not valid toml [[".to_string(),
            ),
        ];

        for (label, in_parent, file_name, content) in cases {
            let root = tempdir().unwrap();
            let project_dir = if in_parent {
                let child = root.path().join("app");
                fs::create_dir_all(&child).unwrap();
                fs::write(root.path().join(file_name), &content).unwrap();
                child
            } else {
                fs::write(root.path().join(file_name), &content).unwrap();
                root.path().to_path_buf()
            };
            fs::write(project_dir.join("Cargo.toml"), "[package]\nname='x'\n").unwrap();

            let probe = MockProbe::default()
                .with_output(
                    "rustc",
                    &["-vV"],
                    Some("rustc 1.99.1\nhost: x86_64-unknown-linux-gnu\n"),
                )
                .with_output("cargo", &["--version"], Some("cargo 1.99.1"));

            let report = crate::diagnose_with_probe(&project_dir, &probe);
            let root_canon = root.path().canonicalize().ok();
            for tool in ["rustc", "cargo"] {
                let calls = probe.calls_for(tool);
                assert!(!calls.is_empty(), "{label}: expected {tool} call");
                for (_, dir) in calls {
                    let dir = dir.unwrap_or_else(|| {
                        panic!("{label}: {tool} must pass an explicit neutral dir")
                    });
                    if let (Some(rc), Ok(dc)) = (&root_canon, dir.canonicalize()) {
                        assert!(
                            !dc.starts_with(rc),
                            "{label}: {tool} ran under unsafe toolchain dir: {dc:?}"
                        );
                    }
                }
            }
            assert!(
                report
                    .findings
                    .iter()
                    .flat_map(|f| &f.evidence)
                    .any(|item| item == "project_toolchain=custom_path_not_executed"),
                "{label}: expected custom_path_not_executed evidence: {:?}",
                report.findings
            );
        }
    }

    #[test]
    fn safe_project_toolchain_runs_in_project_dir_and_reports_uninstalled_channel() {
        let d = tempdir().unwrap();
        fs::write(d.path().join("Cargo.toml"), "[package]\nname='x'\n").unwrap();
        fs::write(
            d.path().join("rust-toolchain.toml"),
            "[toolchain]\nchannel = \"1.10.0\"\n",
        )
        .unwrap();

        let probe = MockProbe::default()
            .with_output("rustup", &["--version"], Some("rustup 1.29.3 (hash date)"))
            .with_output_in_dir("rustc", &["-vV"], Some(d.path()), None)
            .with_output(
                "rustc",
                &["-vV"],
                Some("rustc 1.99.1\nhost: x86_64-unknown-linux-gnu\n"),
            )
            .with_output("cargo", &["--version"], Some("cargo 1.99.1"));

        let report = crate::diagnose_with_probe(d.path(), &probe);
        let tc_finding = report
            .findings
            .iter()
            .find(|f| f.code == "RUST-TOOLCHAIN-001")
            .unwrap_or_else(|| panic!("expected RUST-TOOLCHAIN-001: {:?}", report.findings));
        assert_eq!(tc_finding.severity, Severity::Error);
        assert_eq!(
            tc_finding.explanation,
            "The Rust toolchain declared by the project is not installed or not usable."
        );
        assert!(
            tc_finding
                .evidence
                .iter()
                .any(|item| item == "project_toolchain=1.10.0"),
            "expected project_toolchain=1.10.0: {:?}",
            tc_finding.evidence
        );
        assert!(
            tc_finding
                .recommendation
                .contains("rustup toolchain install"),
            "expected rustup toolchain install recommendation: {}",
            tc_finding.recommendation
        );
        assert!(
            !report.findings.iter().any(|f| f.code == "RUST-CARGO-001"),
            "must not emit RUST-CARGO-001 when project toolchain is missing: {:?}",
            report.findings
        );
    }

    #[test]
    fn old_rustup_falls_back_to_neutral_dir_without_running_in_project() {
        let d = tempdir().unwrap();
        fs::write(d.path().join("Cargo.toml"), "[package]\nname='x'\n").unwrap();
        fs::write(
            d.path().join("rust-toolchain.toml"),
            "[toolchain]\nchannel = \"1.10.0\"\n",
        )
        .unwrap();

        let probe = MockProbe::default()
            .with_output("rustup", &["--version"], Some("rustup 1.27.1 (hash date)"))
            .with_output(
                "rustc",
                &["-vV"],
                Some("rustc 1.99.1\nhost: x86_64-unknown-linux-gnu\n"),
            )
            .with_output("cargo", &["--version"], Some("cargo 1.99.1"));

        let _ = crate::diagnose_with_probe(d.path(), &probe);
        let rustup_calls = probe.calls_for("rustup");
        assert!(!rustup_calls.is_empty(), "expected rustup --version check");
        for (_, dir) in rustup_calls {
            let dir = dir.expect("rustup --version must run in neutral dir");
            assert_ne!(dir, d.path());
        }
        for tool in ["rustc", "cargo"] {
            for (_, dir) in probe.calls_for(tool) {
                let dir = dir.expect("old rustup fallback must use neutral dir");
                assert_ne!(dir, d.path(), "{tool} must not run in project dir");
            }
        }
    }

    #[test]
    fn missing_rustup_allows_running_in_project_dir() {
        let d = tempdir().unwrap();
        fs::write(d.path().join("Cargo.toml"), "[package]\nname='x'\n").unwrap();
        fs::write(
            d.path().join("rust-toolchain.toml"),
            "[toolchain]\nchannel = \"1.85.0\"\n",
        )
        .unwrap();

        let probe = MockProbe::default()
            .with_output("rustup", &["--version"], None)
            .with_output(
                "rustc",
                &["-vV"],
                Some("rustc 1.85.0\nhost: x86_64-unknown-linux-gnu\n"),
            )
            .with_output("cargo", &["--version"], Some("cargo 1.85.0"));

        let _ = crate::diagnose_with_probe(d.path(), &probe);
        for tool in ["rustc", "cargo"] {
            let calls = probe.calls_for(tool);
            assert!(
                calls
                    .iter()
                    .any(|(_, dir)| dir.as_deref() == Some(d.path())),
                "expected {tool} to run in project dir when rustup is absent: {calls:?}"
            );
        }
    }

    #[test]
    fn missing_cargo_emits_rust_cargo_001() {
        let d = tempdir().unwrap();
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
        let findings = rust_findings(d.path(), &project, &probe);
        assert!(findings.iter().any(|f| f.code == "RUST-CARGO-001"));
    }

    fn link_directory(link: &Path, target: &Path) {
        #[cfg(windows)]
        {
            // Unlike a symlink, a junction needs no special privileges.
            let output = std::process::Command::new("cmd")
                .args(["/C", "mklink", "/J"])
                .arg(link)
                .arg(target)
                .output()
                .unwrap();
            assert!(output.status.success(), "mklink failed: {output:?}");
        }
        #[cfg(unix)]
        std::os::unix::fs::symlink(target, link).unwrap();
    }

    fn unlink_directory(link: &Path) {
        // Neither call follows the link, so the target directory is left alone.
        #[cfg(windows)]
        fs::remove_dir(link).unwrap();
        #[cfg(unix)]
        fs::remove_file(link).unwrap();
    }

    fn working_rust_probe() -> MockProbe {
        MockProbe::default()
            .with_output("rustup", &["--version"], Some("rustup 1.29.3 (hash date)"))
            .with_output(
                "rustc",
                &["-vV"],
                Some("rustc 1.99.1\nhost: x86_64-unknown-linux-gnu\n"),
            )
            .with_output("cargo", &["--version"], Some("cargo 1.99.1"))
    }

    #[test]
    fn custom_toolchain_above_a_linked_project_is_not_executed() {
        // rustup looks at the parents of the path it was given, not of the link target.
        for unsafe_parent_is_real in [false, true] {
            let real_parent = tempdir().unwrap();
            let link_parent = tempdir().unwrap();
            let real = real_parent.path().join("app");
            let link = link_parent.path().join("link");
            fs::create_dir(&real).unwrap();
            fs::write(real.join("Cargo.toml"), "[package]\nname='x'\n").unwrap();
            let unsafe_parent = if unsafe_parent_is_real {
                &real_parent
            } else {
                &link_parent
            };
            fs::write(
                unsafe_parent.path().join("rust-toolchain.toml"),
                "[toolchain]\npath = \"/opt/custom-rust\"\n",
            )
            .unwrap();
            link_directory(&link, &real);

            let probe = working_rust_probe();
            let report = crate::diagnose_with_probe(&link, &probe);
            unlink_directory(&link);
            assert!(real.join("Cargo.toml").is_file());

            for tool in ["rustc", "cargo"] {
                let calls = probe.calls_for(tool);
                assert!(!calls.is_empty());
                assert!(
                    calls.iter().all(|(_, dir)| dir.as_deref() != Some(&link)),
                    "{tool} ran in the linked project (real parent unsafe: {unsafe_parent_is_real})"
                );
            }
            assert!(
                report.findings[0]
                    .evidence
                    .iter()
                    .any(|item| item == "project_toolchain=custom_path_not_executed")
            );
        }
    }

    #[test]
    fn toolchain_file_without_channel_or_path_runs_in_project_dir() {
        for (name, content) in [
            (
                "rust-toolchain.toml",
                "[toolchain]\ncomponents = [\"clippy\"]\n",
            ),
            ("rust-toolchain", "[toolchain]\nprofile = \"minimal\"\n"),
        ] {
            let d = tempdir().unwrap();
            fs::write(d.path().join("Cargo.toml"), "[package]\nname='x'\n").unwrap();
            fs::write(d.path().join(name), content).unwrap();
            let probe = working_rust_probe();
            let report = crate::diagnose_with_probe(d.path(), &probe);
            for tool in ["rustc", "cargo"] {
                assert!(
                    probe
                        .calls_for(tool)
                        .iter()
                        .all(|(_, dir)| dir.as_deref() == Some(d.path())),
                    "{name}: {tool} must run in the project"
                );
            }
            assert_eq!(report.findings[0].code, "RUST-TOOLCHAIN-OK");
            assert!(report.findings[0].evidence.is_empty(), "{name}");

            // It may install missing components, so an old rustup must not run in the project.
            let probe = working_rust_probe().with_output(
                "rustup",
                &["--version"],
                Some("rustup 1.27.1 (hash date)"),
            );
            crate::diagnose_with_probe(d.path(), &probe);
            assert!(
                probe
                    .calls_for("rustc")
                    .iter()
                    .all(|(_, dir)| dir.as_deref() != Some(d.path())),
                "{name}: old rustup ran in the project"
            );
        }
    }
}
