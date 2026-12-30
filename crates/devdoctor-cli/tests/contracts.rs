use std::{fs, net::TcpListener, process::Command};

fn devdoctor(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_devdoctor"))
        .args(args)
        .output()
        .expect("failed to execute devdoctor binary")
}

#[test]
fn doctor_healthy_directory_exits_zero() {
    let dir = tempfile::tempdir().unwrap();
    let output = devdoctor(&["doctor", "--path", dir.path().to_str().unwrap()]);
    assert_eq!(output.status.code(), Some(0));
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.contains("Summary: healthy"));
}

#[test]
fn doctor_missing_path_exits_two_without_reporting_healthy() {
    let parent = tempfile::tempdir().unwrap();
    let missing = parent.path().join("does-not-exist");
    let output = devdoctor(&["doctor", "--path", missing.to_str().unwrap()]);
    assert_eq!(output.status.code(), Some(2));
    let stdout = String::from_utf8(output.stdout).unwrap();
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(!stdout.contains("Summary: healthy"));
    assert!(stderr.contains("Invalid path"));
}

#[test]
fn doctor_findings_exit_one_with_recommendations_and_json_schema() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join(".env.example"), "API_KEY=\n").unwrap();

    let human = devdoctor(&["doctor", "--path", dir.path().to_str().unwrap()]);
    assert_eq!(human.status.code(), Some(1));
    let stdout = String::from_utf8(human.stdout).unwrap();
    assert!(stdout.contains("ENV-MISSING-001"));
    assert!(stdout.contains("Recommended actions:"));

    let json = devdoctor(&["doctor", "--path", dir.path().to_str().unwrap(), "--json"]);
    assert_eq!(json.status.code(), Some(1));
    let parsed: serde_json::Value = serde_json::from_slice(&json.stdout).unwrap();
    assert!(parsed["project"].is_object());
    assert!(parsed["findings"].is_array());
    assert!(
        parsed["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["code"] == "ENV-MISSING-001")
    );
}

#[test]
fn check_env_dispatches_and_supports_json() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("Cargo.toml"), "[package]\nname='mixed'\n").unwrap();
    fs::write(dir.path().join(".env.example"), "API_KEY=\n").unwrap();

    let human = devdoctor(&["check", "env", "--path", dir.path().to_str().unwrap()]);
    assert_eq!(human.status.code(), Some(1));
    let stdout = String::from_utf8(human.stdout).unwrap();
    assert!(stdout.contains("ENV-MISSING-001"));
    assert!(!stdout.contains("RUST-TOOLCHAIN-"));

    let json = devdoctor(&[
        "check",
        "env",
        "--path",
        dir.path().to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(json.status.code(), Some(1));
    let parsed: serde_json::Value = serde_json::from_slice(&json.stdout).unwrap();
    let findings = parsed["findings"].as_array().unwrap();
    assert!(findings.iter().any(|f| f["code"] == "ENV-MISSING-001"));
    assert!(
        !findings
            .iter()
            .any(|f| f["code"].as_str().unwrap_or("").starts_with("RUST-"))
    );
}

#[test]
fn check_rust_excludes_environment_findings() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("Cargo.toml"), "[package]\nname='mixed'\n").unwrap();
    fs::write(dir.path().join(".env.example"), "API_KEY=\n").unwrap();

    let output = devdoctor(&["check", "rust", "--path", dir.path().to_str().unwrap()]);
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.contains("RUST-TOOLCHAIN-"));
    assert!(!stdout.contains("ENV-MISSING-001"));
}

#[test]
fn check_node_reports_invalid_package_json() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("package.json"), "{invalid").unwrap();

    let output = devdoctor(&["check", "node", "--path", dir.path().to_str().unwrap()]);
    assert_eq!(output.status.code(), Some(1));
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.contains("NODE-CONFIG-001"));
}

#[test]
fn check_ports_and_docker_contracts() {
    let empty = tempfile::tempdir().unwrap();
    assert_eq!(
        devdoctor(&["check", "ports", "--path", empty.path().to_str().unwrap()])
            .status
            .code(),
        Some(0)
    );
    assert_eq!(
        devdoctor(&["check", "docker", "--path", empty.path().to_str().unwrap()])
            .status
            .code(),
        Some(0)
    );

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let occupied = tempfile::tempdir().unwrap();
    fs::write(
        occupied.path().join("compose.yml"),
        format!("services:\n  app:\n    ports:\n      - \"{port}:80\"\n"),
    )
    .unwrap();
    let output = devdoctor(&[
        "check",
        "ports",
        "--path",
        occupied.path().to_str().unwrap(),
    ]);
    assert_eq!(output.status.code(), Some(1));
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.contains("PORT-CONFLICT-001"));
    drop(listener);
}

#[test]
fn check_invalid_area_and_missing_path_exit_two() {
    let dir = tempfile::tempdir().unwrap();
    let invalid = devdoctor(&["check", "invalid", "--path", dir.path().to_str().unwrap()]);
    assert_eq!(invalid.status.code(), Some(2));
    assert!(
        String::from_utf8(invalid.stderr)
            .unwrap()
            .contains("Unknown check area")
    );

    let missing = dir.path().join("missing");
    let bad_path = devdoctor(&["check", "env", "--path", missing.to_str().unwrap()]);
    assert_eq!(bad_path.status.code(), Some(2));
    assert!(
        String::from_utf8(bad_path.stderr)
            .unwrap()
            .contains("Invalid path")
    );
}

#[test]
fn check_env_detects_missing_keys_and_placeholders_without_leaking_values() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(
        dir.path().join(".env.example"),
        "DB_HOST=\nAPI_KEY=\nMISSING_KEY=\n",
    )
    .unwrap();
    fs::write(
        dir.path().join(".env"),
        "DB_HOST=localhost\nAPI_KEY=your_api_key_here\n",
    )
    .unwrap();

    let output = devdoctor(&[
        "check",
        "env",
        "--path",
        dir.path().to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(output.status.code(), Some(1));
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(!stdout.contains("your_api_key_here"));
    let parsed: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    let findings = parsed["findings"].as_array().unwrap();
    assert!(findings.iter().any(|f| f["code"] == "ENV-VAR-001"));
    assert!(findings.iter().any(|f| f["code"] == "ENV-PLACEHOLDER-001"));
}

#[test]
fn explain_handles_known_and_unknown_codes() {
    for code in [
        "RUST-LINKER-001",
        "NODE-TOOLCHAIN-001",
        "POSTGRES-CONNECT-001",
        "NODE-PM-002",
        "ENV-VAR-001",
        "ENV-PLACEHOLDER-001",
        "ENV-READ-001",
    ] {
        let output = devdoctor(&["explain", code]);
        assert_eq!(
            output.status.code(),
            Some(0),
            "expected exit 0 for explain {code}"
        );
        assert!(String::from_utf8(output.stdout).unwrap().starts_with(code));
    }

    let unknown = devdoctor(&["explain", "UNKNOWN-CODE"]);
    assert_eq!(unknown.status.code(), Some(2));
    assert!(
        String::from_utf8(unknown.stderr)
            .unwrap()
            .contains("Unknown finding code")
    );
}

#[test]
fn explain_list_and_missing_argument_contracts() {
    let list = devdoctor(&["explain", "--list"]);
    assert_eq!(list.status.code(), Some(0));
    let stdout = String::from_utf8(list.stdout).unwrap();
    for code in ["RUST-TOOLCHAIN-OK", "ENV-VAR-001", "ENV-PLACEHOLDER-001"] {
        assert!(stdout.contains(code), "missing {code} in --list output");
    }

    let list_json = devdoctor(&["explain", "--list", "--json"]);
    assert_eq!(list_json.status.code(), Some(0));
    let parsed: serde_json::Value = serde_json::from_slice(&list_json.stdout).unwrap();
    let entries = parsed.as_array().expect("expected JSON array");
    assert!(entries.len() >= 19);
    for entry in entries {
        assert!(entry["code"].is_string());
        assert!(entry["title"].is_string());
        assert!(entry["recommendation"].is_string());
    }

    let missing = devdoctor(&["explain"]);
    assert_eq!(missing.status.code(), Some(2));
    assert!(
        String::from_utf8(missing.stderr)
            .unwrap()
            .contains("Missing finding code")
    );
}

#[test]
fn min_severity_filters_findings_and_exit_codes() {
    let rust_dir = tempfile::tempdir().unwrap();
    fs::write(rust_dir.path().join("Cargo.toml"), "[package]\nname='x'\n").unwrap();
    let rust_out = devdoctor(&[
        "doctor",
        "--path",
        rust_dir.path().to_str().unwrap(),
        "--min-severity",
        "warning",
        "--json",
    ]);
    let parsed: serde_json::Value = serde_json::from_slice(&rust_out.stdout).unwrap();
    assert!(
        !parsed["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["code"] == "RUST-TOOLCHAIN-OK")
    );

    let env_dir = tempfile::tempdir().unwrap();
    fs::write(env_dir.path().join(".env.example"), "API_KEY=\n").unwrap();
    let env_out = devdoctor(&[
        "check",
        "env",
        "--path",
        env_dir.path().to_str().unwrap(),
        "--min-severity",
        "error",
        "--json",
    ]);
    assert_eq!(env_out.status.code(), Some(0));
    let env_parsed: serde_json::Value = serde_json::from_slice(&env_out.stdout).unwrap();
    assert!(env_parsed["findings"].as_array().unwrap().is_empty());
}

#[test]
fn min_severity_does_not_print_healthy_when_warnings_are_hidden() {
    let env_dir = tempfile::tempdir().unwrap();
    fs::write(env_dir.path().join(".env.example"), "API_KEY=\n").unwrap();

    let hidden_human = devdoctor(&[
        "check",
        "env",
        "--path",
        env_dir.path().to_str().unwrap(),
        "--min-severity",
        "error",
    ]);
    assert_eq!(hidden_human.status.code(), Some(0));
    let stdout = String::from_utf8(hidden_human.stdout).unwrap();
    assert!(
        !stdout.to_ascii_lowercase().contains("healthy"),
        "must not print healthy when warnings are hidden: {stdout}"
    );
    assert!(stdout.contains('1'), "expected hidden count 1: {stdout}");
    assert!(
        stdout.to_ascii_lowercase().contains("hidden"),
        "expected hidden label: {stdout}"
    );

    let hidden_json = devdoctor(&[
        "check",
        "env",
        "--path",
        env_dir.path().to_str().unwrap(),
        "--min-severity",
        "error",
        "--json",
    ]);
    assert_eq!(hidden_json.status.code(), Some(0));
    let parsed: serde_json::Value = serde_json::from_slice(&hidden_json.stdout).unwrap();
    assert!(parsed["findings"].as_array().unwrap().is_empty());

    let rust_dir = tempfile::tempdir().unwrap();
    fs::write(rust_dir.path().join("Cargo.toml"), "[package]\nname='x'\n").unwrap();
    let info_only = Command::new(env!("CARGO_BIN_EXE_devdoctor"))
        .env_remove("RUSTUP_TOOLCHAIN")
        .args([
            "check",
            "rust",
            "--path",
            rust_dir.path().to_str().unwrap(),
            "--min-severity",
            "warning",
        ])
        .output()
        .expect("failed to execute devdoctor binary");
    assert_eq!(info_only.status.code(), Some(0));
    let info_stdout = String::from_utf8(info_only.stdout).unwrap();
    assert!(
        info_stdout.contains("Summary: healthy"),
        "hiding info only should remain healthy: {info_stdout}"
    );
}

#[test]
fn check_rust_reports_uninstalled_project_toolchain_without_auto_installing() {
    let Ok(before_output) = Command::new("rustup").args(["toolchain", "list"]).output() else {
        return;
    };
    if !before_output.status.success() {
        return;
    }
    let before = String::from_utf8(before_output.stdout).unwrap();

    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("Cargo.toml"), "[package]\nname='x'\n").unwrap();
    fs::write(
        dir.path().join("rust-toolchain.toml"),
        "[toolchain]\nchannel = \"1.10.0\"\n",
    )
    .unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_devdoctor"))
        .env_remove("RUSTUP_TOOLCHAIN")
        .args([
            "check",
            "rust",
            "--path",
            dir.path().to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("failed to execute devdoctor binary");

    let after_output = Command::new("rustup")
        .args(["toolchain", "list"])
        .output()
        .unwrap();
    let after = String::from_utf8(after_output.stdout).unwrap();
    assert_eq!(after, before, "rustup toolchain list changed during test");

    assert_eq!(output.status.code(), Some(1));
    let parsed: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let findings = parsed["findings"].as_array().unwrap();
    let tc = findings
        .iter()
        .find(|f| f["code"] == "RUST-TOOLCHAIN-001")
        .unwrap_or_else(|| panic!("expected RUST-TOOLCHAIN-001: {findings:?}"));
    assert!(
        tc["evidence"]
            .as_array()
            .unwrap()
            .iter()
            .any(|item| item == "project_toolchain=1.10.0"),
        "expected project_toolchain=1.10.0 evidence: {tc:?}"
    );
    assert!(
        tc["recommendation"]
            .as_str()
            .unwrap_or("")
            .contains("rustup toolchain install"),
        "expected rustup toolchain install recommendation: {tc:?}"
    );
    assert!(!findings.iter().any(|f| f["code"] == "RUST-CARGO-001"));
    assert!(!findings.iter().any(|f| f["code"] == "RUST-TOOLCHAIN-OK"));
}
