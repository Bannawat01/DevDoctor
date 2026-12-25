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
