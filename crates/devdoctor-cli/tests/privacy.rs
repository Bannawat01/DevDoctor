use std::{fs, process::Command};

#[test]
fn json_report_redacts_database_credentials_and_query_secrets() {
    let project = tempfile::tempdir().unwrap();
    fs::write(
        project.path().join(".env"),
        "DATABASE_URL=postgres://user:password-value@remote.example.invalid:5432/app?token=query-value\n",
    )
    .unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_devdoctor"))
        .args([
            "doctor",
            "--path",
            project.path().to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();

    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(!stdout.contains("password-value"));
    assert!(!stdout.contains("query-value"));
    let report: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(
        report["project"]["database_url"],
        "postgres://<redacted>@remote.example.invalid:5432/app?token=<redacted>"
    );
    assert!(report["findings"].as_array().unwrap().is_empty());
}

#[test]
fn json_report_redacts_database_passwords_with_url_delimiters() {
    for raw_url in [
        "postgres://user:FAKEpa#ss@127.0.0.1:1/db",
        "postgres://user:FAKEpa/ss@127.0.0.1:1/db",
        "postgres://user:FAKEpa?ss@127.0.0.1:1/db",
    ] {
        let project = tempfile::tempdir().unwrap();
        fs::write(
            project.path().join(".env"),
            format!("DATABASE_URL={raw_url}\n"),
        )
        .unwrap();

        let output = Command::new(env!("CARGO_BIN_EXE_devdoctor"))
            .args([
                "doctor",
                "--path",
                project.path().to_str().unwrap(),
                "--json",
            ])
            .output()
            .unwrap();

        assert_eq!(output.status.code(), Some(1), "raw_url={raw_url}");
        let stdout = String::from_utf8(output.stdout).unwrap();
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert!(
            !stdout.contains("FAKEpa"),
            "stdout leaked for {raw_url}: {stdout}"
        );
        assert!(
            !stdout.contains("ss@"),
            "stdout leaked for {raw_url}: {stdout}"
        );
        assert!(
            !stderr.contains("FAKEpa"),
            "stderr leaked for {raw_url}: {stderr}"
        );
        assert!(
            !stderr.contains("ss@"),
            "stderr leaked for {raw_url}: {stderr}"
        );

        let report: serde_json::Value = serde_json::from_str(&stdout).unwrap();
        assert_eq!(
            report["project"]["database_url"], "postgres://<redacted>@127.0.0.1:1/db",
            "raw_url={raw_url}"
        );
        let findings = report["findings"].as_array().unwrap();
        let pg_finding = findings
            .iter()
            .find(|f| f["code"] == "POSTGRES-CONNECT-001")
            .unwrap_or_else(|| panic!("expected POSTGRES-CONNECT-001 for {raw_url}: {stdout}"));
        let evidence = pg_finding["evidence"].as_array().unwrap();
        assert!(evidence.iter().any(|item| item == "host=127.0.0.1"));
        assert!(evidence.iter().any(|item| item == "port=1"));
    }
}

#[test]
fn json_report_redacts_prefixed_query_secrets_and_preserves_sslmode() {
    let project = tempfile::tempdir().unwrap();
    fs::write(
        project.path().join(".env"),
        "DATABASE_URL=postgres://user:FAKEpw@remote.example.invalid:5432/app?access_token=FAKEtok&sslpassword=FAKEssl&sslmode=require\n",
    )
    .unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_devdoctor"))
        .args([
            "doctor",
            "--path",
            project.path().to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();

    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).unwrap();
    for secret in ["FAKEpw", "FAKEtok", "FAKEssl"] {
        assert!(!stdout.contains(secret), "leaked {secret} in {stdout}");
    }
    let report: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(
        report["project"]["database_url"],
        "postgres://<redacted>@remote.example.invalid:5432/app?access_token=<redacted>&sslpassword=<redacted>&sslmode=require"
    );
    assert!(report["findings"].as_array().unwrap().is_empty());
}
