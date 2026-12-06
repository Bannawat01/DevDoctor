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
