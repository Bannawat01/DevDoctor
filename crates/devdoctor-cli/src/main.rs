use clap::{Parser, Subcommand, ValueEnum};
use devdoctor_core::{
    FindingCode, Report, Severity, diagnose, diagnose_docker, diagnose_environment, diagnose_node,
    diagnose_ports, diagnose_rust, explain,
};
use std::path::PathBuf;

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
enum MinSeverity {
    Info,
    Warning,
    Error,
}

impl MinSeverity {
    fn matches(self, severity: &Severity) -> bool {
        match self {
            Self::Info => true,
            Self::Warning => matches!(severity, Severity::Warning | Severity::Error),
            Self::Error => matches!(severity, Severity::Error),
        }
    }
}

#[derive(Parser)]
#[command(
    name = "devdoctor",
    version,
    about = "Local-first developer environment diagnostics"
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    Doctor {
        #[arg(long)]
        path: Option<PathBuf>,
        #[arg(long)]
        json: bool,
        #[arg(long, value_enum, default_value_t = MinSeverity::Info)]
        min_severity: MinSeverity,
    },
    Check {
        area: String,
        #[arg(long)]
        path: Option<PathBuf>,
        #[arg(long)]
        json: bool,
        #[arg(long, value_enum, default_value_t = MinSeverity::Info)]
        min_severity: MinSeverity,
    },
    Explain {
        code: Option<String>,
        #[arg(long)]
        list: bool,
        #[arg(long)]
        json: bool,
    },
}

fn resolve_directory(path: Option<PathBuf>) -> Result<PathBuf, i32> {
    let dir = match path {
        Some(path) => path,
        None => std::env::current_dir().map_err(|_| {
            eprintln!("Invalid path: unable to determine current directory");
            2
        })?,
    };
    if !dir.is_dir() {
        eprintln!("Invalid path: directory does not exist");
        return Err(2);
    }
    Ok(dir)
}

fn format_summary(actionable_len: usize, info_len: usize, hidden_actionable: usize) -> String {
    if actionable_len > 0 {
        match (info_len > 0, hidden_actionable > 0) {
            (false, false) => format!("Summary: {actionable_len} finding(s)"),
            (true, false) => {
                format!("Summary: {actionable_len} finding(s) ({info_len} info check(s))")
            }
            (false, true) => format!(
                "Summary: {actionable_len} finding(s) ({hidden_actionable} hidden by --min-severity)"
            ),
            (true, true) => format!(
                "Summary: {actionable_len} finding(s) ({info_len} info check(s), {hidden_actionable} hidden by --min-severity)"
            ),
        }
    } else if hidden_actionable > 0 {
        if info_len > 0 {
            format!(
                "Summary: 0 findings shown ({info_len} info check(s), {hidden_actionable} hidden by --min-severity)"
            )
        } else {
            format!("Summary: 0 findings shown ({hidden_actionable} hidden by --min-severity)")
        }
    } else if info_len > 0 {
        format!("Summary: healthy ({info_len} info check(s))")
    } else {
        "Summary: healthy".to_string()
    }
}

fn render_report_and_exit_code(report: &Report, json: bool, min_severity: MinSeverity) -> i32 {
    let hidden_actionable = report
        .findings
        .iter()
        .filter(|f| {
            !min_severity.matches(&f.severity)
                && matches!(f.severity, Severity::Error | Severity::Warning)
        })
        .count();
    let filtered = Report {
        project: report.project.clone(),
        findings: report
            .findings
            .iter()
            .filter(|f| min_severity.matches(&f.severity))
            .cloned()
            .collect(),
    };

    if json {
        match serde_json::to_string_pretty(&filtered) {
            Ok(serialized) => println!("{serialized}"),
            Err(_) => {
                eprintln!("Failed to serialize diagnostic report");
                return 2;
            }
        }
    } else {
        println!(
            "DevDoctor\nProject: {}\nStack: {}",
            filtered.project.name,
            if filtered.project.stack.is_empty() {
                "unknown".into()
            } else {
                filtered.project.stack.join(" + ")
            }
        );

        let actionable: Vec<_> = filtered
            .findings
            .iter()
            .filter(|f| matches!(f.severity, Severity::Error | Severity::Warning))
            .collect();
        let informational: Vec<_> = filtered
            .findings
            .iter()
            .filter(|f| matches!(f.severity, Severity::Info))
            .collect();

        for f in &actionable {
            println!("{:?} {}: {}", f.severity, f.code, f.title);
        }
        for f in &informational {
            println!("{:?} {}: {}", f.severity, f.code, f.title);
        }

        if !actionable.is_empty() {
            let mut recommendations = Vec::new();
            for f in &actionable {
                let rec = f.recommendation.trim();
                if !rec.is_empty() && !recommendations.contains(&rec) {
                    recommendations.push(rec);
                }
            }
            if !recommendations.is_empty() {
                println!("\nRecommended actions:");
                for (index, rec) in recommendations.iter().enumerate() {
                    println!("{}. {rec}", index + 1);
                }
            }
        }
        println!(
            "\n{}",
            format_summary(actionable.len(), informational.len(), hidden_actionable)
        );
    }

    if filtered
        .findings
        .iter()
        .any(|f| matches!(f.severity, Severity::Error | Severity::Warning))
    {
        1
    } else {
        0
    }
}

fn handle_explain(code: Option<String>, list: bool, json: bool) -> i32 {
    if list {
        if json {
            let entries: Vec<_> = FindingCode::ALL
                .iter()
                .map(|item| {
                    let (title, recommendation) = item.explanation();
                    serde_json::json!({
                        "code": item.as_str(),
                        "title": title,
                        "recommendation": recommendation,
                    })
                })
                .collect();
            match serde_json::to_string_pretty(&entries) {
                Ok(serialized) => println!("{serialized}"),
                Err(_) => {
                    eprintln!("Failed to serialize finding catalog");
                    return 2;
                }
            }
        } else {
            for item in FindingCode::ALL {
                let (title, _) = item.explanation();
                println!("{}: {title}", item.as_str());
            }
        }
        return 0;
    }

    let Some(code) = code else {
        eprintln!("Missing finding code. Pass a code or use --list.");
        return 2;
    };

    match explain(&code) {
        Some((title, recommendation)) => {
            if json {
                let entry = serde_json::json!({
                    "code": code,
                    "title": title,
                    "recommendation": recommendation,
                });
                match serde_json::to_string_pretty(&entry) {
                    Ok(serialized) => println!("{serialized}"),
                    Err(_) => {
                        eprintln!("Failed to serialize finding explanation");
                        return 2;
                    }
                }
            } else {
                println!("{code}: {title}\n{recommendation}");
            }
            0
        }
        None => {
            eprintln!("Unknown finding code: {code}");
            2
        }
    }
}

fn main() {
    let cli = Cli::parse();
    let result = match cli.command.unwrap_or(Command::Doctor {
        path: None,
        json: false,
        min_severity: MinSeverity::Info,
    }) {
        Command::Doctor {
            path,
            json,
            min_severity,
        } => match resolve_directory(path) {
            Ok(dir) => render_report_and_exit_code(&diagnose(&dir), json, min_severity),
            Err(code) => code,
        },
        Command::Check {
            area,
            path,
            json,
            min_severity,
        } => {
            let diagnostics: fn(&std::path::Path) -> Report = match area
                .to_ascii_lowercase()
                .as_str()
            {
                "rust" => diagnose_rust,
                "node" => diagnose_node,
                "docker" => diagnose_docker,
                "ports" => diagnose_ports,
                "env" => diagnose_environment,
                _ => {
                    eprintln!(
                        "Unknown check area: {area}. Expected one of: rust, node, docker, ports, env"
                    );
                    std::process::exit(2);
                }
            };
            match resolve_directory(path) {
                Ok(dir) => render_report_and_exit_code(&diagnostics(&dir), json, min_severity),
                Err(code) => code,
            }
        }
        Command::Explain { code, list, json } => handle_explain(code, list, json),
    };
    std::process::exit(result)
}

#[cfg(test)]
mod tests {
    use super::format_summary;

    #[test]
    fn summary_keeps_healthy_only_when_no_actionable_findings_are_hidden() {
        assert_eq!(format_summary(0, 0, 0), "Summary: healthy");
        assert_eq!(
            format_summary(0, 2, 0),
            "Summary: healthy (2 info check(s))"
        );
        assert_eq!(
            format_summary(0, 0, 1),
            "Summary: 0 findings shown (1 hidden by --min-severity)"
        );
        assert_eq!(
            format_summary(0, 1, 2),
            "Summary: 0 findings shown (1 info check(s), 2 hidden by --min-severity)"
        );
        assert_eq!(
            format_summary(1, 0, 2),
            "Summary: 1 finding(s) (2 hidden by --min-severity)"
        );
        assert_eq!(
            format_summary(1, 1, 2),
            "Summary: 1 finding(s) (1 info check(s), 2 hidden by --min-severity)"
        );
    }
}
