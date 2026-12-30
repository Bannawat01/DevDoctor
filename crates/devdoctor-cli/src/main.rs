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
            if hidden_actionable > 0 && informational.is_empty() {
                println!(
                    "\nSummary: {} finding(s) ({hidden_actionable} hidden by --min-severity)",
                    actionable.len()
                );
            } else if hidden_actionable > 0 {
                println!(
                    "\nSummary: {} finding(s) ({} info check(s), {hidden_actionable} hidden by --min-severity)",
                    actionable.len(),
                    informational.len()
                );
            } else if informational.is_empty() {
                println!("\nSummary: {} finding(s)", actionable.len());
            } else {
                println!(
                    "\nSummary: {} finding(s) ({} info check(s))",
                    actionable.len(),
                    informational.len()
                );
            }
        } else if hidden_actionable > 0 && informational.is_empty() {
            println!("\nSummary: 0 findings shown ({hidden_actionable} hidden by --min-severity)");
        } else if hidden_actionable > 0 {
            println!(
                "\nSummary: 0 findings shown ({} info check(s), {hidden_actionable} hidden by --min-severity)",
                informational.len()
            );
        } else if informational.is_empty() {
            println!("\nSummary: healthy");
        } else {
            println!("\nSummary: healthy ({} info check(s))", informational.len());
        }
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
