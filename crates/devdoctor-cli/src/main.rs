use clap::{Parser, Subcommand};
use devdoctor_core::{
    Report, Severity, diagnose, diagnose_docker, diagnose_environment, diagnose_node,
    diagnose_ports, diagnose_rust, explain,
};
use std::path::PathBuf;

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
    },
    Check {
        area: String,
        #[arg(long)]
        path: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    Explain {
        code: String,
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

fn render_report_and_exit_code(report: &Report, json: bool) -> i32 {
    if json {
        match serde_json::to_string_pretty(report) {
            Ok(serialized) => println!("{serialized}"),
            Err(_) => {
                eprintln!("Failed to serialize diagnostic report");
                return 2;
            }
        }
    } else {
        println!(
            "DevDoctor\nProject: {}\nStack: {}",
            report.project.name,
            if report.project.stack.is_empty() {
                "unknown".into()
            } else {
                report.project.stack.join(" + ")
            }
        );

        let actionable: Vec<_> = report
            .findings
            .iter()
            .filter(|f| matches!(f.severity, Severity::Error | Severity::Warning))
            .collect();
        let informational: Vec<_> = report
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
            if informational.is_empty() {
                println!("\nSummary: {} finding(s)", actionable.len());
            } else {
                println!(
                    "\nSummary: {} finding(s) ({} info check(s))",
                    actionable.len(),
                    informational.len()
                );
            }
        } else if informational.is_empty() {
            println!("\nSummary: healthy");
        } else {
            println!("\nSummary: healthy ({} info check(s))", informational.len());
        }
    }

    if report
        .findings
        .iter()
        .any(|f| matches!(f.severity, Severity::Error | Severity::Warning))
    {
        1
    } else {
        0
    }
}

fn main() {
    let cli = Cli::parse();
    let result = match cli.command.unwrap_or(Command::Doctor {
        path: None,
        json: false,
    }) {
        Command::Doctor { path, json } => match resolve_directory(path) {
            Ok(dir) => render_report_and_exit_code(&diagnose(&dir), json),
            Err(code) => code,
        },
        Command::Check { area, path, json } => {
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
                Ok(dir) => render_report_and_exit_code(&diagnostics(&dir), json),
                Err(code) => code,
            }
        }
        Command::Explain { code } => match explain(&code) {
            Some((t, e)) => {
                println!("{code}: {t}\n{e}");
                0
            }
            None => {
                eprintln!("Unknown finding code: {code}");
                2
            }
        },
    };
    std::process::exit(result)
}
