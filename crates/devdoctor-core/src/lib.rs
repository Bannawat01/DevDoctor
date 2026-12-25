#![allow(
    clippy::collapsible_if,
    clippy::too_many_arguments,
    clippy::unnecessary_unwrap
)]
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    env, fs,
    io::Read,
    net::{IpAddr, SocketAddr, TcpStream},
    path::Path,
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

const COMMAND_TIMEOUT: Duration = Duration::from_secs(3);
const COMMAND_OUTPUT_LIMIT: usize = 16 * 1024;

mod port_ownership;
pub use port_ownership::{OwnershipResult, PortOwner, lookup_tcp_owners};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FindingCode {
    RustToolchainOk,
    RustToolchainUnavailable,
    RustLinkerSuspicious,
    NodeToolchainUnavailable,
    NodeEngineMismatch,
    NodeMultipleLockfiles,
    NodePmMismatch,
    NodeDepsMissing,
    NodeConfigInvalid,
    DockerEngineUnavailable,
    DockerRemoteContext,
    DockerServiceUnhealthy,
    PortConflict,
    EnvDatabaseMismatch,
    EnvMissing,
    PostgresConnectFailed,
}

impl FindingCode {
    pub const ALL: &'static [Self] = &[
        Self::RustToolchainOk,
        Self::RustToolchainUnavailable,
        Self::RustLinkerSuspicious,
        Self::NodeToolchainUnavailable,
        Self::NodeEngineMismatch,
        Self::NodeMultipleLockfiles,
        Self::NodePmMismatch,
        Self::NodeDepsMissing,
        Self::NodeConfigInvalid,
        Self::DockerEngineUnavailable,
        Self::DockerRemoteContext,
        Self::DockerServiceUnhealthy,
        Self::PortConflict,
        Self::EnvDatabaseMismatch,
        Self::EnvMissing,
        Self::PostgresConnectFailed,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RustToolchainOk => "RUST-TOOLCHAIN-OK",
            Self::RustToolchainUnavailable => "RUST-TOOLCHAIN-001",
            Self::RustLinkerSuspicious => "RUST-LINKER-001",
            Self::NodeToolchainUnavailable => "NODE-TOOLCHAIN-001",
            Self::NodeEngineMismatch => "NODE-ENGINE-001",
            Self::NodeMultipleLockfiles => "NODE-PM-001",
            Self::NodePmMismatch => "NODE-PM-002",
            Self::NodeDepsMissing => "NODE-DEPS-001",
            Self::NodeConfigInvalid => "NODE-CONFIG-001",
            Self::DockerEngineUnavailable => "DOCKER-ENGINE-001",
            Self::DockerRemoteContext => "DOCKER-REMOTE-001",
            Self::DockerServiceUnhealthy => "DOCKER-SERVICE-001",
            Self::PortConflict => "PORT-CONFLICT-001",
            Self::EnvDatabaseMismatch => "ENV-DATABASE-001",
            Self::EnvMissing => "ENV-MISSING-001",
            Self::PostgresConnectFailed => "POSTGRES-CONNECT-001",
        }
    }

    pub fn from_code(code: &str) -> Option<Self> {
        Self::ALL
            .iter()
            .copied()
            .find(|candidate| candidate.as_str() == code)
    }

    pub const fn explanation(self) -> (&'static str, &'static str) {
        match self {
            Self::RustToolchainOk => (
                "Rust compiler available",
                "No action is required; rerun DevDoctor if the selected toolchain changes.",
            ),
            Self::RustToolchainUnavailable => {
                ("Rust compiler unavailable", "Install Rust with rustup.")
            }
            Self::RustLinkerSuspicious => (
                "Suspicious Windows linker resolution",
                "Use a matching MSVC or GNU developer environment and verify PATH order.",
            ),
            Self::NodeToolchainUnavailable => (
                "Node.js unavailable",
                "Install Node.js or use the project's documented runtime.",
            ),
            Self::NodeEngineMismatch => (
                "Node.js version does not satisfy engines",
                "Use a Node.js version that satisfies package.json engines.node.",
            ),
            Self::NodeMultipleLockfiles => (
                "Multiple Node lockfiles detected",
                "Keep only the lockfile for the package manager used by this project.",
            ),
            Self::NodePmMismatch => (
                "Node package manager does not match lockfile",
                "Use the package manager declared by package.json or update the lockfile.",
            ),
            Self::NodeDepsMissing => (
                "Node dependencies are not present",
                "Install dependencies using the project package manager.",
            ),
            Self::NodeConfigInvalid => (
                "package.json is invalid",
                "Fix package.json syntax before running the project.",
            ),
            Self::DockerEngineUnavailable => (
                "Docker engine unavailable",
                "Start Docker Desktop and retry.",
            ),
            Self::DockerRemoteContext => (
                "Remote Docker context was not inspected",
                "Select a local Docker context if you want DevDoctor to inspect local Compose services.",
            ),
            Self::DockerServiceUnhealthy => (
                "Docker service is not healthy",
                "Inspect the service logs and configuration; DevDoctor does not restart containers.",
            ),
            Self::PortConflict => (
                "Host port is occupied",
                "Stop the conflicting local service or change the host mapping.",
            ),
            Self::EnvDatabaseMismatch => (
                "DATABASE_URL port does not match Compose",
                "Use the published host port.",
            ),
            Self::EnvMissing => (".env file is missing", "Create it from .env.example."),
            Self::PostgresConnectFailed => (
                "PostgreSQL endpoint is unreachable",
                "Start the database or correct the redacted endpoint configuration.",
            ),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "UPPERCASE")]
pub enum Severity {
    Error,
    Warning,
    Info,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Confidence {
    Confirmed,
    Suspected,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub code: String,
    pub severity: Severity,
    pub title: String,
    pub component: String,
    pub explanation: String,
    pub evidence: Vec<String>,
    pub confidence: Confidence,
    pub recommendation: String,
    pub verified: bool,
}
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Project {
    pub path: String,
    pub name: String,
    pub stack: Vec<String>,
    pub files: Vec<String>,
    pub env_example: Vec<String>,
    pub compose_ports: Vec<u16>,
    pub compose_db_ports: Vec<u16>,
    pub database_url: Option<String>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Report {
    pub project: Project,
    pub findings: Vec<Finding>,
}

fn project_name(path: &Path) -> String {
    if let Ok(text) = fs::read_to_string(path.join("Cargo.toml")) {
        if let Ok(manifest) = toml::from_str::<toml::Value>(&text) {
            if let Some(name) = manifest
                .get("package")
                .and_then(|package| package.get("name"))
                .and_then(toml::Value::as_str)
                .filter(|name| !name.trim().is_empty())
            {
                return name.to_string();
            }
        }
    }
    if let Ok(text) = fs::read_to_string(path.join("package.json")) {
        if let Ok(manifest) = serde_json::from_str::<serde_json::Value>(&text) {
            if let Some(name) = manifest
                .get("name")
                .and_then(serde_json::Value::as_str)
                .filter(|name| !name.trim().is_empty())
            {
                return name.to_string();
            }
        }
    }
    path.canonicalize()
        .ok()
        .and_then(|resolved| resolved.file_name().map(|name| name.to_owned()))
        .and_then(|name| name.to_str().map(str::to_owned))
        .or_else(|| {
            path.file_name()
                .and_then(|name| name.to_str())
                .map(str::to_owned)
        })
        .unwrap_or_else(|| "project".into())
}

pub fn detect_project(path: &Path) -> Project {
    let name = project_name(path);
    let mut p = Project {
        path: sanitize_path(&path.display().to_string()),
        name,
        ..Default::default()
    };
    let exists = |f: &str| path.join(f).is_file();
    for (f, s) in [
        ("Cargo.toml", "Rust"),
        ("package.json", "Node"),
        ("compose.yaml", "Docker"),
        ("compose.yml", "Docker"),
        ("docker-compose.yml", "Docker"),
        ("compose.override.yml", "Docker"),
    ] {
        if exists(f) {
            p.files.push(f.into());
            if !p.stack.contains(&s.into()) {
                p.stack.push(s.into())
            }
        }
    }
    let env = path.join(".env.example");
    if env.is_file() {
        p.env_example = read_env_names(&env);
        p.files.push(".env.example".into());
    }
    for f in [
        "compose.yaml",
        "compose.yml",
        "docker-compose.yml",
        "compose.override.yml",
    ] {
        if exists(f) {
            if let Ok(v) = fs::read_to_string(path.join(f)) {
                parse_ports(&v, &mut p);
            }
        }
    }
    if let Ok(v) = fs::read_to_string(path.join(".env")) {
        p.database_url = find_var(&v, "DATABASE_URL").map(|v| redact_url(&v));
    }
    p
}
fn read_env_names(p: &Path) -> Vec<String> {
    fs::read_to_string(p)
        .unwrap_or_default()
        .lines()
        .filter_map(|l| l.split_once('=').map(|(k, _)| k.trim().to_string()))
        .filter(|k| !k.is_empty() && !k.starts_with('#'))
        .collect()
}
fn find_var(s: &str, k: &str) -> Option<String> {
    s.lines().find_map(|l| {
        l.split_once('=')
            .filter(|(a, _)| a.trim() == k)
            .map(|(_, b)| b.trim().trim_matches('"').to_string())
    })
}
fn redact_url(url: &str) -> String {
    let mut redacted = url.to_string();
    if let Some(scheme_end) = redacted.find("://") {
        let authority_start = scheme_end + 3;
        let authority_end = redacted[authority_start..]
            .find(['/', '?', '#'])
            .map_or(redacted.len(), |end| authority_start + end);
        if let Some(at) = redacted[authority_start..authority_end]
            .rfind('@')
            .map(|at| authority_start + at)
        {
            redacted.replace_range(authority_start..at, "<redacted>");
        }
    }
    redact_text(&redacted)
}
fn parse_ports(s: &str, p: &mut Project) {
    let Ok(root) = serde_yaml::from_str::<serde_yaml::Value>(s) else {
        return;
    };
    let Some(services) = root.get("services").and_then(serde_yaml::Value::as_mapping) else {
        return;
    };
    for service in services.values() {
        let Some(ports) = service
            .get("ports")
            .and_then(serde_yaml::Value::as_sequence)
        else {
            continue;
        };
        for port in ports {
            let pair: Option<(String, String)> = if let Some(text) = port.as_str() {
                let fields = text.split(':').collect::<Vec<_>>();
                if fields.len() < 2 {
                    None
                } else {
                    Some((
                        fields[fields.len() - 2].to_string(),
                        fields[fields.len() - 1].to_string(),
                    ))
                }
            } else {
                let host = port.get("published").and_then(port_number);
                let container = port.get("target").and_then(port_number);
                host.zip(container)
                    .map(|(host, container)| (host.to_string(), container.to_string()))
            };
            let Some((host, container)) = pair else {
                continue;
            };
            let (Ok(host), Ok(container)) =
                (host.trim().parse::<u16>(), container.trim().parse::<u16>())
            else {
                continue;
            };
            if !p.compose_ports.contains(&host) {
                p.compose_ports.push(host);
            }
            if container == 5432 && !p.compose_db_ports.contains(&host) {
                p.compose_db_ports.push(host);
            }
        }
    }
}

fn port_number(value: &serde_yaml::Value) -> Option<u16> {
    value
        .as_u64()
        .and_then(|port| u16::try_from(port).ok())
        .or_else(|| value.as_str()?.parse().ok())
}
fn parse_url_host_port(url: &str) -> Option<(String, u16)> {
    let authority = url.split("//").nth(1)?.split('/').next()?;
    let authority = authority.rsplit_once('@').map_or(authority, |(_, a)| a);
    let (host, port) = authority.rsplit_once(':')?;
    Some((
        host.trim_matches(['[', ']']).to_string(),
        port.parse().ok()?,
    ))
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
        Some(finding(
            FindingCode::RustLinkerSuspicious,
            Severity::Warning,
            "Suspicious Windows linker resolution",
            "PATH",
            "The first link.exe candidate may not match the Rust target toolchain.",
            vec![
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
            Confidence::Suspected,
            "Use a matching MSVC or GNU developer environment and verify PATH order.",
        ))
    } else {
        None
    }
}
pub fn redact_text(input: &str) -> String {
    let mut out = input.to_string();
    let keys = [
        "password", "api_key", "apikey", "secret", "token", "auth", "pass",
    ];
    let delimiters = ['?', '&', ';', ',', ' ', '\r', '\n', '"', '\''];
    let mut pos = 0;
    while pos < out.len() {
        let lower = out[pos..].to_ascii_lowercase();
        let next = keys
            .iter()
            .filter_map(|key| lower.find(&format!("{key}=")).map(|at| (at, *key)))
            .filter(|(at, _)| {
                *at == 0
                    || out
                        .as_bytes()
                        .get(pos + at - 1)
                        .is_some_and(|byte| delimiters.contains(&char::from(*byte)))
            })
            .min_by_key(|(at, _)| *at);
        let Some((offset, key)) = next else { break };
        let key_start = pos + offset;
        let mut value_start = key_start + key.len() + 1;
        let quote = out[value_start..]
            .chars()
            .next()
            .filter(|c| matches!(c, '\'' | '"'));
        if quote.is_some() {
            value_start += 1;
        }
        let end = if let Some(quote) = quote {
            out[value_start..]
                .find(quote)
                .map_or(out.len(), |end| value_start + end)
        } else {
            out[value_start..]
                .find(delimiters)
                .map_or(out.len(), |end| value_start + end)
        };
        out.replace_range(value_start..end, "<redacted>");
        pos = value_start + "<redacted>".len();
    }
    out
}

fn sanitize_path(path: &str) -> String {
    let home = env::var_os("USERPROFILE")
        .or_else(|| env::var_os("HOME"))
        .and_then(|home| home.into_string().ok());
    home.map_or_else(|| path.to_string(), |home| sanitize_path_under(path, &home))
}

fn sanitize_path_under(path: &str, home: &str) -> String {
    let path_prefix = path.get(..home.len());
    if path_prefix.is_some_and(|prefix| prefix.eq_ignore_ascii_case(home))
        && path
            .get(home.len()..)
            .is_some_and(|tail| tail.starts_with('/') || tail.starts_with('\\'))
    {
        format!("~{}", &path[home.len()..])
    } else if path.eq_ignore_ascii_case(home) {
        "~".into()
    } else {
        path.into()
    }
}

fn local_database_addresses(host: &str, port: u16) -> Option<Vec<SocketAddr>> {
    let host = host.trim_matches(['[', ']']);
    if host.eq_ignore_ascii_case("localhost") || host == "0.0.0.0" {
        return Some(vec![
            SocketAddr::from(([127, 0, 0, 1], port)),
            SocketAddr::from(([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1], port)),
        ]);
    }
    let ip = host.parse::<IpAddr>().ok()?;
    ip.is_loopback().then(|| vec![SocketAddr::new(ip, port)])
}

fn local_database_reachable(
    host: &str,
    port: u16,
    mut connect: impl FnMut(SocketAddr) -> bool,
) -> Option<bool> {
    let addresses = local_database_addresses(host, port)?;
    Some(addresses.into_iter().any(&mut connect))
}

fn probe_local_database(host: &str, port: u16) -> Option<bool> {
    local_database_reachable(host, port, |address| {
        TcpStream::connect_timeout(&address, Duration::from_millis(250)).is_ok()
    })
}

fn cmd(program: &str, args: &[&str]) -> Option<String> {
    cmd_in_dir(program, args, None)
}

fn cmd_in_dir(program: &str, args: &[&str], dir: Option<&Path>) -> Option<String> {
    let mut command = Command::new(program);
    command
        .args(args)
        .current_dir(dir.unwrap_or_else(|| Path::new(".")));
    run_command(&mut command, COMMAND_TIMEOUT, COMMAND_OUTPUT_LIMIT)
}

fn run_command(command: &mut Command, timeout: Duration, output_limit: usize) -> Option<String> {
    let mut child = command
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let mut stdout = child.stdout.take()?;
    let reader = thread::spawn(move || {
        let mut captured = Vec::with_capacity(output_limit.min(4096));
        let mut buffer = [0_u8; 4096];
        loop {
            let read = stdout.read(&mut buffer).ok()?;
            if read == 0 {
                break;
            }
            let remaining = output_limit.saturating_sub(captured.len());
            captured.extend_from_slice(&buffer[..read.min(remaining)]);
        }
        Some(captured)
    });
    let deadline = Instant::now() + timeout;
    let mut timed_out = false;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(20)),
            _ => {
                timed_out = true;
                let _ = child.kill();
                break child.wait().ok();
            }
        }
    };
    let output = reader.join().ok()??;
    if timed_out || !status.is_some_and(|status| status.success()) {
        return None;
    }
    let output = redact_text(String::from_utf8_lossy(&output).trim());
    let end = output
        .char_indices()
        .take_while(|(index, character)| index + character.len_utf8() <= output_limit)
        .last()
        .map_or(0, |(index, character)| index + character.len_utf8());
    Some(output[..end].to_string())
}

fn node_findings(path: &Path) -> Vec<Finding> {
    let Ok(text) = fs::read_to_string(path.join("package.json")) else {
        return Vec::new();
    };
    let Ok(package) = serde_json::from_str::<serde_json::Value>(&text) else {
        return vec![finding(
            FindingCode::NodeConfigInvalid,
            Severity::Warning,
            "package.json is invalid",
            "Node",
            "The detected package manifest is not valid JSON.",
            vec!["file=package.json".into()],
            Confidence::Confirmed,
            "Fix package.json syntax before running the project.",
        )];
    };
    let mut findings = Vec::new();
    if let Some(required) = package
        .get("engines")
        .and_then(|value| value.get("node"))
        .and_then(serde_json::Value::as_str)
    {
        if let Some(actual) =
            cmd("node", &["--version"]).and_then(|version| parse_node_major(&version))
        {
            if let Some(minimum) = required.strip_prefix(">=").and_then(parse_node_major) {
                if actual < minimum {
                    findings.push(finding(
                        FindingCode::NodeEngineMismatch,
                        Severity::Warning,
                        "Node.js version does not satisfy engines",
                        "Node",
                        "The installed Node.js major version is below package.json engines.node.",
                        vec![
                            format!("required={required}"),
                            format!("detected_major={actual}"),
                        ],
                        Confidence::Confirmed,
                        "Use a Node.js version that satisfies package.json engines.node.",
                    ));
                }
            }
        }
    }
    let locks = [
        ("package-lock.json", "npm"),
        ("npm-shrinkwrap.json", "npm"),
        ("pnpm-lock.yaml", "pnpm"),
        ("yarn.lock", "yarn"),
    ]
    .into_iter()
    .filter(|(file, _)| path.join(file).is_file())
    .collect::<Vec<_>>();
    if locks.len() > 1 {
        findings.push(finding(
            FindingCode::NodeMultipleLockfiles,
            Severity::Warning,
            "Multiple Node lockfiles detected",
            "Node",
            "More than one package manager lockfile is present.",
            locks
                .iter()
                .map(|(file, _)| format!("lockfile={file}"))
                .collect(),
            Confidence::Confirmed,
            "Keep only the lockfile for the package manager used by this project.",
        ));
    }
    if let Some(declared) = package
        .get("packageManager")
        .and_then(serde_json::Value::as_str)
        .and_then(|value| value.split('@').next())
    {
        if let Some((_, detected)) = locks.first() {
            if declared != *detected {
                findings.push(finding(
                    FindingCode::NodePmMismatch,
                    Severity::Warning,
                    "Node package manager does not match lockfile",
                    "Node",
                    "package.json declares a package manager different from the detected lockfile.",
                    vec![
                        format!("declared={declared}"),
                        format!("lockfile={detected}"),
                    ],
                    Confidence::Confirmed,
                    "Use the package manager declared by package.json or update the lockfile.",
                ));
            }
        }
    }
    if !locks.is_empty() && !path.join("node_modules").is_dir() {
        findings.push(finding(
            FindingCode::NodeDepsMissing,
            Severity::Warning,
            "Node dependencies are not present",
            "Node",
            "A lockfile exists but node_modules is absent; dependencies were not inspected or installed.",
            vec![format!("package_manager={}", locks[0].1)],
            Confidence::Suspected,
            "Install dependencies using the project package manager; DevDoctor never runs install scripts.",
        ));
    }
    findings
}

fn parse_node_major(version: &str) -> Option<u64> {
    version
        .trim()
        .trim_start_matches('v')
        .split('.')
        .next()?
        .parse()
        .ok()
}

fn docker_compose_diagnostics(path: &Path) -> (Vec<Finding>, Vec<u16>) {
    let Some(output) = cmd_in_dir(
        "docker",
        &["compose", "ps", "--all", "--format", "json"],
        Some(path),
    ) else {
        return (Vec::new(), Vec::new());
    };
    let (findings, published_ports) = parse_docker_compose_output(&output);
    let local_ports = if docker_context_is_local() {
        published_ports
    } else {
        Vec::new()
    };
    (findings, local_ports)
}

fn parse_docker_compose_output(output: &str) -> (Vec<Finding>, Vec<u16>) {
    let mut findings = Vec::new();
    let mut published_ports = Vec::new();
    for line in output.lines() {
        let Ok(container) = serde_json::from_str::<serde_json::Value>(line) else {
            continue;
        };
        let service = container
            .get("Service")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default()
            .trim();
        let state = container
            .get("State")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase();
        let health = container
            .get("Health")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase();
        if service.is_empty() {
            continue;
        }
        if state == "running" {
            if let Some(publishers) = container
                .get("Publishers")
                .and_then(serde_json::Value::as_array)
            {
                for publisher in publishers {
                    let protocol = publisher
                        .get("Protocol")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or_default();
                    let bind_address = publisher
                        .get("URL")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or_default();
                    let Some(port) = publisher
                        .get("PublishedPort")
                        .and_then(serde_json::Value::as_u64)
                        .and_then(|port| u16::try_from(port).ok())
                    else {
                        continue;
                    };
                    if protocol.eq_ignore_ascii_case("tcp")
                        && is_ipv4_loopback_reachable_bind(bind_address)
                        && !published_ports.contains(&port)
                    {
                        published_ports.push(port);
                    }
                }
            }
            if health != "unhealthy" {
                continue;
            }
        }
        let detail = if health.is_empty() {
            format!("state={state}")
        } else {
            format!("state={state},health={health}")
        };
        findings.push(finding(
            FindingCode::DockerServiceUnhealthy,
            Severity::Warning,
            "Docker service is not healthy",
            "Docker",
            "A Compose service is not in a healthy running state.",
            vec![format!("service={service}"), detail],
            Confidence::Confirmed,
            "Inspect the service logs and configuration; DevDoctor does not restart containers.",
        ));
    }
    (findings, published_ports)
}

fn docker_context_is_local() -> bool {
    let context_override = env::var("DOCKER_CONTEXT")
        .ok()
        .filter(|context| !context.is_empty());
    let endpoint = if let Some(context) = context_override {
        cmd(
            "docker",
            &[
                "context",
                "inspect",
                "--format",
                "{{.Endpoints.docker.Host}}",
                context.as_str(),
            ],
        )
    } else if let Some(host) = env::var("DOCKER_HOST").ok().filter(|host| !host.is_empty()) {
        Some(host)
    } else {
        let context = cmd("docker", &["context", "show"]);
        let Some(context) = context else {
            return false;
        };
        cmd(
            "docker",
            &[
                "context",
                "inspect",
                "--format",
                "{{.Endpoints.docker.Host}}",
                context.as_str(),
            ],
        )
    };
    endpoint.as_deref().is_some_and(is_local_docker_endpoint)
}

fn is_local_docker_endpoint(endpoint: &str) -> bool {
    if endpoint.starts_with("npipe://") || endpoint.starts_with("unix://") {
        return true;
    }
    let Some(authority) = endpoint
        .strip_prefix("tcp://")
        .map(|url| url.split('/').next().unwrap_or(""))
    else {
        return false;
    };
    let host = if authority.starts_with('[') {
        authority
            .split_once(']')
            .map(|(host, _)| host.trim_start_matches('['))
            .unwrap_or_default()
    } else {
        authority
            .rsplit_once(':')
            .map(|(host, _)| host)
            .unwrap_or_default()
    };
    host.eq_ignore_ascii_case("localhost")
        || host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

fn is_ipv4_loopback_reachable_bind(address: &str) -> bool {
    address == "0.0.0.0"
        || address.eq_ignore_ascii_case("localhost")
        || address
            .parse::<std::net::Ipv4Addr>()
            .is_ok_and(|ip| ip.is_loopback())
}

fn docker_compose_active_ports(path: &Path) -> Vec<u16> {
    if !docker_context_is_local() {
        return Vec::new();
    }
    let Some(output) = cmd_in_dir(
        "docker",
        &["compose", "ps", "--all", "--format", "json"],
        Some(path),
    ) else {
        return Vec::new();
    };
    parse_docker_compose_output(&output).1
}
fn finding(
    code: FindingCode,
    severity: Severity,
    title: &str,
    component: &str,
    explanation: &str,
    evidence: Vec<String>,
    confidence: Confidence,
    recommendation: &str,
) -> Finding {
    Finding {
        code: code.as_str().into(),
        severity,
        title: title.into(),
        component: component.into(),
        explanation: explanation.into(),
        evidence,
        confidence,
        recommendation: recommendation.into(),
        verified: true,
    }
}

fn rust_findings(project: &Project) -> Vec<Finding> {
    if !project.stack.iter().any(|s| s == "Rust") {
        return Vec::new();
    }
    let mut findings = Vec::new();
    let rust = cmd("rustc", &["-V"]);
    if let Some(version) = rust {
        findings.push(finding(
            FindingCode::RustToolchainOk,
            Severity::Info,
            "Rust compiler available",
            "Rust",
            &version,
            vec![],
            Confidence::Confirmed,
            "No action required.",
        ));
    } else {
        findings.push(finding(
            FindingCode::RustToolchainUnavailable,
            Severity::Error,
            "Rust compiler unavailable",
            "Rust",
            "Cargo projects require rustc.",
            vec!["rustc was not found".into()],
            Confidence::Confirmed,
            "Install Rust with rustup; DevDoctor does not install it.",
        ));
    }
    if let Some(host) = cmd("rustc", &["-vV"]) {
        let target = host.lines().find_map(|l| l.strip_prefix("host: "));
        if let Some(item) = linker_diagnostic(
            target.unwrap_or(""),
            &std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default())
                .map(|path| path.display().to_string())
                .collect::<Vec<_>>(),
            None,
        ) {
            findings.push(item);
        }
    }
    findings
}

fn node_domain_findings(path: &Path, project: &Project) -> Vec<Finding> {
    if !project.stack.iter().any(|s| s == "Node") {
        return Vec::new();
    }
    let mut findings = Vec::new();
    if cmd("node", &["--version"]).is_none() {
        findings.push(finding(
            FindingCode::NodeToolchainUnavailable,
            Severity::Warning,
            "Node.js unavailable",
            "Node",
            "package.json was detected but node was not found.",
            vec![],
            Confidence::Confirmed,
            "Install Node.js or use the project’s documented runtime.",
        ));
    }
    findings.extend(node_findings(path));
    findings
}

fn docker_findings(path: &Path, project: &Project) -> (Vec<Finding>, Vec<u16>) {
    if !project.stack.iter().any(|s| s == "Docker") {
        return (Vec::new(), Vec::new());
    }
    let mut findings = Vec::new();
    let mut active_compose_ports = Vec::new();
    if cmd("docker", &["--version"]).is_none() {
        findings.push(finding(
            FindingCode::DockerEngineUnavailable,
            Severity::Warning,
            "Docker engine unavailable",
            "Docker",
            "Compose configuration exists but Docker engine could not be queried.",
            vec![],
            Confidence::Suspected,
            "Start Docker Desktop or verify permissions.",
        ));
    } else if !docker_context_is_local() {
        findings.push(finding(
            FindingCode::DockerRemoteContext,
            Severity::Info,
            "Remote Docker context was not inspected",
            "Docker",
            "The selected Docker endpoint is not local, so DevDoctor skipped daemon and service inspection.",
            vec![],
            Confidence::Confirmed,
            "Select a local Docker context if you want DevDoctor to inspect local Compose services.",
        ));
    } else if cmd("docker", &["info", "--format", "{{.ServerVersion}}"]).is_none() {
        findings.push(finding(
            FindingCode::DockerEngineUnavailable,
            Severity::Warning,
            "Docker engine unavailable",
            "Docker",
            "Compose configuration exists but Docker engine could not be queried.",
            vec![],
            Confidence::Suspected,
            "Start Docker Desktop or verify permissions.",
        ));
    } else {
        let (service_findings, published_ports) = docker_compose_diagnostics(path);
        findings.extend(service_findings);
        active_compose_ports = published_ports;
    }
    (findings, active_compose_ports)
}

pub fn diagnose(path: &Path) -> Report {
    let p = detect_project(path);
    let mut f = rust_findings(&p);
    f.extend(node_domain_findings(path, &p));
    let (docker_items, active_compose_ports) = docker_findings(path, &p);
    f.extend(docker_items);
    for port in conflicting_compose_ports(&p.compose_ports, &active_compose_ports, |port| {
        TcpListenerCheck::busy(port)
    }) {
        f.push(port_finding(port));
    }
    f.extend(environment_findings(path, &p));
    Report {
        project: p,
        findings: f,
    }
}

/// Run only Rust toolchain and PATH linker diagnostics.
pub fn diagnose_rust(path: &Path) -> Report {
    let project = detect_project(path);
    let findings = rust_findings(&project);
    Report { project, findings }
}

/// Run only Node.js toolchain, manifest, lockfile, and dependency diagnostics.
pub fn diagnose_node(path: &Path) -> Report {
    let project = detect_project(path);
    let findings = node_domain_findings(path, &project);
    Report { project, findings }
}

/// Run only Rust and Node toolchain diagnostics without Docker, port, or environment checks.
pub fn diagnose_toolchain(path: &Path) -> Report {
    let project = detect_project(path);
    let mut findings = rust_findings(&project);
    findings.extend(node_domain_findings(path, &project));
    Report { project, findings }
}

/// Run only Docker engine, context, and Compose service health diagnostics.
pub fn diagnose_docker(path: &Path) -> Report {
    let project = detect_project(path);
    let (findings, _) = docker_findings(path, &project);
    Report { project, findings }
}

/// Run only diagnostics whose findings describe environment configuration or its database endpoint.
pub fn diagnose_environment(path: &Path) -> Report {
    let project = detect_project(path);
    let findings = environment_findings(path, &project);
    Report { project, findings }
}

fn environment_findings(path: &Path, project: &Project) -> Vec<Finding> {
    let mut findings = Vec::new();
    if !project.env_example.is_empty() && !path.join(".env").is_file() {
        findings.push(finding(
            FindingCode::EnvMissing,
            Severity::Warning,
            ".env file is missing",
            "Environment",
            ".env.example declares variables but .env is absent.",
            project.env_example.clone(),
            Confidence::Confirmed,
            "Create .env from .env.example without committing secrets.",
        ));
    }
    if let Some(url) = &project.database_url {
        let endpoint = parse_url_host_port(url);
        if let Some((host, port)) = endpoint.as_ref()
            && local_database_addresses(host, *port).is_some()
        {
            if !project.compose_db_ports.is_empty() && !project.compose_db_ports.contains(port) {
                findings.push(finding(
                    FindingCode::EnvDatabaseMismatch,
                    Severity::Warning,
                    "DATABASE_URL port does not match Compose",
                    "PostgreSQL",
                    "The configured database URL uses a host port not published by Compose.",
                    vec![
                        format!("configured_port={port}"),
                        format!("compose_ports={:?}", project.compose_db_ports),
                    ],
                    Confidence::Confirmed,
                    "Align DATABASE_URL with the published PostgreSQL host port.",
                ));
            }
        }
        if let Some((host, port)) = endpoint
            && probe_local_database(&host, port) == Some(false)
        {
            findings.push(finding(
                FindingCode::PostgresConnectFailed,
                Severity::Warning,
                "PostgreSQL endpoint is unreachable",
                "PostgreSQL",
                "A read-only TCP connectivity check could not reach the configured local endpoint.",
                vec![format!("host={host}"), format!("port={port}")],
                Confidence::Confirmed,
                "Start the database or correct the redacted endpoint configuration.",
            ));
        }
    }
    findings
}

/// Run only diagnostics whose findings describe configured host ports.
pub fn diagnose_ports(path: &Path) -> Report {
    let project = detect_project(path);
    let active_compose_ports = docker_compose_active_ports(path);
    let findings =
        conflicting_compose_ports(&project.compose_ports, &active_compose_ports, |port| {
            TcpListenerCheck::busy(port)
        })
        .into_iter()
        .map(port_finding)
        .collect();
    Report { project, findings }
}

fn conflicting_compose_ports(
    configured_ports: &[u16],
    active_compose_ports: &[u16],
    mut listener_busy: impl FnMut(u16) -> bool,
) -> Vec<u16> {
    configured_ports
        .iter()
        .copied()
        .filter(|port| !active_compose_ports.contains(port) && listener_busy(*port))
        .collect()
}

fn port_finding(port: u16) -> Finding {
    port_finding_with_ownership(port, lookup_tcp_owners(port))
}

fn port_finding_with_ownership(port: u16, ownership: OwnershipResult) -> Finding {
    let mut evidence = vec![format!("port={port}")];
    match ownership {
        OwnershipResult::Owners(owners) if owners.is_empty() => {
            evidence.push("owner=not_identified".into());
        }
        OwnershipResult::Owners(owners) => {
            for owner in owners {
                evidence.push(format!(
                    "owner_pid={},process_name={},executable_path_available={}",
                    owner.pid,
                    owner.process_name.as_deref().unwrap_or("unknown"),
                    owner.executable_path.is_some()
                ));
            }
        }
        OwnershipResult::PermissionDenied => evidence.push("owner=permission_denied".into()),
        OwnershipResult::Unsupported => evidence.push("owner=unsupported_platform".into()),
        OwnershipResult::Unavailable => evidence.push("owner=unavailable".into()),
    }
    finding(
        FindingCode::PortConflict,
        Severity::Error,
        "Host port is occupied",
        "Ports",
        &format!("TCP port {port} accepts a local connection."),
        evidence,
        Confidence::Confirmed,
        "Stop the conflicting service or change the Compose host port.",
    )
}

struct TcpListenerCheck;
impl TcpListenerCheck {
    fn busy(port: u16) -> bool {
        TcpStream::connect_timeout(
            &SocketAddr::from(([127, 0, 0, 1], port)),
            Duration::from_millis(100),
        )
        .is_ok()
    }
}
pub fn explain(code: &str) -> Option<(&'static str, &'static str)> {
    FindingCode::from_code(code).map(FindingCode::explanation)
}
pub fn redacted_env(path: &Path) -> BTreeMap<String, String> {
    let mut m = BTreeMap::new();
    if let Ok(s) = fs::read_to_string(path.join(".env")) {
        for l in s.lines() {
            if let Some((k, v)) = l.split_once('=') {
                let k = k.trim();
                if !k.is_empty() && !k.starts_with('#') {
                    m.insert(
                        k.to_string(),
                        if v.trim().is_empty() {
                            "<empty>".into()
                        } else {
                            "<redacted>".into()
                        },
                    );
                }
            }
        }
    }
    m
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::tempdir;
    #[test]
    fn detects_mixed_and_redacts() {
        let d = tempdir().unwrap();
        fs::write(d.path().join("Cargo.toml"), "[package]\nname='x'").unwrap();
        fs::write(
            d.path().join("package.json"),
            r#"{"packageManager":"yarn@1.22.0"}"#,
        )
        .unwrap();
        fs::write(d.path().join(".env.example"), "DATABASE_URL=\nTOKEN=\n").unwrap();
        fs::write(
            d.path().join(".env"),
            "DATABASE_URL=postgres://user:secret@localhost:5432/db\nTOKEN=abc\n",
        )
        .unwrap();
        let p = detect_project(d.path());
        assert_eq!(p.stack.len(), 2);
        assert_eq!(redacted_env(d.path())["TOKEN"], "<redacted>");
    }

    #[test]
    fn project_name_prefers_declared_metadata_then_directory() {
        let cargo = tempdir().unwrap();
        fs::write(
            cargo.path().join("Cargo.toml"),
            "[package]\nname=\"declared-cargo\"\n",
        )
        .unwrap();
        let manifest: toml::Value =
            toml::from_str(&fs::read_to_string(cargo.path().join("Cargo.toml")).unwrap()).unwrap();
        assert_eq!(manifest["package"]["name"].as_str(), Some("declared-cargo"));
        assert_eq!(detect_project(cargo.path()).name, "declared-cargo");

        let node = tempdir().unwrap();
        fs::write(
            node.path().join("package.json"),
            r#"{"name":"declared-node"}"#,
        )
        .unwrap();
        assert_eq!(detect_project(node.path()).name, "declared-node");

        let fallback = tempdir().unwrap();
        let expected = fallback.path().file_name().unwrap().to_str().unwrap();
        assert_eq!(detect_project(fallback.path()).name, expected);
    }

    #[test]
    fn project_name_ignores_malformed_metadata() {
        let d = tempdir().unwrap();
        fs::write(d.path().join("Cargo.toml"), "not valid toml [[").unwrap();
        fs::write(d.path().join("package.json"), "{not json").unwrap();
        let expected = d.path().file_name().unwrap().to_str().unwrap();
        assert_eq!(detect_project(d.path()).name, expected);
    }
    #[test]
    fn compose_ports_and_database_mismatch_are_deterministic() {
        let d = tempdir().unwrap();
        fs::write(
            d.path().join("compose.yml"),
            "services:\n  db:\n    ports:\n      - \"15432:5432\"\n",
        )
        .unwrap();
        fs::write(
            d.path().join(".env"),
            "DATABASE_URL=postgres://u:p@127.0.0.1:65432/db\n",
        )
        .unwrap();
        assert!(detect_project(d.path()).database_url.is_some());
        let r = diagnose(d.path());
        assert_eq!(r.project.compose_db_ports, vec![15432]);
        assert!(r.findings.iter().any(|f| f.code == "ENV-DATABASE-001"));
        assert!(r.findings.iter().any(|f| f.code == "POSTGRES-CONNECT-001"));
        let json = serde_json::to_string(&r).unwrap();
        assert!(!json.contains(":p@"));
    }

    #[test]
    fn remote_database_hosts_are_never_resolved_or_probed() {
        assert_eq!(
            local_database_reachable("db.example.invalid", 5432, |_| {
                panic!("remote endpoint must not be probed")
            }),
            None
        );
        let d = tempdir().unwrap();
        fs::write(
            d.path().join(".env"),
            "DATABASE_URL=postgres://user:secret@db.example.invalid:5432/app?token=query-secret\n",
        )
        .unwrap();
        let report = diagnose_environment(d.path());
        assert!(
            report
                .findings
                .iter()
                .all(|finding| finding.code != "POSTGRES-CONNECT-001")
        );
        let json = serde_json::to_string(&report).unwrap();
        assert!(!json.contains("secret"));
        assert!(!json.contains("query-secret"));
    }

    #[test]
    fn localhost_tries_both_loopback_families_without_dns() {
        let mut attempted = Vec::new();
        assert_eq!(
            local_database_reachable("localhost", 5432, |address| {
                attempted.push(address);
                address.is_ipv6()
            }),
            Some(true)
        );
        assert_eq!(attempted.len(), 2);
        assert!(attempted[0].ip().is_ipv4());
        assert!(attempted[1].ip().is_ipv6());
        assert_eq!(local_database_reachable("192.0.2.10", 5432, |_| true), None);
    }

    #[test]
    fn compose_parser_supports_long_syntax_anchors_and_multiple_files() {
        let d = tempdir().unwrap();
        fs::write(
            d.path().join("compose.yaml"),
            "x-db-port: &db_port \"15432:5432\"\nservices:\n  db:\n    ports: [*db_port]\n",
        )
        .unwrap();
        fs::write(
            d.path().join("compose.override.yml"),
            "services:\n  api:\n    ports:\n      - target: 8080\n        published: 18080\n",
        )
        .unwrap();
        let project = detect_project(d.path());
        assert_eq!(project.compose_ports, vec![15432, 18080]);
        assert_eq!(project.compose_db_ports, vec![15432]);
    }

    #[test]
    fn node_diagnostics_are_safe_for_invalid_manifests_and_lockfiles() {
        let d = tempdir().unwrap();
        fs::write(d.path().join("package.json"), "{ invalid").unwrap();
        assert_eq!(node_findings(d.path())[0].code, "NODE-CONFIG-001");

        fs::write(d.path().join("package.json"), "{}").unwrap();
        fs::write(d.path().join("package-lock.json"), "{}").unwrap();
        fs::write(d.path().join("pnpm-lock.yaml"), "lockfileVersion: 9").unwrap();
        let findings = node_findings(d.path());
        assert!(findings.iter().any(|f| f.code == "NODE-PM-001"));
        assert!(findings.iter().any(|f| f.code == "NODE-DEPS-001"));
    }

    #[test]
    fn node_version_parser_handles_common_forms() {
        assert_eq!(parse_node_major("v20.11.1"), Some(20));
        assert_eq!(parse_node_major("18.19.0"), Some(18));
        assert_eq!(parse_node_major("not-a-version"), None);
    }
    #[test]
    fn domain_diagnostics_return_only_the_requested_findings() {
        let d = tempdir().unwrap();
        fs::write(d.path().join("Cargo.toml"), "[package]\nname='x'").unwrap();
        fs::write(d.path().join(".env.example"), "TOKEN=\n").unwrap();
        let environment = diagnose_environment(d.path());
        assert_eq!(environment.findings.len(), 1);
        assert_eq!(environment.findings[0].code, "ENV-MISSING-001");
        assert!(diagnose_ports(d.path()).findings.is_empty());
    }

    #[test]
    fn port_diagnostics_detect_an_occupied_configured_port() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let d = tempdir().unwrap();
        fs::write(
            d.path().join("compose.yml"),
            format!("services:\n  app:\n    ports:\n      - \"{port}:80\"\n"),
        )
        .unwrap();
        let report = diagnose_ports(d.path());
        assert_eq!(report.findings.len(), 1);
        assert_eq!(report.findings[0].code, "PORT-CONFLICT-001");
        drop(listener);
    }

    #[cfg(any(windows, target_os = "linux"))]
    #[test]
    fn occupied_port_reports_current_process_owner() {
        let first = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let second = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        for listener in [&first, &second] {
            let port = listener.local_addr().unwrap().port();
            match lookup_tcp_owners(port) {
                OwnershipResult::Owners(owners) => assert!(
                    owners.iter().any(|owner| owner.pid == std::process::id()),
                    "expected current process owner for port {port}, got {owners:?}"
                ),
                other => panic!("ownership lookup unavailable on supported platform: {other:?}"),
            }
        }
        assert!(
            matches!(lookup_tcp_owners(0), OwnershipResult::Owners(owners) if owners.is_empty())
        );
    }

    #[test]
    fn ownership_fallbacks_preserve_port_conflicts() {
        for ownership in [
            OwnershipResult::PermissionDenied,
            OwnershipResult::Unsupported,
            OwnershipResult::Unavailable,
            OwnershipResult::Owners(vec![PortOwner {
                pid: 42,
                process_name: None,
                executable_path: None,
            }]),
        ] {
            let finding = port_finding_with_ownership(5432, ownership);
            assert_eq!(finding.code, "PORT-CONFLICT-001");
            assert_eq!(finding.severity, Severity::Error);
            assert!(finding.evidence.iter().any(|item| item == "port=5432"));
        }
    }

    #[test]
    fn port_findings_never_serialize_full_process_executable_paths() {
        let finding = port_finding_with_ownership(
            15432,
            OwnershipResult::Owners(vec![PortOwner {
                pid: 4242,
                process_name: Some("postgres.exe".into()),
                executable_path: Some(r"C:\Private\User\postgres.exe".into()),
            }]),
        );
        let json = serde_json::to_string(&finding).unwrap();
        assert!(
            json.contains(
                "owner_pid=4242,process_name=postgres.exe,executable_path_available=true"
            )
        );
        assert!(!json.contains("C:\\Private"));
        assert!(!json.contains("User\\postgres.exe"));
    }

    #[cfg(not(any(windows, target_os = "linux")))]
    #[test]
    fn unsupported_platform_ownership_is_explicit() {
        assert_eq!(lookup_tcp_owners(1), OwnershipResult::Unsupported);
    }

    #[test]
    fn linker_shadowing_requires_real_candidate() {
        let d = tempdir().unwrap();
        let git = d.path().join("Git").join("usr").join("bin");
        fs::create_dir_all(&git).unwrap();
        fs::write(git.join("link.exe"), "fake").unwrap();
        let finding =
            linker_diagnostic("x86_64-pc-windows-msvc", &[git.display().to_string()], None)
                .unwrap();
        assert_eq!(finding.code, "RUST-LINKER-001");
        assert!(
            linker_diagnostic(
                "x86_64-unknown-linux-gnu",
                &[git.display().to_string()],
                None
            )
            .is_none()
        );
    }
    #[test]
    fn redacts_common_secret_shapes() {
        assert_eq!(
            redact_text("token=abc password=xyz"),
            "token=<redacted> password=<redacted>"
        );
    }

    #[test]
    fn redacts_url_query_credentials_and_crlf_quoted_text() {
        assert_eq!(
            redact_url(
                "postgres://alice:pw@localhost:5432/db?password=one&token=two&sslmode=require"
            ),
            "postgres://<redacted>@localhost:5432/db?password=<redacted>&token=<redacted>&sslmode=require"
        );
        assert_eq!(
            redact_text("TOKEN=abc\r\nAPI_KEY=\"secret,value\";password=hidden"),
            "TOKEN=<redacted>\r\nAPI_KEY=\"<redacted>\";password=<redacted>"
        );
    }

    #[test]
    fn paths_under_the_user_home_are_shortened_in_reports() {
        let home = ["C:", "Users", "Alice"].join("\\");
        let project = format!("{home}\\repo");
        let adjacent = format!("{home}2\\repo");
        assert_eq!(
            sanitize_path_under(&project, &home),
            format!("~{}", &project[home.len()..])
        );
        assert_eq!(sanitize_path_under(&adjacent, &home), adjacent);
    }
    #[test]
    fn every_finding_code_is_explainable_and_distinct() {
        let mut seen = std::collections::BTreeSet::new();
        for code in FindingCode::ALL {
            assert!(
                seen.insert(code.as_str()),
                "duplicate finding code: {}",
                code.as_str()
            );
            let (title, action) = explain(code.as_str()).unwrap_or_else(|| {
                panic!("missing explain entry for {}", code.as_str());
            });
            assert!(!title.trim().is_empty());
            assert!(!action.trim().is_empty());
        }
        for code in [
            "RUST-LINKER-001",
            "NODE-TOOLCHAIN-001",
            "NODE-PM-002",
            "POSTGRES-CONNECT-001",
        ] {
            assert!(explain(code).is_some(), "expected explain entry for {code}");
        }
        assert!(explain("UNKNOWN-CODE-999").is_none());
    }

    #[test]
    fn node_package_manager_mismatch_emits_distinct_code() {
        let d = tempdir().unwrap();
        fs::write(
            d.path().join("package.json"),
            r#"{"packageManager":"pnpm@9.0.0"}"#,
        )
        .unwrap();
        fs::write(d.path().join("package-lock.json"), "{}").unwrap();
        let findings = node_findings(d.path());
        assert!(findings.iter().any(|f| f.code == "NODE-PM-002"));
        assert!(!findings.iter().any(|f| f.code == "NODE-PM-001"));
    }

    #[test]
    fn domain_helpers_stay_scoped_to_their_own_checks() {
        let d = tempdir().unwrap();
        fs::write(d.path().join("Cargo.toml"), "[package]\nname='mixed'").unwrap();
        fs::write(d.path().join(".env.example"), "TOKEN=\n").unwrap();

        let toolchain = diagnose_toolchain(d.path());
        assert!(
            toolchain
                .findings
                .iter()
                .any(|f| f.code.starts_with("RUST-TOOLCHAIN-"))
        );
        assert!(
            !toolchain
                .findings
                .iter()
                .any(|f| f.code == "ENV-MISSING-001")
        );

        let rust = diagnose_rust(d.path());
        assert!(
            rust.findings
                .iter()
                .any(|f| f.code.starts_with("RUST-TOOLCHAIN-"))
        );
        assert!(!rust.findings.iter().any(|f| f.code == "ENV-MISSING-001"));

        assert!(diagnose_node(d.path()).findings.is_empty());
        assert!(diagnose_docker(d.path()).findings.is_empty());

        let node_dir = tempdir().unwrap();
        fs::write(node_dir.path().join("package.json"), "{invalid").unwrap();
        fs::write(node_dir.path().join(".env.example"), "TOKEN=\n").unwrap();
        let node = diagnose_node(node_dir.path());
        assert!(node.findings.iter().any(|f| f.code == "NODE-CONFIG-001"));
        assert!(!node.findings.iter().any(|f| f.code == "ENV-MISSING-001"));
    }
    #[test]
    fn malformed_configuration_is_not_a_port_mapping() {
        let d = tempdir().unwrap();
        fs::write(d.path().join("compose.yml"), "ports: [not-a-port]\n").unwrap();
        assert!(detect_project(d.path()).compose_ports.is_empty());
    }

    #[test]
    fn docker_compose_parser_reports_service_states_and_running_tcp_ports() {
        let output = concat!(
            r#"{"Service":"db","State":"running","Health":"healthy","Publishers":[{"URL":"0.0.0.0","PublishedPort":15432,"Protocol":"tcp"}]}"#,
            "\n",
            r#"{"Service":"api","State":"exited","Health":"","Publishers":null}"#,
            "\n",
            r#"{"Service":"worker","State":"running","Health":"unhealthy","Publishers":[{"URL":"127.0.0.1","PublishedPort":18080,"Protocol":"tcp"}]}"#,
            "\n",
            r#"{"Service":"web","State":"starting","Health":"","Publishers":null}"#,
            "\n",
            r#"{"Service":"cache","State":"created","Health":"","Publishers":null}"#,
            "\n",
            r#"{"Service":"other","State":"running","Health":"","Publishers":[{"URL":"192.0.2.10","PublishedPort":19000,"Protocol":"tcp"},{"URL":"0.0.0.0","PublishedPort":19001,"Protocol":"udp"}]}"#,
            "\nmalformed\n"
        );
        let (findings, active_ports) = parse_docker_compose_output(output);
        assert_eq!(findings.len(), 4);
        assert!(findings.iter().all(|f| f.code == "DOCKER-SERVICE-001"));
        assert!(findings[0].evidence.iter().any(|e| e == "service=api"));
        assert!(findings[1].evidence.iter().any(|e| e == "service=worker"));
        assert!(findings[2].evidence.iter().any(|e| e == "service=web"));
        assert!(findings[3].evidence.iter().any(|e| e == "service=cache"));
        assert_eq!(active_ports, vec![15432, 18080]);
    }

    #[test]
    fn own_running_compose_port_is_not_a_conflict_but_external_and_free_ports_are_distinguished() {
        let running = r#"{"Service":"db","State":"running","Health":"healthy","Publishers":[{"URL":"0.0.0.0","PublishedPort":15432,"Protocol":"tcp"}]}"#;
        let (_, active_ports) = parse_docker_compose_output(running);
        assert!(conflicting_compose_ports(&[15432], &active_ports, |_| true).is_empty());

        let stopped = r#"{"Service":"db","State":"exited","Health":"","Publishers":null}"#;
        let (_, active_ports) = parse_docker_compose_output(stopped);
        assert_eq!(
            conflicting_compose_ports(&[15432], &active_ports, |_| true),
            vec![15432]
        );
        assert!(conflicting_compose_ports(&[15432], &active_ports, |_| false).is_empty());
    }

    #[test]
    fn only_local_docker_contexts_suppress_local_port_conflicts() {
        assert!(is_local_docker_endpoint("npipe:////./pipe/docker_engine"));
        assert!(is_local_docker_endpoint("unix:///var/run/docker.sock"));
        assert!(is_local_docker_endpoint("tcp://localhost:2375"));
        assert!(is_local_docker_endpoint("tcp://127.0.0.1:2375"));
        assert!(!is_local_docker_endpoint("tcp://192.0.2.10:2375"));
        assert!(!is_local_docker_endpoint("ssh://docker.example"));
    }

    #[test]
    fn compose_port_suppression_requires_a_loopback_reachable_tcp_bind() {
        assert!(is_ipv4_loopback_reachable_bind("0.0.0.0"));
        assert!(is_ipv4_loopback_reachable_bind("127.0.0.1"));
        assert!(is_ipv4_loopback_reachable_bind("localhost"));
        assert!(!is_ipv4_loopback_reachable_bind("192.0.2.10"));
        assert!(!is_ipv4_loopback_reachable_bind("::"));
    }
    #[test]
    fn subprocess_fixture_child() {
        match env::var("DEVDOC_TEST_CHILD_MODE").as_deref() {
            Ok("large") => {
                use std::io::Write;
                std::io::stdout()
                    .write_all(&vec![b'x'; COMMAND_OUTPUT_LIMIT * 8])
                    .unwrap();
            }
            Ok("sleep") => {
                if let Some(path) = env::var_os("DEVDOC_TEST_CHILD_MARKER") {
                    fs::write(path, std::process::id().to_string()).unwrap();
                }
                thread::sleep(Duration::from_secs(10));
            }
            _ => {}
        }
    }

    fn fixture_command(mode: &str) -> Command {
        let mut command = Command::new(std::env::current_exe().unwrap());
        command
            .args(["--exact", "tests::subprocess_fixture_child", "--nocapture"])
            .env("DEVDOC_TEST_CHILD_MODE", mode);
        command
    }

    #[test]
    fn subprocess_drains_large_stdout_and_caps_captured_bytes() {
        let output = run_command(
            &mut fixture_command("large"),
            Duration::from_secs(5),
            COMMAND_OUTPUT_LIMIT,
        )
        .expect("child should finish despite output exceeding the OS pipe buffer");
        assert!(output.len() <= COMMAND_OUTPUT_LIMIT);
        assert!(output.len() > COMMAND_OUTPUT_LIMIT - 128);
    }

    #[test]
    fn subprocess_timeout_kills_and_waits_for_child() {
        let marker = tempdir().unwrap();
        let marker_path = marker.path().join("child.pid");
        let mut command = fixture_command("sleep");
        command.env("DEVDOC_TEST_CHILD_MARKER", &marker_path);
        let started = std::time::Instant::now();
        assert!(
            run_command(
                &mut command,
                Duration::from_millis(100),
                COMMAND_OUTPUT_LIMIT
            )
            .is_none()
        );
        assert!(started.elapsed() < Duration::from_secs(2));
        assert!(marker_path.is_file(), "child started before timeout");
    }
}
