use crate::{
    port_ownership::{OwnershipResult, lookup_tcp_owners},
    redact::redact_text,
};
use std::{
    env,
    io::Read,
    net::{SocketAddr, TcpStream},
    path::Path,
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

const COMMAND_TIMEOUT: Duration = Duration::from_secs(3);
const COMMAND_OUTPUT_LIMIT: usize = 16 * 1024;

pub(crate) trait Probe {
    /// Run a command and redact secret-looking values from its output.
    fn run(&self, program: &str, args: &[&str], dir: Option<&Path>) -> Option<String>;
    /// Run a command whose output must be parsed before redaction, such as JSON.
    /// Callers must never report this output directly and must redact any field they expose.
    fn run_unredacted(&self, program: &str, args: &[&str], dir: Option<&Path>) -> Option<String>;
    fn env_var(&self, key: &str) -> Option<String>;
    fn env_path_entries(&self) -> Vec<String>;
    fn tcp_busy(&self, port: u16) -> bool;
    fn tcp_connect(&self, addr: SocketAddr) -> bool;
    fn tcp_owners(&self, port: u16) -> OwnershipResult;
}

pub(crate) struct SystemProbe;

impl Probe for SystemProbe {
    fn run(&self, program: &str, args: &[&str], dir: Option<&Path>) -> Option<String> {
        run_command(
            &mut system_command(program, args, dir),
            COMMAND_TIMEOUT,
            COMMAND_OUTPUT_LIMIT,
        )
    }

    fn run_unredacted(&self, program: &str, args: &[&str], dir: Option<&Path>) -> Option<String> {
        run_command_unredacted(
            &mut system_command(program, args, dir),
            COMMAND_TIMEOUT,
            COMMAND_OUTPUT_LIMIT,
        )
    }

    fn env_var(&self, key: &str) -> Option<String> {
        env::var(key).ok()
    }

    fn env_path_entries(&self) -> Vec<String> {
        env::split_paths(&env::var_os("PATH").unwrap_or_default())
            .map(|path| path.display().to_string())
            .collect()
    }

    fn tcp_busy(&self, port: u16) -> bool {
        let timeout = Duration::from_millis(100);
        let ipv4 = SocketAddr::from(([127, 0, 0, 1], port));
        let ipv6 = SocketAddr::from(([0, 0, 0, 0, 0, 0, 0, 1], port));
        TcpStream::connect_timeout(&ipv4, timeout).is_ok()
            || TcpStream::connect_timeout(&ipv6, timeout).is_ok()
    }

    fn tcp_connect(&self, addr: SocketAddr) -> bool {
        TcpStream::connect_timeout(&addr, Duration::from_millis(250)).is_ok()
    }

    fn tcp_owners(&self, port: u16) -> OwnershipResult {
        lookup_tcp_owners(port)
    }
}

fn system_command(program: &str, args: &[&str], dir: Option<&Path>) -> Command {
    let mut command = Command::new(program);
    command
        .args(args)
        .current_dir(dir.unwrap_or_else(|| Path::new(".")));
    command
}

pub(crate) fn run_command(
    command: &mut Command,
    timeout: Duration,
    output_limit: usize,
) -> Option<String> {
    let output = redact_text(&run_command_unredacted(command, timeout, output_limit)?);
    let end = output
        .char_indices()
        .take_while(|(index, character)| index + character.len_utf8() <= output_limit)
        .last()
        .map_or(0, |(index, character)| index + character.len_utf8());
    Some(output[..end].to_string())
}

fn run_command_unredacted(
    command: &mut Command,
    timeout: Duration,
    output_limit: usize,
) -> Option<String> {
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
    Some(String::from_utf8_lossy(&output).trim().to_string())
}

#[cfg(test)]
pub(crate) struct MockProbe {
    pub calls: std::cell::RefCell<Vec<(String, Vec<String>)>>,
    pub outputs: std::collections::BTreeMap<(String, Vec<String>), Option<String>>,
    pub env_vars: std::collections::BTreeMap<String, String>,
    pub path_entries: Vec<String>,
    pub busy_ports: Vec<u16>,
    pub reachable_addrs: Vec<SocketAddr>,
    pub owners: OwnershipResult,
}

#[cfg(test)]
impl Default for MockProbe {
    fn default() -> Self {
        Self {
            calls: std::cell::RefCell::new(Vec::new()),
            outputs: std::collections::BTreeMap::new(),
            env_vars: std::collections::BTreeMap::new(),
            path_entries: Vec::new(),
            busy_ports: Vec::new(),
            reachable_addrs: Vec::new(),
            owners: OwnershipResult::Owners(Vec::new()),
        }
    }
}

#[cfg(test)]
impl MockProbe {
    pub fn with_output(mut self, program: &str, args: &[&str], output: Option<&str>) -> Self {
        self.outputs.insert(
            (
                program.to_string(),
                args.iter().map(|s| s.to_string()).collect(),
            ),
            output.map(str::to_string),
        );
        self
    }

    pub fn call_count(&self, program: &str) -> usize {
        self.calls
            .borrow()
            .iter()
            .filter(|(prog, _)| prog == program)
            .count()
    }
}

#[cfg(test)]
impl Probe for MockProbe {
    fn run(&self, program: &str, args: &[&str], _dir: Option<&Path>) -> Option<String> {
        let key = (
            program.to_string(),
            args.iter().map(|s| s.to_string()).collect(),
        );
        self.calls.borrow_mut().push(key.clone());
        self.outputs.get(&key).cloned().flatten()
    }

    fn run_unredacted(&self, program: &str, args: &[&str], dir: Option<&Path>) -> Option<String> {
        self.run(program, args, dir)
    }

    fn env_var(&self, key: &str) -> Option<String> {
        self.env_vars.get(key).cloned()
    }

    fn env_path_entries(&self) -> Vec<String> {
        self.path_entries.clone()
    }

    fn tcp_busy(&self, port: u16) -> bool {
        self.busy_ports.contains(&port)
    }

    fn tcp_connect(&self, addr: SocketAddr) -> bool {
        self.reachable_addrs.contains(&addr)
    }

    fn tcp_owners(&self, _port: u16) -> OwnershipResult {
        self.owners.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        checks::{
            docker::{docker_compose_active_ports, docker_findings},
            ports::port_findings,
        },
        model::Project,
    };
    use std::fs;
    use tempfile::tempdir;

    const COMPOSE_PS_WITH_SECRETS: &str = concat!(
        r#"{"Service":"cache","State":"running","Health":"","Command":"\"redis-server --requirepass=FAKEcmd\"","Labels":"app.token=FAKElabel","Publishers":[{"URL":"0.0.0.0","PublishedPort":18099,"Protocol":"tcp"}]}"#,
        "\n",
        r#"{"Service":"api","State":"running","Health":"unhealthy","Command":"\"serve --auth-token=FAKEcmd\"","Labels":"app.token=FAKElabel","Publishers":null}"#,
    );

    /// Runs a real subprocess for every command so output crosses `run_command`.
    struct ComposeFixtureProbe;

    impl Probe for ComposeFixtureProbe {
        fn run(&self, _program: &str, _args: &[&str], _dir: Option<&Path>) -> Option<String> {
            run_command(
                &mut fixture_command("compose"),
                COMMAND_TIMEOUT,
                COMMAND_OUTPUT_LIMIT,
            )
        }

        fn run_unredacted(
            &self,
            _program: &str,
            _args: &[&str],
            _dir: Option<&Path>,
        ) -> Option<String> {
            run_command_unredacted(
                &mut fixture_command("compose"),
                COMMAND_TIMEOUT,
                COMMAND_OUTPUT_LIMIT,
            )
        }

        fn env_var(&self, key: &str) -> Option<String> {
            (key == "DOCKER_HOST").then(|| "unix:///var/run/docker.sock".into())
        }

        fn env_path_entries(&self) -> Vec<String> {
            Vec::new()
        }

        fn tcp_busy(&self, _port: u16) -> bool {
            true
        }

        fn tcp_connect(&self, _addr: SocketAddr) -> bool {
            false
        }

        fn tcp_owners(&self, _port: u16) -> OwnershipResult {
            OwnershipResult::Owners(Vec::new())
        }
    }

    #[test]
    fn compose_json_with_secret_arguments_keeps_ports_without_leaking_values() {
        let project = Project {
            stack: vec!["Docker".into()],
            compose_ports: vec![18099],
            ..Default::default()
        };
        let path = Path::new(".");

        let (findings, ports) = docker_findings(path, &project, &ComposeFixtureProbe);
        assert_eq!(ports, [18099]);
        assert_eq!(
            docker_compose_active_ports(path, &ComposeFixtureProbe),
            [18099]
        );
        assert!(port_findings(&project.compose_ports, &ports, &ComposeFixtureProbe).is_empty());

        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].code, "DOCKER-SERVICE-001");
        assert!(findings[0].evidence.contains(&"service=api".to_string()));
        let serialized = serde_json::to_string(&findings).unwrap();
        assert!(!serialized.contains("FAKE"), "leaked: {serialized}");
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
            Ok("compose") => println!("\n{COMPOSE_PS_WITH_SECRETS}"),
            _ => {}
        }
    }

    fn fixture_command(mode: &str) -> Command {
        let mut command = Command::new(std::env::current_exe().unwrap());
        command
            .args([
                "--exact",
                "probe::tests::subprocess_fixture_child",
                "--nocapture",
            ])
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
        let started = Instant::now();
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
