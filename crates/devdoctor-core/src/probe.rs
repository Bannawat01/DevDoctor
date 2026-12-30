use crate::{
    port_ownership::{OwnershipResult, lookup_tcp_owners},
    redact::redact_text,
};
use std::{
    env,
    io::Read,
    net::{SocketAddr, TcpStream},
    path::Path,
    process::{Child, Command, Stdio},
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

const COMMAND_TIMEOUT: Duration = Duration::from_secs(3);
const COMMAND_OUTPUT_LIMIT: usize = 16 * 1024;
pub(crate) const COMPOSE_PS_OUTPUT_LIMIT: usize = 1024 * 1024;
const CLEANUP_WAIT: Duration = Duration::from_millis(250);

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum CommandOutcome {
    Success(String),
    Truncated(String),
    TimedOut,
    Failed,
}

pub(crate) trait Probe {
    /// Run a command and redact secret-looking values from its output.
    fn run(&self, program: &str, args: &[&str], dir: Option<&Path>) -> Option<String>;
    /// Run a command whose output must be parsed before redaction, such as JSON.
    /// Callers must never report this output directly and must redact any field they expose.
    fn run_unredacted(
        &self,
        program: &str,
        args: &[&str],
        dir: Option<&Path>,
        output_limit: usize,
    ) -> CommandOutcome;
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

    fn run_unredacted(
        &self,
        program: &str,
        args: &[&str],
        dir: Option<&Path>,
        output_limit: usize,
    ) -> CommandOutcome {
        run_command_outcome(
            &mut system_command(program, args, dir),
            COMMAND_TIMEOUT,
            output_limit,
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
        .env("RUSTUP_AUTO_INSTALL", "0")
        .current_dir(dir.unwrap_or_else(|| Path::new(".")));
    command
}

pub(crate) fn run_command(
    command: &mut Command,
    timeout: Duration,
    output_limit: usize,
) -> Option<String> {
    let raw = match run_command_outcome(command, timeout, output_limit) {
        CommandOutcome::Success(output) | CommandOutcome::Truncated(output) => output,
        CommandOutcome::TimedOut | CommandOutcome::Failed => return None,
    };
    let output = redact_text(&raw);
    let end = output
        .char_indices()
        .take_while(|(index, character)| index + character.len_utf8() <= output_limit)
        .last()
        .map_or(0, |(index, character)| index + character.len_utf8());
    Some(output[..end].to_string())
}

#[cfg(windows)]
struct ProcessTreeGuard {
    job: windows_sys::Win32::Foundation::HANDLE,
    assigned: bool,
}

#[cfg(windows)]
impl ProcessTreeGuard {
    fn prepare(_command: &mut Command) {}

    fn new() -> Self {
        let job = unsafe {
            windows_sys::Win32::System::JobObjects::CreateJobObjectW(
                std::ptr::null(),
                std::ptr::null(),
            )
        };
        Self {
            job,
            assigned: false,
        }
    }

    fn attach(&mut self, child: &Child) {
        use std::os::windows::io::AsRawHandle;
        if !self.job.is_null() {
            let ok = unsafe {
                windows_sys::Win32::System::JobObjects::AssignProcessToJobObject(
                    self.job,
                    child.as_raw_handle() as windows_sys::Win32::Foundation::HANDLE,
                )
            };
            self.assigned = ok != 0;
        }
    }

    fn terminate(&self, child: &mut Child) {
        if self.assigned && !self.job.is_null() {
            unsafe {
                let _ = windows_sys::Win32::System::JobObjects::TerminateJobObject(self.job, 1);
            }
        }
        let _ = child.kill();
    }
}

#[cfg(windows)]
impl Drop for ProcessTreeGuard {
    fn drop(&mut self) {
        if !self.job.is_null() {
            unsafe {
                let _ = windows_sys::Win32::Foundation::CloseHandle(self.job);
            }
        }
    }
}

#[cfg(unix)]
struct ProcessTreeGuard {
    pid: u32,
}

#[cfg(unix)]
impl ProcessTreeGuard {
    fn prepare(command: &mut Command) {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
    }

    fn new() -> Self {
        Self { pid: 0 }
    }

    fn attach(&mut self, child: &Child) {
        self.pid = child.id();
    }

    fn terminate(&self, child: &mut Child) {
        if let Ok(pgid) = libc::pid_t::try_from(self.pid)
            && pgid > 1
        {
            unsafe {
                let _ = libc::kill(-pgid, libc::SIGKILL);
            }
        }
        let _ = child.kill();
    }
}

#[cfg(not(any(windows, unix)))]
struct ProcessTreeGuard;

#[cfg(not(any(windows, unix)))]
impl ProcessTreeGuard {
    fn prepare(_command: &mut Command) {}

    fn new() -> Self {
        Self
    }

    fn attach(&mut self, _child: &Child) {}

    fn terminate(&self, child: &mut Child) {
        let _ = child.kill();
    }
}

fn run_command_outcome(
    command: &mut Command,
    timeout: Duration,
    output_limit: usize,
) -> CommandOutcome {
    ProcessTreeGuard::prepare(command);
    let Ok(mut child) = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
    else {
        return CommandOutcome::Failed;
    };
    let mut tree = ProcessTreeGuard::new();
    tree.attach(&child);
    let Some(mut stdout) = child.stdout.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return CommandOutcome::Failed;
    };
    let (tx, rx) = mpsc::channel();
    let reader = thread::spawn(move || {
        let mut captured = Vec::with_capacity(output_limit.min(4096));
        let mut buffer = [0_u8; 4096];
        let mut truncated = false;
        loop {
            let read = match stdout.read(&mut buffer) {
                Ok(read) => read,
                Err(_) => {
                    let _ = tx.send(None);
                    return;
                }
            };
            if read == 0 {
                break;
            }
            let remaining = output_limit.saturating_sub(captured.len());
            if read > remaining {
                truncated = true;
            }
            captured.extend_from_slice(&buffer[..read.min(remaining)]);
        }
        let _ = tx.send(Some((captured, truncated)));
    });

    let deadline = Instant::now() + timeout;
    let mut exit_status = None;
    let mut reader_result = None;
    let timed_out = loop {
        if exit_status.is_none() {
            match child.try_wait() {
                Ok(Some(status)) => exit_status = Some(Some(status)),
                Ok(None) => {}
                Err(_) => exit_status = Some(None),
            }
        }
        if reader_result.is_none() {
            match rx.try_recv() {
                Ok(result) => reader_result = Some(result),
                Err(mpsc::TryRecvError::Empty) => {}
                Err(mpsc::TryRecvError::Disconnected) => reader_result = Some(None),
            }
        }
        if exit_status.is_some() && reader_result.is_some() {
            break false;
        }
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            break true;
        };
        if exit_status.is_some() {
            match rx.recv_timeout(remaining) {
                Ok(result) => reader_result = Some(result),
                Err(mpsc::RecvTimeoutError::Disconnected) => reader_result = Some(None),
                Err(mpsc::RecvTimeoutError::Timeout) => break true,
            }
        } else {
            thread::sleep(remaining.min(Duration::from_millis(20)));
        }
    };

    if timed_out {
        tree.terminate(&mut child);
        let reap_deadline = Instant::now() + CLEANUP_WAIT;
        while exit_status.is_none() {
            match child.try_wait() {
                Ok(Some(status)) => exit_status = Some(Some(status)),
                Ok(None) if Instant::now() < reap_deadline => {
                    thread::sleep(Duration::from_millis(10));
                }
                _ => break,
            }
        }
        if reader_result.is_none() {
            let _ = rx.recv_timeout(CLEANUP_WAIT);
        }
        drop(reader);
        return CommandOutcome::TimedOut;
    }

    let _ = reader.join();
    let Some(Some(status)) = exit_status else {
        return CommandOutcome::Failed;
    };
    if !status.success() {
        return CommandOutcome::Failed;
    }
    let Some(Some((captured, truncated))) = reader_result else {
        return CommandOutcome::Failed;
    };
    let text = String::from_utf8_lossy(&captured).trim().to_string();
    if truncated {
        CommandOutcome::Truncated(text)
    } else {
        CommandOutcome::Success(text)
    }
}

#[cfg(test)]
type ProbeCallWithDir = (String, Vec<String>, Option<std::path::PathBuf>);

#[cfg(test)]
pub(crate) struct MockProbe {
    pub calls: std::cell::RefCell<Vec<(String, Vec<String>)>>,
    pub calls_with_dir: std::cell::RefCell<Vec<ProbeCallWithDir>>,
    pub outputs: std::collections::BTreeMap<(String, Vec<String>), Option<String>>,
    pub dir_outputs: std::collections::BTreeMap<ProbeCallWithDir, Option<String>>,
    pub outcomes: std::collections::BTreeMap<(String, Vec<String>), CommandOutcome>,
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
            calls_with_dir: std::cell::RefCell::new(Vec::new()),
            outputs: std::collections::BTreeMap::new(),
            dir_outputs: std::collections::BTreeMap::new(),
            outcomes: std::collections::BTreeMap::new(),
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

    pub fn with_output_in_dir(
        mut self,
        program: &str,
        args: &[&str],
        dir: Option<&Path>,
        output: Option<&str>,
    ) -> Self {
        self.dir_outputs.insert(
            (
                program.to_string(),
                args.iter().map(|s| s.to_string()).collect(),
                dir.map(Path::to_path_buf),
            ),
            output.map(str::to_string),
        );
        self
    }

    pub fn with_outcome(mut self, program: &str, args: &[&str], outcome: CommandOutcome) -> Self {
        self.outcomes.insert(
            (
                program.to_string(),
                args.iter().map(|s| s.to_string()).collect(),
            ),
            outcome,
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

    pub fn calls_for(&self, program: &str) -> Vec<(Vec<String>, Option<std::path::PathBuf>)> {
        self.calls_with_dir
            .borrow()
            .iter()
            .filter(|(prog, _, _)| prog == program)
            .map(|(_, args, dir)| (args.clone(), dir.clone()))
            .collect()
    }
}

#[cfg(test)]
impl Probe for MockProbe {
    fn run(&self, program: &str, args: &[&str], dir: Option<&Path>) -> Option<String> {
        let args_vec: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        let dir_buf = dir.map(Path::to_path_buf);
        self.calls
            .borrow_mut()
            .push((program.to_string(), args_vec.clone()));
        self.calls_with_dir.borrow_mut().push((
            program.to_string(),
            args_vec.clone(),
            dir_buf.clone(),
        ));
        let dir_key = (program.to_string(), args_vec.clone(), dir_buf);
        if let Some(output) = self.dir_outputs.get(&dir_key) {
            return output.clone();
        }
        self.outputs
            .get(&(program.to_string(), args_vec))
            .cloned()
            .flatten()
    }

    fn run_unredacted(
        &self,
        program: &str,
        args: &[&str],
        _dir: Option<&Path>,
        _output_limit: usize,
    ) -> CommandOutcome {
        let key = (
            program.to_string(),
            args.iter().map(|s| s.to_string()).collect(),
        );
        self.calls.borrow_mut().push(key.clone());
        if let Some(outcome) = self.outcomes.get(&key) {
            return outcome.clone();
        }
        match self.outputs.get(&key).cloned().flatten() {
            Some(output) => CommandOutcome::Success(output),
            None => CommandOutcome::Failed,
        }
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
        model::{Confidence, Project, Severity},
    };
    use std::{fs, io::Write, path::PathBuf};
    use tempfile::tempdir;

    const COMPOSE_PS_WITH_SECRETS: &str = concat!(
        r#"{"Service":"cache","State":"running","Health":"","Command":"\"redis-server --requirepass=FAKEcmd\"","Labels":"app.token=FAKElabel","Publishers":[{"URL":"0.0.0.0","PublishedPort":18099,"Protocol":"tcp"}]}"#,
        "\n",
        r#"{"Service":"api","State":"running","Health":"unhealthy","Command":"\"serve --auth-token=FAKEcmd\"","Labels":"app.token=FAKElabel","Publishers":null}"#,
    );

    struct TestPidCleanupGuard {
        marker_path: PathBuf,
    }

    impl Drop for TestPidCleanupGuard {
        fn drop(&mut self) {
            if let Some(pid) = read_marker_pid(&self.marker_path) {
                force_kill_test_pid(pid);
            }
        }
    }

    fn read_marker_pid(marker_path: &Path) -> Option<u32> {
        fs::read_to_string(marker_path).ok()?.trim().parse().ok()
    }

    #[cfg(windows)]
    fn force_kill_test_pid(pid: u32) {
        use windows_sys::Win32::{
            Foundation::CloseHandle,
            System::Threading::{OpenProcess, PROCESS_TERMINATE, TerminateProcess},
        };
        unsafe {
            let handle = OpenProcess(PROCESS_TERMINATE, 0, pid);
            if !handle.is_null() {
                let _ = TerminateProcess(handle, 1);
                let _ = CloseHandle(handle);
            }
        }
    }

    #[cfg(unix)]
    fn force_kill_test_pid(pid: u32) {
        if let Ok(target) = libc::pid_t::try_from(pid)
            && target > 1
        {
            unsafe {
                let _ = libc::kill(target, libc::SIGKILL);
            }
        }
    }

    #[cfg(not(any(windows, unix)))]
    fn force_kill_test_pid(_pid: u32) {}

    #[cfg(windows)]
    fn is_process_alive(pid: u32) -> bool {
        use windows_sys::Win32::{
            Foundation::{CloseHandle, STILL_ACTIVE},
            System::Threading::{
                GetExitCodeProcess, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
            },
        };
        unsafe {
            let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if handle.is_null() {
                return false;
            }
            let mut code = 0u32;
            let ok = GetExitCodeProcess(handle, &mut code) != 0;
            let _ = CloseHandle(handle);
            ok && code == STILL_ACTIVE as u32
        }
    }

    #[cfg(unix)]
    fn is_process_alive(pid: u32) -> bool {
        libc::pid_t::try_from(pid)
            .is_ok_and(|target| target > 1 && unsafe { libc::kill(target, 0) } == 0)
    }

    #[cfg(not(any(windows, unix)))]
    fn is_process_alive(_pid: u32) -> bool {
        false
    }

    fn wait_until_dead(pid: u32, wait: Duration) -> bool {
        let deadline = Instant::now() + wait;
        loop {
            if !is_process_alive(pid) {
                return true;
            }
            if Instant::now() >= deadline {
                return false;
            }
            thread::sleep(Duration::from_millis(20));
        }
    }

    fn wait_for_marker_pid(marker_path: &Path, wait: Duration) -> bool {
        let deadline = Instant::now() + wait;
        loop {
            if read_marker_pid(marker_path).is_some() {
                return true;
            }
            if Instant::now() >= deadline {
                return false;
            }
            thread::sleep(Duration::from_millis(10));
        }
    }

    fn write_marker_atomic(path: &Path, content: &str) {
        let tmp = path.with_extension("tmp");
        fs::write(&tmp, content).unwrap();
        let _ = fs::rename(&tmp, path);
    }

    /// Runs a real subprocess for every command so output crosses `run_command`.
    struct ModeFixtureProbe {
        mode: &'static str,
    }

    impl Probe for ModeFixtureProbe {
        fn run(&self, _program: &str, _args: &[&str], _dir: Option<&Path>) -> Option<String> {
            run_command(
                &mut fixture_command(self.mode),
                COMMAND_TIMEOUT,
                COMMAND_OUTPUT_LIMIT,
            )
        }

        fn run_unredacted(
            &self,
            _program: &str,
            _args: &[&str],
            _dir: Option<&Path>,
            output_limit: usize,
        ) -> CommandOutcome {
            run_command_outcome(
                &mut fixture_command(self.mode),
                COMMAND_TIMEOUT,
                output_limit,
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
        let probe = ModeFixtureProbe { mode: "compose" };

        let (findings, ports) = docker_findings(path, &project, &probe);
        assert_eq!(ports.active_ports, [18099]);
        assert!(!ports.incomplete);
        assert_eq!(
            docker_compose_active_ports(path, &probe).active_ports,
            [18099]
        );
        assert!(port_findings(&project.compose_ports, &ports, &probe).is_empty());

        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].code, "DOCKER-SERVICE-001");
        assert!(findings[0].evidence.contains(&"service=api".to_string()));
        let serialized = serde_json::to_string(&findings).unwrap();
        assert!(!serialized.contains("FAKE"), "leaked: {serialized}");
    }

    #[test]
    fn compose_json_between_16kib_and_1mib_keeps_last_container_port_active() {
        let project = Project {
            stack: vec!["Docker".into()],
            compose_ports: vec![18101],
            ..Default::default()
        };
        let path = Path::new(".");
        let probe = ModeFixtureProbe {
            mode: "compose_medium",
        };

        let (_, ports) = docker_findings(path, &project, &probe);
        assert!(!ports.incomplete);
        assert!(
            ports.active_ports.contains(&18101),
            "expected port 18101 from final container line (>16 KiB, <1 MiB), got {:?}",
            ports.active_ports
        );
        assert!(
            docker_compose_active_ports(path, &probe)
                .active_ports
                .contains(&18101)
        );
        assert!(port_findings(&project.compose_ports, &ports, &probe).is_empty());
    }

    #[test]
    fn compose_json_over_1mib_marks_missing_ports_suspected_and_keeps_complete_lines() {
        let project = Project {
            stack: vec!["Docker".into()],
            compose_ports: vec![18102, 18103],
            ..Default::default()
        };
        let path = Path::new(".");
        let probe = ModeFixtureProbe {
            mode: "compose_over_limit",
        };

        let (_, ports) = docker_findings(path, &project, &probe);
        let findings = port_findings(&project.compose_ports, &ports, &probe);
        assert!(
            !findings
                .iter()
                .any(|f| f.evidence.iter().any(|e| e == "port=18102")),
            "complete line before 1 MiB should keep port 18102 active: {findings:?}"
        );
        let missing = findings
            .iter()
            .find(|f| f.evidence.iter().any(|e| e == "port=18103"))
            .unwrap_or_else(|| panic!("expected PORT-CONFLICT-001 for 18103: {findings:?}"));
        assert_eq!(missing.code, "PORT-CONFLICT-001");
        assert_eq!(missing.severity, Severity::Error);
        assert_eq!(missing.confidence, Confidence::Suspected);
        assert!(
            missing
                .evidence
                .iter()
                .any(|e| e == "compose_state=incomplete"),
            "expected compose_state=incomplete in evidence: {:?}",
            missing.evidence
        );
    }

    #[test]
    fn subprocess_fixture_child() {
        match env::var("DEVDOC_TEST_CHILD_MODE").as_deref() {
            Ok("large") => {
                std::io::stdout()
                    .write_all(&vec![b'x'; COMMAND_OUTPUT_LIMIT * 8])
                    .unwrap();
            }
            Ok("sleep") => {
                if let Some(path) = env::var_os("DEVDOC_TEST_CHILD_MARKER") {
                    write_marker_atomic(Path::new(&path), &std::process::id().to_string());
                }
                thread::sleep(Duration::from_secs(10));
            }
            Ok("grandchild_sleep") => {
                if let Some(path) = env::var_os("DEVDOC_TEST_GRANDCHILD_MARKER") {
                    write_marker_atomic(Path::new(&path), &std::process::id().to_string());
                }
                thread::sleep(Duration::from_secs(6));
            }
            Ok("spawn_grandchild_stay") | Ok("spawn_grandchild_exit") => {
                let marker = env::var_os("DEVDOC_TEST_GRANDCHILD_MARKER").unwrap();
                let marker_path = PathBuf::from(&marker);
                #[allow(clippy::zombie_processes)]
                let mut child = fixture_command("grandchild_sleep")
                    .env("DEVDOC_TEST_GRANDCHILD_MARKER", &marker)
                    .stdin(Stdio::null())
                    .stdout(Stdio::inherit())
                    .stderr(Stdio::null())
                    .spawn()
                    .unwrap();
                assert!(wait_for_marker_pid(&marker_path, Duration::from_secs(3)));
                if env::var("DEVDOC_TEST_CHILD_MODE").as_deref() == Ok("spawn_grandchild_stay") {
                    thread::sleep(Duration::from_secs(6));
                    let _ = child.wait();
                }
            }
            Ok("compose") => println!("\n{COMPOSE_PS_WITH_SECRETS}"),
            Ok("compose_medium") => {
                let mut out = std::io::stdout().lock();
                let pad = "p".repeat(140);
                for index in 0..160 {
                    writeln!(
                        out,
                        r#"{{"Service":"svc{index}","State":"running","Health":"","Command":"{pad}","Publishers":null}}"#
                    )
                    .unwrap();
                }
                writeln!(
                    out,
                    r#"{{"Service":"last","State":"running","Health":"healthy","Publishers":[{{"URL":"0.0.0.0","PublishedPort":18101,"Protocol":"tcp"}}]}}"#
                )
                .unwrap();
                out.flush().unwrap();
            }
            Ok("compose_over_limit") => {
                let mut out = std::io::stdout().lock();
                writeln!(
                    out,
                    r#"{{"Service":"first","State":"running","Health":"healthy","Publishers":[{{"URL":"0.0.0.0","PublishedPort":18102,"Protocol":"tcp"}}]}}"#
                )
                .unwrap();
                let pad = "q".repeat(4600);
                for index in 0..250 {
                    writeln!(
                        out,
                        r#"{{"Service":"pad{index}","State":"running","Health":"","Command":"{pad}","Publishers":null}}"#
                    )
                    .unwrap();
                }
                writeln!(
                    out,
                    r#"{{"Service":"beyond","State":"running","Health":"healthy","Publishers":[{{"URL":"0.0.0.0","PublishedPort":18103,"Protocol":"tcp"}}]}}"#
                )
                .unwrap();
                out.flush().unwrap();
            }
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
        let _cleanup = TestPidCleanupGuard {
            marker_path: marker_path.clone(),
        };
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

    #[test]
    fn subprocess_timeout_terminates_live_child_and_grandchild_holding_stdout() {
        let marker = tempdir().unwrap();
        let marker_path = marker.path().join("grandchild.pid");
        let _cleanup = TestPidCleanupGuard {
            marker_path: marker_path.clone(),
        };
        let mut command = fixture_command("spawn_grandchild_stay");
        command.env("DEVDOC_TEST_GRANDCHILD_MARKER", &marker_path);
        let started = Instant::now();
        let result = run_command(&mut command, Duration::from_secs(1), COMMAND_OUTPUT_LIMIT);
        let elapsed = started.elapsed();
        eprintln!("live_child_grandchild elapsed={elapsed:?}");
        assert!(result.is_none());
        let grandchild_pid = read_marker_pid(&marker_path).expect("grandchild pid marker written");
        assert!(
            elapsed < Duration::from_secs(3),
            "expected return near 1s timeout, took {elapsed:?}"
        );
        assert!(
            wait_until_dead(grandchild_pid, Duration::from_millis(500)),
            "grandchild pid {grandchild_pid} should be terminated on timeout"
        );
    }

    #[test]
    fn subprocess_timeout_terminates_grandchild_after_child_exits_holding_stdout() {
        let marker = tempdir().unwrap();
        let marker_path = marker.path().join("grandchild.pid");
        let _cleanup = TestPidCleanupGuard {
            marker_path: marker_path.clone(),
        };
        let mut command = fixture_command("spawn_grandchild_exit");
        command.env("DEVDOC_TEST_GRANDCHILD_MARKER", &marker_path);
        let started = Instant::now();
        let result = run_command(&mut command, Duration::from_secs(1), COMMAND_OUTPUT_LIMIT);
        let elapsed = started.elapsed();
        eprintln!("exited_child_grandchild elapsed={elapsed:?}");
        assert!(result.is_none());
        let grandchild_pid = read_marker_pid(&marker_path).expect("grandchild pid marker written");
        assert!(
            elapsed < Duration::from_secs(3),
            "expected return near 1s timeout, took {elapsed:?}"
        );
        assert!(
            wait_until_dead(grandchild_pid, Duration::from_millis(500)),
            "grandchild pid {grandchild_pid} should be terminated on timeout"
        );
    }
}
