#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FindingCode {
    RustToolchainOk,
    RustToolchainUnavailable,
    RustCargoUnavailable,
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
    EnvVarMissing,
    EnvPlaceholderValue,
    EnvUnreadable,
    PostgresConnectFailed,
    RedisConnectFailed,
    GoToolchainOk,
    GoToolchainUnavailable,
    PythonToolchainOk,
    PythonToolchainUnavailable,
    PythonVenvMissing,
}

impl FindingCode {
    pub const ALL: &'static [Self] = &[
        Self::RustToolchainOk,
        Self::RustToolchainUnavailable,
        Self::RustCargoUnavailable,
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
        Self::EnvVarMissing,
        Self::EnvPlaceholderValue,
        Self::EnvUnreadable,
        Self::PostgresConnectFailed,
        Self::RedisConnectFailed,
        Self::GoToolchainOk,
        Self::GoToolchainUnavailable,
        Self::PythonToolchainOk,
        Self::PythonToolchainUnavailable,
        Self::PythonVenvMissing,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RustToolchainOk => "RUST-TOOLCHAIN-OK",
            Self::RustToolchainUnavailable => "RUST-TOOLCHAIN-001",
            Self::RustCargoUnavailable => "RUST-CARGO-001",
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
            Self::EnvVarMissing => "ENV-VAR-001",
            Self::EnvPlaceholderValue => "ENV-PLACEHOLDER-001",
            Self::EnvUnreadable => "ENV-READ-001",
            Self::PostgresConnectFailed => "POSTGRES-CONNECT-001",
            Self::RedisConnectFailed => "REDIS-CONNECT-001",
            Self::GoToolchainOk => "GO-TOOLCHAIN-OK",
            Self::GoToolchainUnavailable => "GO-TOOLCHAIN-001",
            Self::PythonToolchainOk => "PYTHON-TOOLCHAIN-OK",
            Self::PythonToolchainUnavailable => "PYTHON-TOOLCHAIN-001",
            Self::PythonVenvMissing => "PYTHON-VENV-001",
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
            Self::RustCargoUnavailable => (
                "Cargo unavailable",
                "Install Cargo with rustup; DevDoctor does not install it.",
            ),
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
            Self::EnvVarMissing => (
                "Required .env variable is missing",
                "Add the missing variable keys from .env.example to .env without committing secrets.",
            ),
            Self::EnvPlaceholderValue => (
                ".env contains placeholder values",
                "Replace placeholder values in .env with real local configuration without committing secrets.",
            ),
            Self::EnvUnreadable => (
                "Environment file could not be read",
                "Check file permissions and save the file as UTF-8.",
            ),
            Self::PostgresConnectFailed => (
                "PostgreSQL endpoint is unreachable",
                "Start the database or correct the redacted endpoint configuration.",
            ),
            Self::RedisConnectFailed => (
                "Redis endpoint is unreachable",
                "Start Redis or correct the redacted REDIS_URL endpoint configuration.",
            ),
            Self::GoToolchainOk => (
                "Go toolchain available",
                "No action is required; rerun DevDoctor if the selected toolchain changes.",
            ),
            Self::GoToolchainUnavailable => (
                "Go toolchain unavailable",
                "Install Go and ensure `go` is on PATH.",
            ),
            Self::PythonToolchainOk => (
                "Python interpreter available",
                "No action is required; rerun DevDoctor if the selected interpreter changes.",
            ),
            Self::PythonToolchainUnavailable => (
                "Python interpreter unavailable",
                "Install Python 3 and ensure `python3` or `python` is on PATH.",
            ),
            Self::PythonVenvMissing => (
                "Python virtual environment not detected",
                "Create or activate a local virtual environment (for example .venv) for isolated Python dependencies.",
            ),
        }
    }
}

/// Look up a stable DevDoctor finding code and return its `(title, recommendation)`.
///
/// ```
/// let (title, _action) = devdoctor_core::explain("RUST-TOOLCHAIN-OK").unwrap();
/// assert_eq!(title, "Rust compiler available");
/// assert!(devdoctor_core::explain("UNKNOWN-CODE").is_none());
/// ```
pub fn explain(code: &str) -> Option<(&'static str, &'static str)> {
    FindingCode::from_code(code).map(FindingCode::explanation)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn every_finding_code_is_explainable_and_distinct() {
        let mut seen = BTreeSet::new();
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
            "RUST-CARGO-001",
            "RUST-LINKER-001",
            "NODE-TOOLCHAIN-001",
            "NODE-PM-002",
            "ENV-VAR-001",
            "ENV-PLACEHOLDER-001",
            "ENV-READ-001",
            "POSTGRES-CONNECT-001",
            "REDIS-CONNECT-001",
            "GO-TOOLCHAIN-OK",
            "GO-TOOLCHAIN-001",
            "PYTHON-TOOLCHAIN-OK",
            "PYTHON-TOOLCHAIN-001",
            "PYTHON-VENV-001",
        ] {
            assert!(explain(code).is_some(), "expected explain entry for {code}");
        }
        assert!(explain("UNKNOWN-CODE-999").is_none());
    }
}
