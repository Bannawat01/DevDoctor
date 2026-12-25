# Changelog

All notable changes to DevDoctor are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.3] - 2026-12-25

### Added
- Meaningful project display names from `Cargo.toml`, `package.json`, and directory fallback (#21).
- IPv6 TCP port conflict detection and process ownership on Windows (`AF_INET6`) and Linux (`/proc/net/tcp6`) (#34).
- Missing `.env` variable key detection (`ENV-VAR-001`) and conservative placeholder detection (`ENV-PLACEHOLDER-001`) without revealing values (#35).
- Canonical domain diagnostic functions: `diagnose_rust`, `diagnose_node`, `diagnose_toolchain`, and `diagnose_docker` (#31).
- `RUST-CARGO-001` check for missing `cargo` and real target linker inference (`gnu`/`msvc`) (#32).
- `NODE-PM-002` distinct finding code for `packageManager` mismatches and Bun lockfile support (`bun.lock`, `bun.lockb`) (#31, #32).
- CLI integration contract test suite (`crates/devdoctor-cli/tests/contracts.rs`) (#31).
- GitHub `.wasm` artifact ignore and CI hygiene guard (#33).

### Changed
- Unified diagnostic contracts across `devdoctor-core`, `devdoctor-mcp`, and `devdoctor-cli`, including a typed `FindingCode` registry covering all emitted codes (#31).
- Modularized `devdoctor-core` into `model`, `catalog`, `redact`, `probe`, `project`, and `checks/*` with zero crate-wide `#![allow(...)]` suppressions (#32).
- Eliminated duplicate subprocess invocations (`rustc -vV` once, `node --version` once) via the internal `Probe` abstraction (#32).
- Hardened Compose filename/protocol/static-default parsing, `.env` (`export`, quotes, inline `#`), URL default ports/queries/IPv6, Node `engines.node` range matching, and Yarn PnP/monorepo checks (#32).
- Updated MCP `check_toolchain` to use `diagnose_toolchain` and `explain_finding` to return `isError: true` for unknown codes (#31).
- Updated CLI `doctor` and `check` to validate `--path`, reject unknown areas with exit code `2`, support `--path` and `--json` on `check`, and print `Recommended actions:` (#31).

### Fixed
- Avoided false-positive port conflicts against a project's own running Docker Compose containers and hardened Windows TCP table bounds checks (#27).
- Enforced bounded subprocess timeouts/output caps, local-only PostgreSQL TCP probing, remote Docker context skipping, and URL/home-path redaction (#29).
- Hardened repository and release CI hygiene checks (#28).

## [0.1.2] - 2026-11-19

### Added
- Published `devdoctor-cli` package for direct `cargo install devdoctor-cli` installation (#20).
- README onboarding showcase and overview SVG graphic (#15, #16, #17).

### Changed
- Aligned workspace, crate, and MCP Registry metadata version at `0.1.2` (#14).

## [0.1.1] - 2026-11-08

### Added
- Official MCP Registry submission metadata (`server.json`, `docs/mcp-server.json`).
- Minimal Zed MCP extension wrapper (`zed-extension/`).

## [0.1.0-beta.2] - 2026-11-01

### Added
- Native Windows and Linux TCP port process ownership adapters (#6, #7).
- Domain-specific MCP dispatch for environment and port checks.
- Windows and Linux CI workflows, tag-only release packaging, and community templates (#1).
