use crate::{
    model::Project,
    redact::{redact_url, sanitize_path},
};
use std::{fs, path::Path};

const COMPOSE_FILES: &[&str] = &[
    "compose.yaml",
    "compose.yml",
    "docker-compose.yaml",
    "docker-compose.yml",
    "compose.override.yaml",
    "compose.override.yml",
    "docker-compose.override.yaml",
    "docker-compose.override.yml",
];

fn project_name(path: &Path) -> String {
    if let Ok(text) = fs::read_to_string(path.join("Cargo.toml"))
        && let Ok(manifest) = toml::from_str::<toml::Value>(&text)
        && let Some(name) = manifest
            .get("package")
            .and_then(|package| package.get("name"))
            .and_then(toml::Value::as_str)
            .filter(|name| !name.trim().is_empty())
    {
        return name.to_string();
    }
    if let Ok(text) = fs::read_to_string(path.join("package.json"))
        && let Ok(manifest) = serde_json::from_str::<serde_json::Value>(&text)
        && let Some(name) = manifest
            .get("name")
            .and_then(serde_json::Value::as_str)
            .filter(|name| !name.trim().is_empty())
    {
        return name.to_string();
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
        ("go.mod", "Go"),
        ("pyproject.toml", "Python"),
        ("requirements.txt", "Python"),
    ] {
        if exists(f) {
            p.files.push(f.into());
            if !p.stack.contains(&s.into()) {
                p.stack.push(s.into());
            }
        }
    }
    for f in COMPOSE_FILES {
        if exists(f) {
            p.files.push((*f).into());
            if !p.stack.iter().any(|s| s == "Docker") {
                p.stack.push("Docker".into());
            }
            if let Ok(v) = fs::read_to_string(path.join(f)) {
                parse_ports(&v, &mut p);
            }
        }
    }
    let env = path.join(".env.example");
    if env.is_file() {
        p.env_example = read_env_names(&env);
        p.files.push(".env.example".into());
    }
    if let Ok(v) = fs::read_to_string(path.join(".env")) {
        p.database_url = find_var(&v, "DATABASE_URL").map(|v| redact_url(&v));
        p.redis_url = find_var(&v, "REDIS_URL").map(|v| redact_url(&v));
    }
    p
}

pub(crate) fn strip_env_export(raw_key: &str) -> &str {
    let trimmed = raw_key.trim();
    if let Some(rest) = trimmed.strip_prefix("export")
        && rest.starts_with(char::is_whitespace)
    {
        rest.trim()
    } else {
        trimmed
    }
}

fn read_env_names(p: &Path) -> Vec<String> {
    fs::read_to_string(p)
        .unwrap_or_default()
        .lines()
        .filter_map(|l| {
            let trimmed = l.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                return None;
            }
            let (raw_key, _) = trimmed.split_once('=')?;
            let key = strip_env_export(raw_key);
            (!key.is_empty() && !key.starts_with('#')).then(|| key.to_string())
        })
        .collect()
}

pub(crate) fn parse_env_entries(s: &str) -> Vec<(String, String)> {
    s.lines()
        .filter_map(|l| {
            let trimmed = l.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                return None;
            }
            let (raw_key, raw_value) = trimmed.split_once('=')?;
            let key = strip_env_export(raw_key);
            if key.is_empty() || key.starts_with('#') {
                return None;
            }
            Some((key.to_string(), parse_env_value(raw_value)))
        })
        .collect()
}

pub(crate) fn find_var(s: &str, k: &str) -> Option<String> {
    parse_env_entries(s)
        .into_iter()
        .find_map(|(key, value)| (key == k).then_some(value))
}

fn parse_env_value(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Some(first @ ('"' | '\'')) = trimmed.chars().next() {
        let inner = &trimmed[first.len_utf8()..];
        if let Some(end) = inner.find(first) {
            return inner[..end].to_string();
        }
        return inner.to_string();
    }
    // Strip unquoted inline `#` comments only when at start or preceded by whitespace.
    let mut prev_ws = true;
    for (idx, ch) in trimmed.char_indices() {
        if ch == '#' && prev_ws {
            return trimmed[..idx].trim_end().to_string();
        }
        prev_ws = ch.is_whitespace();
    }
    trimmed.to_string()
}

fn resolve_static_port(raw: &str) -> Option<u16> {
    let text = raw.trim();
    if let Ok(port) = text.parse::<u16>() {
        return Some(port);
    }
    let inner = text.strip_prefix("${")?.strip_suffix('}')?;
    let default = inner
        .split_once(":-")
        .or_else(|| inner.split_once('-'))
        .map(|(_, d)| d.trim())?;
    default.parse::<u16>().ok()
}

fn split_port_mapping(text: &str) -> Vec<&str> {
    let mut fields = Vec::new();
    let mut start = 0;
    let mut brace_depth = 0usize;
    let mut in_brackets = false;
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'$' if bytes.get(i + 1) == Some(&b'{') => {
                brace_depth += 1;
                i += 2;
                continue;
            }
            b'}' if brace_depth > 0 => brace_depth -= 1,
            b'[' if brace_depth == 0 => in_brackets = true,
            b']' if brace_depth == 0 => in_brackets = false,
            b':' if brace_depth == 0 && !in_brackets => {
                fields.push(&text[start..i]);
                start = i + 1;
            }
            _ => {}
        }
        i += 1;
    }
    fields.push(&text[start..]);
    fields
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
            let pair: Option<(u16, u16)> = if let Some(text) = port.as_str() {
                let text = text.trim();
                let (mapping, protocol) = match text.rsplit_once('/') {
                    Some((m, proto)) => (m, Some(proto.trim())),
                    None => (text, None),
                };
                if protocol.is_some_and(|proto| proto.eq_ignore_ascii_case("udp")) {
                    continue;
                }
                if protocol.is_some_and(|proto| !proto.eq_ignore_ascii_case("tcp")) {
                    continue;
                }
                let fields = split_port_mapping(mapping);
                if fields.len() < 2 {
                    None
                } else {
                    let host = resolve_static_port(fields[fields.len() - 2]);
                    let container = resolve_static_port(fields[fields.len() - 1]);
                    host.zip(container)
                }
            } else {
                let protocol = port
                    .get("protocol")
                    .and_then(serde_yaml::Value::as_str)
                    .map(str::trim);
                if protocol.is_some_and(|proto| proto.eq_ignore_ascii_case("udp")) {
                    continue;
                }
                if protocol.is_some_and(|proto| !proto.eq_ignore_ascii_case("tcp")) {
                    continue;
                }
                let host = port.get("published").and_then(port_number);
                let container = port.get("target").and_then(port_number);
                host.zip(container)
            };
            let Some((host, container)) = pair else {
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
        .or_else(|| resolve_static_port(value.as_str()?))
}

pub(crate) fn parse_url_host_port(url: &str) -> Option<(String, u16)> {
    let (scheme, rest) = url.split_once("://")?;
    let default_port =
        if scheme.eq_ignore_ascii_case("postgres") || scheme.eq_ignore_ascii_case("postgresql") {
            Some(5432_u16)
        } else if scheme.eq_ignore_ascii_case("redis") || scheme.eq_ignore_ascii_case("rediss") {
            Some(6379_u16)
        } else {
            None
        };
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    let hostport = authority.rsplit_once('@').map_or(authority, |(_, a)| a);
    if hostport.is_empty() {
        return None;
    }
    if let Some(after_bracket) = hostport.strip_prefix('[') {
        let (host, tail) = after_bracket.split_once(']')?;
        if host.is_empty() {
            return None;
        }
        let port = if tail.is_empty() {
            default_port?
        } else {
            tail.strip_prefix(':')?.parse::<u16>().ok()?
        };
        return Some((host.to_string(), port));
    }
    if let Some((host, port)) = hostport.rsplit_once(':') {
        if host.is_empty() {
            return None;
        }
        Some((host.to_string(), port.parse::<u16>().ok()?))
    } else {
        Some((hostport.to_string(), default_port?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::redact::redacted_env;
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
    fn compose_parser_handles_yaml_filenames_protocols_and_static_defaults() {
        let d = tempdir().unwrap();
        fs::write(
            d.path().join("docker-compose.yaml"),
            concat!(
                "services:\n",
                "  db:\n",
                "    ports:\n",
                "      - \"${POSTGRES_PORT:-15432}:5432/tcp\"\n",
                "  dns:\n",
                "    ports:\n",
                "      - \"5353:53/udp\"\n",
                "      - target: 5354\n",
                "        published: 5354\n",
                "        protocol: udp\n",
                "  api:\n",
                "    ports:\n",
                "      - \"127.0.0.1:8080:8080/tcp\"\n",
                "      - target: 9090\n",
                "        published: \"${METRICS_PORT:-19090}\"\n",
                "        protocol: tcp\n",
                "  ipv6_web:\n",
                "    ports:\n",
                "      - \"[::1]:8443:443\"\n",
                "  shell_expr:\n",
                "    ports:\n",
                "      - \"${DYNAMIC:-$(echo 1)}:7000\"\n",
            ),
        )
        .unwrap();
        let project = detect_project(d.path());
        assert!(project.stack.iter().any(|s| s == "Docker"));
        assert_eq!(project.compose_ports, vec![15432, 8080, 19090, 8443]);
        assert_eq!(project.compose_db_ports, vec![15432]);
    }

    #[test]
    fn malformed_configuration_is_not_a_port_mapping() {
        let d = tempdir().unwrap();
        fs::write(d.path().join("compose.yml"), "ports: [not-a-port]\n").unwrap();
        assert!(detect_project(d.path()).compose_ports.is_empty());
    }

    #[test]
    fn env_parser_handles_export_quotes_and_inline_comments() {
        let content = concat!(
            "# comment\n",
            "export DATABASE_URL='postgres://localhost/db#frag' # trailing\n",
            "HOST=localhost # inline comment\n",
            "DOUBLE=\"val # kept\" # trailing\n",
        );
        assert_eq!(
            find_var(content, "DATABASE_URL").as_deref(),
            Some("postgres://localhost/db#frag")
        );
        assert_eq!(find_var(content, "HOST").as_deref(), Some("localhost"));
        assert_eq!(find_var(content, "DOUBLE").as_deref(), Some("val # kept"));

        let d = tempdir().unwrap();
        fs::write(d.path().join(".env.example"), "export FOO=\nBAR=\n# BAZ=\n").unwrap();
        let project = detect_project(d.path());
        assert_eq!(project.env_example, vec!["FOO", "BAR"]);
    }

    #[test]
    fn url_parser_handles_default_port_queries_and_ipv6() {
        assert_eq!(
            parse_url_host_port("postgres://user:pass@localhost/db"),
            Some(("localhost".into(), 5432))
        );
        assert_eq!(
            parse_url_host_port("postgresql://localhost?sslmode=disable"),
            Some(("localhost".into(), 5432))
        );
        assert_eq!(
            parse_url_host_port("postgres://localhost:5433?sslmode=disable"),
            Some(("localhost".into(), 5433))
        );
        assert_eq!(
            parse_url_host_port("postgres://user:pass@[::1]:15432/db"),
            Some(("::1".into(), 15432))
        );
        assert_eq!(
            parse_url_host_port("postgres://[::1]/db"),
            Some(("::1".into(), 5432))
        );
        assert_eq!(parse_url_host_port("mysql://localhost/db"), None);
        assert_eq!(
            parse_url_host_port("redis://localhost"),
            Some(("localhost".into(), 6379))
        );
        assert_eq!(
            parse_url_host_port("rediss://:secret@127.0.0.1:6380/0"),
            Some(("127.0.0.1".into(), 6380))
        );
    }

    #[test]
    fn detects_go_python_and_redacts_redis_url() {
        let d = tempdir().unwrap();
        fs::write(d.path().join("go.mod"), "module example.com/app\n").unwrap();
        fs::write(d.path().join("pyproject.toml"), "[project]\nname='app'\n").unwrap();
        fs::write(
            d.path().join(".env"),
            "REDIS_URL=redis://default:redis-secret@localhost:6379/0\n",
        )
        .unwrap();
        let project = detect_project(d.path());
        assert!(project.stack.iter().any(|s| s == "Go"));
        assert!(project.stack.iter().any(|s| s == "Python"));
        let redis_url = project.redis_url.expect("expected redacted redis_url");
        assert!(!redis_url.contains("redis-secret"));
        assert!(redis_url.contains("<redacted>"));
    }
}
