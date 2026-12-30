use crate::{
    model::Project,
    redact::{redact_url, sanitize_path},
};
use std::{env, fs, path::Path};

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

/// Nested `${A:-${B:-...}}` levels to follow before treating a value as unresolvable.
const MAX_INTERPOLATION_DEPTH: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ConfigReadError {
    Utf16,
    NotUtf8,
    Io,
}

impl ConfigReadError {
    pub(crate) const fn reason(self) -> &'static str {
        match self {
            Self::Utf16 => "utf16",
            Self::NotUtf8 => "not_utf8",
            Self::Io => "io_error",
        }
    }
}

/// Read a UTF-8 configuration file, ignoring a leading byte order mark.
pub(crate) fn read_config(path: &Path) -> Result<String, ConfigReadError> {
    let bytes = fs::read(path).map_err(|_| ConfigReadError::Io)?;
    // NUL never appears in these text formats, so it means UTF-16 without a byte order mark.
    if bytes.starts_with(&[0xff, 0xfe]) || bytes.starts_with(&[0xfe, 0xff]) || bytes.contains(&0) {
        return Err(ConfigReadError::Utf16);
    }
    let text = String::from_utf8(bytes).map_err(|_| ConfigReadError::NotUtf8)?;
    Ok(match text.strip_prefix('\u{feff}') {
        Some(stripped) => stripped.to_string(),
        None => text,
    })
}

fn project_name(path: &Path) -> String {
    if let Ok(text) = read_config(&path.join("Cargo.toml"))
        && let Ok(manifest) = toml::from_str::<toml::Value>(&text)
        && let Some(name) = manifest
            .get("package")
            .and_then(|package| package.get("name"))
            .and_then(toml::Value::as_str)
            .filter(|name| !name.trim().is_empty())
    {
        return name.to_string();
    }
    if let Ok(text) = read_config(&path.join("package.json"))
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
    detect_project_with_env(path, &|key| env::var(key).ok())
}

/// Detect a project, resolving Compose variables with `process_env` before `.env`.
pub(crate) fn detect_project_with_env(
    path: &Path,
    process_env: &dyn Fn(&str) -> Option<String>,
) -> Project {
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
    let dotenv = read_config(&path.join(".env"))
        .map(|text| parse_env_entries(&text))
        .unwrap_or_default();
    let lookup = |key: &str| process_env(key).or_else(|| entry_value(&dotenv, key));
    for f in COMPOSE_FILES {
        if exists(f) {
            p.files.push((*f).into());
            if !p.stack.iter().any(|s| s == "Docker") {
                p.stack.push("Docker".into());
            }
            if let Ok(v) = read_config(&path.join(f)) {
                parse_ports(&v, &lookup, &mut p);
            }
        }
    }
    let env = path.join(".env.example");
    if env.is_file() {
        p.env_example = read_config(&env)
            .map(|text| parse_env_entries(&text))
            .unwrap_or_default()
            .into_iter()
            .map(|(key, _)| key)
            .collect();
        p.files.push(".env.example".into());
    }
    p.database_url = entry_value(&dotenv, "DATABASE_URL").map(|v| redact_url(&v));
    p.redis_url = entry_value(&dotenv, "REDIS_URL").map(|v| redact_url(&v));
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

/// Parse dotenv text. Quoted values may span lines, and the last duplicate key wins.
pub(crate) fn parse_env_entries(s: &str) -> Vec<(String, String)> {
    let mut entries: Vec<(String, String)> = Vec::new();
    let mut rest = s;
    while !rest.is_empty() {
        let current = rest;
        let (line, after) = current.split_once('\n').unwrap_or((current, ""));
        rest = after;
        if line.trim_start().starts_with('#') {
            continue;
        }
        let Some((raw_key, raw_value)) = line.split_once('=') else {
            continue;
        };
        let key = strip_env_export(raw_key);
        if key.is_empty() {
            continue;
        }
        let quoted = current[raw_key.len() + 1..].trim_start_matches([' ', '\t']);
        let value = if let Some((value, tail)) = split_quoted(quoted) {
            rest = tail.split_once('\n').map_or("", |(_, next)| next);
            value.to_string()
        } else {
            parse_env_value(raw_value)
        };
        if let Some(existing) = entries.iter_mut().find(|(present, _)| present == key) {
            existing.1 = value;
        } else {
            entries.push((key.to_string(), value));
        }
    }
    entries
}

/// Split text that starts with a quote into the quoted value and the text after it.
/// Returns `None` when the text is not quoted or the quote is never closed.
fn split_quoted(text: &str) -> Option<(&str, &str)> {
    let quote = text.chars().next().filter(|c| matches!(c, '"' | '\''))?;
    let inner = &text[1..];
    let mut escaped = false;
    for (index, ch) in inner.char_indices() {
        if escaped {
            escaped = false;
        } else if ch == '\\' {
            escaped = true;
        } else if ch == quote {
            return Some((&inner[..index], &inner[index + 1..]));
        }
    }
    None
}

fn entry_value(entries: &[(String, String)], key: &str) -> Option<String> {
    entries
        .iter()
        .find_map(|(present, value)| (present == key).then(|| value.clone()))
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

/// Resolve Compose variables in `text`. Returns `None` for syntax Compose would reject.
fn interpolate(
    text: &str,
    lookup: &dyn Fn(&str) -> Option<String>,
    depth: usize,
) -> Option<String> {
    if depth > MAX_INTERPOLATION_DEPTH {
        return None;
    }
    let name_len = |s: &str| {
        s.char_indices()
            .find(|(index, c)| {
                !(c.is_ascii_alphabetic() || *c == '_' || (*index > 0 && c.is_ascii_digit()))
            })
            .map_or(s.len(), |(index, _)| index)
    };
    let mut output = String::new();
    let mut rest = text;
    while let Some(index) = rest.find('$') {
        output.push_str(&rest[..index]);
        rest = &rest[index + 1..];
        if let Some(after) = rest.strip_prefix('$') {
            output.push('$');
            rest = after;
            continue;
        }
        let Some(braced) = rest.strip_prefix('{') else {
            let end = name_len(rest);
            if end == 0 {
                return None;
            }
            output.push_str(&lookup(&rest[..end]).unwrap_or_default());
            rest = &rest[end..];
            continue;
        };
        let end = closing_brace(braced)?;
        let (name, operation) = braced[..end].split_at(name_len(&braced[..end]));
        rest = &braced[end + 1..];
        if name.is_empty() {
            return None;
        }
        let value = lookup(name);
        if operation.is_empty() {
            output.push_str(&value.unwrap_or_default());
            continue;
        }
        // With a leading colon, an empty value counts as unset.
        let (present, operation) = match operation.strip_prefix(':') {
            Some(operation) => (value.filter(|v| !v.is_empty()), operation),
            None => (value, operation),
        };
        let operator = operation.chars().next()?;
        let argument = &operation[operator.len_utf8()..];
        let resolved = match (operator, present) {
            ('-' | '?', Some(value)) => value,
            ('-', None) | ('+', Some(_)) => interpolate(argument, lookup, depth + 1)?,
            ('+', None) => String::new(),
            _ => return None,
        };
        output.push_str(&resolved);
    }
    output.push_str(rest);
    Some(output)
}

/// Find the `}` that closes a `${` whose contents start at `text`.
fn closing_brace(text: &str) -> Option<usize> {
    let bytes = text.as_bytes();
    let mut depth = 0usize;
    for (index, byte) in bytes.iter().enumerate() {
        match byte {
            b'{' if index > 0 && bytes[index - 1] == b'$' => depth += 1,
            b'}' if depth == 0 => return Some(index),
            b'}' => depth -= 1,
            _ => {}
        }
    }
    None
}

fn split_port_mapping(text: &str) -> Vec<&str> {
    let mut in_brackets = false;
    text.split(|c| {
        match c {
            '[' => in_brackets = true,
            ']' => in_brackets = false,
            _ => {}
        }
        c == ':' && !in_brackets
    })
    .collect()
}

/// Apply YAML merge keys from the innermost value outwards, so that chained merges such as
/// `web: <<: *b` where `b: <<: *a` also resolve. `apply_merge` alone handles one level.
fn apply_nested_merges(value: &mut serde_yaml::Value) {
    match value {
        serde_yaml::Value::Mapping(mapping) => {
            mapping.values_mut().for_each(apply_nested_merges);
            if mapping.contains_key("<<") {
                // Compose rejects an invalid merge; keep the keys that are still readable.
                let _ = value.apply_merge();
            }
        }
        serde_yaml::Value::Sequence(sequence) => sequence.iter_mut().for_each(apply_nested_merges),
        serde_yaml::Value::Tagged(tagged) => apply_nested_merges(&mut tagged.value),
        _ => {}
    }
}

fn parse_ports(s: &str, lookup: &dyn Fn(&str) -> Option<String>, p: &mut Project) {
    let Ok(mut root) = serde_yaml::from_str::<serde_yaml::Value>(s) else {
        return;
    };
    apply_nested_merges(&mut root);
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
                let Some(text) = interpolate(text, lookup, 0) else {
                    continue;
                };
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
                    let host = fields[fields.len() - 2].trim().parse().ok();
                    let container = fields[fields.len() - 1].trim().parse().ok();
                    host.zip(container)
                }
            } else {
                let protocol = port
                    .get("protocol")
                    .and_then(serde_yaml::Value::as_str)
                    .and_then(|text| interpolate(text, lookup, 0));
                let protocol = protocol.as_deref().map(str::trim);
                if protocol.is_some_and(|proto| proto.eq_ignore_ascii_case("udp")) {
                    continue;
                }
                if protocol.is_some_and(|proto| !proto.eq_ignore_ascii_case("tcp")) {
                    continue;
                }
                let host = port.get("published").and_then(|v| port_number(v, lookup));
                let container = port.get("target").and_then(|v| port_number(v, lookup));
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

fn port_number(value: &serde_yaml::Value, lookup: &dyn Fn(&str) -> Option<String>) -> Option<u16> {
    value
        .as_u64()
        .and_then(|port| u16::try_from(port).ok())
        .or_else(|| interpolate(value.as_str()?, lookup, 0)?.trim().parse().ok())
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

    fn find_var(s: &str, key: &str) -> Option<String> {
        entry_value(&parse_env_entries(s), key)
    }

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
        let project = detect_project_with_env(d.path(), &|_| None);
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

    fn ports_for(compose: &str, dotenv: Option<&str>, process: &[(&str, &str)]) -> Vec<u16> {
        let d = tempdir().unwrap();
        fs::write(d.path().join("compose.yaml"), compose).unwrap();
        if let Some(dotenv) = dotenv {
            fs::write(d.path().join(".env"), dotenv).unwrap();
        }
        let mut probe = crate::probe::MockProbe::default();
        for (key, value) in process {
            probe.env_vars.insert((*key).into(), (*value).into());
        }
        crate::diagnose_with_probe(d.path(), &probe)
            .project
            .compose_ports
    }

    fn compose_with_port(port: &str) -> String {
        format!("services:\n  web:\n    ports:\n      - \"{port}\"\n")
    }

    // Expected values below were checked against `docker compose config` v5.8.1.
    #[test]
    fn compose_ports_prefer_process_env_then_dotenv_then_default() {
        let compose = compose_with_port("${WEB_PORT:-8080}:80");
        let dotenv = Some("WEB_PORT=9099\n");
        assert_eq!(ports_for(&compose, dotenv, &[("WEB_PORT", "9100")]), [9100]);
        assert_eq!(ports_for(&compose, dotenv, &[]), [9099]);
        assert_eq!(ports_for(&compose, None, &[]), [8080]);
        // An empty process value still overrides .env, so `:-` uses the default.
        assert_eq!(ports_for(&compose, dotenv, &[("WEB_PORT", "")]), [8080]);

        let long = "services:\n  web:\n    ports:\n      - target: 80\n        published: \"${WEB_PORT:-8080}\"\n";
        assert_eq!(ports_for(long, dotenv, &[]), [9099]);
    }

    #[test]
    fn compose_ports_support_interpolation_operators() {
        for (port, dotenv, expected) in [
            ("$WEB_PORT:80", "WEB_PORT=9099\n", vec![9099]),
            ("${WEB_PORT}:80", "WEB_PORT=9099\n", vec![9099]),
            ("${WEB_PORT}:80", "", vec![]),
            ("${WEB_PORT}", "WEB_PORT=9099:80\n", vec![9099]),
            ("${WEB_PORT-8080}:80", "WEB_PORT=\n", vec![]),
            ("${WEB_PORT:-${ALT:-8082}}:80", "ALT=9098\n", vec![9098]),
            ("${WEB_PORT:-${ALT:-8082}}:80", "", vec![8082]),
            ("${WEB_PORT:+8083}:80", "WEB_PORT=1\n", vec![8083]),
            ("${WEB_PORT:?required}:80", "WEB_PORT=9099\n", vec![9099]),
            ("${WEB_PORT:?required}:80", "", vec![]),
            ("8089:80/${PROTO:-udp}", "", vec![]),
            ("$$WEB_PORT:80", "WEB_PORT=9099\n", vec![]),
            ("${WEB_PORT:-8080:80", "", vec![]),
        ] {
            assert_eq!(
                ports_for(&compose_with_port(port), Some(dotenv), &[]),
                expected,
                "port {port:?} with .env {dotenv:?}"
            );
        }
        let deep = format!("{}8080{}:80", "${A:-".repeat(5000), "}".repeat(5000));
        assert!(ports_for(&compose_with_port(&deep), None, &[]).is_empty());
    }

    #[test]
    fn compose_ports_follow_yaml_merge_keys() {
        for (compose, expected) in [
            (
                "x-b: &b\n  ports: [\"8085:80\"]\nservices:\n  web:\n    <<: *b\n",
                8085,
            ),
            (
                "x-a: &a\n  ports: [\"8086:80\"]\nx-b: &b\n  <<: *a\nservices:\n  web:\n    <<: *b\n",
                8086,
            ),
            (
                "x-a: &a\n  image: x\nx-b: &b\n  ports: [\"8087:80\"]\nservices:\n  web:\n    <<: [*a, *b]\n",
                8087,
            ),
            (
                "x-b: &b\n  ports: [\"8085:80\"]\nservices:\n  web:\n    <<: *b\n    ports: [\"8088:80\"]\n",
                8088,
            ),
        ] {
            assert_eq!(ports_for(compose, None, &[]), [expected]);
        }
    }

    #[test]
    fn config_files_with_utf8_bom_are_parsed() {
        let d = tempdir().unwrap();
        let bom = "\u{feff}";
        fs::write(
            d.path().join("package.json"),
            format!("{bom}{{\"name\":\"bom-app\"}}"),
        )
        .unwrap();
        fs::write(
            d.path().join(".env.example"),
            format!("{bom}DATABASE_URL=\n"),
        )
        .unwrap();
        fs::write(
            d.path().join(".env"),
            format!("{bom}DATABASE_URL=postgres://localhost:5433/db\n"),
        )
        .unwrap();
        let project = detect_project(d.path());
        assert_eq!(project.name, "bom-app");
        assert_eq!(project.env_example, ["DATABASE_URL"]);
        assert!(project.database_url.is_some());
        assert!(redacted_env(d.path()).contains_key("DATABASE_URL"));
        let report = crate::diagnose_with_probe(d.path(), &crate::probe::MockProbe::default());
        for code in ["ENV-VAR-001", "NODE-CONFIG-001"] {
            assert!(report.findings.iter().all(|f| f.code != code), "{code}");
        }
    }

    #[test]
    fn env_parser_handles_multiline_quotes_and_last_duplicate() {
        let content = concat!(
            "KEY=\"-----BEGIN FAKE KEY-----\r\n",
            "MIIabc==\r\n",
            "INNER=nope\r\n",
            "-----END FAKE KEY-----\" # trailing\r\n",
            "PORT=1\r\n",
            "SINGLE='a\r\n",
            "b'\r\n",
            "ESCAPED=\"a\\\"\r\n",
            "HIDDEN=nope\"\r\n",
            "PORT=2\r\n",
        );
        let entries = parse_env_entries(content);
        let keys: Vec<_> = entries.iter().map(|(key, _)| key.as_str()).collect();
        assert_eq!(keys, ["KEY", "PORT", "SINGLE", "ESCAPED"]);
        assert!(entries[0].1.contains("MIIabc=="));
        assert_eq!(find_var(content, "PORT").as_deref(), Some("2"));

        // An unterminated quote must not hide the variables that follow it.
        let unterminated = "PATH_A=\"C:\\dir\\\"\nNEXT=1\n";
        assert_eq!(
            find_var(unterminated, "PATH_A").as_deref(),
            Some("C:\\dir\\")
        );
        assert_eq!(find_var(unterminated, "NEXT").as_deref(), Some("1"));

        let d = tempdir().unwrap();
        fs::write(d.path().join(".env"), content).unwrap();
        let redacted = redacted_env(d.path());
        assert_eq!(redacted.len(), 4);
        assert!(!format!("{redacted:?}").contains("MIIabc"));
    }
}
