use crate::project::strip_env_export;
use std::{collections::BTreeMap, env, fs, path::Path};

/// Redact common secret key-value patterns (`password=`, `token=`, `api_key=`, etc.) from text.
///
/// ```
/// assert_eq!(
///     devdoctor_core::redact_text("token=abc123 password=hunter2"),
///     "token=<redacted> password=<redacted>"
/// );
/// ```
pub fn redact_text(input: &str) -> String {
    let mut out = input.to_string();
    let delimiters = ['?', '&', ';', ',', ' ', '\t', '\r', '\n', '"', '\''];
    let mut pos = 0;
    while pos < out.len() {
        let Some(rel_eq) = out[pos..].find('=') else {
            break;
        };
        let eq_idx = pos + rel_eq;
        let key_start = out[..eq_idx]
            .bytes()
            .rposition(|byte| !(byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-')))
            .map_or(0, |index| index + 1);
        let key = &out[key_start..eq_idx];
        if !is_sensitive_key(&key.to_ascii_lowercase()) {
            pos = eq_idx + 1;
            continue;
        }
        let mut value_start = eq_idx + 1;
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
        pos = (value_start + "<redacted>".len() + usize::from(quote.is_some())).min(out.len());
    }
    out
}

fn is_sensitive_key(key_lower: &str) -> bool {
    const SUFFIXES: &[&str] = &[
        "password",
        "passwd",
        "passphrase",
        "api_key",
        "apikey",
        "secret",
        "token",
        "auth",
    ];
    SUFFIXES.iter().any(|suffix| key_lower.ends_with(suffix))
        || (key_lower.ends_with("pass") && !key_lower.ends_with("bypass"))
}

pub(crate) fn redact_url(url: &str) -> String {
    let mut redacted = url.to_string();
    if let Some(scheme_end) = redacted.find("://") {
        let authority_start = scheme_end + 3;
        if let Some(replacement) = redact_url_rest(&redacted[authority_start..]) {
            redacted.replace_range(authority_start.., &replacement);
        }
    }
    redact_text(&redacted)
}

fn redact_url_rest(rest: &str) -> Option<String> {
    if !rest.contains('@') {
        return None;
    }
    let first_delim = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let prefix = &rest[..first_delim];
    let tail = &rest[first_delim..];
    if !prefix.contains('@') && is_valid_hostport(prefix) && is_query_only_at(tail) {
        return is_ambiguous_target(prefix, tail).then(|| "<redacted>".to_string());
    }
    if let Some(at) = prefix.rfind('@')
        && is_valid_hostport(&prefix[at + 1..])
        && (!tail.contains('@') || is_query_only_at(tail))
    {
        if is_ambiguous_target(&prefix[at + 1..], tail) {
            return Some("<redacted>".to_string());
        }
        return Some(format!("<redacted>@{}", &rest[at + 1..]));
    }
    let mut best: Option<(usize, &str)> = None;
    for (at, _) in rest.match_indices('@') {
        let after = &rest[at + 1..];
        let hp_end = after.find(['/', '?', '#']).unwrap_or(after.len());
        let hp = &after[..hp_end];
        let after_tail = &after[hp_end..];
        if is_valid_hostport(hp) && (!after_tail.contains('@') || is_query_only_at(after_tail)) {
            if let Some((_, prev_tail)) = best
                && prev_tail.contains('@')
                && is_query_only_at(prev_tail)
            {
                break;
            }
            if is_ambiguous_target(hp, after_tail) {
                return Some("<redacted>".to_string());
            }
            best = Some((at, after_tail));
        }
    }
    if let Some((at, _)) = best {
        Some(format!("<redacted>@{}", &rest[at + 1..]))
    } else {
        Some("<redacted>".to_string())
    }
}

/// An `@` in the query may really end a password that contains `?`. Trust the parsed
/// host only when a path follows it and it looks like a host rather than a user or password.
fn is_ambiguous_target(hostport: &str, tail: &str) -> bool {
    if !tail.contains('@') {
        return false;
    }
    let host = hostport.split(':').next().unwrap_or_default();
    let recognizable =
        hostport.starts_with('[') || host.contains('.') || host.eq_ignore_ascii_case("localhost");
    !(tail.starts_with('/') && recognizable)
}

fn is_valid_host(host: &str) -> bool {
    !host.is_empty()
        && !host.starts_with('.')
        && !host.ends_with('.')
        && !host.contains("..")
        && host
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_'))
}

fn is_valid_hostport(s: &str) -> bool {
    if let Some(after_bracket) = s.strip_prefix('[') {
        let Some((addr, tail)) = after_bracket.split_once(']') else {
            return false;
        };
        if addr.parse::<std::net::Ipv6Addr>().is_err() {
            return false;
        }
        return if tail.is_empty() {
            true
        } else {
            tail.strip_prefix(':').is_some_and(|port| {
                !port.is_empty()
                    && port.bytes().all(|byte| byte.is_ascii_digit())
                    && port.parse::<u16>().is_ok()
            })
        };
    }
    if let Some((host, port)) = s.rsplit_once(':') {
        is_valid_host(host)
            && !port.is_empty()
            && port.bytes().all(|byte| byte.is_ascii_digit())
            && port.parse::<u16>().is_ok()
    } else {
        is_valid_host(s)
    }
}

fn is_query_only_at(tail: &str) -> bool {
    if tail.is_empty() {
        return true;
    }
    let (before_frag, fragment) = match tail.split_once('#') {
        Some((before, frag)) => (before, Some(frag)),
        None => (tail, None),
    };
    if fragment.is_some_and(|frag| frag.contains('@')) {
        return false;
    }
    let (path, query) = match before_frag.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (before_frag, None),
    };
    if path.contains('@') {
        return false;
    }
    let Some(query) = query else {
        return true;
    };
    query.split('&').all(|param| {
        if !param.contains('@') {
            return true;
        }
        let Some((key, val)) = param.split_once('=') else {
            return false;
        };
        if key.is_empty() || key.contains('@') {
            return false;
        }
        let Some((_, after_at)) = val.split_once('@') else {
            return false;
        };
        !after_at.contains('/') && !after_at.contains(':')
    })
}

pub(crate) fn sanitize_path(path: &str) -> String {
    let home = env::var_os("USERPROFILE")
        .or_else(|| env::var_os("HOME"))
        .and_then(|home| home.into_string().ok());
    home.map_or_else(|| path.to_string(), |home| sanitize_path_under(path, &home))
}

pub(crate) fn sanitize_path_under(path: &str, home: &str) -> String {
    let home = home.trim_end_matches(['/', '\\']);
    if home.is_empty() {
        return path.into();
    }
    let Some(prefix) = path.get(..home.len()) else {
        return path.into();
    };
    let matches = prefix.bytes().zip(home.bytes()).all(|(left, right)| {
        let norm = |byte: u8| {
            if byte == b'\\' {
                b'/'
            } else {
                byte.to_ascii_lowercase()
            }
        };
        norm(left) == norm(right)
    });
    if !matches {
        return path.into();
    }
    let tail = &path[home.len()..];
    if tail.is_empty() {
        "~".into()
    } else if tail.starts_with('/') || tail.starts_with('\\') {
        format!("~{tail}")
    } else {
        path.into()
    }
}

pub fn redacted_env(path: &Path) -> BTreeMap<String, String> {
    let mut m = BTreeMap::new();
    if let Ok(s) = fs::read_to_string(path.join(".env")) {
        for l in s.lines() {
            if let Some((k, v)) = l.split_once('=') {
                let k = strip_env_export(k);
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
    use tempfile::tempdir;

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
    fn redacts_url_passwords_containing_delimiters_and_preserves_query_only_at() {
        for raw in [
            "postgres://user:FAKEpa#ss@127.0.0.1:1/db",
            "postgres://user:FAKEpa/ss@127.0.0.1:1/db",
            "postgres://user:FAKEpa?ss@127.0.0.1:1/db",
        ] {
            let redacted = redact_url(raw);
            assert_eq!(
                redacted, "postgres://<redacted>@127.0.0.1:1/db",
                "raw={raw}"
            );
            for leaked in ["FAKEpa", "ss@", "FAKEpa#ss", "FAKEpa/ss", "FAKEpa?ss"] {
                assert!(
                    !redacted.contains(leaked),
                    "leaked {leaked:?} in {redacted:?} for {raw:?}"
                );
            }
            assert_eq!(
                crate::project::parse_url_host_port(&redacted),
                Some(("127.0.0.1".into(), 1))
            );
        }

        assert_eq!(
            redact_url("postgres://user:1234#ss@127.0.0.1:1/db"),
            "postgres://<redacted>@127.0.0.1:1/db"
        );
        assert_eq!(
            redact_url("postgres://user:FAKEp@a#ss@127.0.0.1:1/db"),
            "postgres://<redacted>@127.0.0.1:1/db"
        );

        let with_query_at =
            redact_url("postgres://user:FAKEpa#ss@127.0.0.1:1/db?email=alice@example.com");
        assert_eq!(
            with_query_at,
            "postgres://<redacted>@127.0.0.1:1/db?email=alice@example.com"
        );
        assert_eq!(
            crate::project::parse_url_host_port(&with_query_at),
            Some(("127.0.0.1".into(), 1))
        );

        let query_only_ipv4 = "postgres://127.0.0.1:5432/db?email=alice@example.com";
        assert_eq!(redact_url(query_only_ipv4), query_only_ipv4);
        assert_eq!(
            crate::project::parse_url_host_port(&redact_url(query_only_ipv4)),
            Some(("127.0.0.1".into(), 5432))
        );

        let query_only_host = "postgres://localhost/db?email=alice@example.com&sslmode=require";
        assert_eq!(redact_url(query_only_host), query_only_host);
        assert_eq!(
            crate::project::parse_url_host_port(&redact_url(query_only_host)),
            Some(("localhost".into(), 5432))
        );

        let ipv6 = redact_url("postgres://user:FAKEpa#ss@[::1]:5432/db");
        assert_eq!(ipv6, "postgres://<redacted>@[::1]:5432/db");
        assert_eq!(
            crate::project::parse_url_host_port(&ipv6),
            Some(("::1".into(), 5432))
        );

        let ambiguous = redact_url("postgres://user:FAKEpa#ss@bad host/db");
        assert_eq!(ambiguous, "postgres://<redacted>");
        assert!(!ambiguous.contains("FAKEpa"));
        assert!(!ambiguous.contains("ss@"));
    }

    #[test]
    fn ambiguous_query_at_signs_are_fully_redacted() {
        for raw in [
            "postgres://user:1234?a=FAKE@localhost",
            "postgres://user:1234/x?a=FAKE@localhost",
            "postgres://user:p@ss?x=FAKE@localhost",
            "postgres://user:p@ss/x?y=FAKE@localhost",
        ] {
            assert_eq!(redact_url(raw), "postgres://<redacted>", "raw={raw}");
        }

        for (raw, expected) in [
            (
                "postgres://user:FAKE@localhost:5432/db?email=alice@example.com",
                "postgres://<redacted>@localhost:5432/db?email=alice@example.com",
            ),
            (
                "postgres://db.example.com/app?email=alice@example.com",
                "postgres://db.example.com/app?email=alice@example.com",
            ),
            (
                "postgres://[::1]:5432/db?email=alice@example.com",
                "postgres://[::1]:5432/db?email=alice@example.com",
            ),
            (
                "postgres://user:FAKE@db:5432/app?sslmode=require",
                "postgres://<redacted>@db:5432/app?sslmode=require",
            ),
        ] {
            assert_eq!(redact_url(raw), expected, "raw={raw}");
        }
    }

    #[test]
    fn redacts_prefixed_secret_keys_without_redacting_benign_values() {
        let redacted = redact_text("?access_token=FAKEtok&sslpassword=FAKEssl&sslmode=require");
        assert_eq!(
            redacted,
            "?access_token=<redacted>&sslpassword=<redacted>&sslmode=require"
        );
        assert!(!redacted.contains("FAKEtok"));
        assert!(!redacted.contains("FAKEssl"));
        assert!(redacted.contains("sslmode=require"));

        let benign = "sslmode=require&bypass=true&host=localhost";
        assert_eq!(redact_text(benign), benign);

        assert_eq!(
            redact_text("ACCESS_TOKEN=\"FAKEtok\";DB_PASS=FAKEdb"),
            "ACCESS_TOKEN=\"<redacted>\";DB_PASS=<redacted>"
        );
    }

    #[test]
    fn paths_under_the_user_home_are_shortened_in_reports() {
        let home_bs = ["C:", "Users", "person"].join("\\");
        let home_fs = ["C:", "Users", "person"].join("/");
        let slash_project = format!("{home_fs}/repo");
        let bs_project = format!("{home_bs}\\repo");
        let adjacent_fs = format!("{home_fs}2/repo");
        let adjacent_bs = format!("{home_bs}2\\repo");
        let home_trailing = format!("{home_bs}\\");

        assert_eq!(
            sanitize_path_under(&bs_project, &home_bs),
            format!("~{}", &bs_project[home_bs.len()..])
        );
        assert_eq!(sanitize_path_under(&slash_project, &home_bs), "~/repo");
        assert_eq!(sanitize_path_under(&home_fs, &home_bs), "~");
        assert_eq!(sanitize_path_under(&bs_project, &home_fs), "~\\repo");
        assert_eq!(sanitize_path_under(&adjacent_fs, &home_bs), adjacent_fs);
        assert_eq!(sanitize_path_under(&adjacent_bs, &home_bs), adjacent_bs);
        assert_eq!(
            sanitize_path_under(&slash_project, &home_trailing),
            "~/repo"
        );
        assert_eq!(
            sanitize_path_under(&adjacent_fs, &home_trailing),
            adjacent_fs
        );
    }

    #[test]
    fn redacted_env_strips_export_prefix_and_hides_values() {
        let dir = tempdir().unwrap();
        fs::write(
            dir.path().join(".env"),
            "export API_TOKEN=secret\nEMPTY=\n# COMMENT=1\n",
        )
        .unwrap();
        let env_map = redacted_env(dir.path());
        assert_eq!(
            env_map.get("API_TOKEN").map(String::as_str),
            Some("<redacted>")
        );
        assert_eq!(env_map.get("EMPTY").map(String::as_str), Some("<empty>"));
        assert!(!env_map.contains_key("# COMMENT"));
    }
}
