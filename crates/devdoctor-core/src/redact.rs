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

pub(crate) fn redact_url(url: &str) -> String {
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

pub(crate) fn sanitize_path(path: &str) -> String {
    let home = env::var_os("USERPROFILE")
        .or_else(|| env::var_os("HOME"))
        .and_then(|home| home.into_string().ok());
    home.map_or_else(|| path.to_string(), |home| sanitize_path_under(path, &home))
}

pub(crate) fn sanitize_path_under(path: &str, home: &str) -> String {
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
