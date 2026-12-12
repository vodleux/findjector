use std::collections::BTreeSet;
use std::sync::OnceLock;

use regex::Regex;
use url::Url;

use crate::sanitize;

const SCAN_BYTES: usize = 2 * 1024 * 1024;
const MAX_ENDPOINTS_PER_FILE: usize = 200;
const MAX_SECRETS_PER_FILE: usize = 20;
const MAX_ENDPOINT_CHARS: usize = 200;

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ScriptFacts {
    pub endpoints: BTreeSet<String>,
    pub source_map: Option<Url>,
    pub secrets: Vec<(String, String)>,
}

struct Patterns {
    endpoint: Regex,
    source_map: Regex,
    secrets: Vec<(&'static str, Regex)>,
}

fn patterns() -> Option<&'static Patterns> {
    static PATTERNS: OnceLock<Option<Patterns>> = OnceLock::new();
    PATTERNS
        .get_or_init(|| {
            let secrets = [
                (
                    crate::messages::SECRET_KIND_AWS_KEY,
                    r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b",
                ),
                (
                    crate::messages::SECRET_KIND_GOOGLE_KEY,
                    r"\bAIza[0-9A-Za-z_-]{35}\b",
                ),
                (
                    crate::messages::SECRET_KIND_GITHUB_TOKEN,
                    r"\bgh[pousr]_[A-Za-z0-9]{36,}\b",
                ),
                (
                    crate::messages::SECRET_KIND_SLACK_TOKEN,
                    r"\bxox[baprs]-[0-9]{6,}-[A-Za-z0-9-]{10,}\b",
                ),
                (
                    crate::messages::SECRET_KIND_STRIPE_KEY,
                    r"\b[sr]k_live_[A-Za-z0-9]{20,}\b",
                ),
                (
                    crate::messages::SECRET_KIND_PRIVATE_KEY,
                    r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----",
                ),
            ];
            let mut compiled = Vec::with_capacity(secrets.len());
            for (kind, source) in secrets {
                compiled.push((kind, Regex::new(source).ok()?));
            }
            Some(Patterns {
                endpoint: Regex::new(
                    r#"["'`](/(?:[A-Za-z0-9_~-]+/){0,8}[A-Za-z0-9_~.-]*(?:\?[A-Za-z0-9_=&%.-]{0,100})?)["'`]"#,
                )
                .ok()?,
                source_map: Regex::new(r"(?m)^[ \t]*//[#@][ \t]*sourceMappingURL=([^\s'\x22]{1,500})[ \t]*$")
                    .ok()?,
                secrets: compiled,
            })
        })
        .as_ref()
}

fn plausible_endpoint(path: &str) -> bool {
    let without_query = path.split('?').next().unwrap_or_default();
    if path.len() < 2 || path.chars().count() > MAX_ENDPOINT_CHARS || path.starts_with("//") {
        return false;
    }
    if without_query.ends_with('/') && without_query.len() == 1 {
        return false;
    }
    let lowered = without_query.to_ascii_lowercase();
    let media = [
        ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".ico", ".woff", ".woff2", ".ttf",
        ".eot", ".mp4", ".mp3", ".css",
    ];
    if media.iter().any(|extension| lowered.ends_with(extension)) {
        return false;
    }
    without_query.chars().any(|ch| ch.is_ascii_alphabetic())
}

pub fn analyze(body: &[u8], script_url: &Url) -> ScriptFacts {
    let mut facts = ScriptFacts::default();
    let Some(patterns) = patterns() else {
        return facts;
    };
    let end = body.len().min(SCAN_BYTES);
    let text = String::from_utf8_lossy(body.get(..end).unwrap_or_default());
    for captures in patterns.endpoint.captures_iter(&text) {
        if facts.endpoints.len() >= MAX_ENDPOINTS_PER_FILE {
            break;
        }
        if let Some(found) = captures.get(1)
            && plausible_endpoint(found.as_str())
        {
            facts.endpoints.insert(found.as_str().to_owned());
        }
    }
    facts.source_map = patterns
        .source_map
        .captures_iter(&text)
        .last()
        .and_then(|captures| captures.get(1))
        .filter(|found| !found.as_str().starts_with("data:"))
        .and_then(|found| script_url.join(found.as_str()).ok())
        .filter(|url| matches!(url.scheme(), "http" | "https"));
    for (kind, pattern) in &patterns.secrets {
        for found in pattern.find_iter(&text) {
            if facts.secrets.len() >= MAX_SECRETS_PER_FILE {
                break;
            }
            let masked = sanitize::mask_value(kind, found.as_str());
            if !facts
                .secrets
                .iter()
                .any(|(_, existing)| *existing == masked)
            {
                facts.secrets.push(((*kind).to_owned(), masked));
            }
        }
    }
    facts
}

#[cfg(test)]
mod tests {
    use super::*;

    fn url() -> Url {
        Url::parse("https://example.test/static/js/app.js").unwrap()
    }

    #[test]
    fn endpoints_are_extracted_and_media_is_skipped() {
        let body = br#"fetch("/api/v1/users?page=2");axios.get('/internal/health');var i="/img/logo.png";var r="/";var n=`/graphql`;var x="//cdn.example/x.js";"#;
        let facts = analyze(body, &url());
        let endpoints: Vec<&str> = facts.endpoints.iter().map(String::as_str).collect();
        assert_eq!(
            endpoints,
            vec!["/api/v1/users?page=2", "/graphql", "/internal/health"]
        );
    }

    #[test]
    fn source_map_reference_is_resolved() {
        let facts = analyze(b"var a=1;\n//# sourceMappingURL=app.js.map\n", &url());
        assert_eq!(
            facts.source_map.unwrap().as_str(),
            "https://example.test/static/js/app.js.map"
        );
        let inline = analyze(
            b"//# sourceMappingURL=data:application/json;base64,AAAA\n",
            &url(),
        );
        assert!(inline.source_map.is_none());
    }

    #[test]
    fn secrets_are_reported_masked() {
        let body =
            b"const k='AKIAABCDEFGHIJKLMNOP'; const g='AIzaSyA1234567890abcdefghijklmnopqrstuv';";
        let facts = analyze(body, &url());
        assert_eq!(facts.secrets.len(), 2);
        for (_, masked) in &facts.secrets {
            assert!(!masked.contains("ABCDEFGHIJKLMNOP"));
            assert!(!masked.contains("1234567890abcdef"));
        }
    }

    #[test]
    fn test_keys_are_not_reported() {
        let facts = analyze(b"var s='sk_test_abcdefghijklmnopqrstuv';", &url());
        assert!(facts.secrets.is_empty());
    }
}
