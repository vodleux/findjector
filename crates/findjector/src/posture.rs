use url::Url;

use crate::cancel::Cancel;
use crate::clock;
use crate::markup::{self, HtmlFacts, LinkKind};
use crate::messages;
use crate::net::cert::{self, CertificateFacts};
use crate::net::{HttpClient, HttpResponse};
use crate::report::model::{PostureFinding, Severity, TlsSummary};
use crate::sanitize::SafeText;

pub const NAME_MISMATCH: &str = "tls-name-mismatch";
const HSTS_MINIMUM_SECONDS: u64 = 15_552_000;
const EXPIRY_WARNING_DAYS: i64 = 30;
const SECONDS_PER_DAY: i64 = 86_400;
const MAX_CERTIFICATE_NAMES: usize = 50;
const MAX_FAVICON_BYTES: usize = 512 * 1024;
const PASSWORD_SCAN_BYTES: usize = 256 * 1024;
const SESSION_MARKERS: [&str; 9] = [
    "sess", "sid", "token", "auth", "login", "remember", "jwt", "identity", "user",
];
const CSRF_MARKERS: [&str; 2] = ["csrf", "xsrf"];
const PREFERENCE_MARKERS: [&str; 7] = [
    "locale",
    "lang",
    "theme",
    "timezone",
    "consent",
    "currency",
    "cookie_notice",
];

fn finding(
    check: &str,
    severity: Severity,
    title: &str,
    url: &Url,
    evidence: &str,
) -> PostureFinding {
    PostureFinding {
        check: check.to_owned(),
        title: title.to_owned(),
        severity,
        url: SafeText::from_url(url),
        evidence: SafeText::from_untrusted(evidence),
    }
}

fn directive<'a>(policy: &'a str, name: &str) -> Option<&'a str> {
    policy.split(';').map(str::trim).find_map(|part| {
        let (key, value) = part.split_once(char::is_whitespace).unwrap_or((part, ""));
        key.eq_ignore_ascii_case(name).then_some(value.trim())
    })
}

fn hsts_max_age(value: &str) -> Option<u64> {
    value.split(';').map(str::trim).find_map(|part| {
        let (key, number) = part.split_once('=')?;
        key.trim()
            .eq_ignore_ascii_case("max-age")
            .then(|| number.trim().trim_matches('"').parse().ok())
            .flatten()
    })
}

fn header_findings(response: &HttpResponse, html: bool, out: &mut Vec<PostureFinding>) {
    let url = &response.url;
    let headers = &response.headers;
    if url.scheme() == "https" {
        match headers.get("strict-transport-security") {
            None => out.push(finding(
                "hsts-missing",
                Severity::Low,
                messages::POSTURE_HSTS_MISSING,
                url,
                messages::POSTURE_HEADER_ABSENT,
            )),
            Some(value) => {
                if hsts_max_age(value).is_none_or(|age| age < HSTS_MINIMUM_SECONDS) {
                    out.push(finding(
                        "hsts-short",
                        Severity::Info,
                        messages::POSTURE_HSTS_SHORT,
                        url,
                        &format!("Strict-Transport-Security: {value}"),
                    ));
                }
            }
        }
    }
    if !html {
        return;
    }
    let header_policy = headers.get("content-security-policy");
    let meta_policy = if header_policy.is_none() {
        markup::analyze(&response.body, 0)
            .policies
            .into_iter()
            .next()
    } else {
        None
    };
    match header_policy.or(meta_policy.as_deref()) {
        None => out.push(finding(
            "csp-missing",
            Severity::Low,
            messages::POSTURE_CSP_MISSING,
            url,
            messages::POSTURE_HEADER_ABSENT,
        )),
        Some(value) => {
            let scripts =
                directive(value, "script-src").or_else(|| directive(value, "default-src"));
            match scripts {
                Some(sources) => {
                    let lowered = sources.to_ascii_lowercase();
                    let tokens: Vec<&str> = lowered.split_ascii_whitespace().collect();
                    let has_nonce_or_hash = tokens.iter().any(|token| {
                        token.starts_with("'nonce-")
                            || token.starts_with("'sha256-")
                            || token.starts_with("'sha384-")
                            || token.starts_with("'sha512-")
                            || *token == "'strict-dynamic'"
                    });
                    if tokens.contains(&"'unsafe-inline'") && !has_nonce_or_hash {
                        out.push(finding(
                            "csp-unsafe-inline",
                            Severity::Info,
                            messages::POSTURE_CSP_UNSAFE_INLINE,
                            url,
                            &format!("script-src {sources}"),
                        ));
                    }
                    if tokens.contains(&"'unsafe-eval'") {
                        out.push(finding(
                            "csp-unsafe-eval",
                            Severity::Info,
                            messages::POSTURE_CSP_UNSAFE_EVAL,
                            url,
                            &format!("script-src {sources}"),
                        ));
                    }
                    if tokens
                        .iter()
                        .any(|token| matches!(*token, "*" | "http:" | "https:" | "data:"))
                    {
                        out.push(finding(
                            "csp-wildcard",
                            Severity::Low,
                            messages::POSTURE_CSP_WILDCARD,
                            url,
                            &format!("script-src {sources}"),
                        ));
                    }
                }
                None => out.push(finding(
                    "csp-no-script-policy",
                    Severity::Info,
                    messages::POSTURE_CSP_NO_SCRIPT_POLICY,
                    url,
                    value,
                )),
            }
        }
    }
    let frame_ancestors = header_policy.and_then(|value| directive(value, "frame-ancestors"));
    if headers.get("x-frame-options").is_none() && frame_ancestors.is_none() {
        out.push(finding(
            "clickjacking",
            Severity::Low,
            messages::POSTURE_CLICKJACKING,
            url,
            messages::POSTURE_HEADER_ABSENT,
        ));
    }
    if !headers
        .get("x-content-type-options")
        .is_some_and(|value| value.trim().eq_ignore_ascii_case("nosniff"))
    {
        out.push(finding(
            "nosniff-missing",
            Severity::Info,
            messages::POSTURE_NOSNIFF_MISSING,
            url,
            messages::POSTURE_HEADER_ABSENT,
        ));
    }
}

fn disclosure_findings(response: &HttpResponse, out: &mut Vec<PostureFinding>) {
    for name in [
        "server",
        "x-powered-by",
        "x-aspnet-version",
        "x-aspnetmvc-version",
    ] {
        if let Some(value) = response.headers.get(name)
            && value.chars().any(|ch| ch.is_ascii_digit())
        {
            out.push(finding(
                "version-disclosure",
                Severity::Info,
                messages::POSTURE_VERSION_DISCLOSURE,
                &response.url,
                &format!("{name}: {value}"),
            ));
        }
    }
}

fn cors_findings(response: &HttpResponse, out: &mut Vec<PostureFinding>) {
    let origin = response.headers.get("access-control-allow-origin");
    let credentials = response
        .headers
        .get("access-control-allow-credentials")
        .is_some_and(|value| value.trim().eq_ignore_ascii_case("true"));
    if origin.is_some_and(|value| value.trim() == "*") {
        out.push(finding(
            "cors-wildcard",
            if credentials {
                Severity::Low
            } else {
                Severity::Info
            },
            messages::POSTURE_CORS_WILDCARD,
            &response.url,
            "Access-Control-Allow-Origin: *",
        ));
    } else if origin.is_some_and(|value| value.trim().eq_ignore_ascii_case("null")) {
        out.push(finding(
            "cors-null",
            Severity::Low,
            messages::POSTURE_CORS_NULL,
            &response.url,
            "Access-Control-Allow-Origin: null",
        ));
    }
}

pub fn cookie_issues(set_cookie: &str, https: bool) -> Option<(String, Vec<&'static str>)> {
    let mut parts = set_cookie.split(';');
    let (name, value) = parts.next()?.split_once('=')?;
    let name = name.trim().to_owned();
    if name.is_empty() {
        return None;
    }
    let attributes: Vec<String> = parts.map(|part| part.trim().to_ascii_lowercase()).collect();
    let deleted = value.trim().trim_matches('"').is_empty()
        || attributes.iter().any(|attribute| {
            attribute
                .strip_prefix("max-age=")
                .is_some_and(|age| age.trim().starts_with('-') || age.trim() == "0")
                || attribute
                    .strip_prefix("expires=")
                    .is_some_and(|date| date.contains("1970"))
        });
    if deleted {
        return None;
    }
    let has = |wanted: &str| {
        attributes
            .iter()
            .any(|attribute| attribute == wanted || attribute.starts_with(&format!("{wanted}=")))
    };
    let lowered = name.to_ascii_lowercase();
    let is_session = SESSION_MARKERS
        .iter()
        .any(|marker| lowered.contains(marker))
        && !CSRF_MARKERS.iter().any(|marker| lowered.contains(marker))
        && !PREFERENCE_MARKERS
            .iter()
            .any(|marker| lowered.contains(marker));
    let mut missing = Vec::new();
    if https && !has("secure") {
        missing.push("Secure");
    }
    if is_session && !has("httponly") {
        missing.push("HttpOnly");
    }
    if !has("samesite") {
        missing.push("SameSite");
    }
    (!missing.is_empty()).then_some((name, missing))
}

fn cookie_findings(response: &HttpResponse, out: &mut Vec<PostureFinding>) {
    let https = response.url.scheme() == "https";
    for value in response.headers.all("set-cookie") {
        let Some((name, missing)) = cookie_issues(value, https) else {
            continue;
        };
        let severity = if missing.contains(&"Secure") || missing.contains(&"HttpOnly") {
            Severity::Low
        } else {
            Severity::Info
        };
        out.push(finding(
            "cookie-flags",
            severity,
            messages::POSTURE_COOKIE_FLAGS,
            &response.url,
            &messages::posture_cookie_evidence(&name, &missing.join(", ")),
        ));
    }
}

fn has_password_field(response: &HttpResponse) -> bool {
    let end = response.body.len().min(PASSWORD_SCAN_BYTES);
    let text =
        String::from_utf8_lossy(response.body.get(..end).unwrap_or_default()).to_ascii_lowercase();
    let compact: String = text
        .chars()
        .filter(|ch| !ch.is_ascii_whitespace())
        .collect();
    compact.contains("type=\"password\"")
        || compact.contains("type='password'")
        || compact.contains("type=password")
}

const MAX_TRACKED_PAGES: usize = 20;

#[derive(Default)]
pub struct PageWatch {
    findings: Vec<PostureFinding>,
    cookies: std::collections::BTreeSet<String>,
    login_pages: usize,
}

impl PageWatch {
    pub fn confirmed(&mut self, response: &HttpResponse) {
        if !(200..300).contains(&response.status) {
            return;
        }
        let mut found = Vec::new();
        cookie_findings(response, &mut found);
        for finding in found {
            let name = finding
                .evidence
                .as_str()
                .split(':')
                .next()
                .unwrap_or_default()
                .to_owned();
            if self.cookies.len() < MAX_TRACKED_PAGES && self.cookies.insert(name) {
                self.findings.push(finding);
            }
        }
        if self.login_pages < MAX_TRACKED_PAGES
            && response.url.scheme() == "http"
            && response.looks_like_html()
            && has_password_field(response)
        {
            self.login_pages = self.login_pages.saturating_add(1);
            self.findings.push(finding(
                "cleartext-login",
                Severity::Medium,
                messages::POSTURE_CLEARTEXT_LOGIN,
                &response.url,
                messages::POSTURE_PASSWORD_FIELD,
            ));
        }
    }

    pub fn merge_into(self, landing: &mut Vec<PostureFinding>) {
        for candidate in self.findings {
            let duplicate = landing.iter().any(|existing| {
                existing.check == candidate.check
                    && if existing.check == "cookie-flags" {
                        existing.evidence.as_str().split(':').next()
                            == candidate.evidence.as_str().split(':').next()
                    } else {
                        existing.url.as_str() == candidate.url.as_str()
                    }
            });
            if !duplicate {
                landing.push(candidate);
            }
        }
    }
}

pub fn assess_response(response: &HttpResponse) -> Vec<PostureFinding> {
    let mut out = Vec::new();
    let html = response.looks_like_html();
    if (200..300).contains(&response.status) {
        header_findings(response, html, &mut out);
    }
    disclosure_findings(response, &mut out);
    cors_findings(response, &mut out);
    cookie_findings(response, &mut out);
    if html && response.url.scheme() == "http" && has_password_field(response) {
        out.push(finding(
            "cleartext-login",
            Severity::Medium,
            messages::POSTURE_CLEARTEXT_LOGIN,
            &response.url,
            messages::POSTURE_PASSWORD_FIELD,
        ));
    }
    out
}

pub fn covers(names: &[String], host: &str) -> bool {
    let host = host.to_ascii_lowercase();
    names.iter().any(|name| {
        if let Some(suffix) = name.strip_prefix("*.") {
            host.strip_suffix(suffix)
                .and_then(|prefix| prefix.strip_suffix('.'))
                .is_some_and(|label| !label.is_empty() && !label.contains('.'))
        } else {
            *name == host
        }
    })
}

pub fn tls_summary(
    facts: &CertificateFacts,
    url: &Url,
    now: i64,
) -> (TlsSummary, Vec<PostureFinding>) {
    let mut findings = Vec::new();
    let days_remaining = facts
        .not_after
        .map(|end| end.saturating_sub(now).div_euclid(SECONDS_PER_DAY));
    if let Some(days) = days_remaining {
        if days < 0 {
            findings.push(finding(
                "tls-expired",
                Severity::High,
                messages::POSTURE_TLS_EXPIRED,
                url,
                &messages::posture_days(days),
            ));
        } else if days <= EXPIRY_WARNING_DAYS {
            findings.push(finding(
                "tls-expiring",
                Severity::Medium,
                messages::POSTURE_TLS_EXPIRING,
                url,
                &messages::posture_days(days),
            ));
        }
    }
    if facts.self_issued {
        findings.push(finding(
            "tls-self-signed",
            Severity::Low,
            messages::POSTURE_TLS_SELF_SIGNED,
            url,
            facts.issuer.as_deref().unwrap_or_default(),
        ));
    }
    if let Some(host) = url.host_str()
        && url.domain().is_some()
        && !facts.dns_names.is_empty()
        && !covers(&facts.dns_names, host)
    {
        findings.push(finding(
            NAME_MISMATCH,
            Severity::Medium,
            messages::POSTURE_TLS_NAME_MISMATCH,
            url,
            host,
        ));
    }
    let summary = TlsSummary {
        subject: facts
            .subject_common_name
            .as_deref()
            .map(SafeText::from_untrusted),
        issuer: facts.issuer.as_deref().map(SafeText::from_untrusted),
        names: facts
            .dns_names
            .iter()
            .take(MAX_CERTIFICATE_NAMES)
            .map(|name| SafeText::from_untrusted(name))
            .collect(),
        not_before: facts
            .not_before
            .and_then(|seconds| u64::try_from(seconds).ok())
            .map(clock::format_rfc3339),
        not_after: facts
            .not_after
            .and_then(|seconds| u64::try_from(seconds).ok())
            .map(clock::format_rfc3339),
        days_remaining,
    };
    (summary, findings)
}

pub fn tls_of(der: &[u8], url: &Url) -> Option<(TlsSummary, Vec<PostureFinding>)> {
    let facts = cert::parse(der)?;
    let now = i64::try_from(clock::unix_now()).unwrap_or(i64::MAX);
    Some(tls_summary(&facts, url, now))
}

pub fn tls_for(response: &HttpResponse) -> Option<(TlsSummary, Vec<PostureFinding>)> {
    tls_of(response.certificate.as_ref()?, &response.url)
}

pub fn murmur3_32(data: &[u8], seed: u32) -> u32 {
    const C1: u32 = 0xcc9e_2d51;
    const C2: u32 = 0x1b87_3593;
    let mut hash = seed;
    let (blocks, tail) = data.as_chunks::<4>();
    for block in blocks {
        let mut k = u32::from_le_bytes(*block);
        k = k.wrapping_mul(C1).rotate_left(15).wrapping_mul(C2);
        hash ^= k;
        hash = hash
            .rotate_left(13)
            .wrapping_mul(5)
            .wrapping_add(0xe654_6b64);
    }
    if !tail.is_empty() {
        let mut k = 0_u32;
        for (shift, byte) in [0_u32, 8, 16].into_iter().zip(tail) {
            k |= u32::from(*byte) << shift;
        }
        k = k.wrapping_mul(C1).rotate_left(15).wrapping_mul(C2);
        hash ^= k;
    }
    hash ^= u32::try_from(data.len()).unwrap_or(u32::MAX);
    hash ^= hash >> 16;
    hash = hash.wrapping_mul(0x85eb_ca6b);
    hash ^= hash >> 13;
    hash = hash.wrapping_mul(0xc2b2_ae35);
    hash ^= hash >> 16;
    hash
}

pub fn base64_lines(data: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let symbol = |value: u32| {
        char::from(
            ALPHABET
                .get(usize::try_from(value & 0x3f).unwrap_or(0))
                .copied()
                .unwrap_or(b'A'),
        )
    };
    let mut encoded = String::with_capacity(data.len().saturating_mul(2));
    for chunk in data.chunks(3) {
        let bytes = [
            chunk.first().copied().unwrap_or(0),
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        let triple = (u32::from(bytes[0]) << 16) | (u32::from(bytes[1]) << 8) | u32::from(bytes[2]);
        encoded.push(symbol(triple >> 18));
        encoded.push(symbol(triple >> 12));
        encoded.push(if chunk.len() > 1 {
            symbol(triple >> 6)
        } else {
            '='
        });
        encoded.push(if chunk.len() > 2 { symbol(triple) } else { '=' });
    }
    let mut out = String::with_capacity(encoded.len().saturating_mul(2));
    for (index, ch) in encoded.chars().enumerate() {
        if index > 0 && index % 76 == 0 {
            out.push('\n');
        }
        out.push(ch);
    }
    if !out.is_empty() {
        out.push('\n');
    }
    out
}

pub fn favicon_hash(data: &[u8]) -> i32 {
    i32::from_ne_bytes(murmur3_32(base64_lines(data).as_bytes(), 0).to_ne_bytes())
}

fn favicon_url(origin: &Url, facts: Option<&HtmlFacts>) -> Option<Url> {
    let declared = facts.and_then(|facts| {
        facts
            .links
            .iter()
            .find(|link| link.kind == LinkKind::Icon)
            .and_then(|link| origin.join(&link.target).ok())
    });
    declared
        .filter(|url| {
            url.host_str() == origin.host_str()
                && url.port_or_known_default() == origin.port_or_known_default()
        })
        .or_else(|| origin.join("/favicon.ico").ok())
}

pub async fn favicon(
    client: &HttpClient,
    origin: &Url,
    facts: Option<&HtmlFacts>,
    cancel: &Cancel,
) -> (Option<i32>, usize) {
    if cancel.is_cancelled() {
        return (None, 0);
    }
    let Some(url) = favicon_url(origin, facts) else {
        return (None, 0);
    };
    let Ok(response) = client.get(&url).await else {
        return (None, 1);
    };
    (icon_hash(&response), 1)
}

fn icon_hash(response: &HttpResponse) -> Option<i32> {
    let usable = response.status == 200
        && !response.body.is_empty()
        && response.body.len() <= MAX_FAVICON_BYTES
        && !response.truncated
        && !response.undecoded
        && !response.looks_like_html();
    usable.then(|| favicon_hash(&response.body))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::Headers;
    use std::time::Duration;

    fn response(url: &str, headers: &[(&str, &str)], body: &str) -> HttpResponse {
        HttpResponse {
            url: Url::parse(url).unwrap(),
            status: 200,
            headers: Headers::from_pairs(headers),
            body: body.as_bytes().to_vec(),
            truncated: false,
            undecoded: false,
            remote_address: None,
            certificate: None,
            elapsed: Duration::ZERO,
        }
    }

    fn checks(findings: &[PostureFinding]) -> Vec<&str> {
        findings
            .iter()
            .map(|finding| finding.check.as_str())
            .collect()
    }

    #[test]
    fn murmur_matches_reference_vectors() {
        assert_eq!(murmur3_32(b"", 0), 0);
        assert_eq!(murmur3_32(b"hello", 0), 0x248b_fa47);
        assert_eq!(murmur3_32(b"hello, world", 0), 0x149b_bb7f);
        assert_eq!(
            murmur3_32(b"The quick brown fox jumps over the lazy dog", 0),
            0x2e4f_f723
        );
        assert_eq!(murmur3_32(b"", 1), 0x514e_28b7);
    }

    #[test]
    fn base64_matches_python_encodebytes() {
        assert_eq!(base64_lines(b""), "");
        assert_eq!(base64_lines(b"f"), "Zg==\n");
        assert_eq!(base64_lines(b"fo"), "Zm8=\n");
        assert_eq!(base64_lines(b"foo"), "Zm9v\n");
        let long = vec![0_u8; 60];
        let encoded = base64_lines(&long);
        let lines: Vec<&str> = encoded.lines().collect();
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0].len(), 76);
        assert_eq!(lines[1].len(), 4);
        assert!(encoded.ends_with('\n'));
        assert_eq!(
            favicon_hash(&b"\x00\x01\x02favicon-bytes".repeat(40)),
            -1_417_047_721
        );
    }

    #[test]
    fn bare_https_page_reports_missing_protections() {
        let page = response(
            "https://a.test/",
            &[("Content-Type", "text/html"), ("Server", "nginx/1.25.3")],
            "<html><body>hi</body></html>",
        );
        let found = assess_response(&page);
        let ids = checks(&found);
        for expected in [
            "hsts-missing",
            "csp-missing",
            "clickjacking",
            "nosniff-missing",
            "version-disclosure",
        ] {
            assert!(ids.contains(&expected), "{ids:?}");
        }
    }

    #[test]
    fn hardened_page_is_quiet() {
        let page = response(
            "https://a.test/",
            &[
                ("Content-Type", "text/html"),
                (
                    "Strict-Transport-Security",
                    "max-age=63072000; includeSubDomains",
                ),
                (
                    "Content-Security-Policy",
                    "default-src 'self'; script-src 'self' 'nonce-abc' 'unsafe-inline'; frame-ancestors 'none'",
                ),
                ("X-Content-Type-Options", "nosniff"),
                ("Server", "nginx"),
                ("Set-Cookie", "sessionid=x; Secure; HttpOnly; SameSite=Lax"),
            ],
            "<html></html>",
        );
        assert!(
            assess_response(&page).is_empty(),
            "{:?}",
            checks(&assess_response(&page))
        );
    }

    #[test]
    fn weak_policies_and_cookies_are_reported() {
        let page = response(
            "https://a.test/",
            &[
                ("Content-Type", "text/html"),
                ("Strict-Transport-Security", "max-age=300"),
                (
                    "Content-Security-Policy",
                    "script-src * 'unsafe-inline' 'unsafe-eval'",
                ),
                ("X-Frame-Options", "DENY"),
                ("X-Content-Type-Options", "nosniff"),
                ("Access-Control-Allow-Origin", "*"),
                ("Set-Cookie", "PHPSESSID=abc; path=/"),
                ("Set-Cookie", "csrftoken=abc; Secure; SameSite=Lax"),
            ],
            "<html></html>",
        );
        let found = assess_response(&page);
        let ids = checks(&found);
        for expected in [
            "hsts-short",
            "csp-unsafe-inline",
            "csp-unsafe-eval",
            "csp-wildcard",
            "cors-wildcard",
            "cookie-flags",
        ] {
            assert!(ids.contains(&expected), "{ids:?}");
        }
        let cookie = found
            .iter()
            .find(|finding| finding.check == "cookie-flags")
            .unwrap();
        assert!(cookie.evidence.as_str().contains("PHPSESSID"));
        assert!(!cookie.evidence.as_str().contains("abc"));
        assert_eq!(
            found
                .iter()
                .filter(|finding| finding.check == "cookie-flags")
                .count(),
            1
        );
    }

    #[test]
    fn cookie_rules_depend_on_scheme_and_name() {
        assert_eq!(
            cookie_issues("theme=dark; SameSite=Lax", true).unwrap().1,
            vec!["Secure"]
        );
        assert!(cookie_issues("theme=dark; SameSite=Lax", false).is_none());
        assert_eq!(
            cookie_issues("auth_token=x; Secure; SameSite=Strict", true)
                .unwrap()
                .1,
            vec!["HttpOnly"]
        );
        assert!(cookie_issues("session_locale=en; Secure; SameSite=Lax", true).is_none());
        assert!(cookie_issues("user_theme=dark; Secure; SameSite=Lax", true).is_none());
        assert!(cookie_issues("=x", true).is_none());
        assert!(cookie_issues("broken", true).is_none());
        assert!(cookie_issues("sessionid=; Path=/", true).is_none());
        assert!(cookie_issues("sessionid=x; Max-Age=0", true).is_none());
        assert!(
            cookie_issues("sessionid=x; Expires=Thu, 01 Jan 1970 00:00:00 GMT", true).is_none()
        );
    }

    #[test]
    fn icon_responses_are_hashed_only_when_usable() {
        let icon = |body: Vec<u8>, status: u16, content_type: &str| {
            let mut page = response(
                "https://a.test/favicon.ico",
                &[("Content-Type", content_type)],
                "",
            );
            page.body = body;
            page.status = status;
            page
        };
        let bytes = b"\x00\x01\x02favicon-bytes".repeat(40);
        assert_eq!(
            icon_hash(&icon(bytes.clone(), 200, "image/x-icon")),
            Some(-1_417_047_721)
        );
        assert_eq!(icon_hash(&icon(bytes.clone(), 404, "image/x-icon")), None);
        assert_eq!(icon_hash(&icon(Vec::new(), 200, "image/x-icon")), None);
        assert_eq!(
            icon_hash(&icon(b"<html>missing</html>".to_vec(), 200, "text/html")),
            None
        );
        assert!(icon_hash(&icon(vec![1_u8; 512 * 1024], 200, "image/png")).is_some());
        assert!(icon_hash(&icon(vec![1_u8; 512 * 1024 + 1], 200, "image/png")).is_none());
        let mut cut = icon(bytes.clone(), 200, "image/png");
        cut.truncated = true;
        assert_eq!(icon_hash(&cut), None);
        let mut packed = icon(bytes, 200, "image/png");
        packed.undecoded = true;
        assert_eq!(icon_hash(&packed), None);
    }

    #[test]
    fn favicon_location_prefers_a_same_origin_declaration() {
        let origin = Url::parse("https://a.test/").unwrap();
        let declared = markup::analyze(br#"<link rel="icon" href="/img/i.png">"#, 10);
        assert_eq!(
            favicon_url(&origin, Some(&declared)).unwrap().as_str(),
            "https://a.test/img/i.png"
        );
        let foreign = markup::analyze(br#"<link rel="icon" href="https://cdn.test/i.png">"#, 10);
        assert_eq!(
            favicon_url(&origin, Some(&foreign)).unwrap().as_str(),
            "https://a.test/favicon.ico"
        );
        let other_port =
            markup::analyze(br#"<link rel="icon" href="https://a.test:8443/i.png">"#, 10);
        assert_eq!(
            favicon_url(&origin, Some(&other_port)).unwrap().as_str(),
            "https://a.test/favicon.ico"
        );
        assert_eq!(
            favicon_url(&origin, None).unwrap().as_str(),
            "https://a.test/favicon.ico"
        );
    }

    #[test]
    fn policy_thresholds_and_script_allowances() {
        let page = |headers: &[(&str, &str)], body: &str| {
            let mut all = vec![
                ("Content-Type", "text/html"),
                ("X-Content-Type-Options", "nosniff"),
            ];
            all.extend_from_slice(headers);
            checks(&assess_response(&response("https://a.test/", &all, body)))
                .into_iter()
                .map(str::to_owned)
                .collect::<Vec<_>>()
        };
        let framed = ("X-Frame-Options", "DENY");
        assert!(
            !page(
                &[("Strict-Transport-Security", "max-age=15552000"), framed],
                ""
            )
            .contains(&"hsts-short".to_owned())
        );
        assert!(
            page(
                &[("Strict-Transport-Security", "max-age=15551999"), framed],
                ""
            )
            .contains(&"hsts-short".to_owned())
        );
        for allowance in [
            "'sha384-abc'",
            "'sha512-abc'",
            "'strict-dynamic'",
            "'sha256-abc'",
            "'nonce-x'",
        ] {
            let policy = format!("script-src 'unsafe-inline' {allowance}");
            assert!(
                !page(&[("Content-Security-Policy", policy.as_str()), framed], "")
                    .contains(&"csp-unsafe-inline".to_owned()),
                "{allowance}"
            );
        }
        assert!(
            page(
                &[
                    ("Content-Security-Policy", "script-src 'unsafe-inline'"),
                    framed
                ],
                ""
            )
            .contains(&"csp-unsafe-inline".to_owned())
        );
    }

    #[test]
    fn password_fields_deep_in_a_page_are_found() {
        let body = format!(
            "<html>{}<input type=\"password\"></html>",
            " ".repeat(100_000)
        );
        let page = response(
            "http://a.test/login",
            &[("Content-Type", "text/html")],
            &body,
        );
        assert!(checks(&assess_response(&page)).contains(&"cleartext-login"));
        let late = format!(
            "<html>{}<input type=password></html>",
            "x".repeat(300 * 1024)
        );
        let page = response(
            "http://a.test/login",
            &[("Content-Type", "text/html")],
            &late,
        );
        assert!(!checks(&assess_response(&page)).contains(&"cleartext-login"));
    }

    fn severities(findings: &[PostureFinding]) -> Vec<(String, Severity)> {
        findings
            .iter()
            .map(|finding| (finding.evidence.as_str().to_owned(), finding.severity))
            .collect()
    }

    #[test]
    fn cookie_severity_follows_the_missing_attribute() {
        let page = |url: &str, cookie: &str| {
            let mut found = Vec::new();
            cookie_findings(&response(url, &[("Set-Cookie", cookie)], ""), &mut found);
            severities(&found)
        };
        assert_eq!(
            page("https://a.test/", "theme=x; HttpOnly; SameSite=Lax"),
            vec![("theme: missing Secure".to_owned(), Severity::Low)]
        );
        assert_eq!(
            page("http://a.test/", "theme=x; HttpOnly; SameSite=Lax"),
            Vec::new()
        );
        assert_eq!(
            page("http://a.test/", "sid=x; SameSite=Lax"),
            vec![("sid: missing HttpOnly".to_owned(), Severity::Low)]
        );
        assert_eq!(
            page("https://a.test/", "theme=x; Secure"),
            vec![("theme: missing SameSite".to_owned(), Severity::Info)]
        );
    }

    #[test]
    fn every_password_input_spelling_is_recognised() {
        for field in [
            r#"<input type="password">"#,
            "<input type='password'>",
            "<input TYPE = password >",
        ] {
            let page = response(
                "http://a.test/",
                &[("Content-Type", "text/html")],
                &format!("<html><form>{field}</form></html>"),
            );
            assert!(
                checks(&assess_response(&page)).contains(&"cleartext-login"),
                "{field}"
            );
        }
        let plain = response(
            "http://a.test/",
            &[("Content-Type", "text/html")],
            "<html><form><input type=text></form></html>",
        );
        assert!(!checks(&assess_response(&plain)).contains(&"cleartext-login"));
    }

    #[test]
    fn page_watch_collects_distinct_cookies_and_login_pages() {
        let mut watch = PageWatch::default();
        let cookie_page = |path: &str, cookie: &str| {
            response(
                &format!("https://a.test{path}"),
                &[("Content-Type", "text/html"), ("Set-Cookie", cookie)],
                "<html></html>",
            )
        };
        watch.confirmed(&cookie_page("/a", "pref=1; Secure"));
        watch.confirmed(&cookie_page("/b", "pref=2; Secure"));
        let mut missing = cookie_page("/c", "late=1");
        missing.status = 404;
        watch.confirmed(&missing);
        for index in 0..MAX_TRACKED_PAGES {
            watch.confirmed(&cookie_page("/d", &format!("c{index}=1; Secure")));
        }
        let login = |path: &str, scheme: &str, kind: &str| {
            response(
                &format!("{scheme}://a.test{path}"),
                &[("Content-Type", kind)],
                "<form><input type=password></form>",
            )
        };
        watch.confirmed(&login("/login", "https", "text/html"));
        watch.confirmed(&login("/raw", "http", "text/plain"));
        for index in 0..=MAX_TRACKED_PAGES {
            watch.confirmed(&login(&format!("/l{index}"), "http", "text/html"));
        }
        let mut landing = vec![finding(
            "cookie-flags",
            Severity::Info,
            messages::POSTURE_COOKIE_FLAGS,
            &Url::parse("https://a.test/").unwrap(),
            &messages::posture_cookie_evidence("pref", "SameSite"),
        )];
        let login_landing = finding(
            "cleartext-login",
            Severity::Medium,
            messages::POSTURE_CLEARTEXT_LOGIN,
            &Url::parse("http://a.test/l0").unwrap(),
            messages::POSTURE_PASSWORD_FIELD,
        );
        landing.push(login_landing);
        watch.merge_into(&mut landing);
        let cookies: Vec<&str> = landing
            .iter()
            .filter(|finding| finding.check == "cookie-flags")
            .map(|finding| finding.evidence.as_str())
            .collect();
        assert_eq!(cookies.len(), MAX_TRACKED_PAGES);
        assert_eq!(cookies.first().copied(), Some("pref: missing SameSite"));
        assert!(!cookies.iter().any(|evidence| evidence.starts_with("late")));
        let logins: Vec<&str> = landing
            .iter()
            .filter(|finding| finding.check == "cleartext-login")
            .map(|finding| finding.url.as_str())
            .collect();
        assert_eq!(logins.len(), MAX_TRACKED_PAGES);
        assert_eq!(logins.first().copied(), Some("http://a.test/l0"));
        assert!(logins.contains(&"http://a.test/l19"));
        assert!(!logins.contains(&"http://a.test/l20"));
        assert!(!logins.contains(&"http://a.test/raw"));
        assert!(!logins.contains(&"https://a.test/login"));
    }

    #[test]
    fn meta_policy_counts_but_not_for_framing() {
        let page = response(
            "https://a.test/",
            &[
                ("Content-Type", "text/html"),
                ("Strict-Transport-Security", "max-age=63072000"),
                ("X-Content-Type-Options", "nosniff"),
            ],
            r#"<html><head><meta http-equiv="Content-Security-Policy" content="script-src 'self' 'unsafe-eval'; frame-ancestors 'none'"></head></html>"#,
        );
        assert_eq!(
            checks(&assess_response(&page)),
            vec!["csp-unsafe-eval", "clickjacking"]
        );
    }

    #[test]
    fn password_form_over_http_is_flagged() {
        let page = response(
            "http://a.test/login",
            &[("Content-Type", "text/html")],
            "<form><input type = \"password\" name=p></form>",
        );
        assert!(checks(&assess_response(&page)).contains(&"cleartext-login"));
        let secure = response(
            "https://a.test/login",
            &[("Content-Type", "text/html")],
            "<form><input type=\"password\"></form>",
        );
        assert!(!checks(&assess_response(&secure)).contains(&"cleartext-login"));
    }

    #[test]
    fn certificate_names_cover_hosts_like_browsers() {
        let names = vec!["target.test".to_owned(), "*.cdn.target.test".to_owned()];
        assert!(covers(&names, "target.test"));
        assert!(covers(&names, "img.cdn.target.test"));
        assert!(!covers(&names, "a.img.cdn.target.test"));
        assert!(!covers(&names, "cdn.target.test"));
        assert!(!covers(&names, "www.target.test"));
    }

    #[test]
    fn certificate_lifetime_findings() {
        let url = Url::parse("https://www.target.test/").unwrap();
        let facts = CertificateFacts {
            dns_names: vec!["target.test".to_owned()],
            subject_common_name: Some("target.test".to_owned()),
            issuer: Some("Example CA".to_owned()),
            not_before: Some(0),
            not_after: Some(10 * SECONDS_PER_DAY),
            self_issued: true,
        };
        let (summary, findings) = tls_summary(&facts, &url, 0);
        assert_eq!(summary.days_remaining, Some(10));
        assert_eq!(summary.not_after.as_deref(), Some("1970-01-11T00:00:00Z"));
        let ids = checks(&findings);
        assert_eq!(
            ids,
            vec!["tls-expiring", "tls-self-signed", "tls-name-mismatch"]
        );
        let (_, expired) = tls_summary(&facts, &url, 20 * SECONDS_PER_DAY);
        assert!(checks(&expired).contains(&"tls-expired"));
        let (last_day, closing) = tls_summary(&facts, &url, 10 * SECONDS_PER_DAY - 1);
        assert_eq!(last_day.days_remaining, Some(0));
        assert!(checks(&closing).contains(&"tls-expiring"));
        let (_, distant) = tls_summary(&facts, &url, -(21 * SECONDS_PER_DAY));
        assert!(!checks(&distant).contains(&"tls-expiring"));
    }

    #[test]
    fn certificates_from_responses_are_summarised() {
        use crate::net::cert::tests::{TEST_CERT_B64, decode_base64};
        let mut page = response("https://api.target.test/", &[], "");
        assert!(tls_for(&page).is_none());
        page.certificate = Some(std::sync::Arc::new(decode_base64(TEST_CERT_B64)));
        let (summary, findings) = tls_for(&page).unwrap();
        assert_eq!(
            summary.subject.as_ref().map(SafeText::as_str),
            Some("target.test")
        );
        assert!(
            summary
                .names
                .iter()
                .any(|name| name.as_str() == "api.target.test")
        );
        assert!(!checks(&findings).contains(&"tls-name-mismatch"));
        page.certificate = Some(std::sync::Arc::new(vec![0x30, 0x00]));
        assert!(tls_for(&page).is_none());
    }
}
