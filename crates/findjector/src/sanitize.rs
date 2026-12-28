use std::fmt;
use std::sync::OnceLock;

use regex::{Captures, Regex};
use serde::{Deserialize, Deserializer, Serialize};
use url::{Position, Url};

use crate::hash::fnv64;
use crate::messages;

pub const TEXT_LIMIT: usize = 300;
pub const URL_LIMIT: usize = 2048;
const FILE_COMPONENT_LIMIT: usize = 80;
const FILE_COMPONENT_HEAD: usize = 60;
const MASK_PREVIEW_CHARS: usize = 4;
const MASK_PREVIEW_SHARE: usize = 4;
const GENERIC_TOKEN_MIN_CHARS: usize = 40;
const MASK_LOOKAHEAD_CHARS: usize = 512;

const SENSITIVE_QUERY_KEYS: &[&str] = &[
    "activationcode",
    "assertion",
    "authcode",
    "authorization",
    "bearer",
    "code",
    "confirmationcode",
    "hmac",
    "invitecode",
    "jwt",
    "key",
    "nonce",
    "pass",
    "passcode",
    "pin",
    "resetcode",
    "resetkey",
    "samlresponse",
    "session",
    "sid",
    "sig",
    "ticket",
    "verificationcode",
    "verifycode",
];

const SENSITIVE_KEY_ENDINGS: &[&str] = &[
    "accesskey",
    "accesskeyid",
    "apikey",
    "auth",
    "otp",
    "privatekey",
    "pwd",
    "secretkey",
    "signature",
];

const SENSITIVE_KEY_PARTS: &[&str] = &[
    "credential",
    "csrf",
    "passphrase",
    "passwd",
    "password",
    "secret",
    "sessid",
    "sessionid",
    "token",
    "xsrf",
];

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct SafeText(String);

impl SafeText {
    pub fn from_untrusted(input: &str) -> Self {
        Self::from_untrusted_with_limit(input, TEXT_LIMIT)
    }

    pub fn from_untrusted_with_limit(input: &str, max_chars: usize) -> Self {
        let ahead = strip_unsafe(input, max_chars.saturating_add(MASK_LOOKAHEAD_CHARS));
        Self(strip_unsafe(&mask_secrets(&ahead), max_chars))
    }

    pub fn from_publisher(input: &str, max_chars: usize) -> Self {
        Self(strip_unsafe(input, max_chars))
    }

    pub fn from_url(url: &Url) -> Self {
        Self(strip_unsafe(&redact_url(url), URL_LIMIT))
    }

    pub fn from_trusted(input: &str) -> Self {
        Self(strip_unsafe(input, URL_LIMIT))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl<'de> Deserialize<'de> for SafeText {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Ok(Self(strip_unsafe(&raw, URL_LIMIT)))
    }
}

pub fn clean_string<'de, D: Deserializer<'de>>(deserializer: D) -> Result<String, D::Error> {
    let raw = String::deserialize(deserializer)?;
    Ok(strip_unsafe(&raw, URL_LIMIT))
}

pub fn clean_option<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<String>, D::Error> {
    let raw = Option::<String>::deserialize(deserializer)?;
    Ok(raw.map(|text| strip_unsafe(&text, URL_LIMIT)))
}

pub fn clean_list<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<String>, D::Error> {
    let raw = Vec::<String>::deserialize(deserializer)?;
    Ok(raw
        .iter()
        .map(|text| strip_unsafe(text, URL_LIMIT))
        .collect())
}

pub fn strip_unsafe_lines(input: &str) -> String {
    let mut output = String::with_capacity(input.len());
    let mut state = EscapeState::Text;
    for ch in input.chars() {
        let (next_state, visible) = next_escape_state(state, ch);
        state = next_state;
        if !visible {
            continue;
        }
        if ch == '\n' || ch == ' ' {
            output.push(ch);
        } else if ch == '\t' {
            output.push(' ');
        } else if !ch.is_control() && !is_invisible_hazard(ch) {
            output.push(ch);
        }
    }
    output
}

impl fmt::Display for SafeText {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum EscapeState {
    Text,
    Escape,
    EscapeIntermediate,
    Csi,
    StringSequence,
    StringSequenceEscape,
}

fn next_escape_state(state: EscapeState, ch: char) -> (EscapeState, bool) {
    match state {
        EscapeState::Text => match ch {
            '\u{1b}' => (EscapeState::Escape, false),
            '\u{9b}' => (EscapeState::Csi, false),
            '\u{90}' | '\u{98}' | '\u{9d}' | '\u{9e}' | '\u{9f}' => {
                (EscapeState::StringSequence, false)
            }
            _ => (EscapeState::Text, true),
        },
        EscapeState::Escape => match ch {
            '[' => (EscapeState::Csi, false),
            ']' | 'P' | 'X' | '^' | '_' => (EscapeState::StringSequence, false),
            '\u{20}'..='\u{2f}' => (EscapeState::EscapeIntermediate, false),
            _ => (EscapeState::Text, false),
        },
        EscapeState::EscapeIntermediate => match ch {
            '\u{20}'..='\u{2f}' => (EscapeState::EscapeIntermediate, false),
            _ => (EscapeState::Text, false),
        },
        EscapeState::Csi => match ch {
            '\u{20}'..='\u{3f}' => (EscapeState::Csi, false),
            _ => (EscapeState::Text, false),
        },
        EscapeState::StringSequence => match ch {
            '\u{07}' | '\u{9c}' => (EscapeState::Text, false),
            '\u{1b}' => (EscapeState::StringSequenceEscape, false),
            _ => (EscapeState::StringSequence, false),
        },
        EscapeState::StringSequenceEscape => (EscapeState::Text, false),
    }
}

fn is_invisible_hazard(ch: char) -> bool {
    matches!(
        ch,
        '\u{ad}'
            | '\u{61c}'
            | '\u{180e}'
            | '\u{200b}'..='\u{200f}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}'
            | '\u{feff}'
            | '\u{fff9}'..='\u{fffb}'
            | '\u{e0000}'..='\u{e007f}'
    )
}

pub fn strip_unsafe(input: &str, max_chars: usize) -> String {
    let mut output = String::new();
    let mut kept: usize = 0;
    let mut pending_space = false;
    let mut state = EscapeState::Text;
    let mut truncated = false;

    for ch in input.chars() {
        let (next_state, visible) = next_escape_state(state, ch);
        state = next_state;
        if !visible {
            continue;
        }
        if ch.is_whitespace() {
            pending_space = !output.is_empty();
            continue;
        }
        if ch.is_control() || is_invisible_hazard(ch) {
            continue;
        }
        let needed = if pending_space { 2 } else { 1 };
        if kept.saturating_add(needed) > max_chars {
            truncated = true;
            break;
        }
        if pending_space {
            output.push(' ');
            pending_space = false;
            kept = kept.saturating_add(1);
        }
        output.push(ch);
        kept = kept.saturating_add(1);
    }

    if truncated {
        output.push('…');
    }
    output
}

macro_rules! secret_name {
    () => {
        concat!(
            r"(?i)(?:\b|_)(?:[a-z0-9]{0,40}(?:password|passwd|passphrase|pwd|secret|token|api[_-]?key",
            r"|access[_-]?key|secret[_-]?key|private[_-]?key|sess(?:ion)?id)|auth)",
            r"(?:[_-]?(?:value|hash|salt|old|new|confirm|confirmation|prod|production|staging|dev|test|live|[0-9]{1,3}))?",
            r#"\\{0,3}["']?\]?\s*(?:=>|:=|[=:])\s*"#
        )
    };
}

struct SecretPattern {
    kind: &'static str,
    regex: Regex,
    value_group: usize,
    needs_mixed_charset: bool,
}

fn secret_patterns() -> Option<&'static [SecretPattern]> {
    static PATTERNS: OnceLock<Option<Vec<SecretPattern>>> = OnceLock::new();
    PATTERNS.get_or_init(build_secret_patterns).as_deref()
}

fn build_secret_patterns() -> Option<Vec<SecretPattern>> {
    let definitions: [(&'static str, &'static str, usize, bool); 12] = [
        (
            messages::SECRET_KIND_PRIVATE_KEY,
            r"-----BEGIN [A-Z ]{0,40}PRIVATE KEY-----",
            0,
            false,
        ),
        (
            messages::SECRET_KIND_JWT,
            r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}",
            0,
            false,
        ),
        (
            messages::SECRET_KIND_AWS_KEY,
            r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b",
            0,
            false,
        ),
        (
            messages::SECRET_KIND_GITHUB_TOKEN,
            r"\bgh[pousr]_[A-Za-z0-9]{30,}\b",
            0,
            false,
        ),
        (
            messages::SECRET_KIND_SLACK_TOKEN,
            r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b",
            0,
            false,
        ),
        (
            messages::SECRET_KIND_STRIPE_KEY,
            r"\b[sr]k_(?:live|test)_[A-Za-z0-9]{16,}\b",
            0,
            false,
        ),
        (
            messages::SECRET_KIND_GOOGLE_KEY,
            r"\bAIza[0-9A-Za-z_-]{30,}\b",
            0,
            false,
        ),
        (
            messages::SECRET_KIND_URL_PASSWORD,
            r#"(?i)\b[a-z][a-z0-9+.-]{0,30}://[^\s/:@"'<>]{0,200}:([^\s/@"'<>]{1,400})@"#,
            1,
            false,
        ),
        (
            messages::SECRET_KIND_ASSIGNMENT,
            concat!(secret_name!(), r#"\\{0,3}"([^"]{4,})"#),
            1,
            false,
        ),
        (
            messages::SECRET_KIND_ASSIGNMENT,
            concat!(secret_name!(), r"\\{0,3}'([^']{4,})"),
            1,
            false,
        ),
        (
            messages::SECRET_KIND_ASSIGNMENT,
            concat!(secret_name!(), r#"([^\s"'&;,<>]{4,})"#),
            1,
            false,
        ),
        (
            messages::SECRET_KIND_LONG_TOKEN,
            r"\b[A-Za-z0-9_-]{40,}\b",
            0,
            true,
        ),
    ];

    let mut patterns = Vec::with_capacity(definitions.len());
    for (kind, source, value_group, needs_mixed_charset) in definitions {
        let regex = Regex::new(source).ok()?;
        patterns.push(SecretPattern {
            kind,
            regex,
            value_group,
            needs_mixed_charset,
        });
    }
    Some(patterns)
}

fn has_mixed_charset(value: &str) -> bool {
    let has_digit = value.chars().any(|ch| ch.is_ascii_digit());
    let has_lower = value.chars().any(|ch| ch.is_ascii_lowercase());
    let has_upper = value.chars().any(|ch| ch.is_ascii_uppercase());
    let is_hex_digest = value.chars().all(|ch| ch.is_ascii_hexdigit());
    has_digit
        && (has_lower || has_upper)
        && !is_hex_digest
        && value.chars().count() >= GENERIC_TOKEN_MIN_CHARS
}

pub fn mask_value(kind: &str, value: &str) -> String {
    let length = value.chars().count();
    let shown = length
        .checked_div(MASK_PREVIEW_SHARE)
        .unwrap_or_default()
        .min(MASK_PREVIEW_CHARS);
    let preview: String = value.chars().take(shown).collect();
    messages::masked_secret(kind, &preview, length)
}

pub fn mask_secrets(text: &str) -> String {
    let Some(patterns) = secret_patterns() else {
        return messages::MASKED_ENTIRELY.to_owned();
    };
    let mut current = text.to_owned();
    for pattern in patterns {
        if !pattern.regex.is_match(&current) {
            continue;
        }
        current = pattern
            .regex
            .replace_all(&current, |captures: &Captures<'_>| {
                replace_secret_match(pattern, captures)
            })
            .into_owned();
    }
    mask_parameters(&current)
}

fn mask_parameters(text: &str) -> String {
    static PARAMETER: OnceLock<Option<Regex>> = OnceLock::new();
    let parameter =
        PARAMETER.get_or_init(|| Regex::new(r#"([?&;])([\w.%\[\]-]{1,80})=([^\s&;#"'`<>]+)"#).ok());
    let Some(parameter) = parameter else {
        return messages::MASKED_ENTIRELY.to_owned();
    };
    parameter
        .replace_all(text, |captures: &Captures<'_>| {
            let part = |index| captures.get(index).map_or("", |found| found.as_str());
            let (whole, mark, key, value) = (part(0), part(1), part(2), part(3));
            if is_hidden(value) || !is_sensitive_query_key(key) {
                return whole.to_owned();
            }
            let masked = mask_value(messages::SECRET_KIND_QUERY, value);
            format!("{mark}{key}={masked}")
        })
        .into_owned()
}

fn is_hidden(value: &str) -> bool {
    [messages::MASKED_PREFIX, messages::SESSION_HIDDEN]
        .iter()
        .any(|mark| value.starts_with(mark))
}

fn replace_secret_match(pattern: &SecretPattern, captures: &Captures<'_>) -> String {
    let whole = captures.get(0).map_or("", |found| found.as_str());
    let Some(value) = captures.get(pattern.value_group) else {
        return whole.to_owned();
    };
    if is_hidden(value.as_str()) {
        return whole.to_owned();
    }
    if pattern.needs_mixed_charset && !has_mixed_charset(value.as_str()) {
        return whole.to_owned();
    }
    let masked = mask_value(pattern.kind, value.as_str());
    if pattern.value_group == 0 {
        return masked;
    }
    let whole_start = captures.get(0).map_or(0, |found| found.start());
    let prefix_len = value.start().saturating_sub(whole_start);
    let suffix_start = value.end().saturating_sub(whole_start);
    let prefix = whole.get(..prefix_len).unwrap_or_default();
    let suffix = whole.get(suffix_start..).unwrap_or_default();
    format!("{prefix}{masked}{suffix}")
}

pub fn redact_url(url: &Url) -> String {
    let mut redacted = url.clone();
    if redacted.set_username("").is_err() || redacted.set_password(None).is_err() {
        return messages::MASKED_ENTIRELY.to_owned();
    }
    redacted.set_fragment(None);
    if url.query().is_some() {
        redact_query(url, &mut redacted);
    }
    let before_path = &redacted[..Position::BeforePath];
    let after_path = &redacted[Position::AfterPath..];
    format!("{before_path}{}{after_path}", mask_secrets(redacted.path()))
}

fn redact_query(url: &Url, redacted: &mut Url) {
    let pairs: Vec<(String, String)> = url
        .query_pairs()
        .map(|(key, value)| {
            let key = key.into_owned();
            let value = if is_sensitive_query_key(&key) && !value.is_empty() {
                mask_value(messages::SECRET_KIND_QUERY, &value)
            } else {
                mask_secrets(&value)
            };
            (key, value)
        })
        .collect();
    redacted.query_pairs_mut().clear().extend_pairs(pairs);
}

fn is_sensitive_query_key(key: &str) -> bool {
    let normalized: String = key
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|ch| ch.to_ascii_lowercase())
        .collect();
    SENSITIVE_QUERY_KEYS.contains(&normalized.as_str())
        || SENSITIVE_KEY_ENDINGS
            .iter()
            .any(|ending| normalized.ends_with(ending))
        || SENSITIVE_KEY_PARTS
            .iter()
            .any(|part| normalized.contains(part))
}

pub fn safe_file_component(input: &str) -> String {
    let mut output = String::new();
    if input.chars().count() > FILE_COMPONENT_LIMIT {
        let head: String = input.chars().take(FILE_COMPONENT_HEAD).collect();
        let digest = fnv64(input.as_bytes());
        return safe_file_component(&format!("{head}-{digest:016x}"));
    }
    for ch in input.chars() {
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' || ch == '.' {
            output.push(ch);
        } else {
            output.push('_');
        }
    }
    let trimmed = output.trim_matches('.');
    if trimmed.is_empty() {
        return messages::FALLBACK_FILE_COMPONENT.to_owned();
    }
    trimmed.to_owned()
}

pub fn escape_markdown(input: &str) -> String {
    let mut output = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '<' => output.push_str("&lt;"),
            '>' => output.push_str("&gt;"),
            '&' => output.push_str("&amp;"),
            '\\' | '`' | '*' | '_' | '[' | ']' | '(' | ')' | '#' | '|' | '!' | '~' => {
                output.push('\\');
                output.push(ch);
            }
            _ => output.push(ch),
        }
    }
    unlink(&output)
}

fn unlink(text: &str) -> String {
    static PREFIX: OnceLock<Option<Regex>> = OnceLock::new();
    let prefix = PREFIX.get_or_init(|| Regex::new(r"(?i)(www)\.").ok());
    let text = text.replace("://", ":\\//").replace('@', "@<!-- -->");
    match prefix {
        Some(prefix) => prefix.replace_all(&text, r"${1}\.").into_owned(),
        None => text,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_csi_color_sequences() {
        assert_eq!(strip_unsafe("\u{1b}[31mkirmizi\u{1b}[0m", 100), "kirmizi");
    }

    #[test]
    fn strips_osc_title_and_hyperlink_sequences() {
        let input = "a\u{1b}]0;baslik\u{07}b\u{1b}]8;;http://x\u{1b}\\c";
        assert_eq!(strip_unsafe(input, 100), "abc");
    }

    #[test]
    fn strips_c1_control_sequences() {
        assert_eq!(strip_unsafe("x\u{9b}2Jy", 100), "xy");
    }

    #[test]
    fn drops_control_characters_and_collapses_whitespace() {
        assert_eq!(strip_unsafe("a\r\n\tb\u{0}\u{7}c  d", 100), "a bc d");
    }

    #[test]
    fn drops_bidi_overrides_and_zero_width_characters() {
        assert_eq!(strip_unsafe("ab\u{202e}cd\u{200b}ef", 100), "abcdef");
    }

    #[test]
    fn multi_line_output_keeps_newlines_but_drops_escapes() {
        assert_eq!(
            strip_unsafe_lines("a\u{1b}]0;t\u{07}b\n  \u{1b}[2Jc\r\n"),
            "ab\n  c\n"
        );
    }

    #[test]
    fn deserialised_strings_are_cleaned() {
        #[derive(Deserialize)]
        struct Probe {
            #[serde(deserialize_with = "clean_string")]
            one: String,
            #[serde(deserialize_with = "clean_option")]
            two: Option<String>,
            #[serde(deserialize_with = "clean_list")]
            three: Vec<String>,
        }
        let parsed: Probe = serde_json::from_str(
            r#"{"one":"a\u001b]0;x\u0007b","two":"c\u001b[31m","three":["d\u202ee"]}"#,
        )
        .unwrap();
        assert_eq!(parsed.one, "ab");
        assert_eq!(parsed.two.as_deref(), Some("c"));
        assert_eq!(parsed.three, vec!["de".to_owned()]);
    }

    #[test]
    fn spaces_count_towards_the_limit() {
        let spaced = "a ".repeat(500);
        let cleaned = strip_unsafe(&spaced, 300);
        assert!(
            cleaned.chars().count() <= 301,
            "{}",
            cleaned.chars().count()
        );
        assert!(cleaned.ends_with('…'));
    }

    #[test]
    fn truncates_with_marker() {
        assert_eq!(strip_unsafe("abcdef", 3), "abc…");
    }

    #[test]
    fn unterminated_escape_does_not_leak_bytes() {
        assert_eq!(strip_unsafe("ok\u{1b}[", 100), "ok");
    }

    #[test]
    fn secret_patterns_compile() {
        assert!(secret_patterns().is_some());
    }

    #[test]
    fn masks_jwt_like_values() {
        let masked =
            mask_secrets("t=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefgh1234");
        assert!(!masked.contains("eyJzdWIiOiIxMjM0NTY3ODkwIn0"));
    }

    #[test]
    fn masks_password_assignments_but_keeps_key_name() {
        let masked = mask_secrets("password=supersecret1234567890abcdef");
        assert!(masked.starts_with("password="));
        assert!(!masked.contains("supersecret1234567890abcdef"));
    }

    #[test]
    fn keeps_ordinary_banner_text() {
        assert_eq!(
            mask_secrets("Apache/2.4.41 (Ubuntu) PHP/7.4.3"),
            "Apache/2.4.41 (Ubuntu) PHP/7.4.3"
        );
    }

    #[test]
    fn redacts_sensitive_query_values_and_credentials() {
        let url =
            Url::parse("https://user:password@example.test/a?token=abcdef123456&page=2#x").unwrap();
        let redacted = redact_url(&url);
        assert!(!redacted.contains("password"));
        assert!(!redacted.contains("abcdef123456"));
        assert!(redacted.contains("page=2"));
        assert!(!redacted.contains('#'));
    }

    #[test]
    fn file_component_never_contains_separators() {
        assert_eq!(safe_file_component("../../etc/passwd"), "_.._etc_passwd");
        assert_eq!(
            safe_file_component("..."),
            messages::FALLBACK_FILE_COMPONENT
        );
    }

    #[test]
    fn markdown_escape_neutralises_markup() {
        assert_eq!(escape_markdown("<b>[x](y)|"), "&lt;b&gt;\\[x\\]\\(y\\)\\|");
    }

    #[test]
    fn c1_and_escape_string_sequences_are_swallowed() {
        assert_eq!(strip_unsafe("a\u{90}INJECT\u{9c}b", 100), "ab");
        assert_eq!(strip_unsafe("a\u{98}x\u{9c}b", 100), "ab");
        assert_eq!(strip_unsafe("a\u{9d}0;title\u{07}b", 100), "ab");
        assert_eq!(strip_unsafe("a\u{9e}pm\u{9c}b", 100), "ab");
        assert_eq!(strip_unsafe("a\u{9f}apc\u{9c}b", 100), "ab");
        assert_eq!(strip_unsafe("a\u{1b}Psecret\u{1b}\\b", 100), "ab");
        assert_eq!(strip_unsafe("a\u{1b}(Bb", 100), "ab");
        assert_eq!(strip_unsafe("a\u{1b} !Bb", 100), "ab");
        assert_eq!(strip_unsafe("a\u{1b}7b", 100), "ab");
        assert_eq!(strip_unsafe_lines("x\u{9b}31my\n"), "xy\n");
    }

    #[test]
    fn line_separators_become_spaces() {
        assert_eq!(strip_unsafe("a\u{2028}b\u{2029}c", 100), "a b c");
        assert_eq!(strip_unsafe("  a", 100), "a");
    }

    #[test]
    fn hex_digests_are_not_mistaken_for_secrets() {
        let sha1 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4";
        assert_eq!(mask_secrets(sha1), sha1);
        let sha256 = "E3B0C44298FC1C149AFBF4C8996FB92427AE41E464B934CA495991B7852B855";
        assert_eq!(mask_secrets(sha256), sha256);
        let token = "Zx9Qm2Lp8Rt5Vw3Ny7Kb4Hc6Jd1Fg0Ss9Aa2Bb3Cc";
        assert!(mask_secrets(token).starts_with("[masked"));
        let letters = "abcdefghijklmnopqrstuvwxyzabcdefghijklmnop";
        assert_eq!(mask_secrets(letters), letters);
        let digits = "1234567890123456789012345678901234567890";
        assert_eq!(mask_secrets(digits), digits);
        let short = token.get(..39).unwrap();
        assert_eq!(mask_secrets(short), short);
        let upper = "ZX9QM2LP8RT5VW3NY7KB4HC6JD1FG0SS9AA2BB3CC";
        assert!(mask_secrets(upper).starts_with("[masked"));
    }

    #[test]
    fn urls_mask_tokens_in_paths_and_normalised_query_keys() {
        let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefgh1234";
        let url = Url::parse(&format!(
            "https://example.test/reset/{jwt}?api-key=supersecretvalue&refresh_token=r1r2r3r4&Client.Secret=cs123456&page=2"
        ))
        .unwrap();
        let text = SafeText::from_url(&url);
        let shown = text.as_str();
        assert!(!shown.contains(jwt), "{shown}");
        assert!(!shown.contains("supersecretvalue"), "{shown}");
        assert!(!shown.contains("r1r2r3r4"), "{shown}");
        assert!(!shown.contains("cs123456"), "{shown}");
        assert!(shown.starts_with("https://example.test/reset/"));
        assert!(shown.ends_with("page=2"));
        let plain = Url::parse("https://example.test/a/b?x=1").unwrap();
        assert_eq!(redact_url(&plain), "https://example.test/a/b?x=1");
    }

    #[test]
    fn secrets_with_longer_names_and_signed_links_are_masked() {
        for text in [
            "DB_PASSWORD=hunter2000",
            "dbPassword: hunter2000",
            r#"{"password":"hunter2000"}"#,
            "client_secret=hunter2000",
            "password=[hunter2000",
            r#"{\"password\":\"hunter2000\"}"#,
            r#"password="my hunter2000 pass""#,
            "password: 'my hunter2000 pass'",
            "password => hunter2000",
            "MY_TOKEN_VALUE=hunter2000",
            "user[password]=hunter2000",
            "mysql://root:hunter2000@db/app",
            "redis://:hunter2000@cache",
        ] {
            let shown = SafeText::from_untrusted(text);
            assert!(!shown.as_str().contains("hunter2000"), "{shown}");
        }
        let signature = "a1b2c3d4".repeat(8);
        let github = "ghp_abcdefghijklmnopqrstuvwxyz0123456789";
        let url = Url::parse(&format!(
            "https://example.test/a;jsessionid=9F8E7D6C5B4A39281706?X-Amz-Signature={signature}&reset_token=Zx81kQpLm20&PHPSESSID=9f8e7d6c&t={github}&page=2"
        ))
        .unwrap();
        let shown = SafeText::from_url(&url);
        for secret in [
            signature.as_str(),
            "9F8E7D6C5B4A39281706",
            "Zx81kQpLm20",
            "9f8e7d6c",
            github,
        ] {
            assert!(!shown.as_str().contains(secret), "{shown}");
        }
        assert!(shown.as_str().ends_with("page=2"));
    }

    #[test]
    fn query_names_that_hold_a_secret_are_recognised() {
        for name in [
            "password_reset",
            "token_value",
            "otp",
            "user%5Bpassword%5D",
            "AWSAccessKeyId",
            "ticket",
            "XSRF-TOKEN",
        ] {
            let url = Url::parse(&format!("https://a.test/?{name}=Zx81kQpLm20")).unwrap();
            let shown = redact_url(&url);
            assert!(!shown.contains("Zx81kQpLm20"), "{shown}");
        }
        for name in ["page", "monkey", "sort", "design", "postcode", "author"] {
            let url = Url::parse(&format!("https://a.test/?{name}=Zx81kQpLm20")).unwrap();
            assert_eq!(redact_url(&url), url.as_str());
        }
        let nested =
            Url::parse("https://a.test/?next=https%3A%2F%2Fb.test%2F%3Ftoken%3DZx81kQpLm20")
                .unwrap();
        assert!(!redact_url(&nested).contains("Zx81kQpLm20"));
    }

    #[test]
    fn ordinary_sentences_and_published_text_stay_readable() {
        for text in [
            "OAuth: Improper redirect handling",
            "Author: Jane Doe",
            "Visit http://a.test:8080/x or mail me@a.test",
        ] {
            assert_eq!(SafeText::from_untrusted(text).as_str(), text);
        }
        let published = "The default password: admin1234 is accepted";
        assert_eq!(SafeText::from_publisher(published, 300).as_str(), published);
        assert_eq!(SafeText::from_publisher("a\u{1b}[31mb", 300).as_str(), "ab");
    }

    #[test]
    fn a_masked_value_shows_at_most_a_quarter_of_itself() {
        assert_eq!(mask_value("k", "abc"), "[masked: k, 3 chars]");
        assert_eq!(
            mask_value("k", "abcdefgh"),
            "[masked: k, ab\u{2026}, 8 chars]"
        );
        assert_eq!(
            mask_value("k", "abcdefghijklmnopqrst"),
            "[masked: k, abcd\u{2026}, 20 chars]"
        );
    }

    #[test]
    fn text_around_a_masked_value_is_kept() {
        assert_eq!(
            mask_secrets("mysql://root:hunter2000@db/app"),
            "mysql://root:[masked: password in an address, hu\u{2026}, 10 chars]@db/app"
        );
        assert_eq!(
            mask_secrets("/api?otp=77665544&page=2#top"),
            "/api?otp=[masked: query parameter, 77\u{2026}, 8 chars]&page=2#top"
        );
        assert_eq!(
            mask_secrets("/api?page=2&sort=name"),
            "/api?page=2&sort=name"
        );
    }

    #[test]
    fn masking_twice_changes_nothing() {
        for text in [
            r#"password="my hunter2000 pass" token=abcdef123456"#,
            "mysql://root:hunter2000@db/app",
            "/api?otp=77665544&code=1&sid=[session]",
            r#"{\"api_key\":\"hunter2000\"}"#,
        ] {
            let once = mask_secrets(text);
            assert_eq!(mask_secrets(&once), once);
        }
    }

    #[test]
    fn a_secret_cut_by_the_length_limit_is_still_masked() {
        let secret = "ghp_abcdefghijklmnopqrstuvwxyz0123456789";
        for filler in 250..300 {
            let text = format!("{} {secret}", "x".repeat(filler));
            let shown = SafeText::from_untrusted(&text);
            assert!(!shown.as_str().contains("ghp_abcde"), "{filler}: {shown}");
            assert!(shown.as_str().chars().count() <= TEXT_LIMIT + 1);
        }
    }

    #[test]
    fn markdown_escape_leaves_no_address_to_turn_into_a_link() {
        assert_eq!(escape_markdown("https://a.test"), "https:\\//a.test");
        assert_eq!(escape_markdown("WWW.a.test"), "WWW\\.a.test");
        assert_eq!(escape_markdown("me@a.test"), "me@<!-- -->a.test");
    }

    #[test]
    fn markdown_escape_handles_ampersands_and_every_marker() {
        assert_eq!(escape_markdown("a&b"), "a&amp;b");
        assert_eq!(escape_markdown("*_#!~\\`"), "\\*\\_\\#\\!\\~\\\\\\`");
    }

    #[test]
    fn file_components_keep_safe_characters_only() {
        assert_eq!(safe_file_component("a-b_c.d"), "a-b_c.d");
        assert_eq!(safe_file_component("a b/c"), "a_b_c");
        assert_eq!(safe_file_component(&"x".repeat(80)), "x".repeat(80));
        let long = |last: &str| safe_file_component(&format!("{}{last}", "x".repeat(200)));
        assert!(long("a").len() <= 80);
        assert_ne!(long("a"), long("b"));
        assert!(!long("/../").contains(['/', '\\']));
        assert_eq!(safe_file_component(".hidden."), "hidden");
    }

    #[test]
    fn safe_text_reports_emptiness_and_displays_its_content() {
        assert!(SafeText::from_untrusted("").is_empty());
        let text = SafeText::from_untrusted("a\u{1b}[31mb");
        assert!(!text.is_empty());
        assert_eq!(text.to_string(), "ab");
        assert_eq!(format!("[{text}]"), "[ab]");
    }
}
