use std::collections::{HashMap, VecDeque};

use crate::messages;

const MIN_SECRET_BYTES: usize = 8;
const MAX_RENEWED: usize = 256;
const MAX_ENTITY_BYTES: usize = 9;
const MAX_COMPARISONS: usize = 30_000_000;

#[derive(Default)]
pub struct Secrets {
    fixed: Vec<Vec<u8>>,
    renewed: VecDeque<Vec<u8>>,
    by_first: HashMap<u8, Vec<Vec<u8>>>,
}

fn hex(digits: &[u8]) -> Option<u32> {
    let text = std::str::from_utf8(digits).ok()?;
    if !text.bytes().all(|digit| digit.is_ascii_hexdigit()) {
        return None;
    }
    u32::from_str_radix(text, 16).ok()
}

fn entity(rest: &[u8]) -> Option<(u32, usize)> {
    let end = rest
        .iter()
        .take(MAX_ENTITY_BYTES)
        .position(|byte| *byte == b';')?;
    let name = rest.get(1..end)?;
    let value = match name {
        b"amp" => u32::from(b'&'),
        b"lt" => u32::from(b'<'),
        b"gt" => u32::from(b'>'),
        b"quot" => u32::from(b'"'),
        b"apos" => u32::from(b'\''),
        b"sol" => u32::from(b'/'),
        b"plus" => u32::from(b'+'),
        b"equals" => u32::from(b'='),
        b"colon" => u32::from(b':'),
        b"percnt" => u32::from(b'%'),
        [b'#', b'x' | b'X', digits @ ..] => hex(digits)?,
        [b'#', digits @ ..] => std::str::from_utf8(digits).ok()?.parse().ok()?,
        _ => return None,
    };
    Some((value, end.saturating_add(1)))
}

fn escaped(rest: &[u8]) -> Option<(u32, usize)> {
    match rest {
        [b'%', digits @ ..] => Some((hex(digits.get(..2)?)?, 3)),
        [b'\\', b'u', digits @ ..] => Some((hex(digits.get(..4)?)?, 6)),
        [b'\\', b'x', digits @ ..] => Some((hex(digits.get(..2)?)?, 4)),
        [b'\\', plain, ..] => Some((u32::from(*plain), 2)),
        [b'&', ..] => entity(rest),
        _ => None,
    }
}

#[derive(Default)]
struct Matcher {
    readings: Vec<usize>,
    next: Vec<usize>,
    work: usize,
}

impl Matcher {
    fn exhausted(&self) -> bool {
        self.work > MAX_COMPARISONS
    }

    fn length(&mut self, text: &[u8], secret: &[u8]) -> Option<usize> {
        self.readings.clear();
        self.readings.push(0);
        for expected in secret {
            self.next.clear();
            for position in &self.readings {
                self.work = self.work.saturating_add(self.next.len()).saturating_add(1);
                let Some(rest) = text.get(*position..) else {
                    continue;
                };
                let written = (rest.first() == Some(expected)).then_some(1);
                let meant = escaped(rest)
                    .filter(|(value, _)| *value == u32::from(*expected))
                    .map(|(_, length)| length);
                for length in written.into_iter().chain(meant) {
                    let position = position.saturating_add(length);
                    if !self.next.contains(&position) {
                        self.next.push(position);
                    }
                }
            }
            if self.next.is_empty() || self.exhausted() {
                return None;
            }
            std::mem::swap(&mut self.readings, &mut self.next);
        }
        self.readings.iter().copied().max()
    }
}

fn percent_decoded(text: &str) -> Vec<u8> {
    let pair = format!("={}", text.replace('+', "%2B").replace('&', "%26"));
    url::form_urlencoded::parse(pair.as_bytes())
        .next()
        .map(|(_, value)| value.into_owned().into_bytes())
        .unwrap_or_default()
}

fn forms(value: &str) -> Vec<Vec<u8>> {
    let value = value.trim_matches('"');
    let mut forms = vec![value.as_bytes().to_vec()];
    let decoded = percent_decoded(value);
    if !forms.contains(&decoded) {
        forms.push(decoded);
    }
    forms.retain(|form| form.len() >= MIN_SECRET_BYTES);
    forms
}

impl Secrets {
    pub fn keep(&mut self, value: &str) {
        for form in forms(value) {
            if !self.fixed.contains(&form) {
                self.fixed.push(form);
            }
        }
        self.index();
    }

    pub fn renew(&mut self, value: &str) {
        let mut changed = false;
        for form in forms(value) {
            if self.fixed.contains(&form) || self.renewed.contains(&form) {
                continue;
            }
            if self.renewed.len() >= MAX_RENEWED {
                self.renewed.pop_front();
            }
            self.renewed.push_back(form);
            changed = true;
        }
        if changed {
            self.index();
        }
    }

    fn index(&mut self) {
        self.by_first.clear();
        for form in self.fixed.iter().chain(&self.renewed) {
            if let Some(first) = form.first() {
                self.by_first.entry(*first).or_default().push(form.clone());
            }
        }
        for forms in self.by_first.values_mut() {
            forms.sort_by_key(|form| std::cmp::Reverse(form.len()));
        }
    }

    fn at(&self, rest: &[u8], matcher: &mut Matcher) -> Option<usize> {
        let first = *rest.first()?;
        let written = self.by_first.get(&first);
        let meant = escaped(rest)
            .and_then(|(value, _)| u8::try_from(value).ok())
            .and_then(|value| self.by_first.get(&value));
        written
            .into_iter()
            .chain(meant)
            .flatten()
            .filter_map(|form| matcher.length(rest, form))
            .max()
    }

    pub fn hide(&self, bytes: &[u8]) -> Option<Vec<u8>> {
        if self.by_first.is_empty() {
            return None;
        }
        let mut hidden: Vec<u8> = Vec::new();
        let mut copied = 0_usize;
        let mut position = 0_usize;
        let mut matcher = Matcher::default();
        while let Some(rest) = bytes.get(position..).filter(|rest| !rest.is_empty()) {
            let found = self.at(rest, &mut matcher);
            if matcher.exhausted() {
                return Some(messages::SESSION_HIDDEN.as_bytes().to_vec());
            }
            let Some(length) = found else {
                position = position.saturating_add(1);
                continue;
            };
            hidden.extend_from_slice(bytes.get(copied..position).unwrap_or_default());
            hidden.extend_from_slice(messages::SESSION_HIDDEN.as_bytes());
            position = position.saturating_add(length);
            copied = position;
        }
        if copied == 0 {
            return None;
        }
        hidden.extend_from_slice(bytes.get(copied..).unwrap_or_default());
        Some(hidden)
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    fn hidden(secrets: &Secrets, text: &str) -> Option<String> {
        secrets
            .hide(text.as_bytes())
            .map(|bytes| String::from_utf8(bytes).unwrap())
    }

    #[test]
    fn every_spelling_of_a_secret_is_hidden() {
        let mut secrets = Secrets::default();
        secrets.keep("aB3/xY+9z==");
        secrets.keep("s%3Aabcdef.Q%2Fr");
        secrets.keep("/starts+with&a<sign>");
        for text in [
            "aB3/xY+9z==",
            "aB3%2FxY%2B9z%3D%3D",
            "aB3%2fxY%2b9z%3d%3d",
            "aB3%2FxY+9z==",
            "aB3\\/xY+9z==",
            "aB3/xY\\u002B9z\\u003D\\u003d",
            "aB3&#x2F;xY&#43;9z&equals;=",
            "aB3\\x2FxY\\x2b9z==",
            "s%3Aabcdef.Q%2Fr",
            "s:abcdef.Q/r",
            "s%253Aabcdef.Q%252Fr",
            "/starts+with&a<sign>",
            "%2Fstarts%2Bwith%26a%3Csign%3E",
            "\\/starts+with&amp;a&lt;sign&gt;",
        ] {
            assert_eq!(
                hidden(&secrets, &format!("<a>{text}</a>{text}")).unwrap(),
                format!("<a>{0}</a>{0}", messages::SESSION_HIDDEN),
                "{text}"
            );
        }
        assert!(hidden(&secrets, "aB3/xY+9y== and ab3 %2 \\u00 &#; &# %").is_none());
        assert!(Secrets::default().hide(b"anything at all").is_none());
    }

    #[test]
    fn short_values_are_not_treated_as_secrets() {
        let mut secrets = Secrets::default();
        secrets.keep("dark");
        secrets.keep("en-US");
        assert!(hidden(&secrets, "dark en-US page").is_none());
    }

    #[test]
    fn the_longest_match_wins_and_old_renewals_are_forgotten() {
        let mut secrets = Secrets::default();
        secrets.keep("abcdefgh");
        secrets.keep("abcdefghijkl");
        assert_eq!(
            hidden(&secrets, "abcdefghijklm").unwrap(),
            format!("{}m", messages::SESSION_HIDDEN)
        );
        for number in 0..2_000 {
            secrets.renew(&format!("renewed-{number:06}"));
        }
        assert!(secrets.renewed.len() <= MAX_RENEWED);
        assert!(hidden(&secrets, "renewed-001999").is_some());
        assert!(hidden(&secrets, "renewed-000001").is_none());
        assert!(hidden(&secrets, "abcdefgh").is_some());
    }

    #[test]
    fn a_text_built_to_be_slow_is_dropped_whole() {
        let mut secrets = Secrets::default();
        for number in 0..40 {
            secrets.renew(&format!("{}b{number}", "a".repeat(4_000)));
        }
        let shown = secrets.hide("a".repeat(2_000_000).as_bytes()).unwrap();
        assert_eq!(shown, messages::SESSION_HIDDEN.as_bytes());

        let mut secrets = Secrets::default();
        secrets.keep(&format!("{}x", "\\".repeat(20_000)));
        let shown = secrets.hide("\\".repeat(20_000).as_bytes()).unwrap();
        assert_eq!(shown, messages::SESSION_HIDDEN.as_bytes());
    }

    #[test]
    fn a_secret_that_can_be_read_in_many_ways_is_hidden() {
        for secret in [
            format!("id{}er", "\\".repeat(14)),
            "%25%25%25%25%2525%25%25".to_owned(),
            "&#38;&#38;&#38;#38;&#38;amp;amp;".to_owned(),
        ] {
            let mut secrets = Secrets::default();
            secrets.keep(&secret);
            assert_eq!(
                hidden(&secrets, &format!("<b>{secret}</b>")).unwrap(),
                format!("<b>{}</b>", messages::SESSION_HIDDEN),
                "{secret}"
            );
        }
    }

    proptest! {
        #[test]
        fn a_secret_survives_no_mix_of_encodings(
            secret in "[A-Za-z0-9+/=:&<>\"'.%#;\\\\ ~-]{8,40}",
            choices in proptest::collection::vec(0_u8..7, 40),
            before in "[ -~]{0,20}",
            after in "[ -~]{0,20}",
        ) {
            prop_assume!(secret.trim_matches('"').len() >= MIN_SECRET_BYTES);
            let secret = secret.trim_matches('"');
            let mut secrets = Secrets::default();
            secrets.keep(secret);
            let written: String = secret
                .chars()
                .zip(choices)
                .map(|(ch, choice)| match choice {
                    0 => format!("%{:02X}", u32::from(ch)),
                    1 => format!("%{:02x}", u32::from(ch)),
                    2 => format!("\\u{:04x}", u32::from(ch)),
                    3 => format!("&#{};", u32::from(ch)),
                    4 => format!("&#x{:X};", u32::from(ch)),
                    _ => ch.to_string(),
                })
                .collect();
            let text = format!("{before}{written}{after}");
            let shown = hidden(&secrets, &text).unwrap();
            prop_assert!(shown.contains(messages::SESSION_HIDDEN));
            prop_assert!(!shown.contains(&written));
        }

        #[test]
        fn any_bytes_can_be_searched(bytes in proptest::collection::vec(any::<u8>(), 0..400)) {
            let mut secrets = Secrets::default();
            secrets.keep("%&\\u%&\\u%&");
            secrets.keep("&#x26;&#x26;");
            let _ = secrets.hide(&bytes);
        }
    }
}
