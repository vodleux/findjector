use std::cmp::Ordering;
use std::fmt;

const MAX_INPUT_BYTES: usize = 64;
const MAX_COMPONENTS: usize = 8;
const MAX_NUMBER_DIGITS: usize = 12;
const LETTERS_IN_ALPHABET: u64 = 26;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VersionScheme {
    Generic,
    OpenSslLetter,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Stage {
    Dev,
    Alpha,
    Beta,
    Pre,
    Rc,
    Release,
    Patch,
}

#[derive(Debug, Clone)]
pub struct Version {
    text: String,
    numbers: Vec<u64>,
    stage: Stage,
    stage_number: u64,
}

struct Cursor<'a> {
    bytes: &'a [u8],
    position: usize,
}

impl<'a> Cursor<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, position: 0 }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.position).copied()
    }

    fn peek_next(&self) -> Option<u8> {
        self.bytes.get(self.position.saturating_add(1)).copied()
    }

    fn advance(&mut self) {
        self.position = self.position.saturating_add(1);
    }

    fn is_done(&self) -> bool {
        self.position >= self.bytes.len()
    }

    fn take_while(&mut self, accept: fn(u8) -> bool) -> &'a [u8] {
        let start = self.position;
        while self.peek().is_some_and(accept) {
            self.advance();
        }
        self.bytes.get(start..self.position).unwrap_or_default()
    }
}

fn is_digit(byte: u8) -> bool {
    byte.is_ascii_digit()
}

fn is_letter(byte: u8) -> bool {
    byte.is_ascii_lowercase()
}

fn is_separator(byte: u8) -> bool {
    matches!(byte, b'.' | b'-' | b'_' | b'+' | b'~')
}

fn parse_number(digits: &[u8]) -> Option<u64> {
    if digits.is_empty() || digits.len() > MAX_NUMBER_DIGITS {
        return None;
    }
    std::str::from_utf8(digits).ok()?.parse().ok()
}

fn letter_rank(letters: &[u8]) -> u64 {
    letters.iter().fold(0_u64, |rank, letter| {
        let position = u64::from(letter.saturating_sub(b'a')).saturating_add(1);
        rank.saturating_mul(LETTERS_IN_ALPHABET)
            .saturating_add(position)
    })
}

fn is_openssl_letter_suffix(word: &[u8]) -> bool {
    match word {
        [_] => true,
        [first, _] => *first == b'z',
        _ => false,
    }
}

fn stage_of(word: &[u8], has_number: bool) -> Option<Stage> {
    match word {
        b"dev" | b"snapshot" | b"nightly" => Some(Stage::Dev),
        b"alpha" | b"milestone" => Some(Stage::Alpha),
        b"a" | b"m" if has_number => Some(Stage::Alpha),
        b"beta" => Some(Stage::Beta),
        b"b" if has_number => Some(Stage::Beta),
        b"pre" | b"preview" => Some(Stage::Pre),
        b"rc" | b"cr" => Some(Stage::Rc),
        b"final" | b"release" | b"ga" | b"stable" => Some(Stage::Release),
        b"patch" | b"pl" | b"sp" => Some(Stage::Patch),
        b"p" if has_number => Some(Stage::Patch),
        _ => None,
    }
}

fn parse_suffix(cursor: &mut Cursor<'_>, scheme: VersionScheme) -> Option<(Stage, u64)> {
    if cursor.is_done() {
        return Some((Stage::Release, 0));
    }
    let attached = cursor.take_while(is_separator).is_empty();
    let word = cursor.take_while(is_letter);
    if word.is_empty() {
        return None;
    }
    if cursor.is_done()
        && attached
        && scheme == VersionScheme::OpenSslLetter
        && is_openssl_letter_suffix(word)
    {
        return Some((Stage::Patch, letter_rank(word)));
    }
    let separated = !cursor.take_while(is_separator).is_empty();
    let digits = cursor.take_while(is_digit);
    if !cursor.is_done() || (separated && digits.is_empty()) {
        return None;
    }
    let number = if digits.is_empty() {
        None
    } else {
        Some(parse_number(digits)?)
    };
    let stage = stage_of(word, number.is_some())?;
    let stage_number = if stage == Stage::Release {
        0
    } else {
        number.unwrap_or(0)
    };
    Some((stage, stage_number))
}

impl Version {
    pub fn parse(text: &str, scheme: VersionScheme) -> Option<Self> {
        let lowered = text.trim().to_ascii_lowercase();
        if lowered.len() > MAX_INPUT_BYTES {
            return None;
        }
        let body = lowered.strip_prefix('v').unwrap_or(&lowered);
        let mut cursor = Cursor::new(body.as_bytes());
        let mut numbers: Vec<u64> = Vec::new();
        loop {
            let number = parse_number(cursor.take_while(is_digit))?;
            if numbers.len() >= MAX_COMPONENTS {
                return None;
            }
            numbers.push(number);
            let continues = cursor.peek() == Some(b'.') && cursor.peek_next().is_some_and(is_digit);
            if !continues {
                break;
            }
            cursor.advance();
        }
        let (stage, stage_number) = parse_suffix(&mut cursor, scheme)?;
        Some(Self {
            text: body.to_owned(),
            numbers,
            stage,
            stage_number,
        })
    }

    pub fn component_count(&self) -> usize {
        self.numbers.len()
    }

    pub fn numbers(&self) -> &[u64] {
        &self.numbers
    }

    pub fn as_str(&self) -> &str {
        &self.text
    }

    pub fn is_plain_release(&self) -> bool {
        self.stage == Stage::Release
    }
}

impl fmt::Display for Version {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.text)
    }
}

impl Ord for Version {
    fn cmp(&self, other: &Self) -> Ordering {
        let length = self.numbers.len().max(other.numbers.len());
        for index in 0..length {
            let left = self.numbers.get(index).copied().unwrap_or(0);
            let right = other.numbers.get(index).copied().unwrap_or(0);
            let ordering = left.cmp(&right);
            if ordering != Ordering::Equal {
                return ordering;
            }
        }
        self.stage
            .cmp(&other.stage)
            .then(self.stage_number.cmp(&other.stage_number))
    }
}

impl PartialOrd for Version {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl PartialEq for Version {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}

impl Eq for Version {}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn generic(text: &str) -> Version {
        Version::parse(text, VersionScheme::Generic).unwrap()
    }

    fn openssl(text: &str) -> Version {
        Version::parse(text, VersionScheme::OpenSslLetter).unwrap()
    }

    #[test]
    fn numeric_components_compare_as_numbers_not_text() {
        assert!(generic("1.10.0") > generic("1.9.9"));
        assert!(generic("8.1.29") > generic("8.1.3"));
        assert!(generic("2.4.58") < generic("2.4.100"));
        assert!(generic("10.0") > generic("9.99"));
    }

    #[test]
    fn trailing_zero_components_are_equal() {
        assert_eq!(generic("6.4"), generic("6.4.0"));
        assert_eq!(generic("3"), generic("3.0.0.0"));
        assert!(generic("6.4") < generic("6.4.1"));
        assert_eq!(generic("6.4").component_count(), 2);
        assert_eq!(generic("6.4.0").component_count(), 3);
    }

    #[test]
    fn pre_releases_sort_before_the_release_in_fixed_order() {
        let ordered = [
            "8.3.0-dev",
            "8.3.0alpha1",
            "8.3.0-alpha2",
            "8.3.0beta1",
            "8.3.0-beta.3",
            "8.3.0-pre1",
            "8.3.0rc1",
            "8.3.0-RC2",
            "8.3.0",
            "8.3.0-pl1",
            "8.3.0p2",
            "8.3.1-dev",
        ];
        for pair in ordered.windows(2) {
            assert!(
                generic(pair[0]) < generic(pair[1]),
                "{} < {}",
                pair[0],
                pair[1]
            );
        }
    }

    #[test]
    fn short_stage_letters_need_a_number_in_the_generic_scheme() {
        assert_eq!(generic("1.0a1"), generic("1.0-alpha1"));
        assert_eq!(generic("1.0b2"), generic("1.0.beta2"));
        assert_eq!(generic("9.0.0.M5"), generic("9.0.0-milestone5"));
        assert!(Version::parse("1.0a", VersionScheme::Generic).is_none());
        assert!(Version::parse("1.0.2k", VersionScheme::Generic).is_none());
    }

    #[test]
    fn openssl_letter_releases_are_ordered_after_the_base_release() {
        let ordered = [
            "1.0.2-beta1",
            "1.0.2",
            "1.0.2a",
            "1.0.2k",
            "1.0.2z",
            "1.0.2za",
            "1.0.2zh",
            "1.1.0-pre5",
            "1.1.0",
            "1.1.1w",
            "3.0.0-alpha1",
            "3.0.13",
        ];
        for pair in ordered.windows(2) {
            assert!(
                openssl(pair[0]) < openssl(pair[1]),
                "{} < {}",
                pair[0],
                pair[1]
            );
        }
    }

    #[test]
    fn leading_v_and_case_are_ignored() {
        assert_eq!(generic("v2.4.1"), generic("2.4.1"));
        assert_eq!(generic(" 2.4.1-RC1 "), generic("2.4.1rc1"));
        assert_eq!(generic("V3.5").as_str(), "3.5");
    }

    #[test]
    fn unknown_or_malformed_text_is_not_a_version() {
        let rejected = [
            "",
            "abc",
            "1..2",
            "1.2.",
            ".1.2",
            "1.2.3-1",
            "1.2.3-4ubuntu2.19",
            "2.4.52 (Ubuntu)",
            "1.2.3-rc.",
            "1.2.3-rc1-extra",
            "1.2.3-unknownword",
            "1.2.3k-fips",
            "1.2.3\u{1b}[31m",
            "99999999999999999999.1",
            "1.2.3.4.5.6.7.8.9",
            "v",
        ];
        for text in rejected {
            assert!(
                Version::parse(text, VersionScheme::Generic).is_none(),
                "{text:?}"
            );
            assert!(
                Version::parse(text, VersionScheme::OpenSslLetter).is_none(),
                "{text:?}"
            );
        }
        let too_long = "1.".repeat(40);
        assert!(Version::parse(&too_long, VersionScheme::Generic).is_none());
    }

    fn version_text() -> impl Strategy<Value = String> {
        let numbers = prop::collection::vec(0_u64..40, 1..5);
        let suffix = prop::sample::select(vec![
            "", "", "", "-dev", "-alpha1", "beta2", "-pre3", "rc1", "-rc2", "-pl1", "p3",
        ]);
        (numbers, suffix).prop_map(|(numbers, suffix)| {
            let dotted: Vec<String> = numbers.iter().map(ToString::to_string).collect();
            format!("{}{suffix}", dotted.join("."))
        })
    }

    proptest! {
        #[test]
        fn parsing_never_panics(text in "\\PC{0,80}") {
            let _ = Version::parse(&text, VersionScheme::Generic);
            let _ = Version::parse(&text, VersionScheme::OpenSslLetter);
        }

        #[test]
        fn generated_versions_always_parse(text in version_text()) {
            prop_assert!(Version::parse(&text, VersionScheme::Generic).is_some());
        }

        #[test]
        fn ordering_is_reflexive_and_antisymmetric(first in version_text(), second in version_text()) {
            let left = generic(&first);
            let right = generic(&second);
            prop_assert_eq!(left.cmp(&left), Ordering::Equal);
            prop_assert_eq!(left.cmp(&right), right.cmp(&left).reverse());
            prop_assert_eq!(left == right, left.cmp(&right) == Ordering::Equal);
        }

        #[test]
        fn ordering_is_transitive(
            first in version_text(),
            second in version_text(),
            third in version_text(),
        ) {
            let mut sorted = [generic(&first), generic(&second), generic(&third)];
            sorted.sort();
            prop_assert!(sorted[0] <= sorted[1]);
            prop_assert!(sorted[1] <= sorted[2]);
            prop_assert!(sorted[0] <= sorted[2]);
        }

        #[test]
        fn appending_a_zero_component_keeps_equality(numbers in prop::collection::vec(0_u64..1000, 1..6)) {
            let dotted: Vec<String> = numbers.iter().map(ToString::to_string).collect();
            let base = dotted.join(".");
            prop_assert_eq!(generic(&base), generic(&format!("{base}.0")));
        }

        #[test]
        fn raising_any_component_makes_the_version_greater(
            numbers in prop::collection::vec(0_u64..1000, 1..6),
            position in 0_usize..6,
            increase in 1_u64..50,
        ) {
            let index = position.checked_rem(numbers.len()).unwrap_or(0);
            let mut raised = numbers.clone();
            raised[index] = raised[index].saturating_add(increase);
            let render = |parts: &[u64]| {
                parts.iter().map(ToString::to_string).collect::<Vec<_>>().join(".")
            };
            prop_assert!(generic(&render(&raised)) > generic(&render(&numbers)));
        }

        #[test]
        fn pre_release_is_always_below_its_release(
            numbers in prop::collection::vec(0_u64..1000, 1..6),
            tag in prop::sample::select(vec!["-dev", "-alpha1", "-beta9", "-pre2", "-rc7"]),
        ) {
            let dotted: Vec<String> = numbers.iter().map(ToString::to_string).collect();
            let base = dotted.join(".");
            let tagged = base.clone() + tag;
            prop_assert!(generic(&tagged) < generic(&base));
        }

        #[test]
        fn later_openssl_letters_are_greater(first in 0_u8..26, second in 0_u8..26) {
            prop_assume!(first != second);
            let render = |offset: u8| format!("1.0.2{}", char::from(b'a'.saturating_add(offset)));
            let ordering = openssl(&render(first)).cmp(&openssl(&render(second)));
            prop_assert_eq!(ordering, first.cmp(&second));
        }
    }

    fn maybe(text: &str) -> Option<Version> {
        Version::parse(text, VersionScheme::Generic)
    }

    #[test]
    fn input_length_and_characters_are_bounded() {
        assert!(maybe("").is_none());
        assert!(maybe("1.2.3!").is_none());
        assert!(maybe("1.2/3").is_none());
        assert!(maybe("1.2\u{e9}").is_none());
        assert!(maybe("\u{ff11}.2").is_none());
        assert!(maybe("1.2 3").is_none());
        let long = format!("1.{}", "0".repeat(62));
        assert_eq!(long.len(), 64);
        assert!(maybe(&long).is_none());
        assert!(maybe(&format!("1-{}", "a".repeat(62))).is_none());
        let widest = "123456789012.123456789012.123456789012.123456789012.123456789012";
        assert_eq!(widest.len(), 64);
        assert!(maybe(widest).is_some());
        assert!(maybe(&format!("v{widest}")).is_none());
        assert!(maybe("  ").is_none());
        assert!(maybe("v").is_none());
        assert!(maybe("vx1").is_none());
        assert!(maybe("123456789012").is_some());
        assert!(maybe("1234567890123").is_none());
        assert!(maybe("1.2.3.4.5.6.7.8").is_some());
        assert!(maybe("1.2.3.4.5.6.7.8.9").is_none());
    }

    #[test]
    fn single_letter_stages_need_a_number() {
        assert!(maybe("1.0a").is_none());
        assert!(maybe("1.0b").is_none());
        assert!(maybe("1.0m").is_none());
        assert!(maybe("1.0p").is_none());
        assert!(maybe("1.0a1").unwrap() < maybe("1.0b1").unwrap());
        assert!(maybe("1.0b1").unwrap() < maybe("1.0").unwrap());
        assert!(maybe("1.0").unwrap() < maybe("1.0p1").unwrap());
    }

    #[test]
    fn release_words_equal_the_plain_release() {
        for text in ["2.0-final", "2.0.ga", "2.0-release", "2.0-stable"] {
            let parsed = maybe(text).unwrap();
            assert_eq!(parsed, maybe("2.0").unwrap(), "{text}");
            assert!(parsed.is_plain_release(), "{text}");
        }
        assert!(!maybe("2.0-rc1").unwrap().is_plain_release());
        assert!(!maybe("2.0-p1").unwrap().is_plain_release());
    }

    #[test]
    fn openssl_suffixes_are_one_letter_or_z_prefixed() {
        let openssl = |text: &str| Version::parse(text, VersionScheme::OpenSslLetter);
        assert!(openssl("1.0.2k").is_some());
        assert!(openssl("1.0.2zh").is_some());
        assert!(openssl("1.0.2ya").is_none());
        assert!(openssl("1.0.2abc").is_none());
        assert!(openssl("1.0.2-rc1").is_some());
    }

    #[test]
    fn display_and_text_keep_the_original_body() {
        let parsed = maybe("V1.2.3-RC1").unwrap();
        assert_eq!(parsed.to_string(), "1.2.3-rc1");
        assert_eq!(parsed.as_str(), "1.2.3-rc1");
        assert_eq!(parsed.numbers(), &[1, 2, 3]);
        assert_eq!(parsed.component_count(), 3);
    }
}
