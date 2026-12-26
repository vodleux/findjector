use std::cmp::Ordering;

const MAX_VERSION_BYTES: usize = 128;
const REPACK_MARKS: [&str; 7] = [
    "+dfsg", "~dfsg", ".dfsg", "+ds", "~ds", "+repack", "~repack",
];
const REPLACED_MARK: &str = "+really";

pub fn is_valid(version: &str) -> bool {
    version.len() <= MAX_VERSION_BYTES
        && version.starts_with(|ch: char| ch.is_ascii_digit())
        && version.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'+' | b'-' | b'~' | b':')
        })
}

fn split(version: &str) -> (&str, &str, &str) {
    let (epoch, rest) = version.split_once(':').unwrap_or(("0", version));
    let (upstream, revision) = rest.rsplit_once('-').unwrap_or((rest, "0"));
    (epoch, upstream, revision)
}

fn weight(byte: Option<u8>) -> u16 {
    match byte {
        None => 1,
        Some(b'~') => 0,
        Some(byte) if byte.is_ascii_alphabetic() => u16::from(byte),
        Some(byte) => u16::from(byte).saturating_add(256),
    }
}

fn leading(text: &str, digits: bool) -> (&str, &str) {
    let end = text
        .bytes()
        .position(|byte| byte.is_ascii_digit() != digits)
        .unwrap_or(text.len());
    text.split_at_checked(end).unwrap_or((text, ""))
}

fn compare_words(left: &str, right: &str) -> Ordering {
    let at = |text: &str, index: usize| weight(text.as_bytes().get(index).copied());
    (0..left.len().max(right.len()))
        .map(|index| at(left, index).cmp(&at(right, index)))
        .find(|order| order.is_ne())
        .unwrap_or(Ordering::Equal)
}

fn compare_numbers(left: &str, right: &str) -> Ordering {
    let left = left.trim_start_matches('0');
    let right = right.trim_start_matches('0');
    left.len().cmp(&right.len()).then_with(|| left.cmp(right))
}

fn compare_part(mut left: &str, mut right: &str) -> Ordering {
    while !left.is_empty() || !right.is_empty() {
        for digits in [false, true] {
            let (left_head, left_tail) = leading(left, digits);
            let (right_head, right_tail) = leading(right, digits);
            let order = if digits {
                compare_numbers(left_head, right_head)
            } else {
                compare_words(left_head, right_head)
            };
            if order != Ordering::Equal {
                return order;
            }
            left = left_tail;
            right = right_tail;
        }
    }
    Ordering::Equal
}

pub fn compare(left: &str, right: &str) -> Ordering {
    let left = split(left);
    let right = split(right);
    compare_numbers(left.0, right.0)
        .then_with(|| compare_part(left.1, right.1))
        .then_with(|| compare_part(left.2, right.2))
}

pub fn adopt_prefix(shown: &str, package: &str) -> Option<String> {
    let (_, shown_upstream, revision) = split(shown);
    let (_, package_upstream, _) = split(package);
    if upstream(package) != shown_upstream {
        return None;
    }
    let end = package
        .find(package_upstream)?
        .checked_add(package_upstream.len())?;
    Some(format!("{}-{revision}", package.get(..end)?))
}

pub fn upstream(version: &str) -> &str {
    let (_, whole, _) = split(version);
    let shipped = whole
        .split_once(REPLACED_MARK)
        .map_or(whole, |(_, shipped)| shipped);
    let end = REPACK_MARKS
        .iter()
        .filter_map(|mark| shipped.find(mark))
        .min()
        .unwrap_or(shipped.len());
    shipped.get(..end).unwrap_or(shipped)
}

pub fn compare_upstream(detected: &str, package: &str) -> Ordering {
    compare_part(detected, upstream(package))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_shown_version_takes_epoch_and_repack_mark_from_the_package() {
        for (shown, package, expected) in [
            (
                "9.6p1-3ubuntu13.5",
                "1:9.6p1-3ubuntu13",
                Some("1:9.6p1-3ubuntu13.5"),
            ),
            (
                "11.8.9-0+deb13u1",
                "1:11.8.9+ds-2",
                Some("1:11.8.9+ds-0+deb13u1"),
            ),
            (
                "8.0.36-0ubuntu1",
                "8.0.36-0ubuntu0.1",
                Some("8.0.36-0ubuntu1"),
            ),
            ("8.0.36-0ubuntu1", "8.0.37-0ubuntu0.1", None),
            ("1.0-1", "1:1.0", Some("1:1.0-1")),
        ] {
            assert_eq!(
                adopt_prefix(shown, package).as_deref(),
                expected,
                "{package}"
            );
        }
    }

    #[test]
    fn versions_are_ordered_like_dpkg() {
        let ascending = [
            "0.9.8zh-1",
            "1.0~beta1-1",
            "1.0~rc1-1",
            "1.0-0ubuntu1",
            "1.0-1~deb10u1",
            "1.0-1~deb11u1",
            "1.0-1",
            "1.0-1ubuntu1",
            "1.0-1ubuntu1.2",
            "1.0-1ubuntu1.10",
            "1.0-1ubuntu1.10+esm1",
            "1.0-1ubuntu1.10+esm12",
            "1.0-1+deb11u1",
            "1.0-1+deb11u2",
            "1.0-1+deb11u10",
            "1.0-2",
            "1.0a-1",
            "1.0f-1",
            "1.0+git1-1",
            "1.0.1-1",
            "1.0.10-1",
            "1:0.1-1",
            "2:0.0.1-1",
        ];
        for (index, left) in ascending.iter().enumerate() {
            for (other, right) in ascending.iter().enumerate() {
                assert_eq!(compare(left, right), index.cmp(&other), "{left} {right}");
            }
        }
        assert_eq!(compare("1.0-0", "1.0"), Ordering::Equal);
        assert_eq!(compare("1.01-1", "1.1-1"), Ordering::Equal);
        assert_eq!(compare("0:1.0-1", "1.0-1"), Ordering::Equal);
        assert_eq!(
            compare(
                "1.99999999999999999999999-1",
                "1.100000000000000000000000-1"
            ),
            Ordering::Less
        );
    }

    #[test]
    fn the_upstream_part_is_found() {
        for (package, expected) in [
            ("2.4.52-1ubuntu4.9", "2.4.52"),
            ("2.4.62-1~deb12u2", "2.4.62"),
            ("1:8.9p1-3ubuntu0.1", "8.9p1"),
            ("1.1.1f-1ubuntu2.22", "1.1.1f"),
            ("7.3.11+dfsg-2+deb12u3", "7.3.11"),
            ("8.0.1~dfsg1-1", "8.0.1"),
            ("5.2+really4.9-1", "4.9"),
            ("8.6.0~alpha1-1", "8.6.0~alpha1"),
            ("20-04-1", "20-04"),
            ("3.0", "3.0"),
        ] {
            assert_eq!(upstream(package), expected);
        }
        assert_eq!(compare_upstream("2.4.52", "2.4.52-1"), Ordering::Equal);
        assert_eq!(compare_upstream("2.4.52", "2.4.6-1"), Ordering::Greater);
        assert_eq!(compare_upstream("1.1.1f", "1.1.1k-1"), Ordering::Less);
        assert_eq!(compare_upstream("1.1.1", "1.1.1a-1"), Ordering::Less);
    }

    #[test]
    fn only_plain_versions_are_valid() {
        assert!(is_valid("1:2.4.52-1ubuntu4.9+esm1"));
        for text in ["", "ubuntu1", "1.0 2", "1.0;2", "1.0\u{e9}"] {
            assert!(!is_valid(text), "{text}");
        }
        assert!(!is_valid(&"1".repeat(MAX_VERSION_BYTES + 1)));
    }
}
