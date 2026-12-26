use std::cmp::Ordering;

const MAX_BYTES: usize = 160;

pub fn is_valid(version: &str) -> bool {
    let (upstream, release) = split(version);
    !version.is_empty()
        && version.len() <= MAX_BYTES
        && version
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b".:+~^_-".contains(&byte))
        && upstream.starts_with(|ch: char| ch.is_ascii_alphanumeric())
        && release.is_some_and(|text| !text.is_empty())
        && epoch(version).is_some()
}

fn epoch(version: &str) -> Option<u64> {
    version
        .split_once(':')
        .map_or(Some(0), |(epoch, _)| epoch.parse().ok())
}

fn split(version: &str) -> (&str, Option<&str>) {
    let rest = version.split_once(':').map_or(version, |(_, rest)| rest);
    rest.split_once('-')
        .map_or((rest, None), |(upstream, release)| {
            (upstream, Some(release))
        })
}

pub fn upstream(version: &str) -> &str {
    split(version).0
}

pub fn release(version: &str) -> &str {
    split(version).1.unwrap_or_default()
}

pub fn without_epoch(version: &str) -> &str {
    version.split_once(':').map_or(version, |(_, rest)| rest)
}

fn separators(text: &str) -> &str {
    text.trim_start_matches(|ch: char| !ch.is_ascii_alphanumeric() && ch != '~' && ch != '^')
}

fn take(text: &str, digits: bool) -> (&str, &str) {
    let end = text
        .find(|ch: char| {
            if digits {
                !ch.is_ascii_digit()
            } else {
                !ch.is_ascii_alphabetic()
            }
        })
        .unwrap_or(text.len());
    text.split_at_checked(end).unwrap_or((text, ""))
}

fn compare_numbers(left: &str, right: &str) -> Ordering {
    let (left, right) = (left.trim_start_matches('0'), right.trim_start_matches('0'));
    left.len().cmp(&right.len()).then_with(|| left.cmp(right))
}

fn compare_part(left: &str, right: &str) -> Ordering {
    let (mut left, mut right) = (left, right);
    loop {
        left = separators(left);
        right = separators(right);
        match (left.strip_prefix('~'), right.strip_prefix('~')) {
            (Some(rest_left), Some(rest_right)) => {
                left = rest_left;
                right = rest_right;
                continue;
            }
            (Some(_), None) => return Ordering::Less,
            (None, Some(_)) => return Ordering::Greater,
            (None, None) => {}
        }
        match (left.strip_prefix('^'), right.strip_prefix('^')) {
            (Some(rest_left), Some(rest_right)) => {
                left = rest_left;
                right = rest_right;
                continue;
            }
            (Some(_), None) if right.is_empty() => return Ordering::Greater,
            (Some(_), None) => return Ordering::Less,
            (None, Some(_)) if left.is_empty() => return Ordering::Less,
            (None, Some(_)) => return Ordering::Greater,
            (None, None) => {}
        }
        if left.is_empty() || right.is_empty() {
            return left.is_empty().cmp(&right.is_empty()).reverse();
        }
        let digits = left.starts_with(|ch: char| ch.is_ascii_digit());
        let (own, rest_left) = take(left, digits);
        let (other, rest_right) = take(right, digits);
        if other.is_empty() {
            return if digits {
                Ordering::Greater
            } else {
                Ordering::Less
            };
        }
        let order = if digits {
            compare_numbers(own, other)
        } else {
            own.cmp(other)
        };
        if order != Ordering::Equal {
            return order;
        }
        left = rest_left;
        right = rest_right;
    }
}

pub fn compare_upstream(left: &str, right: &str) -> Ordering {
    compare_part(upstream(left), upstream(right))
}

pub fn compare(left: &str, right: &str) -> Ordering {
    epoch(left)
        .cmp(&epoch(right))
        .then_with(|| compare_upstream(left, right))
        .then_with(|| compare_part(release(left), release(right)))
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    #[test]
    fn versions_are_ordered_the_way_rpm_orders_them() {
        for (left, right, expected) in [
            ("1.0", "1.0", Ordering::Equal),
            ("1.0", "2.0", Ordering::Less),
            ("2.0.1a", "2.0.1", Ordering::Greater),
            ("5.5p1", "5.5p10", Ordering::Less),
            ("10xyz", "10.1xyz", Ordering::Less),
            ("xyz10", "xyz10.1", Ordering::Less),
            ("xyz.4", "8", Ordering::Less),
            ("8", "xyz.4", Ordering::Greater),
            ("10.0001", "10.1", Ordering::Equal),
            ("10.0001", "10.0039", Ordering::Less),
            ("20101121", "20101122", Ordering::Less),
            ("2_0", "2.0", Ordering::Equal),
            ("+", "_", Ordering::Equal),
            ("1.0~rc1", "1.0", Ordering::Less),
            ("1.0~rc1", "1.0~rc2", Ordering::Less),
            ("1.0^", "1.0", Ordering::Greater),
            ("1.0^git1", "1.0^git2", Ordering::Less),
            ("1.0^git1", "1.01", Ordering::Less),
            ("1.0^20160101", "1.0.1", Ordering::Less),
            ("1.0~rc1^git1", "1.0~rc1", Ordering::Greater),
            ("1.0^git1~pre", "1.0^git1", Ordering::Less),
            ("1.0.2k", "1.0.2zb", Ordering::Less),
            ("1.1.1k", "1.1.1g", Ordering::Greater),
        ] {
            assert_eq!(compare_part(left, right), expected, "{left} {right}");
            assert_eq!(compare_part(right, left), expected.reverse());
        }
    }

    #[test]
    fn epoch_and_release_count_after_the_version() {
        for (left, right, expected) in [
            ("0:2.4.57-11.el9_4", "0:2.4.57-8.el9", Ordering::Greater),
            ("0:2.4.53-11.el9_2.8", "0:2.4.57-5.el9", Ordering::Less),
            ("1:1.0.2k-26.el7_9", "0:3.0.7-1.el9", Ordering::Greater),
            ("2.4.57-11.el9_4", "0:2.4.57-11.el9_4", Ordering::Equal),
            ("2.4.6-99.el7_9.2", "2.4.6-99.el7_9.1", Ordering::Greater),
            ("2.4.62", "2.4.62-1.el9", Ordering::Less),
        ] {
            assert_eq!(compare(left, right), expected, "{left} {right}");
        }
        assert_eq!(upstream("1:1.0.2k-26.el7_9"), "1.0.2k");
        assert_eq!(release("1:1.0.2k-26.el7_9"), "26.el7_9");
        assert_eq!(without_epoch("1:1.0.2k-26.el7_9"), "1.0.2k-26.el7_9");
    }

    #[test]
    fn only_complete_package_versions_are_valid() {
        for version in [
            "0:2.4.37-65.module+el8.10.0+22069+b47f5c72.1",
            "2.4.6-99.el7_9.2",
            "1:1.0.2k-26.el7_9",
        ] {
            assert!(is_valid(version), "{version}");
        }
        for version in [
            "",
            "2.4.6",
            "2.4.6-",
            "-1.el9",
            "x:1.0-1",
            "1.0-1 el9",
            "1.0-1<b>",
        ] {
            assert!(!is_valid(version), "{version}");
        }
        assert!(!is_valid(&format!("1.0-{}", "1".repeat(200))));
    }

    proptest! {
        #[test]
        fn the_order_is_consistent(
            left in "[0-9a-b.~^_-]{0,8}",
            middle in "[0-9a-b.~^_-]{0,8}",
            right in "[0-9a-b.~^_-]{0,8}",
        ) {
            prop_assert_eq!(compare(&left, &right), compare(&right, &left).reverse());
            prop_assert_eq!(compare(&left, &left), Ordering::Equal);
            if compare(&left, &middle) == Ordering::Less
                && compare(&middle, &right) == Ordering::Less
            {
                prop_assert_ne!(compare(&left, &right), Ordering::Greater);
            }
        }
    }
}
