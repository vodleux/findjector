use std::time::{SystemTime, UNIX_EPOCH};

const SECONDS_PER_DAY: u64 = 86_400;
const MAX_SUPPORTED_YEAR: i64 = 9_999;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct CivilDate {
    pub year: i64,
    pub month: u8,
    pub day: u8,
}

pub fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

fn days_since_epoch(unix_seconds: u64) -> i64 {
    i64::try_from(unix_seconds / SECONDS_PER_DAY).unwrap_or(i64::MAX)
}

#[allow(clippy::arithmetic_side_effects)]
pub fn civil_from_days(days: i64) -> CivilDate {
    let clamped = days.clamp(-1_000_000, 3_000_000);
    let shifted = clamped + 719_468;
    let era = shifted.div_euclid(146_097);
    let day_of_era = shifted.rem_euclid(146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_index = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_index + 2) / 5 + 1;
    let month = if month_index < 10 {
        month_index + 3
    } else {
        month_index - 9
    };
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    CivilDate {
        year,
        month: u8::try_from(month).unwrap_or(1),
        day: u8::try_from(day).unwrap_or(1),
    }
}

#[allow(clippy::arithmetic_side_effects)]
pub fn days_from_civil(date: CivilDate) -> i64 {
    let year = date.year.clamp(-MAX_SUPPORTED_YEAR, MAX_SUPPORTED_YEAR);
    let month = i64::from(date.month.clamp(1, 12));
    let day = i64::from(date.day.clamp(1, 31));
    let adjusted_year = if month <= 2 { year - 1 } else { year };
    let era = adjusted_year.div_euclid(400);
    let year_of_era = adjusted_year.rem_euclid(400);
    let month_index = if month > 2 { month - 3 } else { month + 9 };
    let day_of_year = (153 * month_index + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

pub fn format_rfc3339(unix_seconds: u64) -> String {
    let date = civil_from_days(days_since_epoch(unix_seconds));
    let second_of_day = unix_seconds % SECONDS_PER_DAY;
    let hour = second_of_day / 3_600;
    let minute = (second_of_day % 3_600) / 60;
    let second = second_of_day % 60;
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        date.year, date.month, date.day, hour, minute, second
    )
}

pub fn parse_date(input: &str) -> Option<CivilDate> {
    let mut parts = input.get(..10)?.split('-');
    let year: i64 = parts.next()?.parse().ok()?;
    let month: u8 = parts.next()?.parse().ok()?;
    let day: u8 = parts.next()?.parse().ok()?;
    if parts.next().is_some() {
        return None;
    }
    if !(1..=MAX_SUPPORTED_YEAR).contains(&year)
        || !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
    {
        return None;
    }
    Some(CivilDate { year, month, day })
}

pub fn age_in_days(now_unix: u64, then_unix: u64) -> u64 {
    now_unix.saturating_sub(then_unix) / SECONDS_PER_DAY
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn epoch_is_first_of_january_1970() {
        assert_eq!(
            civil_from_days(0),
            CivilDate {
                year: 1970,
                month: 1,
                day: 1
            }
        );
    }

    #[test]
    fn known_timestamps_format_correctly() {
        assert_eq!(format_rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(format_rfc3339(951_782_400), "2000-02-29T00:00:00Z");
        assert_eq!(format_rfc3339(1_796_584_660), "2026-12-06T19:17:40Z");
    }

    #[test]
    fn civil_conversion_round_trips() {
        for days in (-200_000..200_000).step_by(37) {
            assert_eq!(days_from_civil(civil_from_days(days)), days);
        }
    }

    #[test]
    fn parses_plain_and_timestamp_prefixed_dates() {
        let expected = CivilDate {
            year: 2022,
            month: 11,
            day: 28,
        };
        assert_eq!(parse_date("2022-11-28"), Some(expected));
        assert_eq!(parse_date("2022-11-28T10:00:00Z"), Some(expected));
        assert_eq!(parse_date("2022-13-01"), None);
        assert_eq!(parse_date("bozuk"), None);
    }

    #[test]
    fn dates_order_chronologically() {
        assert!(parse_date("2022-11-28") < parse_date("2023-01-01"));
    }
}
