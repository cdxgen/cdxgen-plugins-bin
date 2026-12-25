//! Seconds since 1970 as RFC 3339 text.

/// The UTC time, for years from 0 to 9999.
pub(crate) fn rfc3339(seconds: i64) -> Option<String> {
    // Howard Hinnant's algorithm for a date from a day number.
    let day = seconds.div_euclid(86_400);
    let time = seconds.rem_euclid(86_400);
    if !(-719_528..=2_932_896).contains(&day) {
        return None;
    }
    let day = day + 719_468;
    let era = day.div_euclid(146_097);
    let of_era = day.rem_euclid(146_097);
    let year_of_era = (of_era - of_era / 1460 + of_era / 36_524 - of_era / 146_096) / 365;
    let of_year = of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month = (5 * of_year + 2) / 153;
    let date = of_year - (153 * month + 2) / 5 + 1;
    let month = if month < 10 { month + 3 } else { month - 9 };
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    Some(format!(
        "{year:04}-{month:02}-{date:02}T{:02}:{:02}:{:02}Z",
        time / 3600,
        time / 60 % 60,
        time % 60
    ))
}
