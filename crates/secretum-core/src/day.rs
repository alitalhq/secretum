//! The diary's notion of a "day".
//!
//! A [`Day`] is the number of days since 1970-01-01 in the writer's local calendar. A day starts
//! at `day_starts_at` (default 04:00), so writing at 02:00 still counts as "yesterday".

use std::fmt;
use std::str::FromStr;

/// Days since 1970-01-01 (proleptic Gregorian).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Day(pub u32);

/// Marker stored in segment headers when the date is hidden.
pub const HIDDEN_DAY: u32 = u32::MAX;

impl Day {
    /// Converts a civil date. Returns `None` before 1970 or for invalid dates.
    pub fn from_ymd(year: i32, month: u8, day: u8) -> Option<Self> {
        if !(1..=12).contains(&month) || day == 0 || day > days_in_month(year, month) {
            return None;
        }
        // Howard Hinnant's days_from_civil.
        let y = i64::from(year) - i64::from(month <= 2);
        let era = y.div_euclid(400);
        let yoe = y - era * 400;
        let m = i64::from(month);
        let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + i64::from(day) - 1;
        let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
        let days = era * 146_097 + doe - 719_468;
        u32::try_from(days)
            .ok()
            .filter(|&d| d != HIDDEN_DAY)
            .map(Day)
    }

    pub fn ymd(self) -> (i32, u8, u8) {
        let z = i64::from(self.0) + 719_468;
        let era = z.div_euclid(146_097);
        let doe = z - era * 146_097;
        let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let d = (doy - (153 * mp + 2) / 5 + 1) as u8;
        let m = if mp < 10 { mp + 3 } else { mp - 9 } as u8;
        let y = (yoe + era * 400 + i64::from(m <= 2)) as i32;
        (y, m, d)
    }

    /// Monday = 0 … Sunday = 6. 1970-01-01 was a Thursday.
    pub fn weekday(self) -> u8 {
        ((self.0 + 3) % 7) as u8
    }

    pub fn prev(self) -> Option<Day> {
        self.0.checked_sub(1).map(Day)
    }

    pub fn next(self) -> Day {
        Day(self.0 + 1)
    }

    /// The current diary day, using the local time zone and the given day-start time.
    pub fn today(day_starts_at: DayStart) -> Day {
        let now = jiff::Zoned::now();
        Self::from_local(
            now.year(),
            now.month(),
            now.day(),
            now.hour(),
            now.minute(),
            day_starts_at,
        )
    }

    pub fn from_local(year: i16, month: i8, day: i8, hour: i8, minute: i8, start: DayStart) -> Day {
        let d = Day::from_ymd(i32::from(year), month as u8, day as u8).unwrap_or(Day(0));
        if (hour as u8, minute as u8) < (start.hour, start.minute) {
            d.prev().unwrap_or(d)
        } else {
            d
        }
    }
}

impl fmt::Display for Day {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (y, m, d) = self.ymd();
        write!(f, "{y:04}-{m:02}-{d:02}")
    }
}

impl FromStr for Day {
    type Err = String;

    /// Parses `YYYY-MM-DD`.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let err = || format!("invalid date {s:?}, expected YYYY-MM-DD");
        let mut parts = s.splitn(3, '-');
        let y = parts.next().and_then(|p| p.parse().ok()).ok_or_else(err)?;
        let m = parts.next().and_then(|p| p.parse().ok()).ok_or_else(err)?;
        let d = parts.next().and_then(|p| p.parse().ok()).ok_or_else(err)?;
        Day::from_ymd(y, m, d).ok_or_else(err)
    }
}

pub fn days_in_month(year: i32, month: u8) -> u8 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if (year % 4 == 0 && year % 100 != 0) || year % 400 == 0 => 29,
        2 => 28,
        _ => 0,
    }
}

/// Local time at which a new diary day begins.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DayStart {
    pub hour: u8,
    pub minute: u8,
}

impl Default for DayStart {
    fn default() -> Self {
        Self { hour: 4, minute: 0 }
    }
}

impl FromStr for DayStart {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (h, m) = s
            .split_once(':')
            .ok_or_else(|| format!("invalid time {s:?}, expected HH:MM"))?;
        let hour: u8 = h.parse().map_err(|_| format!("invalid hour in {s:?}"))?;
        let minute: u8 = m.parse().map_err(|_| format!("invalid minute in {s:?}"))?;
        if hour > 23 || minute > 59 {
            return Err(format!("invalid time {s:?}"));
        }
        Ok(Self { hour, minute })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn known_dates() {
        assert_eq!(Day::from_ymd(1970, 1, 1), Some(Day(0)));
        assert_eq!(
            Day::from_ymd(2026, 9, 28).unwrap().to_string(),
            "2026-09-28"
        );
        assert_eq!(Day::from_ymd(2000, 2, 29).unwrap().ymd(), (2000, 2, 29));
        assert_eq!(Day::from_ymd(1900, 2, 29), None);
        assert_eq!(Day::from_ymd(1969, 12, 31), None);
        assert_eq!(Day::from_ymd(2026, 9, 28).unwrap().weekday(), 0); // Monday
    }

    #[test]
    fn day_start_shifts_early_hours_to_yesterday() {
        let s = DayStart::default();
        assert_eq!(
            Day::from_local(2026, 9, 28, 2, 30, s).to_string(),
            "2026-09-27"
        );
        assert_eq!(
            Day::from_local(2026, 9, 28, 4, 0, s).to_string(),
            "2026-09-28"
        );
    }

    proptest! {
        #[test]
        fn roundtrip(n in 0u32..1_000_000) {
            let (y, m, d) = Day(n).ymd();
            prop_assert_eq!(Day::from_ymd(y, m, d), Some(Day(n)));
            prop_assert_eq!(Day(n).to_string().parse::<Day>(), Ok(Day(n)));
        }
    }
}
