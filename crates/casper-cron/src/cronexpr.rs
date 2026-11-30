//! Five-field cron expressions (`minute hour day-of-month month
//! day-of-week`), evaluated in a time zone.
//!
//! Each field takes `*`, a number, a range `a-b`, a step `*/n` or `a-b/n`
//! or `a/n`, and comma lists of those. Months and weekdays also take their
//! English names (`jan`, `mon`); weekday 7 is Sunday like 0. When both the
//! day of the month and the day of the week are restricted, a day matches if
//! either does (the classic cron rule). `@hourly`, `@daily`, `@weekly`,
//! `@monthly` and `@yearly` stand for their usual expressions.
//!
//! Local times that do not exist (the hour skipped when clocks go forward)
//! run at the first minute after the gap; local times that happen twice
//! (when clocks go back) run once, at the first of the two.

use chrono::{DateTime, Datelike, Duration, NaiveDate, NaiveDateTime, TimeZone, Timelike, Utc};
use chrono_tz::Tz;

/// A parsed expression. Each field is a bit set of the values it matches.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CronExpr {
    minutes: u64,
    hours: u32,
    days: u32,
    months: u16,
    weekdays: u8,
    /// The day-of-month field was `*` (or `?`).
    any_day: bool,
    /// The day-of-week field was `*` (or `?`).
    any_weekday: bool,
    /// The expression as written (whitespace folded), or the macro.
    source: String,
}

const MONTHS: [&str; 12] = [
    "jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec",
];
const WEEKDAYS: [&str; 7] = ["sun", "mon", "tue", "wed", "thu", "fri", "sat"];

/// How far ahead an occurrence is looked for before deciding there is none
/// (a February 30th never comes; leap days do within this).
const SEARCH_YEARS: i32 = 9;

fn macro_expr(name: &str) -> Option<&'static str> {
    Some(match name {
        "@yearly" | "@annually" => "0 0 1 1 *",
        "@monthly" => "0 0 1 * *",
        "@weekly" => "0 0 * * 0",
        "@daily" | "@midnight" => "0 0 * * *",
        "@hourly" => "0 * * * *",
        _ => return None,
    })
}

/// One field's value: a number, or a name from `names` (index + `offset`).
fn value(text: &str, low: u32, high: u32, names: &[&str], offset: u32) -> Result<u32, String> {
    let lower = text.to_ascii_lowercase();
    if let Some(i) = names.iter().position(|n| *n == lower) {
        return Ok(i as u32 + offset);
    }
    let n: u32 = text
        .parse()
        .map_err(|_| format!("`{text}` is not a number from {low} to {high}"))?;
    if n < low || n > high {
        return Err(format!("{n} is outside {low}-{high}"));
    }
    Ok(n)
}

/// Parse one field into a bit set over `low..=high`. Returns the set and
/// whether the field was a bare `*`.
fn field(
    text: &str,
    what: &str,
    low: u32,
    high: u32,
    names: &[&str],
    offset: u32,
) -> Result<(u64, bool), String> {
    let mut bits = 0u64;
    let any = text == "*" || text == "?";
    for part in text.split(',') {
        if part.is_empty() {
            return Err(format!("{what}: empty list item in `{text}`"));
        }
        let (range, step) = match part.split_once('/') {
            Some((range, step)) => {
                let step: u32 =
                    step.parse().ok().filter(|s| *s > 0).ok_or_else(|| {
                        format!("{what}: step `{step}` must be a positive number")
                    })?;
                (range, step)
            }
            None => (part, 1),
        };
        let (from, to) = if range == "*" || range == "?" {
            (low, high)
        } else if let Some((a, b)) = range.split_once('-') {
            let a = value(a, low, high, names, offset).map_err(|e| format!("{what}: {e}"))?;
            let b = value(b, low, high, names, offset).map_err(|e| format!("{what}: {e}"))?;
            if a > b {
                return Err(format!("{what}: range `{range}` runs backwards"));
            }
            (a, b)
        } else {
            let a = value(range, low, high, names, offset).map_err(|e| format!("{what}: {e}"))?;
            // `a/n` runs from a to the end of the field.
            (a, if part.contains('/') { high } else { a })
        };
        let mut v = from;
        while v <= to {
            bits |= 1u64 << v;
            v += step;
        }
    }
    Ok((bits, any))
}

impl CronExpr {
    /// Parse an expression or a macro.
    pub fn parse(text: &str) -> Result<Self, String> {
        let folded = text.split_whitespace().collect::<Vec<_>>().join(" ");
        let lower = folded.to_ascii_lowercase();
        let expanded = if lower.starts_with('@') {
            macro_expr(&lower).ok_or_else(|| {
                format!(
                    "unknown cron macro `{folded}` (known: @hourly, @daily, @weekly, @monthly, @yearly)"
                )
            })?
        } else {
            folded.as_str()
        };
        let parts: Vec<&str> = expanded.split(' ').collect();
        if parts.len() != 5 {
            return Err(format!(
                "a cron expression has 5 fields (minute hour day month weekday); `{folded}` has {}",
                parts.len()
            ));
        }
        let (minutes, _) = field(parts[0], "minute", 0, 59, &[], 0)?;
        let (hours, _) = field(parts[1], "hour", 0, 23, &[], 0)?;
        let (days, any_day) = field(parts[2], "day of month", 1, 31, &[], 0)?;
        let (months, _) = field(parts[3], "month", 1, 12, &MONTHS, 1)?;
        let (mut weekdays, any_weekday) = field(parts[4], "day of week", 0, 7, &WEEKDAYS, 0)?;
        // 7 is Sunday too.
        if weekdays & (1 << 7) != 0 {
            weekdays = (weekdays & !(1 << 7)) | 1;
        }
        Ok(Self {
            minutes,
            hours: hours as u32,
            days: days as u32,
            months: months as u16,
            weekdays: weekdays as u8,
            any_day,
            any_weekday,
            source: if lower.starts_with('@') {
                lower
            } else {
                folded
            },
        })
    }

    /// The expression as written.
    pub fn source(&self) -> &str {
        &self.source
    }

    fn day_matches(&self, date: NaiveDate) -> bool {
        let dom = self.days & (1 << date.day()) != 0;
        let dow = self.weekdays & (1 << date.weekday().num_days_from_sunday()) != 0;
        match (self.any_day, self.any_weekday) {
            (true, true) => true,
            (true, false) => dow,
            (false, true) => dom,
            (false, false) => dom || dow,
        }
    }

    /// The first occurrence strictly after `after`, in zone `tz`; `None`
    /// when there is none within the next few years.
    pub fn next_after(&self, after: DateTime<Utc>, tz: Tz) -> Option<DateTime<Utc>> {
        let local = after.with_timezone(&tz).naive_local();
        // The next whole minute.
        let mut t = local.with_second(0)?.with_nanosecond(0)? + Duration::minutes(1);
        let limit = local + Duration::days(366 * SEARCH_YEARS as i64);
        while t <= limit {
            if self.months & (1 << t.month()) == 0 {
                t = first_of_next_month(t)?;
                continue;
            }
            if !self.day_matches(t.date()) {
                t = t.date().succ_opt()?.and_hms_opt(0, 0, 0)?;
                continue;
            }
            if self.hours & (1 << t.hour()) == 0 {
                t = t.with_minute(0)? + Duration::hours(1);
                continue;
            }
            if self.minutes & (1 << t.minute()) == 0 {
                t += Duration::minutes(1);
                continue;
            }
            if let Some(at) = instant(t, tz)
                && at > after
            {
                return Some(at);
            }
            t += Duration::minutes(1);
        }
        None
    }
}

fn first_of_next_month(t: NaiveDateTime) -> Option<NaiveDateTime> {
    let (year, month) = if t.month() == 12 {
        (t.year() + 1, 1)
    } else {
        (t.year(), t.month() + 1)
    };
    NaiveDate::from_ymd_opt(year, month, 1)?.and_hms_opt(0, 0, 0)
}

/// The instant a local wall time stands for: the first of two when it
/// happens twice, the first minute after the gap when it does not exist.
pub(crate) fn instant(local: NaiveDateTime, tz: Tz) -> Option<DateTime<Utc>> {
    let mut t = local;
    // Gaps are at most a few hours long.
    for _ in 0..(6 * 60) {
        if let Some(at) = tz.from_local_datetime(&t).earliest() {
            return Some(at.with_timezone(&Utc));
        }
        t += Duration::minutes(1);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn utc(s: &str) -> DateTime<Utc> {
        DateTime::parse_from_rfc3339(s).unwrap().with_timezone(&Utc)
    }

    #[test]
    fn fields_ranges_steps_names_and_lists_parse() {
        let e = CronExpr::parse("*/15 9-17 * jan-mar mon-fri").unwrap();
        assert_eq!(e.minutes, (1 << 0) | (1 << 15) | (1 << 30) | (1 << 45));
        assert_eq!(e.hours.count_ones(), 9);
        assert_eq!(e.months, 0b1110);
        assert_eq!(e.weekdays, 0b0111110);
        let e = CronExpr::parse("0 0 * * 7").unwrap();
        assert_eq!(e.weekdays, 1, "7 is Sunday");
        let e = CronExpr::parse("5/20 * * * *").unwrap();
        assert_eq!(e.minutes, (1 << 5) | (1 << 25) | (1 << 45));
        let e = CronExpr::parse("1,2,3-5 * * * *").unwrap();
        assert_eq!(e.minutes, 0b111110);
        assert_eq!(CronExpr::parse("@daily").unwrap().source(), "@daily");
        assert_eq!(
            CronExpr::parse("  0   9 * *  1 ").unwrap().source(),
            "0 9 * * 1"
        );
    }

    #[test]
    fn malformed_expressions_say_what_is_wrong() {
        for (bad, why) in [
            ("* * * *", "5 fields"),
            ("60 * * * *", "outside 0-59"),
            ("* 24 * * *", "outside 0-23"),
            ("* * 0 * *", "outside 1-31"),
            ("* * * 13 *", "outside 1-12"),
            ("*/0 * * * *", "positive"),
            ("5-1 * * * *", "backwards"),
            ("1,,2 * * * *", "empty"),
            ("@reboot", "unknown cron macro"),
            ("x * * * *", "not a number"),
        ] {
            let err = CronExpr::parse(bad).unwrap_err();
            assert!(err.contains(why), "{bad}: {err}");
        }
    }

    #[test]
    fn next_occurrences_in_utc() {
        let e = CronExpr::parse("30 9 * * *").unwrap();
        let tz: Tz = "UTC".parse().unwrap();
        assert_eq!(
            e.next_after(utc("2026-11-23T08:00:00Z"), tz),
            Some(utc("2026-11-23T09:30:00Z"))
        );
        // Strictly after: at the very minute, the next day's.
        assert_eq!(
            e.next_after(utc("2026-11-23T09:30:00Z"), tz),
            Some(utc("2026-11-24T09:30:00Z"))
        );
        let hourly = CronExpr::parse("@hourly").unwrap();
        assert_eq!(
            hourly.next_after(utc("2026-12-31T23:59:30Z"), tz),
            Some(utc("2027-01-01T00:00:00Z"))
        );
        // Weekdays only: Friday evening goes to Monday.
        let weekdays = CronExpr::parse("0 8 * * mon-fri").unwrap();
        assert_eq!(
            weekdays.next_after(utc("2026-11-27T20:00:00Z"), tz),
            Some(utc("2026-11-30T08:00:00Z"))
        );
        // Day of month OR day of week when both are restricted.
        let either = CronExpr::parse("0 0 1 * sun").unwrap();
        assert_eq!(
            either.next_after(utc("2026-11-23T12:00:00Z"), tz),
            Some(utc("2026-11-29T00:00:00Z")),
            "the Sunday comes before the 1st"
        );
        // Leap day.
        let leap = CronExpr::parse("0 12 29 2 *").unwrap();
        assert_eq!(
            leap.next_after(utc("2026-11-23T00:00:00Z"), tz),
            Some(utc("2028-02-29T12:00:00Z"))
        );
        assert_eq!(
            CronExpr::parse("0 0 30 2 *")
                .unwrap()
                .next_after(utc("2026-01-01T00:00:00Z"), tz),
            None,
            "February 30th never comes"
        );
    }

    #[test]
    fn local_time_follows_the_zone_through_daylight_saving() {
        let berlin: Tz = "Europe/Berlin".parse().unwrap();
        let e = CronExpr::parse("0 9 * * *").unwrap();
        // Winter: UTC+1.
        assert_eq!(
            e.next_after(utc("2026-11-23T00:00:00Z"), berlin),
            Some(utc("2026-11-23T08:00:00Z"))
        );
        // Summer: UTC+2.
        assert_eq!(
            e.next_after(utc("2026-07-01T00:00:00Z"), berlin),
            Some(utc("2026-07-01T07:00:00Z"))
        );
        // 02:30 does not exist on 29 March 2026 in Berlin: it runs at 03:00
        // local (01:00 UTC), once.
        let gap = CronExpr::parse("30 2 * * *").unwrap();
        let first = gap.next_after(utc("2026-03-28T12:00:00Z"), berlin).unwrap();
        assert_eq!(first, utc("2026-03-29T01:00:00Z"));
        assert_eq!(
            gap.next_after(first, berlin),
            Some(utc("2026-03-30T00:30:00Z"))
        );
        // 02:30 happens twice on 25 October 2026: it runs at the first.
        let twice = gap.next_after(utc("2026-10-24T12:00:00Z"), berlin).unwrap();
        assert_eq!(twice, utc("2026-10-25T00:30:00Z"));
        assert_eq!(
            gap.next_after(twice, berlin),
            Some(utc("2026-10-26T01:30:00Z")),
            "not again in the repeated hour"
        );
    }
}
