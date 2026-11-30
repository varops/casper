//! When a job runs: a cron expression, an interval, or one time.
//!
//! Accepted forms (case does not matter):
//! - cron: `0 9 * * 1-5`, `@daily`, `cron 30 7 * * *`;
//! - days and a time, turned into a cron expression: `every day at 9am`,
//!   `weekdays at 8:30`, `every monday 9am`, `mon, wed at 14:00`,
//!   `daily at 7`, `weekends at noon`;
//! - an interval: `every 30m`, `every 2 hours`, `every hour`, `every 1h30m`;
//! - once: `in 20 minutes`, `in 2h`, `at 18:30` (today, or tomorrow when
//!   that has passed), `tomorrow at 9am`, `today 17:00`, an ISO time
//!   (`2026-11-24T09:00`, `2026-11-24 09:00`, with or without an offset; one
//!   without is local time).
//!
//! A bare duration (`30m`, `2h`) repeats: it is `every 30m`; `in 30m` runs
//! once. Local times are in the configured time zone (or the job's own);
//! see [`crate::cronexpr`] for
//! how the hour skipped or repeated by daylight saving is handled.

use crate::cronexpr::{CronExpr, instant};
use chrono::{DateTime, Duration, NaiveDate, NaiveDateTime, NaiveTime, TimeZone, Utc};
use chrono_tz::Tz;

/// A one-time job may name a time this far in the past (it then runs at
/// once); further back is refused as a mistake.
pub const PAST_TOLERANCE_SECS: i64 = 120;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Schedule {
    /// A cron expression; `text` is how it was written (an expression or
    /// a phrase like `every day at 9am`), kept for display and storage.
    Cron { expr: CronExpr, text: String },
    /// Every so many seconds, counted from the first run.
    Every(i64),
    /// One time.
    Once(DateTime<Utc>),
}

const WEEKDAY_NAMES: [(&str, u32); 17] = [
    ("sunday", 0),
    ("sun", 0),
    ("monday", 1),
    ("mon", 1),
    ("tuesday", 2),
    ("tues", 2),
    ("tue", 2),
    ("wednesday", 3),
    ("wed", 3),
    ("thursday", 4),
    ("thurs", 4),
    ("thur", 4),
    ("thu", 4),
    ("friday", 5),
    ("fri", 5),
    ("saturday", 6),
    ("sat", 6),
];

/// Seconds per unit word, or `None`.
fn unit_secs(word: &str) -> Option<i64> {
    Some(match word {
        "s" | "sec" | "secs" | "second" | "seconds" => 1,
        "m" | "min" | "mins" | "minute" | "minutes" => 60,
        "h" | "hr" | "hrs" | "hour" | "hours" => 3600,
        "d" | "day" | "days" => 86_400,
        "w" | "wk" | "wks" | "week" | "weeks" => 604_800,
        _ => return None,
    })
}

/// `30m`, `30 min`, `2 hours`, `1h30m`, `1 hour and 30 minutes`, `hour`
/// (one). Seconds, or `None` when it is not a duration.
pub fn parse_duration(text: &str) -> Option<i64> {
    let text = text.trim().to_ascii_lowercase().replace(',', " ");
    let mut total: i64 = 0;
    let mut rest = text.as_str().trim_start();
    let mut parts = 0;
    while !rest.is_empty() {
        if let Some(after) = rest.strip_prefix("and ") {
            rest = after.trim_start();
            continue;
        }
        let digits = rest.chars().take_while(|c| c.is_ascii_digit()).count();
        let n: i64 = if digits == 0 {
            // `hour`, `a day`, `an hour`.
            if let Some(after) = rest.strip_prefix("an ").or_else(|| rest.strip_prefix("a ")) {
                rest = after.trim_start();
            }
            1
        } else {
            let n = rest[..digits].parse().ok()?;
            rest = rest[digits..].trim_start();
            n
        };
        let letters = rest.chars().take_while(|c| c.is_ascii_alphabetic()).count();
        if letters == 0 {
            return None;
        }
        let secs = unit_secs(&rest[..letters])?;
        total = total.checked_add(n.checked_mul(secs)?)?;
        rest = rest[letters..].trim_start();
        parts += 1;
    }
    (parts > 0 && total > 0).then_some(total)
}

/// `9`, `9am`, `9 pm`, `9:30`, `9:30pm`, `14:00`, `14:00:00`, `noon`,
/// `midnight`.
fn parse_time_of_day(text: &str) -> Option<(u32, u32)> {
    let t = text.trim().to_ascii_lowercase().replace(' ', "");
    match t.as_str() {
        "noon" | "midday" => return Some((12, 0)),
        "midnight" => return Some((0, 0)),
        _ => {}
    }
    let (body, meridiem) = if let Some(b) = t.strip_suffix("am") {
        (b, Some(false))
    } else if let Some(b) = t.strip_suffix("pm") {
        (b, Some(true))
    } else {
        (t.as_str(), None)
    };
    let mut pieces = body.split(':');
    let hour: u32 = pieces.next()?.parse().ok()?;
    let minute: u32 = match pieces.next() {
        Some(m) if m.len() == 2 => m.parse().ok()?,
        Some(_) => return None,
        None => 0,
    };
    if let Some(s) = pieces.next()
        && (s.len() != 2 || s.parse::<u32>().ok()? > 59)
    {
        return None;
    }
    if pieces.next().is_some() || minute > 59 {
        return None;
    }
    let hour = match meridiem {
        Some(pm) => {
            if !(1..=12).contains(&hour) {
                return None;
            }
            (hour % 12) + if pm { 12 } else { 0 }
        }
        None if hour <= 23 => hour,
        None => return None,
    };
    Some((hour, minute))
}

/// `day`, `daily`, `weekdays`, `weekends`, `monday`, `mon, wed and fri`:
/// the weekday field of a cron expression.
fn parse_days(text: &str) -> Option<String> {
    let t = text
        .trim()
        .to_ascii_lowercase()
        .replace(',', " ")
        .replace(" and ", " ");
    let t = t.trim();
    match t {
        "day" | "days" | "daily" | "everyday" | "every day" => return Some("*".into()),
        "weekday" | "weekdays" => return Some("1-5".into()),
        "weekend" | "weekends" => return Some("0,6".into()),
        _ => {}
    }
    let mut days: Vec<u32> = Vec::new();
    for word in t.split_whitespace() {
        let word = word.trim_end_matches('s');
        let word = if word.is_empty() { "s" } else { word };
        let day = WEEKDAY_NAMES
            .iter()
            .find(|(name, _)| *name == word || name.trim_end_matches('s') == word)
            .map(|(_, d)| *d)?;
        if !days.contains(&day) {
            days.push(day);
        }
    }
    if days.is_empty() {
        return None;
    }
    days.sort_unstable();
    Some(
        days.iter()
            .map(u32::to_string)
            .collect::<Vec<_>>()
            .join(","),
    )
}

/// Days and a time as a cron expression: `day at 9am`, `monday 9am`.
fn natural_cron(text: &str) -> Option<String> {
    let t = text.trim().to_ascii_lowercase();
    let (days, time) = match t.rsplit_once(" at ") {
        Some((days, time)) => (days.to_string(), time.to_string()),
        None => {
            let (days, time) = t.rsplit_once(' ')?;
            (days.to_string(), time.to_string())
        }
    };
    let days = days.trim();
    let days = days.strip_prefix("on ").unwrap_or(days);
    let dow = parse_days(days)?;
    let (hour, minute) = parse_time_of_day(&time)?;
    Some(format!("{minute} {hour} * * {dow}"))
}

/// A local wall time as an instant.
fn local(naive: NaiveDateTime, tz: Tz) -> Result<DateTime<Utc>, String> {
    instant(naive, tz).ok_or_else(|| format!("{naive} does not exist in {tz}"))
}

fn iso(text: &str, tz: Tz) -> Option<Result<DateTime<Utc>, String>> {
    let t = text.trim();
    if let Ok(at) = DateTime::parse_from_rfc3339(t) {
        return Some(Ok(at.with_timezone(&Utc)));
    }
    let upper = t.to_ascii_uppercase();
    for format in [
        "%Y-%m-%dT%H:%M:%S",
        "%Y-%m-%dT%H:%M",
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%d %H:%M",
    ] {
        if let Ok(naive) = NaiveDateTime::parse_from_str(&upper, format) {
            return Some(local(naive, tz));
        }
    }
    for format in [
        "%Y-%m-%dT%H:%M:%S%:z",
        "%Y-%m-%dT%H:%M%:z",
        "%Y-%m-%d %H:%M%:z",
        "%Y-%m-%d %H:%M:%S%:z",
    ] {
        if let Ok(at) = DateTime::parse_from_str(&upper, format) {
            return Some(Ok(at.with_timezone(&Utc)));
        }
    }
    if NaiveDate::parse_from_str(t, "%Y-%m-%d").is_ok() {
        return Some(Err(format!(
            "`{t}` has no time of day: add one (e.g. `{t} 09:00`)"
        )));
    }
    None
}

/// `at 18:30`, `today 17:00`, `tomorrow at 9am`.
fn day_and_time(text: &str, now: DateTime<Utc>, tz: Tz) -> Option<Result<DateTime<Utc>, String>> {
    let t = text.trim().to_ascii_lowercase();
    let (day, time) = if let Some(rest) = t.strip_prefix("tomorrow") {
        (Some(1), rest)
    } else if let Some(rest) = t.strip_prefix("today") {
        (Some(0), rest)
    } else {
        (None, t.strip_prefix("at ")?)
    };
    let time = time.trim();
    let time = time.strip_prefix("at ").unwrap_or(time);
    let (hour, minute) = parse_time_of_day(time)?;
    let today = now.with_timezone(&tz).date_naive();
    let at = |date: NaiveDate| -> Result<DateTime<Utc>, String> {
        local(
            date.and_time(NaiveTime::from_hms_opt(hour, minute, 0).expect("checked")),
            tz,
        )
    };
    Some(match day {
        Some(offset) => {
            let date = today + Duration::days(offset);
            at(date).and_then(|when| {
                if when < now - Duration::seconds(PAST_TOLERANCE_SECS) {
                    Err(format!(
                        "{hour:02}:{minute:02} today has passed; say `tomorrow at {hour:02}:{minute:02}`"
                    ))
                } else {
                    Ok(when)
                }
            })
        }
        None => at(today).and_then(|when| {
            if when <= now {
                at(today + Duration::days(1))
            } else {
                Ok(when)
            }
        }),
    })
}

/// A whole-unit spelling of an interval: `every 30m`, `every 2h`,
/// `every 1d`, `every 90m`.
fn interval_text(secs: i64) -> String {
    for (unit, size) in [("w", 604_800), ("d", 86_400), ("h", 3600), ("m", 60)] {
        if secs % size == 0 {
            return format!("every {}{unit}", secs / size);
        }
    }
    format!("every {secs}s")
}

/// Seconds in words: `30 minutes`, `2 hours`, `1 day 6 hours`.
pub fn human_duration(secs: i64) -> String {
    let mut parts = Vec::new();
    let mut rest = secs.max(0);
    for (name, size) in [
        ("week", 604_800),
        ("day", 86_400),
        ("hour", 3600),
        ("minute", 60),
        ("second", 1),
    ] {
        let n = rest / size;
        if n > 0 {
            parts.push(format!("{n} {name}{}", if n == 1 { "" } else { "s" }));
            rest -= n * size;
        }
        if parts.len() == 2 {
            break;
        }
    }
    if parts.is_empty() {
        "0 seconds".into()
    } else {
        parts.join(" ")
    }
}

/// A local time for people: `2026-11-24 09:00 CET`.
pub fn local_time(t: DateTime<Utc>, tz: Tz) -> String {
    tz.from_utc_datetime(&t.naive_utc())
        .format("%Y-%m-%d %H:%M %Z")
        .to_string()
}

impl Schedule {
    /// Parse what a user or the model wrote. `now` resolves relative forms
    /// (`in 20 minutes`, `tomorrow at 9`); the result of those is a fixed
    /// time.
    pub fn parse(spec: &str, now: DateTime<Utc>, tz: Tz) -> Result<Schedule, String> {
        let text = spec.split_whitespace().collect::<Vec<_>>().join(" ");
        let lower = text.to_ascii_lowercase();
        if lower.is_empty() {
            return Err("the schedule is empty".into());
        }
        if lower.starts_with("once ") {
            let rest = &text["once ".len()..];
            return match iso(rest, tz) {
                Some(Ok(at)) => Ok(Schedule::Once(at)),
                Some(Err(e)) => Err(e),
                None => Err(format!("`{rest}` is not a time")),
            };
        }
        if let Some(rest) = lower.strip_prefix("cron ") {
            let expr = CronExpr::parse(rest)?;
            return Ok(Schedule::Cron {
                text: expr.source().to_string(),
                expr,
            });
        }
        if lower.starts_with('@') {
            let expr = CronExpr::parse(&lower)?;
            return Ok(Schedule::Cron {
                text: expr.source().to_string(),
                expr,
            });
        }
        if let Some(rest) = lower.strip_prefix("in ") {
            let secs = parse_duration(rest).ok_or_else(|| {
                format!("`{rest}` is not a duration (try `in 20 minutes` or `in 2h`)")
            })?;
            return Ok(Schedule::Once(now + Duration::seconds(secs)));
        }
        if let Some(rest) = lower.strip_prefix("every ") {
            if let Some(cron) = natural_cron(rest) {
                let expr = CronExpr::parse(&cron)?;
                return Ok(Schedule::Cron { expr, text: lower });
            }
            // `every day`, `every monday` with no time: say what is missing.
            if parse_days(rest).is_some() {
                return Err(format!(
                    "`{text}` needs a time of day (e.g. `{text} at 9am`), or use an interval \
                     like `every 24h`"
                ));
            }
            if let Some(secs) = parse_duration(rest) {
                return Ok(Schedule::Every(secs));
            }
            return Err(format!(
                "`{text}` is neither an interval (`every 30m`, `every 2 hours`) nor days and a \
                 time (`every monday at 9am`)"
            ));
        }
        if let Some(found) = iso(&text, tz) {
            return found.map(Schedule::Once);
        }
        if let Some(found) = day_and_time(&lower, now, tz) {
            return found.map(Schedule::Once);
        }
        if let Some(cron) = natural_cron(&lower) {
            let expr = CronExpr::parse(&cron)?;
            return Ok(Schedule::Cron { expr, text: lower });
        }
        if lower.split(' ').count() == 5 {
            let expr = CronExpr::parse(&lower)?;
            return Ok(Schedule::Cron {
                text: expr.source().to_string(),
                expr,
            });
        }
        // A bare duration repeats: `30m` is `every 30m` (`in 30m` is once).
        if let Some(secs) = parse_duration(&lower) {
            return Ok(Schedule::Every(secs));
        }
        Err(format!(
            "`{text}` is not a schedule. Use a cron expression (`0 9 * * 1-5`), an interval \
             (`every 30m`), days and a time (`every day at 9am`), or one time (`in 20 minutes`, \
             `tomorrow at 9am`, `2026-11-24 09:00`)"
        ))
    }

    /// How it is stored; [`Schedule::parse`] reads it back to the same
    /// schedule whatever the time.
    pub fn canonical(&self) -> String {
        match self {
            Schedule::Cron { text, .. } => text.clone(),
            Schedule::Every(secs) => interval_text(*secs),
            Schedule::Once(at) => format!("once {}", at.format("%Y-%m-%dT%H:%M:%SZ")),
        }
    }

    /// For people: `every day at 9am (Europe/Berlin)`, `every 30 minutes`,
    /// `once at 2026-11-24 09:00 CET`.
    pub fn describe(&self, tz: Tz) -> String {
        match self {
            Schedule::Cron { expr, text } if text == expr.source() => {
                format!("cron {text} ({tz})")
            }
            Schedule::Cron { text, .. } => format!("{text} ({tz})"),
            Schedule::Every(secs) => format!("every {}", human_duration(*secs)),
            Schedule::Once(at) => format!("once at {}", local_time(*at, tz)),
        }
    }

    pub fn is_recurring(&self) -> bool {
        !matches!(self, Schedule::Once(_))
    }

    /// The first run of a new (or resumed) job: the next occurrence after
    /// `now`; for a one-time job its time (`now` when it has just passed).
    pub fn first(&self, now: DateTime<Utc>, tz: Tz) -> Option<DateTime<Utc>> {
        match self {
            Schedule::Cron { expr, .. } => expr.next_after(now, tz),
            Schedule::Every(secs) => Some(now + Duration::seconds(*secs)),
            Schedule::Once(at) => Some((*at).max(now)),
        }
    }

    /// The next occurrence after `now` in the series that was due at
    /// `scheduled`; `None` for a one-time job.
    pub fn following(
        &self,
        scheduled: DateTime<Utc>,
        now: DateTime<Utc>,
        tz: Tz,
    ) -> Option<DateTime<Utc>> {
        match self {
            Schedule::Cron { expr, .. } => expr.next_after(scheduled.max(now), tz),
            Schedule::Every(secs) => {
                let secs = (*secs).max(1);
                let elapsed = (now - scheduled).num_seconds().max(0);
                Some(scheduled + Duration::seconds((elapsed / secs + 1) * secs))
            }
            Schedule::Once(_) => None,
        }
    }

    /// The gap between the occurrence due at `scheduled` and the one after
    /// it, in seconds; `None` for a one-time job.
    pub fn period_at(&self, scheduled: DateTime<Utc>, tz: Tz) -> Option<i64> {
        match self {
            Schedule::Cron { expr, .. } => expr
                .next_after(scheduled, tz)
                .map(|next| (next - scheduled).num_seconds()),
            Schedule::Every(secs) => Some(*secs),
            Schedule::Once(_) => None,
        }
    }

    /// How many occurrences fell between `scheduled` and `now` (both
    /// included), counting at most 1000.
    pub fn occurrences_between(&self, scheduled: DateTime<Utc>, now: DateTime<Utc>, tz: Tz) -> u64 {
        if now < scheduled {
            return 0;
        }
        match self {
            Schedule::Once(_) => 1,
            Schedule::Every(secs) => {
                ((now - scheduled).num_seconds() / (*secs).max(1) + 1).min(1000) as u64
            }
            Schedule::Cron { expr, .. } => {
                let mut count = 1;
                let mut t = scheduled;
                while count < 1000 {
                    match expr.next_after(t, tz) {
                        Some(next) if next <= now => {
                            count += 1;
                            t = next;
                        }
                        _ => break,
                    }
                }
                count
            }
        }
    }

    /// The shortest gap between runs over the coming occurrences, in
    /// seconds (for the minimum interval); `None` for a one-time job.
    pub fn shortest_gap(&self, now: DateTime<Utc>, tz: Tz) -> Option<i64> {
        match self {
            Schedule::Every(secs) => Some(*secs),
            Schedule::Once(_) => None,
            Schedule::Cron { expr, .. } => {
                let mut prev = expr.next_after(now, tz)?;
                let mut shortest = i64::MAX;
                for _ in 0..300 {
                    let Some(next) = expr.next_after(prev, tz) else {
                        break;
                    };
                    shortest = shortest.min((next - prev).num_seconds());
                    prev = next;
                }
                Some(shortest)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn utc(s: &str) -> DateTime<Utc> {
        DateTime::parse_from_rfc3339(s).unwrap().with_timezone(&Utc)
    }

    fn berlin() -> Tz {
        "Europe/Berlin".parse().unwrap()
    }

    #[test]
    fn durations() {
        assert_eq!(parse_duration("30m"), Some(1800));
        assert_eq!(parse_duration("30 min"), Some(1800));
        assert_eq!(parse_duration("2 hours"), Some(7200));
        assert_eq!(parse_duration("1h30m"), Some(5400));
        assert_eq!(parse_duration("1 hour and 30 minutes"), Some(5400));
        assert_eq!(parse_duration("an hour"), Some(3600));
        assert_eq!(parse_duration("hour"), Some(3600));
        assert_eq!(parse_duration("2 weeks"), Some(1_209_600));
        assert_eq!(parse_duration("30"), None);
        assert_eq!(parse_duration("30 parsecs"), None);
        assert_eq!(parse_duration(""), None);
        assert_eq!(parse_duration("0m"), None);
    }

    #[test]
    fn times_of_day() {
        assert_eq!(parse_time_of_day("9"), Some((9, 0)));
        assert_eq!(parse_time_of_day("9am"), Some((9, 0)));
        assert_eq!(parse_time_of_day("9 pm"), Some((21, 0)));
        assert_eq!(parse_time_of_day("12am"), Some((0, 0)));
        assert_eq!(parse_time_of_day("12pm"), Some((12, 0)));
        assert_eq!(parse_time_of_day("9:30pm"), Some((21, 30)));
        assert_eq!(parse_time_of_day("14:05"), Some((14, 5)));
        assert_eq!(parse_time_of_day("14:05:00"), Some((14, 5)));
        assert_eq!(parse_time_of_day("noon"), Some((12, 0)));
        assert_eq!(parse_time_of_day("24:00"), None);
        assert_eq!(parse_time_of_day("13pm"), None);
        assert_eq!(parse_time_of_day("9:5"), None);
    }

    #[test]
    fn every_form_parses_to_its_kind() {
        let now = utc("2026-11-23T10:00:00Z");
        let tz = berlin();
        let cron = |s: &str| match Schedule::parse(s, now, tz).unwrap() {
            Schedule::Cron { expr, .. } => expr.source().to_string(),
            other => panic!("{s}: {other:?}"),
        };
        assert_eq!(cron("every day at 9am"), "0 9 * * *");
        assert_eq!(cron("weekdays at 8:30"), "30 8 * * 1-5");
        assert_eq!(cron("every monday 9am"), "0 9 * * 1");
        assert_eq!(cron("Mon, Wed and Fri at 14:00"), "0 14 * * 1,3,5");
        assert_eq!(cron("every weekend at noon"), "0 12 * * 0,6");
        assert_eq!(cron("daily at 7"), "0 7 * * *");
        assert_eq!(cron("every tuesdays at 18:15"), "15 18 * * 2");
        assert_eq!(cron("0 9 * * 1-5"), "0 9 * * 1-5");
        assert_eq!(cron("cron */15 * * * *"), "*/15 * * * *");
        assert_eq!(cron("@hourly"), "@hourly");

        assert_eq!(
            Schedule::parse("every 30m", now, tz).unwrap(),
            Schedule::Every(1800)
        );
        assert_eq!(
            Schedule::parse("Every 2 Hours", now, tz).unwrap(),
            Schedule::Every(7200)
        );
        assert_eq!(
            Schedule::parse("every hour", now, tz).unwrap(),
            Schedule::Every(3600)
        );
        assert_eq!(
            Schedule::parse("in 20 minutes", now, tz).unwrap(),
            Schedule::Once(utc("2026-11-23T10:20:00Z"))
        );
        // Local times are Berlin's (UTC+1 in November).
        assert_eq!(
            Schedule::parse("2026-11-24 09:00", now, tz).unwrap(),
            Schedule::Once(utc("2026-11-24T08:00:00Z"))
        );
        assert_eq!(
            Schedule::parse("2026-11-24T09:00:00Z", now, tz).unwrap(),
            Schedule::Once(utc("2026-11-24T09:00:00Z"))
        );
        assert_eq!(
            Schedule::parse("2026-11-24T09:00+05:00", now, tz).unwrap(),
            Schedule::Once(utc("2026-11-24T04:00:00Z"))
        );
        assert_eq!(
            Schedule::parse("tomorrow at 9am", now, tz).unwrap(),
            Schedule::Once(utc("2026-11-24T08:00:00Z"))
        );
        // 11:00 local now; 18:30 is later today, 09:00 tomorrow.
        assert_eq!(
            Schedule::parse("at 18:30", now, tz).unwrap(),
            Schedule::Once(utc("2026-11-23T17:30:00Z"))
        );
        assert_eq!(
            Schedule::parse("at 9:00", now, tz).unwrap(),
            Schedule::Once(utc("2026-11-24T08:00:00Z"))
        );
    }

    #[test]
    fn unclear_or_wrong_schedules_say_what_to_write() {
        let now = utc("2026-11-23T10:00:00Z");
        let tz = berlin();
        // A bare duration is not unclear: it repeats (`in 30m` is once).
        assert_eq!(
            Schedule::parse("30m", now, tz).unwrap(),
            Schedule::Every(1800)
        );
        assert_eq!(
            Schedule::parse("2 hours", now, tz).unwrap(),
            Schedule::Every(7200)
        );
        assert_eq!(
            Schedule::parse("in 30m", now, tz).unwrap(),
            Schedule::Once(utc("2026-11-23T10:30:00Z"))
        );
        for (bad, hint) in [
            ("every day", "needs a time of day"),
            ("every blue moon", "neither an interval"),
            ("2026-11-24", "no time of day"),
            ("today at 8am", "has passed"),
            ("sometime soon", "not a schedule"),
            ("in a while", "not a duration"),
            ("61 * * * *", "outside 0-59"),
            ("", "empty"),
        ] {
            let err = Schedule::parse(bad, now, tz).unwrap_err();
            assert!(err.contains(hint), "{bad}: {err}");
        }
    }

    #[test]
    fn the_stored_form_reads_back_the_same_later() {
        let now = utc("2026-11-23T10:00:00Z");
        let later = utc("2027-03-01T00:00:00Z");
        let tz = berlin();
        for spec in [
            "every day at 9am",
            "0 9 * * 1-5",
            "@weekly",
            "every 90 minutes",
            "in 20 minutes",
            "tomorrow at 9am",
        ] {
            let first = Schedule::parse(spec, now, tz).unwrap();
            let stored = first.canonical();
            assert_eq!(
                Schedule::parse(&stored, later, tz).unwrap(),
                first,
                "{spec} → {stored}"
            );
        }
        assert_eq!(Schedule::Every(5400).canonical(), "every 90m");
        assert_eq!(Schedule::Every(7200).canonical(), "every 2h");
        assert_eq!(
            Schedule::parse("in 20 minutes", now, tz)
                .unwrap()
                .canonical(),
            "once 2026-11-23T10:20:00Z"
        );
    }

    #[test]
    fn series_continue_from_where_they_were_due() {
        let tz = berlin();
        let every = Schedule::Every(1800);
        let due = utc("2026-11-23T10:00:00Z");
        // On time: the next slot.
        assert_eq!(
            every.following(due, due, tz),
            Some(utc("2026-11-23T10:30:00Z"))
        );
        // Three hours late: the next slot after now, on the same grid.
        assert_eq!(
            every.following(due, utc("2026-11-23T13:10:00Z"), tz),
            Some(utc("2026-11-23T13:30:00Z"))
        );
        assert_eq!(
            every.occurrences_between(due, utc("2026-11-23T13:10:00Z"), tz),
            7
        );
        let daily = Schedule::parse("every day at 9am", due, tz).unwrap();
        let nine = utc("2026-11-23T08:00:00Z");
        assert_eq!(daily.period_at(nine, tz), Some(86_400));
        assert_eq!(
            daily.following(nine, utc("2026-11-25T12:00:00Z"), tz),
            Some(utc("2026-11-26T08:00:00Z"))
        );
        assert_eq!(
            daily.occurrences_between(nine, utc("2026-11-25T12:00:00Z"), tz),
            3
        );
        let once = Schedule::Once(due);
        assert_eq!(once.following(due, due, tz), None);
        assert_eq!(
            once.first(utc("2026-11-23T10:01:00Z"), tz),
            Some(utc("2026-11-23T10:01:00Z"))
        );
    }

    #[test]
    fn shortest_gaps_for_the_minimum_interval() {
        let now = utc("2026-11-23T10:00:00Z");
        let tz = berlin();
        let gap = |s: &str| Schedule::parse(s, now, tz).unwrap().shortest_gap(now, tz);
        assert_eq!(gap("* * * * *"), Some(60));
        assert_eq!(gap("0,5 9 * * *"), Some(300));
        assert_eq!(gap("every 2h"), Some(7200));
        assert_eq!(gap("in 1 minute"), None);
        assert!(gap("every day at 9am").unwrap() >= 82_800);
    }

    #[test]
    fn descriptions_name_the_zone() {
        let now = utc("2026-11-23T10:00:00Z");
        let tz = berlin();
        let d = |s: &str| Schedule::parse(s, now, tz).unwrap().describe(tz);
        assert_eq!(d("every day at 9am"), "every day at 9am (Europe/Berlin)");
        assert_eq!(d("0 9 * * *"), "cron 0 9 * * * (Europe/Berlin)");
        assert_eq!(d("every 90m"), "every 1 hour 30 minutes");
        assert_eq!(d("tomorrow at 9am"), "once at 2026-11-24 09:00 CET");
    }
}
