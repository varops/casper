//! The rate limits providers report on their responses, kept so `/usage`
//! and `casper usage` can say how much room is left.
//!
//! Only the published limit headers are kept, never anything else from a
//! response: OpenAI's `x-ratelimit-*` (requests and tokens per minute),
//! Anthropic's `anthropic-ratelimit-*` (requests, input and output tokens)
//! and fast-mode `anthropic-fast-*`, the ChatGPT Codex backend's
//! `x-codex-primary-*` / `x-codex-secondary-*` usage windows (the five-hour
//! and weekly limits), and `retry-after`. A provider that sends none of them
//! has nothing here, and the reports say "unknown".
//!
//! Each process keeps the last set per provider in memory; the CLI writes
//! them to a small file in Casper's home after a turn, so another process
//! (`casper usage`) can read what the chats saw.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Mutex, OnceLock};

/// The limit headers of one provider's last response.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Snapshot {
    /// The provider label the response came from (`anthropic`, `openai-codex`,
    /// a custom provider's name).
    pub provider: String,
    /// Unix seconds when the response arrived.
    pub seen_at: i64,
    /// Header name (lowercase) to value, as sent.
    pub headers: BTreeMap<String, String>,
}

const PREFIXES: &[&str] = &[
    "x-ratelimit-",
    "anthropic-ratelimit-",
    "anthropic-fast-",
    "x-codex-",
];

fn store() -> &'static Mutex<BTreeMap<String, Snapshot>> {
    static STORE: OnceLock<Mutex<BTreeMap<String, Snapshot>>> = OnceLock::new();
    STORE.get_or_init(Default::default)
}

fn now() -> i64 {
    chrono::Utc::now().timestamp()
}

/// The limit headers among `headers`, if any.
pub fn pick(headers: &reqwest::header::HeaderMap) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for (name, value) in headers {
        let name = name.as_str().to_ascii_lowercase();
        let keep = PREFIXES.iter().any(|p| name.starts_with(p)) || name == "retry-after";
        if !keep {
            continue;
        }
        if let Ok(value) = value.to_str() {
            let value: String = value.trim().chars().take(80).collect();
            if !value.is_empty() {
                out.insert(name, value);
            }
        }
    }
    out
}

/// Remember the limit headers of a response from `provider`. A response
/// without any leaves what was known.
pub fn observe(provider: &str, headers: &reqwest::header::HeaderMap) {
    let picked = pick(headers);
    if picked.keys().all(|k| k == "retry-after") {
        return;
    }
    if let Ok(mut map) = store().lock() {
        map.insert(
            provider.to_string(),
            Snapshot {
                provider: provider.to_string(),
                seen_at: now(),
                headers: picked,
            },
        );
    }
}

/// The last limits `provider` reported in this process.
pub fn last(provider: &str) -> Option<Snapshot> {
    store().lock().ok()?.get(provider).cloned()
}

/// Every provider's last limits in this process.
pub fn all() -> Vec<Snapshot> {
    store()
        .lock()
        .map(|m| m.values().cloned().collect())
        .unwrap_or_default()
}

/// Forget everything (tests).
pub fn clear() {
    if let Ok(mut map) = store().lock() {
        map.clear();
    }
}

/// Read a file written by [`save`].
pub fn load(path: &Path) -> BTreeMap<String, Snapshot> {
    std::fs::read(path)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

/// Merge this process's snapshots into `path` (newer wins per provider).
/// Best effort: a file that cannot be written is left alone.
pub fn save(path: &Path) {
    let mine = all();
    if mine.is_empty() {
        return;
    }
    let mut file = load(path);
    for snap in mine {
        match file.get(&snap.provider) {
            Some(known) if known.seen_at > snap.seen_at => {}
            _ => {
                file.insert(snap.provider.clone(), snap);
            }
        }
    }
    let Some(dir) = path.parent() else { return };
    if std::fs::create_dir_all(dir).is_err() {
        return;
    }
    let tmp = dir.join(format!(".ratelimits.tmp-{}", std::process::id()));
    if let Ok(bytes) = serde_json::to_vec_pretty(&file)
        && std::fs::write(&tmp, bytes).is_ok()
    {
        let _ = std::fs::rename(&tmp, path);
    } else {
        let _ = std::fs::remove_file(&tmp);
    }
}

/// A reset time as people read it: `in 42s`, `in 3m`, `in 2h 5m`.
fn in_words(secs: f64) -> String {
    let secs = secs.max(0.0).round() as u64;
    if secs < 120 {
        format!("in {secs}s")
    } else if secs < 7200 {
        format!("in {}m", secs.div_ceil(60))
    } else if secs < 3 * 86_400 {
        format!("in {}h {}m", secs / 3600, (secs % 3600) / 60)
    } else {
        format!("in {}d {}h", secs / 86_400, (secs % 86_400) / 3600)
    }
}

/// OpenAI's reset durations (`6m0s`, `1s`, `200ms`, `2h3m`) in seconds.
fn duration_secs(text: &str) -> Option<f64> {
    let text = text.trim();
    if let Ok(n) = text.parse::<f64>() {
        return Some(n);
    }
    let mut total = 0.0;
    let mut number = String::new();
    let mut chars = text.chars().peekable();
    let mut any = false;
    while let Some(c) = chars.next() {
        if c.is_ascii_digit() || c == '.' {
            number.push(c);
            continue;
        }
        let n: f64 = number.parse().ok()?;
        number.clear();
        let unit = match c {
            'h' => 3600.0,
            'm' if chars.peek() == Some(&'s') => {
                chars.next();
                0.001
            }
            'm' => 60.0,
            's' => 1.0,
            'd' => 86_400.0,
            _ => return None,
        };
        total += n * unit;
        any = true;
    }
    (any && number.is_empty()).then_some(total)
}

/// A reset given as an RFC 3339 time, seconds from now, or a duration.
fn reset_words(value: &str, now: i64) -> String {
    if let Ok(when) = chrono::DateTime::parse_from_rfc3339(value.trim()) {
        return in_words((when.timestamp() - now) as f64);
    }
    match duration_secs(value) {
        Some(secs) => in_words(secs),
        None => format!("at {value}"),
    }
}

/// The window a Codex limit covers, in words.
fn window_words(minutes: Option<f64>) -> String {
    match minutes.map(|m| m.round() as u64) {
        Some(300) => "5-hour window".into(),
        Some(10_080) => "weekly window".into(),
        Some(m) if m >= 1440 && m % 1440 == 0 => format!("{}-day window", m / 1440),
        Some(m) if m >= 60 && m % 60 == 0 => format!("{}-hour window", m / 60),
        Some(m) => format!("{m}-minute window"),
        None => "usage window".into(),
    }
}

/// Lines describing `snap` (empty when nothing in it is recognised), as of
/// `now` (unix seconds).
pub fn describe(snap: &Snapshot, now: i64) -> Vec<String> {
    let h = |name: &str| snap.headers.get(name).map(String::as_str);
    let mut lines = Vec::new();
    // OpenAI and compatible: x-ratelimit-{limit,remaining,reset}-{requests,tokens}.
    for what in ["requests", "tokens"] {
        let limit = h(&format!("x-ratelimit-limit-{what}"));
        let remaining = h(&format!("x-ratelimit-remaining-{what}"));
        let reset = h(&format!("x-ratelimit-reset-{what}"));
        if limit.is_some() || remaining.is_some() {
            lines.push(format!(
                "{what}: {} of {} left{}",
                remaining.unwrap_or("?"),
                limit.unwrap_or("?"),
                reset
                    .map(|r| format!(", resets {}", reset_words(r, now)))
                    .unwrap_or_default()
            ));
        }
    }
    // Anthropic: anthropic-ratelimit-<what>-{limit,remaining,reset}.
    for what in ["requests", "tokens", "input-tokens", "output-tokens"] {
        let limit = h(&format!("anthropic-ratelimit-{what}-limit"));
        let remaining = h(&format!("anthropic-ratelimit-{what}-remaining"));
        let reset = h(&format!("anthropic-ratelimit-{what}-reset"));
        if limit.is_some() || remaining.is_some() {
            lines.push(format!(
                "{}: {} of {} left{}",
                what.replace('-', " "),
                remaining.unwrap_or("?"),
                limit.unwrap_or("?"),
                reset
                    .map(|r| format!(", resets {}", reset_words(r, now)))
                    .unwrap_or_default()
            ));
        }
    }
    for what in ["input-tokens", "output-tokens"] {
        if let Some(limit) = h(&format!("anthropic-fast-{what}-limit")) {
            let remaining = h(&format!("anthropic-fast-{what}-remaining")).unwrap_or("?");
            lines.push(if limit == "0" {
                format!(
                    "fast mode {}: no capacity for this organization",
                    what.replace('-', " ")
                )
            } else {
                format!(
                    "fast mode {}: {remaining} of {limit} left",
                    what.replace('-', " ")
                )
            });
        }
    }
    // The Codex backend: used percent per window.
    for which in ["primary", "secondary"] {
        let used = h(&format!("x-codex-{which}-used-percent")).and_then(|v| v.parse::<f64>().ok());
        let Some(used) = used else { continue };
        let minutes =
            h(&format!("x-codex-{which}-window-minutes")).and_then(|v| v.parse::<f64>().ok());
        let reset = h(&format!("x-codex-{which}-reset-after-seconds"))
            .and_then(|v| v.parse::<f64>().ok())
            .map(in_words)
            .or_else(|| {
                h(&format!("x-codex-{which}-reset-at"))
                    .and_then(|v| v.parse::<i64>().ok())
                    .map(|at| in_words((at - now) as f64))
            });
        lines.push(format!(
            "{}: {used:.0}% used{}",
            window_words(minutes),
            reset.map(|r| format!(", resets {r}")).unwrap_or_default()
        ));
    }
    // OpenRouter and others: x-ratelimit-{limit,remaining,reset} alone.
    if let (Some(limit), Some(remaining)) = (h("x-ratelimit-limit"), h("x-ratelimit-remaining")) {
        let reset = h("x-ratelimit-reset").and_then(|v| v.parse::<i64>().ok());
        lines.push(format!(
            "requests: {remaining} of {limit} left{}",
            reset
                .map(|ms| {
                    // Milliseconds since the epoch (OpenRouter) or seconds.
                    let at = if ms > 10_000_000_000 { ms / 1000 } else { ms };
                    format!(", resets {}", in_words((at - now) as f64))
                })
                .unwrap_or_default()
        ));
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::*;
    use reqwest::header::{HeaderMap, HeaderName, HeaderValue};

    fn headers(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for (k, v) in pairs {
            map.insert(
                HeaderName::from_bytes(k.as_bytes()).unwrap(),
                HeaderValue::from_str(v).unwrap(),
            );
        }
        map
    }

    #[test]
    fn only_limit_headers_are_kept() {
        let picked = pick(&headers(&[
            ("x-ratelimit-remaining-requests", "99"),
            ("set-cookie", "secret=1"),
            ("authorization", "Bearer nope"),
            ("retry-after", "3"),
        ]));
        assert_eq!(picked.len(), 2);
        assert!(!picked.contains_key("set-cookie"));
        assert!(!picked.contains_key("authorization"));
    }

    #[test]
    fn openai_anthropic_and_codex_limits_read_as_words() {
        let snap = |pairs: &[(&str, &str)]| Snapshot {
            provider: "p".into(),
            seen_at: 0,
            headers: pick(&headers(pairs)),
        };
        let openai = describe(
            &snap(&[
                ("x-ratelimit-limit-requests", "500"),
                ("x-ratelimit-remaining-requests", "499"),
                ("x-ratelimit-reset-requests", "120ms"),
                ("x-ratelimit-limit-tokens", "30000"),
                ("x-ratelimit-remaining-tokens", "29000"),
                ("x-ratelimit-reset-tokens", "6m0s"),
            ]),
            0,
        );
        assert_eq!(
            openai,
            [
                "requests: 499 of 500 left, resets in 0s",
                "tokens: 29000 of 30000 left, resets in 6m"
            ]
        );
        let anthropic = describe(
            &snap(&[
                ("anthropic-ratelimit-requests-limit", "50"),
                ("anthropic-ratelimit-requests-remaining", "49"),
                ("anthropic-ratelimit-requests-reset", "1970-01-01T00:01:00Z"),
            ]),
            0,
        );
        assert_eq!(anthropic, ["requests: 49 of 50 left, resets in 60s"]);
        let codex = describe(
            &snap(&[
                ("x-codex-primary-used-percent", "23.4"),
                ("x-codex-primary-window-minutes", "300"),
                ("x-codex-primary-reset-after-seconds", "7800"),
                ("x-codex-secondary-used-percent", "61"),
                ("x-codex-secondary-window-minutes", "10080"),
            ]),
            0,
        );
        assert_eq!(
            codex,
            [
                "5-hour window: 23% used, resets in 2h 10m",
                "weekly window: 61% used"
            ]
        );
        assert!(describe(&snap(&[("retry-after", "3")]), 0).is_empty());
    }

    #[test]
    fn snapshots_merge_into_a_file() {
        let dir = casper_testkit::TempDir::new("rl");
        let path = dir.join("cache").join("ratelimits.json");
        observe(
            "fake-rl",
            &headers(&[("x-ratelimit-remaining-requests", "7")]),
        );
        save(&path);
        let file = load(&path);
        assert_eq!(
            file["fake-rl"].headers["x-ratelimit-remaining-requests"],
            "7"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
