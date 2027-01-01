//! Internal read-only status page and evidence-backed incident timelines.
//! Oat CSS is bundled locally; no JavaScript, CDN, logs, or mutation routes.
//! Viewer display preferences live only in a browser cookie.
use crate::{
    collect::Sample,
    config::{Config, duration},
    store::{Activity, Incident, Store},
};
use anyhow::{Context, Result};
use std::{
    io::{BufRead, BufReader, Read, Write},
    net::{TcpListener, TcpStream},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    thread,
    time::Duration,
};

const MAX_CONNECTIONS: usize = 8;
const ACTIVITY_LIMIT: usize = 10;
const TIMELINE_LIMIT: usize = 100;
const OAT_CSS: &str = include_str!("../assets/oat.min.css");
const STATUS_CSS: &str = include_str!("../assets/status.css");

/// Constant-time bearer-token comparison.
fn token_ok(expected: &str, header: Option<&str>) -> bool {
    let Some(header) = header else { return false };
    let provided = header.strip_prefix("Bearer ").unwrap_or("");
    let (a, b) = (expected.as_bytes(), provided.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0_u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

const PREFS_COOKIE: &str = "casper_prefs";
const PREFS_MAX_AGE: u32 = 365 * 24 * 60 * 60;
/// Overview reload intervals in seconds; 0 turns auto-refresh off.
const REFRESH_OPTIONS: [(u32, &str); 4] = [(0, "Off"), (30, "30s"), (60, "1 min"), (300, "5 min")];

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Theme {
    #[default]
    System,
    Light,
    Dark,
}

impl Theme {
    const ALL: [Self; 3] = [Self::System, Self::Light, Self::Dark];

    fn key(self) -> &'static str {
        match self {
            Self::System => "system",
            Self::Light => "light",
            Self::Dark => "dark",
        }
    }

    fn label(self) -> (&'static str, &'static str) {
        match self {
            Self::System => ("System", "Match your device"),
            Self::Light => ("Light", "Always light"),
            Self::Dark => ("Dark", "Always dark"),
        }
    }
}

/// Per-browser display preferences. They live only in a cookie: the
/// dashboard stays read-only and stores nothing about its viewers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Prefs {
    theme: Theme,
    refresh: u32,
    clock24: bool,
}

impl Default for Prefs {
    fn default() -> Self {
        Self {
            theme: Theme::System,
            refresh: 30,
            clock24: true,
        }
    }
}

impl Prefs {
    /// `None` when the browser sent no preference cookie. Unknown or edited
    /// fields fall back one by one, so a stale cookie never breaks a page.
    fn from_cookie(header: Option<&str>) -> Option<Self> {
        let value = header?.split(';').find_map(|pair| {
            let (name, value) = pair.trim().split_once('=')?;
            (name == PREFS_COOKIE).then_some(value)
        })?;
        let mut prefs = Self::default();
        let mut fields = value.split('.');
        for key in ["theme", "refresh", "clock"] {
            prefs.apply(key, fields.next().unwrap_or(""));
        }
        Some(prefs)
    }

    fn cookie_value(self) -> String {
        let clock = if self.clock24 { 24 } else { 12 };
        format!("{}.{}.{clock}", self.theme.key(), self.refresh)
    }

    /// Returns whether `key` named a setting and `value` was valid for it.
    fn apply(&mut self, key: &str, value: &str) -> bool {
        match key {
            "theme" => match Theme::ALL.into_iter().find(|t| t.key() == value) {
                Some(theme) => self.theme = theme,
                None => return false,
            },
            "refresh" => match value
                .parse()
                .ok()
                .filter(|s| REFRESH_OPTIONS.iter().any(|(o, _)| o == s))
            {
                Some(seconds) => self.refresh = seconds,
                None => return false,
            },
            "clock" => match value {
                "24" => self.clock24 = true,
                "12" => self.clock24 = false,
                _ => return false,
            },
            _ => return false,
        }
        true
    }

    fn theme_attr(self) -> &'static str {
        match self.theme {
            Theme::System => "",
            Theme::Light => " class=\"theme-light\"",
            Theme::Dark => " class=\"theme-dark\"",
        }
    }

    fn time_format(self, seconds: bool) -> &'static str {
        match (self.clock24, seconds) {
            (true, false) => "%H:%M",
            (true, true) => "%H:%M:%S",
            (false, false) => "%-I:%M %p",
            (false, true) => "%-I:%M:%S %p",
        }
    }

    fn refresh_label(self) -> &'static str {
        REFRESH_OPTIONS
            .iter()
            .find(|(seconds, _)| *seconds == self.refresh)
            .map_or("30s", |(_, label)| label)
    }
}

fn query_pairs(query: &str) -> impl Iterator<Item = (&str, &str)> {
    query.split('&').filter_map(|field| field.split_once('='))
}

/// Only dashboard pages are valid return targets, so a crafted settings link
/// cannot become an open redirect or inject a header.
fn return_path(value: Option<&str>) -> &str {
    match value {
        Some(path @ ("/" | "/settings")) => path,
        Some(path) if path.strip_prefix("/incidents/").is_some_and(valid_id) => path,
        _ => "/settings",
    }
}

struct Snapshot {
    host: String,
    healthy: bool,
    sample: Option<Sample>,
    incidents: Vec<Incident>,
    activity: Vec<Activity>,
    fresh: bool,
    complete: bool,
    /// State exists but could not be read; never shown as "no data yet".
    unavailable: bool,
}

fn collect(config: &Config) -> Snapshot {
    let fallback = |unavailable| Snapshot {
        host: "unknown".into(),
        healthy: false,
        sample: None,
        incidents: Vec::new(),
        activity: Vec::new(),
        fresh: false,
        complete: false,
        unavailable,
    };
    let Ok(store) = Store::read_only(&config.storage.path) else {
        return fallback(config.storage.path.join("casper.db").exists());
    };
    let sample_read = store.latest();
    let unavailable = sample_read.is_err();
    let sample = sample_read.ok().flatten();
    // Keep every incident linkable, including correlated children and history.
    let incident_read = store.incidents(None);
    let readable = incident_read.is_ok();
    let incidents = incident_read.unwrap_or_default();
    let activity = store.activity(ACTIVITY_LIMIT).unwrap_or_default();
    let host = store
        .inventory()
        .ok()
        .flatten()
        .map(|i| i.hostname)
        .unwrap_or_else(|| "unknown".into());
    let fresh = sample.as_ref().is_some_and(|s| {
        let age = chrono::Utc::now().timestamp().saturating_sub(s.timestamp);
        age >= 0
            && age <= 2 * duration(&config.monitoring.interval).map_or(60, |d| d.as_secs()) as i64
    });
    let active = incidents.iter().filter(|i| i.status != "resolved").count();
    let complete = sample.as_ref().is_some_and(|s| {
        ["cpu", "memory", "disk", "inodes"]
            .iter()
            .all(|m| s.metrics.contains_key(*m))
            && s.warnings.is_empty()
            && (!config.services.enabled || s.services.is_some())
            && (!config.network.enabled || s.network.is_some())
            && (config.docker.read_only_proxy_url.is_none() || s.containers.is_some())
            && (config.dependencies.checks.is_empty() || s.dependencies.is_some())
    });
    Snapshot {
        host,
        healthy: fresh && active == 0 && complete && readable,
        sample,
        incidents,
        activity,
        fresh,
        complete: complete && readable,
        unavailable,
    }
}

fn page(
    title: &str,
    content: &str,
    prefs: Prefs,
    current: &str,
    refresh: u32,
    control: &str,
) -> String {
    format!(
        include_str!("../assets/page.html"),
        title = escape(title),
        content = content,
        theme_attr = prefs.theme_attr(),
        back = escape(current),
        refresh_meta = if refresh > 0 {
            format!("<meta http-equiv=refresh content={refresh}>")
        } else {
            String::new()
        },
        refresh_control = control,
        generated = timestamp(
            chrono::Utc::now().timestamp(),
            &format!("%Y-%m-%d {} UTC", prefs.time_format(true))
        )
    )
}

fn timestamp(value: i64, format: &str) -> String {
    chrono::DateTime::from_timestamp(value, 0)
        .map(|t| t.format(format).to_string())
        .unwrap_or_else(|| "Unknown time".into())
}

fn metric_value(sample: Option<&Sample>, metric: &str) -> String {
    sample
        .and_then(|s| s.metrics.get(metric))
        .filter(|v| v.is_finite())
        .map(|v| format!("{v:.1}%"))
        .unwrap_or_else(|| "Unknown".into())
}

fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 256
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn incident_card(incident: &Incident, prefs: Prefs) -> String {
    let (variant, status) = if incident.status == "resolved" {
        ("success", "Resolved")
    } else {
        ("danger", "Active")
    };
    let href = if valid_id(&incident.id) {
        format!("/incidents/{}", incident.id)
    } else {
        "/".into()
    };
    format!(
        "<article class=\"card incident-card {resolved}\"><div class=\"incident-top\"><a href=\"{href}\">{metric}</a>\
         <span class=\"badge\" data-variant=\"{variant}\">{status}</span></div><p>{summary}</p>\
         <div class=\"incident-meta\"><span>{time} · {severity}</span><a href=\"{href}\">View incident →</a></div></article>",
        resolved = if incident.status == "resolved" {
            "resolved"
        } else {
            ""
        },
        metric = escape(&incident.metric),
        summary = escape(&incident.summary),
        time = timestamp(
            incident.updated_at,
            &format!("%b %d, {} UTC", prefs.time_format(false))
        ),
        severity = escape(&incident.severity)
    )
}

/// Bars describe actual observations, not invented uptime. Missing/partial
/// polling coverage stays gray; above-threshold samples are not incidents.
fn history_bars(
    samples: &[Sample],
    metric: &str,
    threshold: f64,
    interval: i64,
    now: i64,
    prefs: Prefs,
) -> String {
    let start = now - 86400;
    let mut slots: [std::collections::BTreeSet<i64>; 48] =
        std::array::from_fn(|_| std::collections::BTreeSet::new());
    let mut above = [false; 48];
    for sample in samples {
        if sample.timestamp < start || sample.timestamp >= now {
            continue;
        }
        let Some(value) = sample.metrics.get(metric).filter(|v| v.is_finite()) else {
            continue;
        };
        let index = ((sample.timestamp - start) / 1800) as usize;
        slots[index].insert((sample.timestamp - start - index as i64 * 1800) / interval.max(1));
        above[index] |= *value >= threshold;
    }
    let expected = (1800 / interval.max(1)).max(1) as usize;
    let bars = (0..48)
        .map(|index| {
            let (class, label) = if above[index] {
                ("warning", "Above threshold observed")
            } else if slots[index].len() >= expected {
                ("success", "Observed below threshold")
            } else {
                ("secondary", "No or partial observation coverage")
            };
            let time = timestamp(
                start + index as i64 * 1800,
                &format!("%b %d {} UTC", prefs.time_format(false)),
            );
            format!("<span class=\"bar {class}\" title=\"{time}: {label}\"></span>")
        })
        .collect::<String>();
    format!(
        "<div class=\"bars\" role=\"img\" aria-label=\"{}: observed thresholds over the last 24 hours; gray means missing or partial data\">{bars}</div>\
        <div class=\"bar-key\"><span>24 hours ago</span><span>30-minute observations · gray = incomplete</span><span>Now</span></div>",
        escape(metric)
    )
}

/// Five-minute peaks over the last 24 hours, oldest first. `None` is a gap in the evidence.
fn peaks(samples: &[Sample], metric: &str, now: i64) -> [Option<f64>; 288] {
    let start = now - 86400;
    let mut buckets: [Option<f64>; 288] = [None; 288];
    for sample in samples {
        if sample.timestamp < start || sample.timestamp >= now {
            continue;
        }
        if let Some(value) = sample.metrics.get(metric).filter(|v| v.is_finite()) {
            let index = ((sample.timestamp - start) / 300) as usize;
            buckets[index] = Some(buckets[index].map_or(*value, |old| old.max(*value)));
        }
    }
    buckets
}

/// Five-minute peaks retain spikes without drawing lines over evidence gaps.
fn chart(samples: &[Sample], metric: &str, now: i64) -> String {
    let buckets = peaks(samples, metric, now);
    if buckets.iter().all(Option::is_none) {
        return "<p class=\"chart-empty\">No retained observations yet.</p>".into();
    }
    let mut paths = String::new();
    let mut points = Vec::new();
    let flush = |points: &mut Vec<String>, paths: &mut String| {
        if !points.is_empty() {
            paths.push_str(&format!(
                "<polyline class=\"trace\" points=\"{}\"/>",
                points.join(" ")
            ));
            points.clear();
        }
    };
    for (index, value) in buckets.iter().enumerate() {
        if let Some(value) = value {
            let x = 24.0 + index as f64 / 287.0 * 370.0;
            let y = 88.0 - value.clamp(0.0, 100.0) * 0.75;
            points.push(format!("{x:.1},{y:.1}"));
            paths.push_str(&format!(
                "<circle cx=\"{x:.1}\" cy=\"{y:.1}\" r=\"1\" fill=\"var(--status-green)\"/>"
            ));
        } else {
            flush(&mut points, &mut paths);
        }
    }
    flush(&mut points, &mut paths);
    format!(
        "<svg class=\"chart\" role=\"img\" aria-label=\"{} percent: five-minute peaks over 24 hours, gaps indicate missing observations\" viewBox=\"0 0 410 110\">\
        <line class=\"grid-line\" x1=\"24\" y1=\"13\" x2=\"394\" y2=\"13\"/><line class=\"grid-line\" x1=\"24\" y1=\"50\" x2=\"394\" y2=\"50\"/>\
        <line class=\"grid-line\" x1=\"24\" y1=\"88\" x2=\"394\" y2=\"88\"/><text x=\"0\" y=\"16\">100</text><text x=\"6\" y=\"53\">50</text>\
        <text x=\"12\" y=\"91\">0</text>{paths}<text x=\"24\" y=\"106\">24h ago</text><text x=\"374\" y=\"106\">Now</text></svg>",
        escape(metric)
    )
}

const CHECK_ICON: &str = "<svg viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2.5\" stroke-linecap=\"round\" stroke-linejoin=\"round\" aria-hidden=\"true\"><path d=\"M5 12.5l4.5 4.5L19 7.5\"/></svg>";

fn mini_page(scheme: &str) -> String {
    let bars = (0..14)
        .map(|i| {
            if i == 6 {
                "<i class=\"down\"></i>"
            } else {
                "<i></i>"
            }
        })
        .collect::<String>();
    format!(
        "<span class=\"mini {scheme}\"><span class=\"mini-head\"><i></i><b></b></span>\
         <span class=\"mini-card\"><b></b><span class=\"mini-bars\">{bars}</span></span></span>"
    )
}

fn choices<T: Copy + PartialEq>(
    label: &str,
    key: &str,
    options: &[(T, &str)],
    current: T,
    value: impl Fn(T) -> String,
) -> String {
    let links = options
        .iter()
        .map(|(option, text)| {
            format!(
                "<a href=\"/settings?{key}={}\"{}>{text}</a>",
                value(*option),
                if *option == current {
                    " aria-current=\"true\""
                } else {
                    ""
                }
            )
        })
        .collect::<String>();
    format!("<nav class=\"segmented\" aria-label=\"{label}\">{links}</nav>")
}

fn render_settings(prefs: Prefs, saved: bool, stored: bool) -> String {
    let themes = Theme::ALL
        .into_iter()
        .map(|theme| {
            let (label, hint) = theme.label();
            let selected = theme == prefs.theme;
            let preview = match theme {
                Theme::System => format!("{}{}", mini_page("light"), mini_page("dark")),
                Theme::Light => mini_page("light"),
                Theme::Dark => mini_page("dark"),
            };
            format!(
                "<li><a class=\"theme-option\" href=\"/settings?theme={key}\"{current}>\
                 <span class=\"theme-preview {key}\" aria-hidden=\"true\">{preview}</span>\
                 <span class=\"theme-option-label\"><span><strong>{label}</strong><small>{hint}</small></span>{check}</span></a></li>",
                key = theme.key(),
                current = if selected { " aria-current=\"true\"" } else { "" },
                check = if selected {
                    format!("<span class=\"check\">{CHECK_ICON}</span>")
                } else {
                    String::new()
                },
            )
        })
        .collect::<String>();
    let clock = choices(
        "Clock",
        "clock",
        &[(true, "24-hour"), (false, "12-hour")],
        prefs.clock24,
        |h24| if h24 { "24".into() } else { "12".into() },
    );
    let refresh = choices(
        "Auto-refresh",
        "refresh",
        &REFRESH_OPTIONS,
        prefs.refresh,
        |s| s.to_string(),
    );
    let example = timestamp(
        chrono::Utc::now().timestamp(),
        &format!("%b %d, {} UTC", prefs.time_format(false)),
    );
    let status = match (saved, stored) {
        (true, true) => "<p class=\"success\" role=\"status\">Saved in this browser.</p>",
        (true, false) => {
            "<p class=\"warning\" role=\"status\">This browser did not keep the preference. Allow cookies for this dashboard to save settings.</p>"
        }
        _ => "<p role=\"status\"></p>",
    };
    let reset = if prefs == Prefs::default() {
        "<span class=\"reset-link\" aria-disabled=\"true\">Reset to defaults</span>"
    } else {
        "<a class=\"reset-link\" href=\"/settings?reset=1\">Reset to defaults</a>"
    };
    format!(
        "<div class=\"overview-header\"><p class=\"eyebrow\">Preferences</p><h1 class=\"page-title\">Settings</h1>\
         <p class=\"subtitle\">How this status page looks and behaves in this browser. Nothing here changes what other people see.</p></div>\
         <div class=\"section-heading\"><h2>Appearance</h2><small>Applies right away</small></div>\
         <section class=\"card settings-card\" aria-label=\"Appearance\"><div class=\"setting-block\"><h3>Theme</h3>\
         <p>System follows your operating system and switches with it.</p><ul class=\"theme-options\" aria-label=\"Theme\">{themes}</ul></div></section>\
         <div class=\"section-heading\"><h2>Time and refresh</h2><small>Times are always shown in UTC</small></div>\
         <section class=\"card settings-card\" aria-label=\"Time and refresh\">\
         <div class=\"setting-row\"><div><h3>Clock</h3><p>Now: {example}</p></div>{clock}</div>\
         <div class=\"setting-row\"><div><h3>Auto-refresh</h3><p>How often the overview reloads while it stays open. Incident pages never reload on their own.</p></div>{refresh}</div></section>\
         <div class=\"settings-actions\">{status}{reset}</div>"
    )
}

fn render_html(config: &Config, auto_refresh: bool, prefs: Prefs) -> String {
    let snap = collect(config);
    let now = chrono::Utc::now().timestamp();
    let active = snap
        .incidents
        .iter()
        .filter(|i| i.status != "resolved")
        .count();
    let (variant, banner, symbol, note) = if snap.unavailable {
        (
            "warning",
            "Monitoring state unavailable".into(),
            "!",
            "Retained state could not be read, so current health is unknown.",
        )
    } else if snap.sample.is_none() {
        (
            "warning",
            "No monitoring data yet".into(),
            "?",
            "Waiting for the first retained observation.",
        )
    } else if !snap.fresh {
        (
            "warning",
            "Monitoring data is stale".into(),
            "!",
            "The last observation is too old to establish current health.",
        )
    } else if active > 0 {
        (
            "danger",
            format!(
                "{active} active incident{}",
                if active == 1 { "" } else { "s" }
            ),
            "!",
            "Casper is tracking the incidents below. Recovery must be verified.",
        )
    } else if !snap.complete {
        (
            "warning",
            "Monitoring coverage incomplete".into(),
            "!",
            "No active incident is not proof of health when configured coverage is missing.",
        )
    } else {
        (
            "success",
            "All systems operational".into(),
            "✓",
            "No active incidents. All configured coverage is available.",
        )
    };
    let history = Store::read_only(&config.storage.path)
        .ok()
        .and_then(|store| store.recent_samples(now - 86400, 10000).ok())
        .unwrap_or_default();
    let interval = duration(&config.monitoring.interval).map_or(30, |d| d.as_secs() as i64);
    let mut components = String::new();
    for (metric, label) in [
        ("cpu", "CPU"),
        ("memory", "Memory"),
        ("disk", "Disk capacity"),
        ("inodes", "Inodes"),
    ] {
        let breached = snap
            .sample
            .as_ref()
            .and_then(|s| s.metrics.get(metric))
            .is_some_and(|v| {
                *v >= config
                    .monitoring
                    .thresholds
                    .for_metric(metric)
                    .unwrap_or(100.0)
            });
        let (status, class) = if !snap.fresh
            || !snap.complete
            || metric_value(snap.sample.as_ref(), metric) == "Unknown"
        {
            ("Unknown coverage", "secondary")
        } else if snap
            .incidents
            .iter()
            .any(|i| i.metric == metric && i.status != "resolved")
        {
            ("Incident active", "danger")
        } else if breached {
            ("Above threshold", "warning")
        } else {
            ("Operational", "success")
        };
        let bars = history_bars(
            &history,
            metric,
            config
                .monitoring
                .thresholds
                .for_metric(metric)
                .unwrap_or(100.0),
            interval,
            now,
            prefs,
        );
        components.push_str(&format!("<div class=\"component\"><div class=\"component-heading\"><strong>{label}</strong><span class=\"{class}\">{status}</span></div>{bars}</div>"));
    }
    for (enabled, label, prefix, available) in [
        (
            config.services.enabled,
            "Systemd services",
            "service:",
            snap.sample.as_ref().is_some_and(|s| s.services.is_some()),
        ),
        (
            config.network.enabled,
            "Network",
            "network:",
            snap.sample.as_ref().is_some_and(|s| s.network.is_some()),
        ),
        (
            config.docker.read_only_proxy_url.is_some(),
            "Containers",
            "container:",
            snap.sample.as_ref().is_some_and(|s| s.containers.is_some()),
        ),
        (
            !config.dependencies.checks.is_empty(),
            "Dependencies",
            "dependency:",
            snap.sample
                .as_ref()
                .is_some_and(|s| s.dependencies.is_some()),
        ),
    ] {
        if !enabled {
            continue;
        }
        let (class, status) = if !snap.fresh || !available || !snap.complete {
            ("secondary", "Unknown coverage")
        } else if snap
            .incidents
            .iter()
            .any(|i| i.status != "resolved" && i.metric.starts_with(prefix))
        {
            ("danger", "Incident active")
        } else {
            ("success", "Operational")
        };
        components.push_str(&format!("<div class=\"component\"><div class=\"component-heading\"><strong>{label}</strong><span class=\"{class}\">{status}</span></div></div>"));
    }
    let vitals = [
        ("cpu", "CPU"),
        ("memory", "Memory"),
        ("disk", "Disk"),
        ("inodes", "Inodes"),
    ]
    .into_iter()
    .map(|(metric, label)| {
        format!(
            "<div class=\"vital\"><span>{label}</span><strong>{}</strong></div>",
            metric_value(snap.sample.as_ref(), metric)
        )
    })
    .collect::<String>();
    let charts = [("cpu","CPU usage"),("memory","Memory usage")].into_iter().map(|(metric,label)|format!(
        "<article class=\"card metric-card\"><header><h3>{label}</h3><strong>{}</strong></header>{}</article>",
        metric_value(snap.sample.as_ref(),metric),chart(&history,metric,now)
    )).collect::<String>();
    let warnings = snap.sample.as_ref().filter(|s| !s.warnings.is_empty()).map(|s|format!(
        "<details class=\"warning-list\" open><summary>{} coverage warning(s)</summary><ul>{}</ul></details>",
        s.warnings.len(),s.warnings.iter().map(|w|format!("<li>{}</li>",escape(w))).collect::<String>()
    )).unwrap_or_default();
    let incident_html = snap
        .incidents
        .iter()
        .filter(|i| i.status != "resolved")
        .map(|incident| incident_card(incident, prefs))
        .collect::<String>();
    let incident_html = if incident_html.is_empty() {
        "<p class=\"empty-state\">No active incidents.</p>".into()
    } else {
        incident_html
    };
    let mut past = String::new();
    let mut last_day = String::new();
    for incident in snap.incidents.iter().filter(|i| i.status == "resolved") {
        let day = timestamp(incident.updated_at, "%B %d, %Y");
        if day != last_day {
            past.push_str(&format!("<h3 class=\"history-date\">{day}</h3>"));
            last_day = day;
        }
        past.push_str(&incident_card(incident, prefs));
    }
    if past.is_empty() {
        past = "<p class=\"empty-state\">No incidents on record in resolved history.</p>".into();
    }
    let content = format!(
        "<div class=\"overview-header\"><p class=\"eyebrow\">Host status</p><h1 class=\"page-title\">{host}</h1><p class=\"subtitle\">Your resident SRE is watching. Quiet is a good thing.</p></div>\
         <section class=\"health-banner {variant}\" aria-label=\"Current health\"><span class=\"health-symbol\" aria-hidden=\"true\">{symbol}</span><div><h2>{banner}</h2><p>{note}</p></div></section>\
         <div class=\"section-heading\"><h2>System status</h2><small>Last 24 hours · retained observations</small></div><section class=\"card components\" aria-label=\"Monitored components\">{components}</section>{warnings}\
         <div class=\"section-heading\"><h2>System metrics</h2><small>24h · 5-minute peaks, not averages</small></div><div class=\"metric-grid\">{charts}</div><h2 class=\"eyebrow\">Vitals</h2><div class=\"vitals\">{vitals}</div>\
         <section id=\"incidents\"><div class=\"section-heading\"><h2>Active incidents</h2><small>{active} active</small></div>{incident_html}</section>\
         <section id=\"history\"><div class=\"section-heading\"><h2>Past incidents</h2><small>Retained incident history</small></div>{past}</section>",
        host = escape(&snap.host)
    );
    let (refresh, control) = if !auto_refresh {
        (
            0,
            "<a href=\"\">Refresh now</a> · <a href=\"/\">Live status</a>".to_string(),
        )
    } else if prefs.refresh == 0 {
        (
            0,
            "auto-refresh off · <a href=\"\">Refresh now</a>".to_string(),
        )
    } else {
        (
            prefs.refresh,
            format!(
                "refreshes every {} · <a href=\"?refresh=off\">Pause refresh</a>",
                prefs.refresh_label()
            ),
        )
    };
    page(
        &format!("{} status", snap.host),
        &content,
        prefs,
        "/",
        refresh,
        &control,
    )
}

fn bounded(text: &str, limit: usize) -> String {
    if text.len() <= limit {
        return text.to_owned();
    }
    let mut end = limit;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    format!(
        "{}… (truncated; full retained result is available through the CLI)",
        &text[..end]
    )
}

struct TimelineEntry {
    activity: Activity,
    update: crate::updates::Update,
}

struct IncidentDetail {
    incident: Incident,
    entries: Vec<TimelineEntry>,
    older: Option<i64>,
}

fn incident_detail(
    config: &Config,
    id: &str,
    before: Option<i64>,
) -> Result<Option<IncidentDetail>> {
    let store = Store::read_only(&config.storage.path)?;
    let Some(incident) = store.incidents(Some(id))?.into_iter().next() else {
        return Ok(None);
    };
    let mut activity = store.incident_activity(id, before, TIMELINE_LIMIT + 1)?;
    let older = if activity.len() > TIMELINE_LIMIT {
        activity.truncate(TIMELINE_LIMIT);
        activity.last().map(|a| a.id)
    } else {
        None
    };
    activity.sort_by_key(|entry| (entry.timestamp, entry.id));
    let mut entries = Vec::new();
    for mut activity in activity {
        // Older Casper versions retained diagnoses only on the job. Do not
        // attach a later attempt's result to an earlier completion event.
        if activity.event == "investigation.completed"
            && activity.details["diagnosis"].is_null()
            && let Some(id) = activity.details["investigation_id"].as_str()
            && let Some(job) = store.investigations(Some(id), 1)?.into_iter().next()
            && job.status == "completed"
            && job.updated_at == activity.timestamp
        {
            activity.details["diagnosis"] = job
                .result
                .and_then(|r| r.get("diagnosis").cloned())
                .unwrap_or_default();
        }
        if let Some(update) = crate::updates::from_event(&activity.event, &activity.details) {
            entries.push(TimelineEntry { activity, update });
        }
    }
    Ok(Some(IncidentDetail {
        incident,
        entries,
        older,
    }))
}

fn render_incident(detail: &IncidentDetail, prefs: Prefs) -> String {
    let incident = &detail.incident;
    let status = if incident.status == "resolved" {
        "Resolved"
    } else {
        "Active"
    };
    let variant = if incident.status == "resolved" {
        "success"
    } else {
        "danger"
    };
    let moment = format!("%b %d, {} UTC", prefs.time_format(false));
    let mut timeline = String::new();
    for entry in &detail.entries {
        let sections = entry
            .update
            .sections
            .iter()
            .map(|section| {
                let class = if section.title == "Recommended remedy (not executed)" {
                    "remedy"
                } else {
                    ""
                };
                format!(
                    "<div class=\"{class}\"><h4>{}</h4><p class=\"update-text\">{}</p></div>",
                    escape(&section.title),
                    escape(&bounded(&section.text, 3000))
                )
            })
            .collect::<String>();
        timeline.push_str(&format!(
            "<li class=\"timeline-item {variant}\"><time class=\"timeline-time\" datetime=\"{iso}\">{day}<span>{time}</span></time>\
             <article class=\"card update-card\"><h3>{title}</h3><p>{summary}</p>{sections}<div class=\"update-event\">{event}</div></article></li>",
            variant=entry.update.variant,
            iso=timestamp(entry.activity.timestamp,"%Y-%m-%dT%H:%M:%SZ"),
            day=timestamp(entry.activity.timestamp,"%b %d, %Y"),
            time=timestamp(entry.activity.timestamp,&format!("{} UTC", prefs.time_format(true))),
            title=escape(&entry.update.title), summary=escape(&bounded(&entry.update.summary,2000)), event=escape(&entry.activity.event)
        ));
    }
    if timeline.is_empty() {
        timeline = "<li class=\"empty-state\">No retained updates for this incident.</li>".into();
    }
    let pagination = detail
        .older
        .map(|before| {
            format!(
                "<a href=\"/incidents/{}?before={before}\">Older updates →</a>",
                escape(&incident.id)
            )
        })
        .unwrap_or_default();
    let content = format!(
        "<nav class=\"breadcrumb\" aria-label=\"Breadcrumb\"><a href=\"/\">Status</a><span>/</span><a href=\"/#incidents\">Incidents</a><span>/</span>{metric}</nav>\
         <p class=\"eyebrow\">Incident details</p><div class=\"incident-top\"><h1 class=\"page-title\">{metric}</h1><span class=\"badge\" data-variant=\"{variant}\">{status}</span></div>\
         <p class=\"subtitle\">{summary}</p><article class=\"card incident-overview\"><dl><div><dt>Detected</dt><dd>{detected}</dd></div><div><dt>Last update</dt><dd>{updated}</dd></div>\
         <div><dt>Severity / reopens</dt><dd>{severity} / {reopens}</dd></div></dl><p class=\"component-note\">{id}</p></article>\
         <div class=\"section-heading\"><h2>Agent timeline</h2><small>Oldest to newest · UTC</small></div>\
         <p class=\"subtitle\">The same evidence-backed updates used in Slack. Recommendations are not executed fixes.</p><br>\
         <ol class=\"timeline\">{timeline}</ol><nav class=\"timeline-pagination\" aria-label=\"Timeline pagination\">{pagination}<a href=\"/incidents/{id}\">Latest updates</a></nav>",
        metric = escape(&incident.metric),
        summary = escape(&incident.summary),
        severity = escape(&incident.severity),
        id = escape(&incident.id),
        detected = timestamp(incident.detected_at, &moment),
        updated = timestamp(incident.updated_at, &moment),
        reopens = incident.reopen_count
    );
    page(
        &format!("Incident {}", incident.metric),
        &content,
        prefs,
        &format!("/incidents/{}", incident.id),
        0,
        "<a href=\"\">Refresh now</a> · <a href=\"/\">Live status</a>",
    )
}

fn history(config: &Config) -> Result<String> {
    let now = chrono::Utc::now().timestamp();
    let samples = Store::read_only(&config.storage.path)?.recent_samples(now - 86400, 10000)?;
    let metrics = ["cpu", "memory", "disk", "inodes"]
        .map(|metric| (metric.to_owned(), peaks(&samples, metric, now).to_vec()));
    Ok(serde_json::to_string(&serde_json::json!({
        "start": now - 86400,
        "bucket_seconds": 300,
        "peaks": std::collections::BTreeMap::from(metrics),
    }))?)
}

fn json(config: &Config, what: &str) -> Result<String> {
    let snap = collect(config);
    let value = match what {
        "status" => serde_json::json!({
            "healthy": snap.healthy,
            "host": snap.host,
            "sample": snap.sample,
            "active_incidents": snap.incidents.iter().filter(|i| i.status != "resolved").count(),
        }),
        "incidents" => serde_json::json!(snap.incidents),
        "activity" => serde_json::json!(snap.activity),
        _ => anyhow::bail!("unknown endpoint"),
    };
    serde_json::to_string(&value).context("cannot encode dashboard response")
}

struct Request {
    method: String,
    path: String,
    authorization: Option<String>,
    cookie: Option<String>,
    query: String,
    before: Option<i64>,
    auto_refresh: bool,
}

fn read_request(stream: &TcpStream) -> Result<Option<Request>> {
    let mut reader = BufReader::new(stream);
    let mut request_line = String::new();
    // Browsers open speculative connections that may never send a request;
    // answering those with 400 poisons the socket they later reuse.
    match (&mut reader).take(513).read_line(&mut request_line) {
        Ok(0) => return Ok(None),
        Err(error)
            if request_line.is_empty()
                && matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
        {
            return Ok(None);
        }
        result => {
            result?;
        }
    }
    if request_line.len() > 512 {
        anyhow::bail!("request line too long");
    }
    let mut parts = request_line.split_whitespace();
    let (Some(method), Some(path), _) = (parts.next(), parts.next(), parts.next()) else {
        anyhow::bail!("malformed request line");
    };
    let mut authorization = None;
    let mut cookie: Option<String> = None;
    let mut total = request_line.len();
    loop {
        let mut line = String::new();
        if (&mut reader)
            .take((8193 - total) as u64)
            .read_line(&mut line)?
            == 0
        {
            break;
        }
        total += line.len();
        if total > 8192 {
            anyhow::bail!("headers too large");
        }
        let line = line.trim();
        if line.is_empty() {
            break;
        }
        if let Some(value) = line
            .strip_prefix("Authorization:")
            .or_else(|| line.strip_prefix("authorization:"))
        {
            authorization = Some(value.trim().to_string());
        } else if let Some((name, value)) = line.split_once(':')
            && name.eq_ignore_ascii_case("cookie")
        {
            let value = value.trim();
            cookie = Some(match cookie {
                Some(earlier) => format!("{earlier}; {value}"),
                None => value.to_string(),
            });
        }
    }
    let before = path.split_once('?').and_then(|(_, query)| {
        query.split('&').find_map(|field| {
            let (key, value) = field.split_once('=')?;
            (key == "before")
                .then(|| value.parse::<i64>().ok().filter(|v| *v > 0))
                .flatten()
        })
    });
    let auto_refresh = !path
        .split_once('?')
        .is_some_and(|(_, query)| query.split('&').any(|field| field == "refresh=off"));
    let query = path
        .split('#')
        .next()
        .and_then(|path| path.split_once('?'))
        .map_or(String::new(), |(_, query)| query.to_string());
    let path = path.split(['?', '#']).next().unwrap_or("/").to_string();
    Ok(Some(Request {
        method: method.to_string(),
        path,
        authorization,
        cookie,
        query,
        before,
        auto_refresh,
    }))
}

fn respond(
    stream: &mut TcpStream,
    status: u16,
    label: &str,
    content_type: &str,
    body: &str,
    head: bool,
) {
    respond_with(stream, status, label, content_type, "", body, head);
}

/// `extra` holds complete header lines, each ending in CRLF.
fn respond_with(
    stream: &mut TcpStream,
    status: u16,
    label: &str,
    content_type: &str,
    extra: &str,
    body: &str,
    head: bool,
) {
    let _ = write!(
        stream,
        "HTTP/1.1 {status} {label}\r\ncontent-type: {content_type}\r\ncontent-length: {}\r\n{extra}\
         cache-control: private, no-store\r\nx-content-type-options: nosniff\r\nreferrer-policy: no-referrer\r\n\
         x-robots-tag: noindex, nofollow, noarchive\r\n\
         content-security-policy: default-src 'none'; style-src 'self'; img-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'\r\n\
         connection: close\r\n\r\n{}",
        body.len(),
        if head { "" } else { body }
    );
}

fn handle(mut stream: TcpStream, config: &Config) {
    // BSD-derived systems hand out accepted sockets that inherit the
    // listener's non-blocking mode, which truncates larger responses.
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    let request = match read_request(&stream) {
        Ok(Some(request)) => request,
        Ok(None) => return,
        Err(_) => {
            respond(
                &mut stream,
                400,
                "Bad Request",
                "text/plain",
                "bad request\n",
                false,
            );
            return;
        }
    };
    let head = request.method == "HEAD";
    if request.method != "GET" && !head {
        respond(
            &mut stream,
            405,
            "Method Not Allowed",
            "text/plain",
            "read-only dashboard\n",
            false,
        );
        return;
    }
    if let Some(token) = &config.dashboard.token
        && !token_ok(token, request.authorization.as_deref())
    {
        respond(
            &mut stream,
            401,
            "Unauthorized",
            "text/plain",
            "missing or invalid bearer token\n",
            head,
        );
        return;
    }
    let stored = Prefs::from_cookie(request.cookie.as_deref());
    let mut prefs = stored.unwrap_or_default();
    if request.path == "/settings" {
        let (mut changed, mut back) = (false, None);
        for (key, value) in query_pairs(&request.query) {
            match key {
                "back" => back = Some(value),
                "reset" => {
                    prefs = Prefs::default();
                    changed = true;
                }
                _ => changed |= prefs.apply(key, value),
            }
        }
        if changed {
            let location = match back {
                Some(back) => return_path(Some(back)),
                None => "/settings?saved=1",
            };
            let headers = format!(
                "location: {location}\r\nset-cookie: {PREFS_COOKIE}={}; Path=/; Max-Age={PREFS_MAX_AGE}; SameSite=Lax; HttpOnly\r\n",
                prefs.cookie_value()
            );
            respond_with(
                &mut stream,
                303,
                "See Other",
                "text/plain",
                &headers,
                "",
                head,
            );
            return;
        }
    }
    let result: Result<(u16, &str, String)> = match request.path.as_str() {
        "/" => Ok((
            200,
            "text/html; charset=utf-8",
            render_html(config, request.auto_refresh, prefs),
        )),
        "/settings" => {
            let saved = query_pairs(&request.query).any(|(key, _)| key == "saved");
            Ok((
                200,
                "text/html; charset=utf-8",
                page(
                    "Settings",
                    &render_settings(prefs, saved, stored.is_some()),
                    prefs,
                    "/settings",
                    0,
                    "<a href=\"/\">Live status</a>",
                ),
            ))
        }
        "/assets/oat.min.css" => Ok((200, "text/css; charset=utf-8", OAT_CSS.into())),
        "/assets/status.css" => Ok((200, "text/css; charset=utf-8", STATUS_CSS.into())),
        "/api/status" | "/api/incidents" | "/api/activity" => {
            json(config, request.path.trim_start_matches("/api/"))
                .map(|body| (200, "application/json", body))
        }
        "/api/history" => history(config).map(|body| (200, "application/json", body)),
        path => {
            let route = path
                .strip_prefix("/incidents/")
                .map(|id| (id, false))
                .or_else(|| path.strip_prefix("/api/incidents/").map(|id| (id, true)));
            if let Some((id, api)) = route.filter(|(id, _)| valid_id(id)) {
                incident_detail(config,id,request.before).and_then(|detail| {
                    match detail {
                        Some(detail) if api => {
                            let incident = &detail.incident;
                            let value = serde_json::json!({
                                "incident": {
                                    "id":incident.id,"metric":incident.metric,"status":incident.status,
                                    "severity":incident.severity,"summary":incident.summary,
                                    "detected_at":incident.detected_at,"updated_at":incident.updated_at,
                                    "resolved_at":incident.resolved_at,"reopen_count":incident.reopen_count
                                },
                                "updates": detail.entries.iter().map(|entry|serde_json::json!({
                                    "id":entry.activity.id,"timestamp":entry.activity.timestamp,
                                    "event":entry.activity.event,"update":entry.update
                                })).collect::<Vec<_>>(),
                                "older_before":detail.older
                            });
                            Ok((200,"application/json",serde_json::to_string(&value)?))
                        }
                        Some(detail) => Ok((200,"text/html; charset=utf-8",render_incident(&detail, prefs))),
                        None => Ok((404,"text/plain","incident not found\n".into())),
                    }
                })
            } else {
                Ok((404, "text/plain", "unknown path\n".into()))
            }
        }
    };
    let (status, content_type, body) =
        result.unwrap_or_else(|_| (503, "text/plain", "monitoring state unavailable\n".into()));
    let label = match status {
        200 => "OK",
        404 => "Not Found",
        _ => "Service Unavailable",
    };
    respond(&mut stream, status, label, content_type, &body, head);
}

pub struct Worker {
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl Worker {
    /// Bind and serve in the background. A bind failure only warns: the
    /// dashboard is ancillary and never blocks monitoring.
    pub fn start(config: &Config) -> Option<Self> {
        let listener = match TcpListener::bind(&config.dashboard.listen) {
            Ok(listener) => listener,
            Err(error) => {
                eprintln!(
                    "Casper dashboard unavailable: cannot bind {}: {error}",
                    config.dashboard.listen
                );
                return None;
            }
        };
        listener.set_nonblocking(true).ok()?;
        let live = config.clone();
        let stop = Arc::new(AtomicBool::new(false));
        let flag = stop.clone();
        let handle = thread::spawn(move || {
            let active = Arc::new(AtomicUsize::new(0));
            while !flag.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let current = active.fetch_add(1, Ordering::Relaxed);
                        if current >= MAX_CONNECTIONS {
                            active.fetch_sub(1, Ordering::Relaxed);
                            drop(stream);
                            continue;
                        }
                        let live = live.clone();
                        let active = active.clone();
                        thread::spawn(move || {
                            handle(stream, &live);
                            active.fetch_sub(1, Ordering::Relaxed);
                        });
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(200));
                    }
                    Err(_) => thread::sleep(Duration::from_secs(1)),
                }
            }
        });
        Some(Self {
            stop,
            handle: Some(handle),
        })
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::collections::BTreeMap;

    fn sample(timestamp: i64, memory: f64) -> Sample {
        Sample {
            timestamp,
            metrics: BTreeMap::from([
                ("cpu".into(), 10.0),
                ("memory".into(), memory),
                ("disk".into(), 20.0),
                ("inodes".into(), 5.0),
            ]),
            capacity: crate::collect::Capacity::default(),
            warnings: vec![],
            services: None,
            boot_id: None,
            network: None,
            containers: None,
            dependencies: None,
        }
    }

    fn setup() -> (tempfile::TempDir, Config, Store) {
        let dir = tempfile::tempdir().unwrap();
        let mut config = Config::default();
        config.storage.path = dir.path().join("state");
        config.services.enabled = false;
        config.network.enabled = false;
        config.journal.enabled = false;
        let store = Store::open(&config.storage.path).unwrap();
        (dir, config, store)
    }

    #[test]
    fn stale_and_incomplete_coverage_never_show_an_operational_banner() {
        let (_dir, config, mut store) = setup();
        let now = chrono::Utc::now().timestamp();
        store.record(&sample(now - 1000, 10.0), &config).unwrap();
        let html = render_html(&config, true, Prefs::default());
        assert!(html.contains("Monitoring data is stale"), "{html}");
        assert!(!html.contains("<h2>All systems operational"));
        let mut latest = sample(now, 10.0);
        latest
            .warnings
            .push("Missing configured coverage <script>".into());
        store.record(&latest, &config).unwrap();
        let html = render_html(&config, true, Prefs::default());
        assert!(html.contains("Monitoring coverage incomplete"));
        assert!(html.contains("&lt;script&gt;"));
        assert!(!html.contains("<script>"));
        store.record(&sample(now + 1, 10.0), &config).unwrap();
        assert!(render_html(&config, true, Prefs::default()).contains("Monitoring data is stale"));
    }

    #[test]
    fn history_and_charts_do_not_invent_uptime_or_bridge_gaps() {
        let now = 86400;
        assert!(
            !history_bars(&[], "memory", 90.0, 30, now, Prefs::default()).contains("bar success")
        );
        let duplicated = vec![sample(0, 10.0); 60];
        assert!(
            !history_bars(&duplicated, "memory", 90.0, 30, now, Prefs::default())
                .contains("bar success")
        );
        let coverage = (0..60).map(|i| sample(i * 30, 10.0)).collect::<Vec<_>>();
        assert_eq!(
            history_bars(&coverage, "memory", 90.0, 30, now, Prefs::default())
                .matches("bar success")
                .count(),
            1
        );
        let html = chart(&[sample(100, 10.0), sample(1000, 30.0)], "memory", now);
        assert_eq!(html.matches("<polyline").count(), 2);
        assert!(chart(&[], "memory", now).contains("No retained observations"));
    }

    #[test]
    fn linked_command_lifecycle_requires_observed_recovery() {
        let (_dir, mut config, mut store) = setup();
        config.shell.enabled = true;
        let now = chrono::Utc::now().timestamp();
        store.record(&sample(now - 30, 95.0), &config).unwrap();
        store.record(&sample(now, 95.0), &config).unwrap();
        let id = store.incidents(None).unwrap()[0].id.clone();
        assert!(
            store
                .create_shell_request_for_incident("cli", "uptime", &config, Some("inc_missing"))
                .is_err()
        );
        let request = store
            .create_shell_request_for_incident("cli", "uptime", &config, Some(&id))
            .unwrap();
        assert!(store.claim_approved_shell().unwrap().is_none());
        store.decide_shell_request(&request, true, "cli").unwrap();
        assert_eq!(store.claim_approved_shell().unwrap().unwrap().id, request);
        store
            .finish_shell_request(&request, "completed", Some(0), "up 3 days")
            .unwrap();
        let detail = incident_detail(&config, &id, None).unwrap().unwrap();
        assert_ne!(detail.incident.status, "resolved");
        for event in [
            "shell.requested",
            "shell.approved",
            "shell.started",
            "shell.completed",
        ] {
            assert!(
                detail
                    .entries
                    .iter()
                    .any(|entry| entry.activity.event == event)
            );
        }
        assert!(
            !detail
                .entries
                .iter()
                .any(|entry| entry.update.title == "Recovery verified")
        );
        for i in 1..=config.monitoring.recovery_samples {
            store
                .record(&sample(now + i64::from(i) * 30, 10.0), &config)
                .unwrap();
        }
        let detail = incident_detail(&config, &id, None).unwrap().unwrap();
        assert_eq!(detail.incident.status, "resolved");
        assert_eq!(
            detail.entries.last().unwrap().update.title,
            "Recovery verified"
        );
    }

    #[test]
    fn incident_timeline_filters_before_limiting_and_survives_job_pruning() {
        let (_dir, config, mut store) = setup();
        let now = chrono::Utc::now().timestamp();
        store.record(&sample(now - 30, 95.0), &config).unwrap();
        store.record(&sample(now, 95.0), &config).unwrap();
        let id = store.incidents(None).unwrap()[0].id.clone();
        let diagnosis = json!({"summary":"A worker grew unexpectedly <script>","facts":[],
            "hypotheses":[],"uncertainty":["Cause not confirmed"],
            "recommendations":["Inspect the worker before restarting it."]});
        store.conn.execute("INSERT INTO activity(timestamp,event,incident_id,details) VALUES(?1,'investigation.completed',?2,?3)",
            rusqlite::params![now,&id,json!({"investigation_id":"inv_pruned","diagnosis":diagnosis}).to_string()]).unwrap();
        for _ in 0..150 {
            store.conn.execute("INSERT INTO activity(timestamp,event,incident_id,details) VALUES(?1,'incident.detected','inc_unrelated','{}')",[now]).unwrap();
        }
        let detail = incident_detail(&config, &id, None).unwrap().unwrap();
        assert_eq!(detail.entries.len(), 2);
        let html = render_incident(&detail, Prefs::default());
        assert!(html.contains("Incident detected"));
        assert!(html.contains("Recommended remedy (not executed)"));
        assert!(html.contains("Inspect the worker"));
        assert!(html.contains("&lt;script&gt;"));
        assert!(!html.contains("inc_unrelated"));
        // Importing an older event must not put it after a newer update.
        store.conn.execute("INSERT INTO activity(timestamp,event,incident_id,details) VALUES(?1,'investigation.started',?2,'{\"attempt\":1}')",
            rusqlite::params![now-100,&id]).unwrap();
        let chronological = incident_detail(&config, &id, None).unwrap().unwrap();
        assert!(
            chronological
                .entries
                .windows(2)
                .all(|pair| pair[0].activity.timestamp <= pair[1].activity.timestamp)
        );
        assert!(
            incident_detail(&config, "inc_missing", None)
                .unwrap()
                .is_none()
        );
        for _ in 0..110 {
            store.conn.execute("INSERT INTO activity(timestamp,event,incident_id,details) VALUES(?1,'investigation.started',?2,'{\"attempt\":1}')",
                rusqlite::params![now,id]).unwrap();
        }
        let newest = incident_detail(&config, &id, None).unwrap().unwrap();
        assert_eq!(newest.entries.len(), TIMELINE_LIMIT);
        let older = incident_detail(&config, &id, newest.older)
            .unwrap()
            .unwrap();
        assert!(
            older
                .entries
                .iter()
                .any(|entry| entry.activity.event == "incident.detected")
        );
        assert!(
            older.entries.last().unwrap().activity.id < newest.entries.first().unwrap().activity.id
        );
        assert_eq!(older.entries.first().unwrap().activity.timestamp, now - 100);
    }

    fn http(config: &Config, method: &str, path: &str, auth: bool) -> String {
        if auth {
            http_with(config, method, path, "")
        } else {
            send(config, method, path, "")
        }
    }

    /// An authenticated request with extra header lines, each ending in CRLF.
    fn http_with(config: &Config, method: &str, path: &str, extra: &str) -> String {
        send(
            config,
            method,
            path,
            &format!("Authorization: Bearer test-dashboard-token\r\n{extra}"),
        )
    }

    fn send(config: &Config, method: &str, path: &str, header: &str) -> String {
        let mut stream = TcpStream::connect(&config.dashboard.listen).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        write!(
            stream,
            "{method} {path} HTTP/1.1\r\nHost: localhost\r\n{header}\r\n"
        )
        .unwrap();
        let mut response = String::new();
        stream.read_to_string(&mut response).unwrap();
        response
    }

    #[test]
    fn assets_details_and_apis_are_authenticated_read_only_and_head_has_no_body() {
        let (_dir, mut config, mut store) = setup();
        config.dashboard.listen = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .to_string();
        config.dashboard.token = Some("test-dashboard-token".into());
        let now = chrono::Utc::now().timestamp();
        store.record(&sample(now - 30, 95.0), &config).unwrap();
        store.record(&sample(now, 95.0), &config).unwrap();
        let id = store.incidents(None).unwrap()[0].id.clone();
        let _worker = Worker::start(&config).unwrap();
        for path in [
            "/",
            "/assets/oat.min.css",
            "/assets/status.css",
            &format!("/incidents/{id}"),
            &format!("/api/incidents/{id}"),
        ] {
            assert!(http(&config, "GET", path, false).starts_with("HTTP/1.1 401"));
            let response = http(&config, "GET", path, true);
            assert!(response.starts_with("HTTP/1.1 200"), "{response}");
            assert!(response.contains("cache-control: private, no-store"));
            assert!(response.contains("x-robots-tag: noindex"));
        }
        // An idle speculative connection is closed without a response.
        let mut idle = TcpStream::connect(&config.dashboard.listen).unwrap();
        idle.set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let mut silent = String::new();
        idle.read_to_string(&mut silent).unwrap();
        assert!(silent.is_empty(), "{silent}");
        let css = http(&config, "GET", "/assets/oat.min.css", true);
        assert!(css.ends_with(OAT_CSS), "the full stylesheet is delivered");
        let head = http(&config, "HEAD", "/assets/oat.min.css", true);
        assert!(head.ends_with("\r\n\r\n"));
        let overview = http(&config, "GET", "/", true);
        assert!(overview.contains("http-equiv=refresh"));
        assert!(overview.contains("Pause refresh"));
        let paused = http(&config, "GET", "/?refresh=off", true);
        assert!(!paused.contains("http-equiv=refresh"));
        assert!(paused.contains("Refresh now"));
        assert!(
            !http(&config, "GET", &format!("/incidents/{id}"), true).contains("http-equiv=refresh")
        );
        assert!(
            http(&config, "POST", &format!("/incidents/{id}"), true).starts_with("HTTP/1.1 405")
        );
        assert!(
            http(&config, "GET", "/incidents/../../etc/passwd", true).starts_with("HTTP/1.1 404")
        );
        assert!(http(&config, "GET", "/incidents/inc_missing", true).starts_with("HTTP/1.1 404"));
    }

    #[test]
    fn preferences_parse_defensively_and_round_trip() {
        assert_eq!(Prefs::from_cookie(None), None);
        assert_eq!(Prefs::from_cookie(Some("session=abc")), None);
        let prefs = Prefs {
            theme: Theme::Dark,
            refresh: 300,
            clock24: false,
        };
        let header = format!("session=abc; {PREFS_COOKIE}={}", prefs.cookie_value());
        assert_eq!(Prefs::from_cookie(Some(&header)), Some(prefs));
        // Edited or stale fields fall back one by one.
        assert_eq!(
            Prefs::from_cookie(Some("casper_prefs=neon.7.<b>")),
            Some(Prefs::default())
        );
        assert_eq!(
            Prefs::from_cookie(Some("casper_prefs=light")),
            Some(Prefs {
                theme: Theme::Light,
                ..Prefs::default()
            })
        );
        let mut unchanged = Prefs::default();
        assert!(!unchanged.apply("refresh", "45"));
        assert!(!unchanged.apply("theme", "Dark"));
        assert!(!unchanged.apply("admin", "1"));
        assert_eq!(unchanged, Prefs::default());
    }

    #[test]
    fn settings_return_only_to_dashboard_pages() {
        assert_eq!(return_path(Some("/")), "/");
        assert_eq!(return_path(Some("/settings")), "/settings");
        assert_eq!(return_path(Some("/incidents/inc_1")), "/incidents/inc_1");
        for bad in [
            "//evil.example",
            "https://evil.example",
            "/incidents/../etc",
            "/api/status",
            "/\r\nset-cookie:x",
            "",
        ] {
            assert_eq!(return_path(Some(bad)), "/settings", "{bad:?}");
        }
        assert_eq!(return_path(None), "/settings");
    }

    #[test]
    fn preferences_shape_theme_refresh_and_clock() {
        let (_dir, config, _store) = setup();
        let html = render_html(&config, true, Prefs::default());
        assert!(html.contains("<html lang=\"en\">"));
        assert!(html.contains("content=30>"));
        let off = Prefs {
            theme: Theme::Dark,
            refresh: 0,
            clock24: false,
        };
        let html = render_html(&config, true, off);
        assert!(html.contains("<html lang=\"en\" class=\"theme-dark\">"));
        assert!(!html.contains("http-equiv=refresh"));
        assert!(html.contains("auto-refresh off"));
        assert!(html.contains("M UTC"), "12-hour footer time");
        let slow = Prefs {
            refresh: 300,
            ..Prefs::default()
        };
        let html = render_html(&config, true, slow);
        assert!(html.contains("content=300>") && html.contains("every 5 min"));
        // A one-off pause still wins over the saved interval.
        assert!(!render_html(&config, false, slow).contains("http-equiv=refresh"));
        let settings = render_settings(off, false, true);
        assert!(settings.contains("href=\"/settings?theme=dark\" aria-current=\"true\""));
        assert!(settings.contains("href=\"/settings?refresh=0\" aria-current=\"true\""));
        assert!(settings.contains("href=\"/settings?clock=12\" aria-current=\"true\""));
        assert!(settings.contains("href=\"/settings?reset=1\""));
        assert!(render_settings(Prefs::default(), false, false).contains("aria-disabled"));
    }

    #[test]
    fn settings_save_a_cookie_and_redirect_without_scripts() {
        let (_dir, mut config, _store) = setup();
        config.dashboard.listen = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .to_string();
        config.dashboard.token = Some("test-dashboard-token".into());
        let _worker = Worker::start(&config).unwrap();
        let unauthenticated = http(&config, "GET", "/settings?theme=dark", false);
        assert!(unauthenticated.starts_with("HTTP/1.1 401"));
        assert!(!unauthenticated.contains("set-cookie"));
        let settings = http(&config, "GET", "/settings", true);
        assert!(settings.starts_with("HTTP/1.1 200"), "{settings}");
        assert!(settings.contains("<h1 class=\"page-title\">Settings</h1>"));
        assert!(!settings.contains("<script"));
        assert!(!settings.contains("http-equiv=refresh"));
        let saved = http(&config, "GET", "/settings?theme=dark&refresh=60", true);
        assert!(saved.starts_with("HTTP/1.1 303 See Other"), "{saved}");
        assert!(saved.contains("location: /settings?saved=1\r\n"));
        assert!(saved.contains(
            "set-cookie: casper_prefs=dark.60.24; Path=/; Max-Age=31536000; SameSite=Lax; HttpOnly\r\n"
        ));
        let back = http(
            &config,
            "GET",
            "/settings?theme=light&back=/incidents/inc_1",
            true,
        );
        assert!(back.contains("location: /incidents/inc_1\r\n"));
        let evil = http(
            &config,
            "GET",
            "/settings?theme=light&back=//evil.example",
            true,
        );
        assert!(evil.contains("location: /settings\r\n"));
        let cookie = "Cookie: casper_prefs=dark.60.12\r\n";
        let overview = http_with(&config, "GET", "/", cookie);
        assert!(overview.contains("<html lang=\"en\" class=\"theme-dark\">"));
        assert!(overview.contains("content=60>"));
        assert!(overview.contains("back=/\""));
        assert!(
            http_with(&config, "GET", "/settings?saved=1", cookie)
                .contains("Saved in this browser")
        );
        assert!(
            http(&config, "GET", "/settings?saved=1", true).contains("did not keep the preference")
        );
        assert!(http(&config, "POST", "/settings?theme=dark", true).starts_with("HTTP/1.1 405"));
    }

    #[test]
    fn token_comparison_is_exact_and_constant_time() {
        assert!(token_ok(
            "correct-horse-token",
            Some("Bearer correct-horse-token")
        ));
        assert!(!token_ok(
            "correct-horse-token",
            Some("Bearer correct-horse-toke")
        ));
        assert!(!token_ok(
            "correct-horse-token",
            Some("Bearer correct-horse-tokn")
        ));
        assert!(!token_ok(
            "correct-horse-token",
            Some("correct-horse-token")
        ));
        assert!(!token_ok("correct-horse-token", None));
    }

    #[test]
    fn escaping_neutralizes_html() {
        assert_eq!(escape("<b>&\"</b>"), "&lt;b&gt;&amp;&quot;&lt;/b&gt;");
    }

    #[test]
    fn renders_empty_state_and_health_banner() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = Config::default();
        config.storage.path = dir.path().join("state");
        let html = render_html(&config, true, Prefs::default());
        assert!(html.contains("No monitoring data yet"));
        assert!(html.contains("http-equiv=refresh"));
        assert!(!html.contains("<script"));
    }

    #[test]
    fn request_parser_bounds_and_extracts() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let client = thread::spawn(move || {
            let mut c = TcpStream::connect(("127.0.0.1", port)).unwrap();
            c.write_all(
                b"GET /api/status?x=1 HTTP/1.1\r\nauthorization: Bearer abc\r\nHost: x\r\n\r\n",
            )
            .unwrap();
        });
        let (stream, _) = listener.accept().unwrap();
        let request = read_request(&stream).unwrap().unwrap();
        assert_eq!(request.method, "GET");
        assert_eq!(request.path, "/api/status");
        assert_eq!(request.authorization.as_deref(), Some("Bearer abc"));
        client.join().unwrap();
    }
}
