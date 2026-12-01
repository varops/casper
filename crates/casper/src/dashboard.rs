//! Minimal read-only status dashboard. Loopback-only by default, optional
//! bearer token, no mutation, no log bodies, no external assets. Serves the
//! same evidence the read-only CLI shows: latest vitals, active incidents,
//! and recent significant activity.
use crate::{
    collect::Sample,
    config::{Config, duration},
    store::{Activity, Incident, Store},
};
use anyhow::{Context, Result};
use std::{
    io::{BufRead, BufReader, Write},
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

struct Snapshot {
    host: String,
    healthy: bool,
    sample: Option<Sample>,
    incidents: Vec<Incident>,
    activity: Vec<Activity>,
}

fn collect(config: &Config) -> Snapshot {
    let fallback = || Snapshot {
        host: "unknown".into(),
        healthy: false,
        sample: None,
        incidents: Vec::new(),
        activity: Vec::new(),
    };
    let Ok(store) = Store::read_only(&config.storage.path) else {
        return fallback();
    };
    let sample = store.latest().ok().flatten();
    let incidents = store.grouped_incidents().unwrap_or_default();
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
    });
    Snapshot {
        host,
        healthy: fresh && active == 0 && complete,
        sample,
        incidents,
        activity,
    }
}

fn render_html(config: &Config) -> String {
    let snap = collect(config);
    let generated = chrono::Utc::now().format("%Y-%m-%d %H:%M:%S UTC");
    let (class, banner) = if snap.sample.is_none() {
        ("warn", "No monitoring data yet".to_string())
    } else if snap.healthy {
        ("ok", "All systems operational".to_string())
    } else {
        let active = snap
            .incidents
            .iter()
            .filter(|i| i.status != "resolved")
            .count();
        (
            "bad",
            format!(
                "{active} active incident{}",
                if active == 1 { "" } else { "s" }
            ),
        )
    };
    let vitals = ["cpu", "memory", "disk", "inodes"]
        .iter()
        .map(|metric| {
            let value = snap
                .sample
                .as_ref()
                .and_then(|s| s.metrics.get(*metric))
                .map(|v| format!("{v:.1}%"))
                .unwrap_or_else(|| "unknown".into());
            format!("<div class=vital><span>{metric}</span><b>{value}</b></div>")
        })
        .collect::<String>();
    let warnings = snap
        .sample
        .as_ref()
        .map(|s| {
            s.warnings
                .iter()
                .map(|w| format!("<li>{}</li>", escape(w)))
                .collect::<String>()
        })
        .unwrap_or_default();
    let warnings = if warnings.is_empty() {
        String::new()
    } else {
        format!("<h2>Coverage warnings</h2><ul class=warnlist>{warnings}</ul>")
    };
    let incidents = if snap.incidents.is_empty() {
        "<p class=quiet>No incidents on record.</p>".to_string()
    } else {
        let rows = snap
            .incidents
            .iter()
            .map(|i| {
                let status_class = if i.status == "resolved" { "resolved" } else { "open" };
                format!(
                    "<tr><td><code>{}</code></td><td class={status_class}>{}</td><td>{}</td><td>{}</td></tr>",
                    escape(&i.metric),
                    escape(&i.status),
                    escape(&i.summary),
                    i.reopen_count
                )
            })
            .collect::<String>();
        format!(
            "<table><tr><th>Signal</th><th>Status</th><th>Summary</th><th>Reopens</th></tr>{rows}</table>"
        )
    };
    let activity = if snap.activity.is_empty() {
        "<p class=quiet>Quiet: no significant transitions recorded.</p>".to_string()
    } else {
        let items = snap
            .activity
            .iter()
            .map(|a| {
                let time = chrono::DateTime::from_timestamp(a.timestamp, 0)
                    .map(|t| t.format("%m-%d %H:%M").to_string())
                    .unwrap_or_default();
                format!("<li><time>{time}</time> {}</li>", escape(&a.event))
            })
            .collect::<String>();
        format!("<ul class=activity>{items}</ul>")
    };
    format!(
        "<!doctype html><html lang=en><head><meta charset=utf-8>\
         <meta name=viewport content=\"width=device-width,initial-scale=1\">\
         <meta http-equiv=refresh content=30>\
         <title>Casper status · {host}</title><style>\
         body{{font-family:system-ui,sans-serif;max-width:44rem;margin:2rem auto;padding:0 1rem;color:#1a1a2e}}\
         header{{display:flex;justify-content:space-between;align-items:baseline;color:#555}}\
         .banner{{padding:1rem 1.25rem;border-radius:.5rem;font-weight:600;margin:1rem 0}}\
         .ok{{background:#e7f6e7;color:#1b5e20}}.warn{{background:#fff4e0;color:#7a4d00}}\
         .bad{{background:#fdecea;color:#9c1c1c}}\
         .vitals{{display:grid;grid-template-columns:repeat(4,1fr);gap:.5rem}}\
         .vital{{border:1px solid #ddd;border-radius:.5rem;padding:.75rem;text-align:center}}\
         .vital span{{display:block;color:#777;font-size:.8rem}}.vital b{{font-size:1.2rem}}\
         table{{border-collapse:collapse;width:100%}}td,th{{border-bottom:1px solid #eee;padding:.4rem;text-align:left;font-size:.9rem}}\
         .open{{color:#9c1c1c;font-weight:600}}.resolved{{color:#1b5e20}}\
         .activity,.warnlist{{list-style:none;padding:0}}.activity li{{padding:.25rem 0;border-bottom:1px solid #f4f4f4;font-size:.9rem}}\
         time{{color:#999;margin-right:.5rem}}.quiet{{color:#888}}\
         footer{{margin-top:2rem;color:#999;font-size:.8rem}}\
         </style></head><body>\
         <header><h1>Casper status</h1><span>{host}</span></header>\
         <div class=\"banner {class}\">{banner}</div>\
         <h2>Vitals</h2><div class=vitals>{vitals}</div>\
         {warnings}\
         <h2>Incidents</h2>{incidents}\
         <h2>Recent activity</h2>{activity}\
         <footer>Generated {generated} · read-only snapshot · refreshes every 30s · Casper by VarOps</footer>\
         </body></html>",
        host = escape(&snap.host)
    )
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
}

fn read_request(stream: &TcpStream) -> Result<Option<Request>> {
    let mut reader = BufReader::new(stream);
    let mut request_line = String::new();
    if reader.read_line(&mut request_line)? == 0 {
        return Ok(None);
    }
    if request_line.len() > 512 {
        anyhow::bail!("request line too long");
    }
    let mut parts = request_line.split_whitespace();
    let (Some(method), Some(path), _) = (parts.next(), parts.next(), parts.next()) else {
        anyhow::bail!("malformed request line");
    };
    let mut authorization = None;
    let mut total = request_line.len();
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line)? == 0 {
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
        }
    }
    let path = path.split(['?', '#']).next().unwrap_or("/").to_string();
    Ok(Some(Request {
        method: method.to_string(),
        path,
        authorization,
    }))
}

fn respond(stream: &mut TcpStream, status: u16, label: &str, content_type: &str, body: &str) {
    let _ = write!(
        stream,
        "HTTP/1.1 {status} {label}\r\ncontent-type: {content_type}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
        body.len()
    );
}

fn handle(mut stream: TcpStream, config: &Config) {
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
            );
            return;
        }
    };
    if request.method != "GET" && request.method != "HEAD" {
        respond(
            &mut stream,
            405,
            "Method Not Allowed",
            "text/plain",
            "read-only dashboard\n",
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
        );
        return;
    }
    match request.path.as_str() {
        "/" => respond(
            &mut stream,
            200,
            "OK",
            "text/html; charset=utf-8",
            &render_html(config),
        ),
        "/api/status" | "/api/incidents" | "/api/activity" => {
            let name = request.path.trim_start_matches("/api/");
            match json(config, name) {
                Ok(body) => respond(&mut stream, 200, "OK", "application/json", &body),
                Err(_) => respond(
                    &mut stream,
                    500,
                    "Internal Server Error",
                    "text/plain",
                    "error\n",
                ),
            }
        }
        _ => respond(
            &mut stream,
            404,
            "Not Found",
            "text/plain",
            "unknown path\n",
        ),
    }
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
        let html = render_html(&config);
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
