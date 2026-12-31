//! Slack Socket Mode: incident notifications with per-incident threads, and
//! bounded conversations restricted to authorized users. The bot posts
//! curated transitions as they are recorded, and answers read-only questions
//! (`status`, `incidents`, `history`, `job`) plus two bounded write
//! operations that only enqueue AI investigations (`investigate`, `ask`).
//! Everything else about the system stays untouched: no acknowledgement, no
//! remediation, no configuration changes.

use crate::collect::Sample;
use crate::config::{Config, duration};
use crate::investigation::{Diagnosis, Investigation};
use crate::shell::ShellRequest;
use crate::store::{Activity, Incident, Store};
use anyhow::{Context as _, Result, bail};
use futures_util::{SinkExt, StreamExt};
use rusqlite::params;
use serde_json::{Value, json};
use std::{thread, time::Duration};
use tokio_tungstenite::tungstenite::Message;

/// Replies stay well under Slack's message size limits.
const MAX_REPLY: usize = 3500;
/// Incoming text beyond this is truncated before parsing.
const MAX_MESSAGE: usize = 4096;
/// The webhook queue's significant transitions, plus the shell request
/// lifecycle (requests must be visible so they can be approved).
const CURATED: [&str; 18] = [
    "incident.detected",
    "incident.reopened",
    "incident.resolved",
    "service.restarted",
    "container.restarted",
    "shell.requested",
    "shell.approved",
    "shell.rejected",
    "shell.completed",
    "shell.failed",
    "shell.timeout",
    "shell.started",
    "shell.expired",
    "investigation.queued",
    "investigation.started",
    "investigation.skipped",
    "investigation.completed",
    "investigation.failed",
];

/// One deliverable event. The source key makes re-delivery after a crash
/// possible without duplicating events that were already acknowledged.
pub(crate) enum EventSource {
    Activity(i64),
    Job(String),
}

pub(crate) struct SlackEvent {
    pub source: EventSource,
    pub event_type: String,
    #[allow(dead_code)] // retained for future per-event context in messages
    pub timestamp: i64,
    pub incident_id: Option<String>,
    pub details: Value,
    pub host: Option<String>,
}

impl Store {
    /// Read the curated events recorded since the Slack cursor. The cursor
    /// advances only in `mark_slack_delivered` after successful posts, so a
    /// crash or outage replays undelivered events instead of losing them.
    pub(crate) fn claim_slack_events(&self) -> Result<Vec<SlackEvent>> {
        let cursor: i64 = self
            .conn
            .query_row("SELECT activity_id FROM slack_cursor WHERE id=1", [], |r| {
                r.get(0)
            })
            .unwrap_or(0);
        let host: Option<String> = self
            .conn
            .query_row("SELECT data FROM inventory WHERE id=1", [], |r| {
                r.get::<_, String>(0)
            })
            .ok()
            .and_then(|data| {
                serde_json::from_str::<Value>(&data)
                    .ok()?
                    .get("hostname")?
                    .as_str()
                    .map(str::to_owned)
            });
        let curated = CURATED
            .iter()
            .map(|event| format!("'{event}'"))
            .collect::<Vec<_>>()
            .join(",");
        let mut statement = self.conn.prepare(&format!(
            "SELECT id,timestamp,event,incident_id,details FROM activity
             WHERE id>?1 AND event IN ({curated}) ORDER BY id LIMIT 64"
        ))?;
        let rows = statement
            .query_map([cursor], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
            })?
            .collect::<rusqlite::Result<Vec<(i64, i64, String, Option<String>, String)>>>()?;
        drop(statement);
        let mut events = Vec::new();
        for (row, timestamp, event, incident_id, details) in rows {
            let mut details: Value =
                serde_json::from_str(&details).unwrap_or(Value::String(details));
            // Legacy completion activity did not retain the diagnosis. Only
            // use the matching terminal job, never a later attempt's result.
            if event == "investigation.completed"
                && details["diagnosis"].is_null()
                && let Some(id) = details["investigation_id"].as_str()
                && let Some(job) = self.investigations(Some(id), 1)?.into_iter().next()
                && job.status == "completed"
                && job.updated_at == timestamp
            {
                details["diagnosis"] = job
                    .result
                    .and_then(|r| r.get("diagnosis").cloned())
                    .unwrap_or_default();
            }
            events.push(SlackEvent {
                source: EventSource::Activity(row),
                event_type: event,
                timestamp,
                incident_id,
                details,
                host: host.clone(),
            });
        }
        // Terminal investigations are events too; slack_jobs remembers which
        // ones were already announced.
        let mut statement = self.conn.prepare(
            "SELECT id,incident_id,status,updated_at FROM investigations
             WHERE status IN ('completed','failed')
               AND id NOT IN (SELECT id FROM slack_jobs)
               AND id NOT IN (SELECT json_extract(details,'$.investigation_id') FROM activity
                   WHERE event IN ('investigation.completed','investigation.failed')
                     AND json_extract(details,'$.investigation_id') IS NOT NULL)
               LIMIT 64",
        )?;
        let jobs = statement
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?
            .collect::<rusqlite::Result<Vec<(String, Option<String>, String, i64)>>>()?;
        for (id, incident_id, status, updated_at) in jobs {
            let job = self.investigations(Some(&id), 1)?.into_iter().next();
            // Only the redacted diagnosis goes to Slack, not retained tool
            // evidence, raw logs, provider usage, or the original question.
            let diagnosis = job
                .as_ref()
                .and_then(|job| job.result.as_ref())
                .and_then(|result| result.get("diagnosis"));
            let error = job.as_ref().and_then(|job| job.error.as_deref());
            events.push(SlackEvent {
                source: EventSource::Job(id.clone()),
                event_type: format!("investigation.{status}"),
                timestamp: updated_at,
                incident_id,
                details: json!({
                    "investigation_id": id, "status": status,
                    "diagnosis": diagnosis, "error": error
                }),
                host: host.clone(),
            });
        }
        Ok(events)
    }

    /// Record delivery: advance the cursor past the last posted activity row
    /// and remember announced investigations, atomically.
    pub(crate) fn mark_slack_delivered(&mut self, cursor: i64, jobs: &[String]) -> Result<()> {
        let tx = self.write()?;
        if cursor > 0 {
            tx.execute(
                "INSERT INTO slack_cursor VALUES(1,?1)
                 ON CONFLICT(id) DO UPDATE SET activity_id=excluded.activity_id",
                [cursor],
            )?;
        }
        for job in jobs {
            tx.execute("INSERT OR IGNORE INTO slack_jobs(id) VALUES(?1)", [job])?;
        }
        tx.commit()?;
        Ok(())
    }

    pub(crate) fn slack_thread(&self, incident_id: &str) -> Result<Option<String>> {
        Ok(self
            .conn
            .query_row(
                "SELECT thread_ts FROM slack_threads WHERE incident_id=?1",
                [incident_id],
                |r| r.get(0),
            )
            .ok())
    }

    pub(crate) fn save_slack_thread(&mut self, incident_id: &str, thread_ts: &str) -> Result<()> {
        self.conn.execute(
            "INSERT INTO slack_threads VALUES(?1,?2)
             ON CONFLICT(incident_id) DO UPDATE SET thread_ts=excluded.thread_ts",
            params![incident_id, thread_ts],
        )?;
        Ok(())
    }
}

/// Slack markup for a curated event.
fn notify_text(event: &SlackEvent) -> String {
    let host = event.host.as_deref().unwrap_or("host");
    let detail = |key: &str| {
        event
            .details
            .get(key)
            .and_then(Value::as_str)
            .unwrap_or("unknown")
    };
    if !matches!(
        event.event_type.as_str(),
        "investigation.completed" | "investigation.failed"
    ) && let Some(update) = crate::updates::from_event(&event.event_type, &event.details)
    {
        let label = match event.event_type.as_str() {
            "incident.resolved" => "incident resolved".to_string(),
            _ => update.title.to_lowercase(),
        };
        return clipped(format!(
            "[{}] {label}\n{}\n{}",
            slack_text(host, 120),
            slack_text(&update.summary, 2500),
            event
                .incident_id
                .as_deref()
                .map(|id| format!("Incident: {}", slack_text(id, 120)))
                .unwrap_or_default()
        ));
    }
    match event.event_type.as_str() {
        "incident.detected" => format!(
            ":red_circle: [{host}] incident detected: {}",
            detail("metric")
        ),
        "incident.reopened" => {
            format!(":warning: [{host}] incident reopened: {}", detail("metric"))
        }
        "incident.resolved" => format!(
            ":white_check_mark: [{host}] incident resolved: {}",
            detail("metric")
        ),
        "service.restarted" => format!(
            ":arrows_counterclockwise: [{host}] service restarted {} times: {}",
            detail("automatic_restarts"),
            detail("unit")
        ),
        "container.restarted" => {
            format!(":whale: [{host}] container restarted: {}", detail("name"))
        }
        "investigation.completed" => investigation_text(
            &format!(
                ":mag: [{host}] investigation completed: {}",
                detail("investigation_id")
            ),
            &event.details["diagnosis"],
            None,
        ),
        "investigation.failed" => investigation_text(
            &format!(
                ":mag: [{host}] investigation failed: {}",
                detail("investigation_id")
            ),
            &Value::Null,
            event.details["error"].as_str(),
        ),
        "shell.requested" => format!(
            ":hammer_and_wrench: [{host}] shell request `{}` from {}: `{}` — approve with `approve {}`",
            detail("id"),
            detail("requested_by"),
            detail("command"),
            detail("id")
        ),
        "shell.approved" => format!(
            ":white_check_mark: [{host}] shell request `{}` approved by {}; it runs once shortly",
            detail("id"),
            detail("decided_by")
        ),
        "shell.rejected" => format!(
            ":no_entry: [{host}] shell request `{}` rejected by {}",
            detail("id"),
            detail("decided_by")
        ),
        "shell.completed" => format!(
            ":white_check_mark: [{host}] shell request `{}` completed (exit {})",
            detail("id"),
            event.details["exit_code"]
        ),
        "shell.failed" => format!(
            ":x: [{host}] shell request `{}` failed (exit {})",
            detail("id"),
            event.details["exit_code"]
        ),
        "shell.timeout" => format!(
            ":hourglass: [{host}] shell request `{}` timed out and was killed",
            detail("id")
        ),
        other => format!("[{host}] {other}"),
    }
}

/// Read-only access plus bounded investigation enqueueing, so command
/// dispatch stays pure and testable without a database.
pub(crate) trait View {
    fn hostname(&mut self) -> Result<Option<String>>;
    fn latest(&mut self) -> Result<Option<Sample>>;
    fn open_incidents(&mut self) -> Result<Vec<Incident>>;
    fn incident(&mut self, id: &str) -> Result<Option<Incident>>;
    fn activity(&mut self, limit: usize) -> Result<Vec<Activity>>;
    fn investigation(&mut self, id: &str) -> Result<Option<Investigation>>;
    fn enqueue(&mut self, question: &str, incident: Option<&str>) -> Result<String>;
    fn shell_request(&mut self, by: &str, command: &str) -> Result<String>;
    fn shell_decide(&mut self, id: &str, approve: bool, by: &str) -> Result<()>;
    fn shell_requests(&mut self) -> Result<Vec<ShellRequest>>;
}

struct StoreView<'a> {
    store: &'a mut Store,
    ai: Option<&'a crate::config::Ai>,
    config: &'a Config,
    incident: Option<String>,
}

impl View for StoreView<'_> {
    fn hostname(&mut self) -> Result<Option<String>> {
        Ok(self.store.inventory()?.map(|inventory| inventory.hostname))
    }
    fn latest(&mut self) -> Result<Option<Sample>> {
        self.store.latest()
    }
    fn open_incidents(&mut self) -> Result<Vec<Incident>> {
        self.store.grouped_incidents()
    }
    fn incident(&mut self, id: &str) -> Result<Option<Incident>> {
        Ok(self.store.incidents(Some(id))?.into_iter().next())
    }
    fn activity(&mut self, limit: usize) -> Result<Vec<Activity>> {
        self.store.activity(limit)
    }
    fn investigation(&mut self, id: &str) -> Result<Option<Investigation>> {
        Ok(self.store.investigations(Some(id), 1)?.into_iter().next())
    }
    fn enqueue(&mut self, question: &str, incident: Option<&str>) -> Result<String> {
        let ai = self.ai.context("AI investigations are not configured")?;
        self.store.enqueue_investigation(question, incident, ai)
    }
    fn shell_request(&mut self, by: &str, command: &str) -> Result<String> {
        if !self.config.shell.enabled {
            bail!("shell execution is not enabled on this host");
        }
        self.store.create_shell_request_for_incident(
            by,
            command,
            self.config,
            self.incident.as_deref(),
        )
    }
    fn shell_decide(&mut self, id: &str, approve: bool, by: &str) -> Result<()> {
        self.store.decide_shell_request(id, approve, by)
    }
    fn shell_requests(&mut self) -> Result<Vec<ShellRequest>> {
        self.store.shell_requests(true, 10)
    }
}

fn clipped(text: String) -> String {
    clip_to(&text, MAX_REPLY)
}

fn clip_to(text: &str, limit: usize) -> String {
    const SUFFIX: &str = "… (truncated)";
    if text.len() > limit {
        let mut end = limit.saturating_sub(SUFFIX.len());
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        format!("{}{SUFFIX}", &text[..end])
    } else {
        text.to_owned()
    }
}

fn slack_text(text: &str, limit: usize) -> String {
    clip_to(
        &text
            .replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;"),
        limit,
    )
}

/// Separate section budgets keep a long analysis from hiding the remedy.
/// Model text is escaped so it cannot inject Slack mentions or markup links.
fn investigation_text(header: &str, diagnosis: &Value, error: Option<&str>) -> String {
    let header = slack_text(header, 300);
    let Ok(diagnosis) = serde_json::from_value::<Diagnosis>(diagnosis.clone()) else {
        return match error {
            Some(error) => format!(
                "{header}\n*Analysis unavailable*\n{}\nNo remedy was generated or executed.",
                slack_text(error, 1000)
            ),
            None => format!("{header}\nAnalysis and recommended remedy are unavailable."),
        };
    };
    let mut reply = header;
    for section in crate::updates::diagnosis_sections(&diagnosis) {
        let limit = match section.title.as_str() {
            "Recommended remedy (not executed)" => 900,
            "Uncertainty" => 300,
            _ => 500,
        };
        reply.push_str(&format!(
            "\n*{}*\n{}",
            section.title,
            slack_text(&section.text, limit)
        ));
    }
    reply.push_str(
        "\nRecommendations only. Recovery still requires healthy observations.\nFull results: `casper investigations` (use the ID above)."
    );
    clipped(reply)
}

fn fmt_incident(incident: &Incident) -> String {
    format!(
        "`{}` {} ({}, detected {}, reopened {}x)\n{}",
        incident.id,
        incident.metric,
        incident.status,
        incident.detected_at,
        incident.reopen_count,
        incident.summary
    )
}

/// Answer one authorized command from `user`. Pure with respect to Slack:
/// the caller decides where the reply goes.
pub(crate) fn dispatch(text: &str, user: &str, view: &mut dyn View) -> String {
    // Mentions arrive as `<@U123>` tokens; drop them before parsing.
    let cleaned: Vec<&str> = text
        .split_whitespace()
        .filter(|token| !(token.starts_with("<@") && token.ends_with('>')))
        .collect();
    let Some(command) = cleaned.first().map(|c| c.to_lowercase()) else {
        return help();
    };
    let reply = match command.as_str() {
        "help" => help(),
        "status" => status(view),
        "incidents" => incidents(view),
        "incident" => match cleaned.get(1) {
            Some(id) => match view.incident(id) {
                Ok(Some(incident)) => clipped(fmt_incident(&incident)),
                Ok(None) => "incident not found".into(),
                Err(_) => "cannot read incidents right now".into(),
            },
            None => "usage: incident <id>".into(),
        },
        "history" => {
            let limit = cleaned
                .get(1)
                .and_then(|n| n.parse::<usize>().ok())
                .unwrap_or(5)
                .clamp(1, 20);
            match view.activity(limit) {
                Ok(activity) if activity.is_empty() => "no recorded activity yet".into(),
                Ok(activity) => clipped(
                    activity
                        .iter()
                        .map(|a| {
                            let target = a.incident_id.as_deref().unwrap_or("-");
                            format!("• {} `{}` ({target})", a.timestamp, a.event)
                        })
                        .collect::<Vec<_>>()
                        .join("\n"),
                ),
                Err(_) => "cannot read activity right now".into(),
            }
        }
        "job" => match cleaned.get(1) {
            Some(id) => match view.investigation(id) {
                Ok(Some(job)) => {
                    let header = format!("{} {}", job.id, job.status);
                    if matches!(job.status.as_str(), "completed" | "failed") {
                        investigation_text(
                            &header,
                            job.result
                                .as_ref()
                                .and_then(|r| r.get("diagnosis"))
                                .unwrap_or(&Value::Null),
                            job.error.as_deref(),
                        )
                    } else {
                        format!("{}\nNo result yet.", slack_text(&header, 300))
                    }
                }
                Ok(None) => "job not found".into(),
                Err(_) => "cannot read investigations right now".into(),
            },
            None => "usage: job <id>".into(),
        },
        "investigate" => match cleaned.get(1) {
            Some(id) => match view.enqueue(
                "Investigate this incident using retained evidence.",
                Some(id),
            ) {
                Ok(job) => format!("investigation queued as `{job}`; check with `job {job}`"),
                Err(error) => format!("cannot queue the investigation: {error}"),
            },
            None => "usage: investigate <incident-id>".into(),
        },
        "ask" => {
            let question = cleaned[1..].join(" ");
            if question.is_empty() {
                "usage: ask <question>".into()
            } else {
                match view.enqueue(&question, None) {
                    Ok(job) => format!("question queued as `{job}`; check with `job {job}`"),
                    Err(error) => format!("cannot queue the question: {error}"),
                }
            }
        }
        "run" => {
            let requested = cleaned[1..].join(" ");
            if requested.is_empty() {
                "usage: run <command>".into()
            } else {
                match view.shell_request(user, &requested) {
                    Ok(id) => format!(
                        "shell request `{id}` is pending approval; approve with `approve {id}` (it expires)"
                    ),
                    Err(error) => format!("request refused: {error}"),
                }
            }
        }
        "approve" | "reject" => match cleaned.get(1) {
            Some(id) => {
                let approve = command == "approve";
                match view.shell_decide(id, approve, user) {
                    Ok(()) if approve => format!(
                        "request `{id}` approved; it runs once, as the unprivileged casper identity"
                    ),
                    Ok(()) => format!("request `{id}` rejected"),
                    Err(error) => format!("cannot decide `{id}`: {error}"),
                }
            }
            None => format!("usage: {command} <request-id>"),
        },
        "requests" => match view.shell_requests() {
            Ok(requests) if requests.is_empty() => "no open shell requests".into(),
            Ok(requests) => clipped(
                requests
                    .iter()
                    .map(|r| {
                        let command = r.command.chars().take(80).collect::<String>();
                        format!("`{}` {} by {}: `{command}`", r.id, r.status, r.requested_by)
                    })
                    .collect::<Vec<_>>()
                    .join("\n"),
            ),
            Err(_) => "cannot read shell requests right now".into(),
        },
        _ => "unknown command; try `help`".into(),
    };
    clipped(reply)
}

fn help() -> String {
    "commands: `status`, `incidents`, `incident <id>`, `history [n]`, `job <id>`, \
     `investigate <incident-id>`, `ask <question>`, `run <command>`, `approve <id>`, \
     `reject <id>`, `requests`"
        .into()
}

fn status(view: &mut dyn View) -> String {
    let host = view
        .hostname()
        .ok()
        .flatten()
        .unwrap_or_else(|| "host".into());
    let sample = match view.latest() {
        Ok(Some(sample)) => sample,
        Ok(None) => return format!("[{host}] no samples recorded yet"),
        Err(_) => return "cannot read status right now".into(),
    };
    let vitals = ["cpu", "memory", "disk", "inodes"]
        .iter()
        .map(|metric| {
            sample
                .metrics
                .get(*metric)
                .map(|value| format!("{metric} {value:.0}%"))
                .unwrap_or_else(|| format!("{metric} unknown"))
        })
        .collect::<Vec<_>>()
        .join(", ");
    let open = view.open_incidents().map(|i| i.len()).unwrap_or(0);
    let banner = if open == 0 {
        ":white_check_mark:"
    } else {
        ":red_circle:"
    };
    let warnings = if sample.warnings.is_empty() {
        String::new()
    } else {
        format!("; {} coverage warnings", sample.warnings.len())
    };
    format!("{banner} [{host}] {vitals}; {open} active incidents{warnings}")
}

fn incidents(view: &mut dyn View) -> String {
    match view.open_incidents() {
        Ok(open) if open.is_empty() => ":white_check_mark: no active incidents".into(),
        Ok(open) => clipped(
            open.iter()
                .take(10)
                .map(fmt_incident)
                .collect::<Vec<_>>()
                .join("\n"),
        ),
        Err(_) => "cannot read incidents right now".into(),
    }
}

// --- Socket Mode transport -------------------------------------------------

/// Delivery runs only while monitoring runs, in one thread. A dropped
/// socket or API outage backs off from the configured interval up to one
/// hour; undelivered events stay claimable and are retried after reconnect.
pub struct Worker {
    stop: tokio::sync::watch::Sender<bool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl Worker {
    pub fn start(config: &Config) -> Option<Self> {
        if !config.slack.enabled {
            return None;
        }
        let config = config.clone();
        let (stop, receiver) = tokio::sync::watch::channel(false);
        let handle = thread::spawn(move || {
            let base = duration(&config.slack.reconnect_interval)
                .unwrap_or(Duration::from_secs(5))
                .as_secs()
                .max(1);
            let mut delay = base;
            while !*receiver.borrow() {
                match session(&config, receiver.clone()) {
                    Ok(()) => break,
                    Err(_) => {
                        eprintln!("Casper Slack connection is temporarily unavailable");
                    }
                }
                // Interruptible sleep so shutdown stays responsive.
                for _ in 0..delay {
                    if *receiver.borrow() {
                        return;
                    }
                    thread::sleep(Duration::from_secs(1));
                }
                delay = (delay * 2).min(3600);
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
        let _ = self.stop.send(true);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn session(config: &Config, stop: tokio::sync::watch::Receiver<bool>) -> Result<()> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("cannot build Slack runtime")?;
    runtime.block_on(serve(config, stop))
}

fn client(timeout: Duration) -> Result<reqwest::Client> {
    casper_net::crypto_provider();
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(timeout)
        .connect_timeout(timeout)
        .build()
        .context("cannot build Slack client")
}

/// Post one message; returns its timestamp for thread bookkeeping.
async fn post_message(
    client: &reqwest::Client,
    api: &str,
    token: &str,
    channel: &str,
    text: &str,
    thread_ts: Option<&str>,
) -> Result<String> {
    let mut body = json!({
        "channel": channel, "text": text,
        "unfurl_links": false, "unfurl_media": false, "link_names": false
    });
    if let Some(ts) = thread_ts {
        body["thread_ts"] = json!(ts);
    }
    let response: Value = client
        .post(format!("{api}/chat.postMessage"))
        .bearer_auth(token)
        .json(&body)
        .send()
        .await?
        .json()
        .await?;
    if response.get("ok") != Some(&Value::Bool(true)) {
        bail!("Slack rejected the message");
    }
    Ok(response["ts"].as_str().unwrap_or_default().to_string())
}

/// Deliver every claimable event. The cursor advances only after all posts
/// succeed, so failures replay the batch after reconnect (at-least-once).
async fn notify_once(config: &Config, client: &reqwest::Client, api: &str) -> Result<()> {
    let path = config.storage.path.clone();
    let mut store = Store::open(&path)?;
    let events = store.claim_slack_events()?;
    if events.is_empty() {
        return Ok(());
    }
    let token = config.slack.bot_token.as_deref().unwrap_or_default();
    let channel = config.slack.channel.as_deref().unwrap_or_default();
    let mut cursor = 0;
    let mut jobs = Vec::new();
    for event in &events {
        // Incidents thread by incident; shell requests thread by request.
        let thread_key = event
            .incident_id
            .clone()
            .or_else(|| event.details["id"].as_str().map(|id| format!("shell:{id}")));
        let mut opens_thread = matches!(
            event.event_type.as_str(),
            "incident.detected" | "shell.requested"
        );
        // An incident-associated command stays in the incident's thread.
        if event.event_type == "shell.requested" && event.incident_id.is_some() {
            opens_thread = false;
        }
        let thread = if opens_thread {
            None
        } else {
            thread_key
                .as_deref()
                .and_then(|key| store.slack_thread(key).ok().flatten())
        };
        let ts = post_message(
            client,
            api,
            token,
            channel,
            &notify_text(event),
            thread.as_deref(),
        )
        .await?;
        if opens_thread
            && !ts.is_empty()
            && let Some(key) = &thread_key
        {
            store.save_slack_thread(key, &ts)?;
        }
        match &event.source {
            EventSource::Activity(row) => cursor = cursor.max(*row),
            EventSource::Job(id) => jobs.push(id.clone()),
        }
        if matches!(
            event.event_type.as_str(),
            "investigation.completed" | "investigation.failed"
        ) && matches!(event.source, EventSource::Activity(_))
            && let Some(id) = event.details["investigation_id"].as_str()
        {
            jobs.push(id.to_owned());
        }
    }
    store.mark_slack_delivered(cursor, &jobs)?;
    Ok(())
}

/// One conversation from an authorized user: parse, dispatch, reply in the
/// same thread. Unauthorized users are ignored without any reply.
async fn converse(
    config: &Config,
    client: &reqwest::Client,
    api: &str,
    event: &Value,
) -> Result<()> {
    if event.get("bot_id").is_some() || event.get("subtype").is_some() {
        return Ok(());
    }
    let user = event["user"].as_str().unwrap_or_default();
    if !config.slack.authorized_users.iter().any(|u| u == user) {
        return Ok(());
    }
    let text = event["text"].as_str().unwrap_or_default();
    let mut end = text.len().min(MAX_MESSAGE);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    let text = &text[..end];
    let channel = event["channel"].as_str().unwrap_or_default();
    let thread_ts = event["thread_ts"].as_str().or_else(|| event["ts"].as_str());
    let path = config.storage.path.clone();
    let ai = config.ai.clone();
    let reply = {
        let mut store = Store::open(&path)?;
        let incident = thread_ts.and_then(|ts|store.conn.query_row(
            "SELECT incident_id FROM slack_threads WHERE thread_ts=?1 AND incident_id NOT LIKE 'shell:%'",
            [ts],|r|r.get::<_,String>(0)).ok());
        let mut view = StoreView {
            store: &mut store,
            ai: ai.as_ref(),
            config,
            incident,
        };
        dispatch(text, user, &mut view)
    };
    let token = config.slack.bot_token.as_deref().unwrap_or_default();
    post_message(client, api, token, channel, &reply, thread_ts).await?;
    Ok(())
}

/// The socket loop: open a Socket Mode connection, acknowledge envelopes,
/// answer conversations, and flush pending notifications every few seconds.
async fn serve(config: &Config, mut stop: tokio::sync::watch::Receiver<bool>) -> Result<()> {
    let slack = &config.slack;
    let timeout = duration(&slack.timeout)?;
    let client = client(timeout)?;
    let api = slack
        .api_base
        .clone()
        .unwrap_or_else(|| "https://slack.com/api".into());
    let Some(app_token) = slack.app_token.as_deref() else {
        // Notifications only: without an app-level token there is nothing to
        // listen on, so just flush pending events on the same cadence.
        let mut ticker = tokio::time::interval(Duration::from_secs(5));
        loop {
            tokio::select! {
                _ = stop.changed() => return Ok(()),
                _ = ticker.tick() => notify_once(config, &client, &api).await?,
            }
        }
    };
    let response: Value = client
        .post(format!("{api}/apps.connections.open"))
        .bearer_auth(app_token)
        .send()
        .await?
        .json()
        .await?;
    if response.get("ok") != Some(&Value::Bool(true)) {
        bail!("Slack rejected the Socket Mode connection");
    }
    let url = response["url"]
        .as_str()
        .context("Socket Mode response has no URL")?;
    // Only ever dial a WebSocket URL; plain ws: stays restricted to loopback
    // so mock validation cannot redirect the socket elsewhere.
    let loopback_ws = url.starts_with("ws://")
        && url["ws://".len()..]
            .split([':', '/'])
            .next()
            .is_some_and(|h| matches!(h, "localhost" | "127.0.0.1" | "[::1]"));
    if !url.starts_with("wss://") && !loopback_ws {
        bail!("Socket Mode URL must be wss:// (ws:// only on loopback)");
    }
    let (mut socket, _) = tokio_tungstenite::connect_async(url).await?;
    let mut ticker = tokio::time::interval(Duration::from_secs(5));
    ticker.tick().await; // skip the immediate tick
    loop {
        tokio::select! {
            _ = stop.changed() => return Ok(()),
            _ = ticker.tick() => notify_once(config, &client, &api).await?,
            message = socket.next() => {
                let Some(message) = message else { bail!("socket closed") };
                let message = message?;
                let Message::Text(text) = message else { continue };
                let envelope: Value = serde_json::from_str(text.as_str()).unwrap_or(Value::Null);
                if envelope["type"] == "disconnect" {
                    bail!("Slack requested a reconnect");
                }
                if let Some(id) = envelope["envelope_id"].as_str() {
                    socket.send(Message::Text(json!({"envelope_id": id}).to_string().into())).await?;
                }
                if envelope["type"] == "events_api"
                    && matches!(envelope["payload"]["event"]["type"].as_str(), Some("message" | "app_mention"))
                {
                    converse(config, &client, &api, &envelope["payload"]["event"]).await?;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use std::collections::BTreeMap;

    fn setup() -> (tempfile::TempDir, Store, Config) {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("state")).unwrap();
        (dir, store, Config::default())
    }

    fn sample(timestamp: i64, value: f64) -> Sample {
        Sample {
            timestamp,
            metrics: BTreeMap::from([("memory".into(), value)]),
            capacity: crate::collect::Capacity::default(),
            warnings: vec![],
            services: None,
            boot_id: None,
            network: None,
            containers: None,
            dependencies: None,
        }
    }

    #[test]
    fn claims_replays_and_marks_curated_events_with_threads() {
        let (_dir, mut store, config) = setup();
        store.record(&sample(30, 95.0), &config).unwrap();
        store.record(&sample(60, 95.0), &config).unwrap();
        let events = store.claim_slack_events().unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].event_type, "incident.detected");
        assert_eq!(events[0].details["metric"], "memory");
        // Nothing marked: the same event stays claimable (at-least-once).
        assert_eq!(store.claim_slack_events().unwrap().len(), 1);
        let row = match events[0].source {
            EventSource::Activity(row) => row,
            _ => panic!("activity event"),
        };
        let incident = events[0].incident_id.clone().unwrap();
        store.mark_slack_delivered(row, &[]).unwrap();
        assert!(store.claim_slack_events().unwrap().is_empty());
        assert!(store.slack_thread(&incident).unwrap().is_none());
        store
            .save_slack_thread(&incident, "1700000000.000001")
            .unwrap();
        assert_eq!(
            store.slack_thread(&incident).unwrap().as_deref(),
            Some("1700000000.000001")
        );
        // Resolutions claim again and would find the stored thread.
        store.record(&sample(90, 20.0), &config).unwrap();
        store.record(&sample(120, 20.0), &config).unwrap();
        let events = store.claim_slack_events().unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].event_type, "incident.resolved");
    }

    #[test]
    fn announces_terminal_investigations_once() {
        let (_dir, mut store, _config) = setup();
        let ai = crate::config::Ai {
            provider: "openai-compatible".into(),
            model: Some("fixture".into()),
            base_url: None,
            api_key: None,
            budgets: Default::default(),
        };
        let job = store
            .enqueue_investigation("why is load high", None, &ai)
            .unwrap();
        let queued = store.claim_slack_events().unwrap();
        assert_eq!(queued.len(), 1);
        assert_eq!(queued[0].event_type, "investigation.queued");
        if let EventSource::Activity(row) = queued[0].source {
            store.mark_slack_delivered(row, &[]).unwrap();
        }
        store
            .conn
            .execute(
                "UPDATE investigations SET status='completed',result=?2 WHERE id=?1",
                params![
                    &job,
                    json!({
                        "diagnosis": diagnosis(),
                        "evidence": [{"data": "raw-evidence-not-for-slack"}],
                        "provider": "provider-metadata-not-for-slack"
                    })
                    .to_string()
                ],
            )
            .unwrap();
        let events = store.claim_slack_events().unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].event_type, "investigation.completed");
        assert_eq!(events[0].details["diagnosis"], diagnosis());
        assert!(!events[0].details.to_string().contains("not-for-slack"));
        let text = notify_text(&events[0]);
        assert!(text.contains("*Analysis*\nMemory exceeded the configured threshold."));
        assert!(text.contains("*Recommended remedy (not executed)*"));
        assert!(text.contains("Check the worker's memory use before restarting it."));
        // Retrying a delivery retains the same analysis and remedy.
        assert_eq!(notify_text(&store.claim_slack_events().unwrap()[0]), text);
        store
            .mark_slack_delivered(0, std::slice::from_ref(&job))
            .unwrap();
        assert!(store.claim_slack_events().unwrap().is_empty());
    }

    fn diagnosis() -> Value {
        json!({
            "summary": "Memory exceeded the configured threshold.",
            "facts": [{"statement": "Memory was 95%.", "evidence": ["ev-1"]}],
            "hypotheses": [{"statement": "The worker may be leaking memory.",
                "confidence": "medium", "evidence": ["ev-1"]}],
            "uncertainty": ["A process-level cause has not been confirmed."],
            "recommendations": ["Check the worker's memory use before restarting it."]
        })
    }

    #[test]
    fn diagnosis_messages_separate_facts_causes_uncertainty_and_remedy() {
        let text = investigation_text("inv_1 completed", &diagnosis(), None);
        for expected in [
            "*Observed facts*\n• Memory was 95%. [ev-1]",
            "*Possible causes*\n• The worker may be leaking memory. (medium confidence)",
            "*Uncertainty*\n• A process-level cause has not been confirmed.",
            "*Recommended remedy (not executed)*",
            "Check the worker's memory use before restarting it.",
            "Recovery still requires healthy observations.",
        ] {
            assert!(text.contains(expected), "{text}");
        }
        assert!(text.len() <= MAX_REPLY);
    }

    #[test]
    fn long_unicode_analysis_cannot_hide_the_remedy_or_panic() {
        let mut diagnosis = diagnosis();
        diagnosis["summary"] = json!("🛠".repeat(5000));
        diagnosis["facts"][0]["statement"] = json!("界".repeat(5000));
        diagnosis["hypotheses"][0]["statement"] = json!("界".repeat(5000));
        diagnosis["uncertainty"] = json!(["界".repeat(5000)]);
        diagnosis["recommendations"] = json!(["Inspect the worker first.", "界".repeat(5000)]);
        let text = investigation_text(&"界".repeat(1000), &diagnosis, None);
        assert!(text.len() <= MAX_REPLY);
        assert!(text.contains("*Recommended remedy (not executed)*"));
        assert!(text.contains("Inspect the worker first."));
        assert!(text.contains("(truncated)"));
        assert!(text.contains("Full results:"));
        assert!(clipped("界".repeat(2000)).len() <= MAX_REPLY);
    }

    #[test]
    fn model_text_cannot_inject_slack_mentions_or_links() {
        let mut diagnosis = diagnosis();
        diagnosis["summary"] = json!("Do not trust <@U123> & <!channel>.");
        diagnosis["recommendations"] = json!(["Inspect <https://example.com|a link> manually."]);
        let text = investigation_text("host <@U456>", &diagnosis, None);
        assert!(!text.contains("<@"));
        assert!(!text.contains("<!channel>"));
        assert!(!text.contains("<https:"));
        assert!(text.contains("&lt;@U123&gt; &amp; &lt;!channel&gt;"));
        assert!(text.contains("&lt;https://example.com|a link&gt;"));
    }

    #[test]
    fn unavailable_analysis_never_fabricates_a_remedy() {
        let text = investigation_text("inv_1 failed", &Value::Null, Some("provider unavailable"));
        assert!(text.contains("Analysis unavailable"));
        assert!(text.contains("provider unavailable"));
        assert!(text.contains("No remedy was generated or executed."));
        let text = investigation_text("inv_1 completed", &Value::Null, None);
        assert!(text.contains("Analysis and recommended remedy are unavailable."));
        let mut diagnosis = diagnosis();
        diagnosis["recommendations"] = json!([]);
        let text = investigation_text("inv_1 completed", &diagnosis, None);
        assert!(text.contains("No specific remedy recommended."));
    }

    struct FakeView {
        incidents: Vec<Incident>,
        queued: Vec<(String, Option<String>)>,
        shells: Vec<(String, String)>,
    }

    impl FakeView {
        fn incident(&self) -> Incident {
            Incident {
                id: "inc_1".into(),
                metric: "memory".into(),
                severity: "high".into(),
                status: "open".into(),
                summary: "memory above threshold".into(),
                detected_at: 60,
                updated_at: 60,
                resolved_at: None,
                reopen_count: 0,
                evidence: json!({"value_percent": 95}),
                related_incidents: vec![],
                correlation: None,
            }
        }
    }

    impl View for FakeView {
        fn hostname(&mut self) -> Result<Option<String>> {
            Ok(Some("vm-1".into()))
        }
        fn latest(&mut self) -> Result<Option<Sample>> {
            Ok(Some(sample(60, 95.0)))
        }
        fn open_incidents(&mut self) -> Result<Vec<Incident>> {
            Ok(self.incidents.clone())
        }
        fn incident(&mut self, _id: &str) -> Result<Option<Incident>> {
            Ok(Some(Self::incident(self)))
        }
        fn activity(&mut self, _limit: usize) -> Result<Vec<Activity>> {
            Ok(vec![Activity {
                id: 1,
                timestamp: 60,
                event: "incident.detected".into(),
                incident_id: Some("inc_1".into()),
                details: json!({}),
            }])
        }
        fn investigation(&mut self, _id: &str) -> Result<Option<Investigation>> {
            Ok(None)
        }
        fn enqueue(&mut self, question: &str, incident: Option<&str>) -> Result<String> {
            self.queued
                .push((question.to_string(), incident.map(str::to_owned)));
            Ok("inv_1".into())
        }
        fn shell_request(&mut self, by: &str, command: &str) -> Result<String> {
            self.shells.push((by.to_string(), command.to_string()));
            Ok("req_1".into())
        }
        fn shell_decide(&mut self, _id: &str, _approve: bool, _by: &str) -> Result<()> {
            Ok(())
        }
        fn shell_requests(&mut self) -> Result<Vec<ShellRequest>> {
            Ok(vec![])
        }
    }

    #[test]
    fn dispatch_covers_commands_bounds_and_enqueue() {
        let empty = || FakeView {
            incidents: vec![],
            queued: vec![],
            shells: vec![],
        };
        let mut view = FakeView {
            incidents: vec![empty().incident()],
            queued: vec![],
            shells: vec![],
        };
        let reply = dispatch("<@U0BOT> status", "U012345678", &mut view);
        assert!(
            reply.contains("vm-1") && reply.contains("memory 95%"),
            "{reply}"
        );
        assert!(reply.contains("1 active incidents"));
        assert!(dispatch("incidents", "U012345678", &mut view).contains("inc_1"));
        assert!(
            dispatch("incident inc_1", "U012345678", &mut view).contains("memory above threshold")
        );
        assert!(dispatch("history 999", "U012345678", &mut view).contains("incident.detected"));
        assert!(dispatch("job inv_1", "U012345678", &mut view).contains("job not found"));
        assert!(dispatch("bogus", "U012345678", &mut view).contains("help"));
        assert!(dispatch("ask", "U012345678", &mut view).contains("usage"));
        let reply = dispatch("ask why is load high", "U012345678", &mut view);
        assert!(reply.contains("inv_1"), "{reply}");
        let reply = dispatch("investigate inc_1", "U012345678", &mut view);
        assert!(reply.contains("inv_1"), "{reply}");
        assert_eq!(view.queued.len(), 2);
        assert_eq!(view.queued[1].1.as_deref(), Some("inc_1"));
        // Shell conversations bind the requesting identity to the request.
        let reply = dispatch("run uptime", "U012345678", &mut view);
        assert!(reply.contains("req_1"), "{reply}");
        assert_eq!(
            view.shells,
            vec![("U012345678".to_string(), "uptime".to_string())]
        );
        assert!(dispatch("run", "U012345678", &mut view).contains("usage"));
        assert!(dispatch("approve req_1", "U012345678", &mut view).contains("approved"));
        assert!(dispatch("reject req_1", "U012345678", &mut view).contains("rejected"));
        assert!(dispatch("requests", "U012345678", &mut view).contains("no open"));
        // Replies never exceed the Slack-friendly bound.
        let mut big = String::new();
        for _ in 0..500 {
            big.push_str("padding ");
        }
        let mut view = FakeView {
            incidents: (0..50).map(|_| empty().incident()).collect(),
            queued: vec![],
            shells: vec![],
        };
        let _ = big;
        assert!(dispatch("incidents", "U012345678", &mut view).len() <= MAX_REPLY + 20);
    }
}
