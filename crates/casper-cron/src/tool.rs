//! `cronjob`: the model creates, lists, changes and removes scheduled jobs.
//!
//! Everything except `list` goes through the approval gate (see
//! `casper_approval::gate`): a job runs later without anyone watching, so
//! the person approves what it will do, when, and where its result goes.

use crate::ops::{self, Changes, Ctx, Spec};
use crate::scheduler::{Clock, Limits, Target};
use async_trait::async_trait;
use casper_core::{Tool, ToolContext, ToolError, ToolOutput, ToolSpec};
use casper_state::Store;
use chrono_tz::Tz;
use serde_json::{Value, json};
use std::sync::{Arc, Mutex};

/// Where the tool is used.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Origin {
    /// A chat on a platform: results go back there by default.
    Chat(Target),
    /// A terminal (`tui`, `cli`): results are stored by default.
    Local(String),
}

impl Origin {
    pub fn label(&self) -> String {
        match self {
            Origin::Chat(t) => t.to_string(),
            Origin::Local(name) => name.clone(),
        }
    }
}

/// The chats Casper may post to.
pub trait Targets: Send + Sync {
    /// `telegram:5` (a chat), or `telegram` (its home channel), as a target
    /// Casper may post to — or why not.
    fn resolve(&self, spec: &str) -> Result<Target, String>;
}

/// A scheduler with no heartbeat for this long is reported as not running.
const SCHEDULER_STALE_SECS: i64 = 300;

/// `skills` as a list or a comma-separated string.
fn string_list(value: &Value) -> Vec<String> {
    match value {
        Value::Array(items) => items
            .iter()
            .filter_map(Value::as_str)
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect(),
        Value::String(s) => s
            .split(',')
            .map(|p| p.trim().to_string())
            .filter(|p| !p.is_empty())
            .collect(),
        _ => Vec::new(),
    }
}

/// A text setting: `None` when absent, `Some(None)` when null or empty
/// (back to the default), else the text.
fn text_setting(args: &Value, key: &str) -> Option<Option<String>> {
    match args.get(key)? {
        Value::Null => Some(None),
        Value::String(s) if s.trim().is_empty() => Some(None),
        Value::String(s) => Some(Some(s.trim().to_string())),
        other => Some(Some(other.to_string())),
    }
}

/// `wrap`: true/false, `on`/`off`, or null/`inherit` for the default.
fn wrap_setting(args: &Value) -> Result<Option<Option<bool>>, String> {
    Ok(match args.get("wrap") {
        None => None,
        Some(Value::Null) => Some(None),
        Some(Value::Bool(b)) => Some(Some(*b)),
        Some(Value::String(s)) => Some(match s.trim().to_ascii_lowercase().as_str() {
            "on" | "true" | "yes" => Some(true),
            "off" | "false" | "no" => Some(false),
            "" | "inherit" | "default" => None,
            other => return Err(format!("wrap `{other}` is not on, off or inherit")),
        }),
        Some(other) => return Err(format!("wrap `{other}` is not on, off or inherit")),
    })
}

fn grace_setting(args: &Value) -> Result<Option<Option<i64>>, String> {
    Ok(match args.get("grace_minutes") {
        None => None,
        Some(Value::Null) => Some(None),
        Some(v) => match v.as_i64() {
            Some(m) if (0..=1440).contains(&m) => Some(Some(m * 60)),
            _ => return Err("grace_minutes is a number from 0 to 1440".into()),
        },
    })
}

/// The settings a create call gives.
fn settings_from(args: &Value) -> Result<casper_state::JobSettings, String> {
    let text = |k: &str| text_setting(args, k).flatten();
    Ok(casper_state::JobSettings {
        skills: args.get("skills").map(string_list).unwrap_or_default(),
        model: text("model"),
        reasoning: text("reasoning"),
        workdir: text("workdir"),
        timezone: text("timezone"),
        grace_secs: grace_setting(args)?.flatten(),
        toolsets: text("toolsets"),
        script: text("script"),
        check: text("check"),
        context_from: text("context_from"),
        wrap: wrap_setting(args)?.flatten(),
    })
}

/// The setting changes an update call gives.
fn changes_from(args: &Value) -> Result<Changes, String> {
    Ok(Changes {
        skills: args.get("skills").map(string_list),
        model: text_setting(args, "model"),
        reasoning: text_setting(args, "reasoning"),
        workdir: text_setting(args, "workdir"),
        timezone: text_setting(args, "timezone"),
        grace_secs: grace_setting(args)?,
        toolsets: text_setting(args, "toolsets"),
        script: text_setting(args, "script"),
        check: text_setting(args, "check"),
        context_from: text_setting(args, "context_from"),
        wrap: wrap_setting(args)?,
        ..Default::default()
    })
}

pub struct CronTool {
    store: Arc<Mutex<Store>>,
    origin: Origin,
    tz: Tz,
    limits: Limits,
    targets: Arc<dyn Targets>,
    clock: Arc<dyn Clock>,
    /// The scheduler in this process, woken when a job is due sooner.
    wake: Option<Arc<tokio::sync::Notify>>,
    session: String,
    /// What only the host can check (folders, skills, models).
    host: Option<Arc<dyn ops::HostChecks>>,
}

/// Where results go, as asked: chats, and whether every home channel too.
/// An empty list without `all` stores results only.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Delivery {
    pub chats: Vec<Target>,
    pub all: bool,
}

impl Delivery {
    /// The stored form (`telegram:5,discord:7`, `all`), `None` to store
    /// only.
    pub fn stored(&self) -> Option<String> {
        let mut entries: Vec<String> = self.chats.iter().map(Target::to_string).collect();
        entries.dedup();
        if self.all {
            entries.push("all".into());
        }
        (!entries.is_empty()).then(|| entries.join(","))
    }
}

/// Read a `deliver` value: `origin` (here), `none`, `all` (every home
/// channel), a platform (its home channel) or `platform:chat_id`, several
/// separated by commas. `here` is the chat the request comes from.
pub fn parse_delivery(
    raw: &str,
    here: Option<&Target>,
    targets: &dyn Targets,
) -> Result<Delivery, String> {
    let mut delivery = Delivery::default();
    let entries: Vec<&str> = raw
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if entries.is_empty() {
        delivery.chats.extend(here.cloned());
        return Ok(delivery);
    }
    for entry in entries {
        match entry.to_ascii_lowercase().as_str() {
            "origin" | "here" | "this chat" => delivery.chats.extend(here.cloned()),
            "none" | "local" | "nowhere" | "stored" | "store" => {}
            "all" | "everywhere" => delivery.all = true,
            _ => {
                let target = targets.resolve(entry)?;
                if !delivery.chats.contains(&target) {
                    delivery.chats.push(target);
                }
            }
        }
    }
    Ok(delivery)
}

impl CronTool {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        store: Arc<Mutex<Store>>,
        origin: Origin,
        tz: Tz,
        limits: Limits,
        targets: Arc<dyn Targets>,
        clock: Arc<dyn Clock>,
        wake: Option<Arc<tokio::sync::Notify>>,
        session: impl Into<String>,
    ) -> Self {
        Self {
            store,
            origin,
            tz,
            limits,
            targets,
            clock,
            wake,
            session: session.into(),
            host: None,
        }
    }

    /// Check folders, skills and models with the host when jobs are
    /// created or changed.
    pub fn with_checks(mut self, host: Arc<dyn ops::HostChecks>) -> Self {
        self.host = Some(host);
        self
    }

    fn here(&self) -> Option<&Target> {
        match &self.origin {
            Origin::Chat(t) => Some(t),
            Origin::Local(_) => None,
        }
    }

    /// `deliver` as given; `None` means "not given".
    fn deliver(&self, value: Option<&str>) -> Result<Option<Delivery>, String> {
        let Some(raw) = value.map(str::trim) else {
            return Ok(None);
        };
        parse_delivery(raw, self.here(), self.targets.as_ref()).map(Some)
    }

    fn scheduler_note(store: &Store, now: i64) -> Value {
        match store.last_scheduler_heartbeat().ok().flatten() {
            Some(beat) if now - beat <= SCHEDULER_STALE_SECS => json!("running"),
            Some(_) | None => {
                json!("not running now: jobs run only while `casper gateway serve` is running")
            }
        }
    }

    /// `deliver` is [`CronTool::deliver`] of the arguments, resolved before
    /// the store is locked (resolving a chat reads the store too).
    fn act(
        &self,
        store: &Store,
        args: &Value,
        deliver: Result<Option<Delivery>, String>,
    ) -> Result<Value, String> {
        let text = |k: &str| args.get(k).and_then(Value::as_str).map(str::trim);
        let action = text("action").unwrap_or("");
        let now = self.clock.now();
        let ctx = Ctx {
            store,
            now,
            tz: self.tz,
            limits: self.limits,
        };
        let job_ref = || {
            text("job_id")
                .filter(|s| !s.is_empty())
                .ok_or_else(|| format!("{action} needs job_id (from list)"))
        };
        let repeat = args.get("repeat").and_then(Value::as_i64);
        let catch_up = args.get("catch_up").and_then(Value::as_bool);
        let shown = |job: &casper_state::Job| ops::to_json(job, now, self.tz);
        match action {
            "list" => {
                let jobs: Vec<Value> = store
                    .jobs()
                    .map_err(|e| e.to_string())?
                    .iter()
                    .map(shown)
                    .collect();
                Ok(json!({
                    "timezone": self.tz.name(),
                    "this_chat": self.origin.label(),
                    "scheduler": Self::scheduler_note(store, now.timestamp()),
                    "count": jobs.len(),
                    "jobs": jobs,
                }))
            }
            "create" => {
                let delivery = match deliver? {
                    Some(d) => d,
                    None => Delivery {
                        chats: self.here().cloned().into_iter().collect(),
                        all: false,
                    },
                };
                let mut chats = delivery.chats.into_iter();
                let job = ops::create_checked(
                    &ctx,
                    Spec {
                        name: text("name").map(String::from),
                        prompt: text("prompt").unwrap_or("").to_string(),
                        schedule: text("schedule").unwrap_or("").to_string(),
                        deliver: chats.next(),
                        deliver_more: chats.collect(),
                        deliver_all: delivery.all,
                        origin: Some(self.origin.label()),
                        repeat,
                        catch_up,
                        paused: false,
                        created_session: Some(self.session.clone()),
                        settings: settings_from(args)?,
                    },
                    self.host.as_deref(),
                )?;
                if let Some(wake) = &self.wake {
                    wake.notify_one();
                }
                let note = if job.settings.script.is_some() {
                    "A script job runs its command without the model, unattended, under the same \
                     approval rules as a shell command (auto mode runs it and logs it; \
                     dangerous commands are always refused). Its output is what gets \
                     delivered; empty output sends nothing."
                } else {
                    "Each run is a fresh conversation with no memory of this chat. It runs \
                     unattended: tools that need approval are refused unless the approval mode \
                     is auto (dangerous commands always are), and it cannot ask questions. Its \
                     final answer is what gets delivered."
                };
                Ok(json!({
                    "created": shown(&job),
                    "scheduler": Self::scheduler_note(store, now.timestamp()),
                    "note": note,
                }))
            }
            "update" => {
                let mut changes = changes_from(args)?;
                changes.name = text("name").map(String::from);
                changes.prompt = text("prompt").map(String::from);
                changes.schedule = text("schedule").filter(|s| !s.is_empty()).map(String::from);
                changes.deliver_list = deliver?.map(|d| d.stored());
                changes.repeat = match args.get("repeat") {
                    Some(Value::Null) => Some(None),
                    Some(v) => v.as_i64().map(Some),
                    None => None,
                };
                changes.catch_up = catch_up;
                let job = ops::update_checked(&ctx, job_ref()?, changes, self.host.as_deref())?;
                if let Some(wake) = &self.wake {
                    wake.notify_one();
                }
                Ok(json!({ "updated": shown(&job) }))
            }
            "pause" => Ok(json!({ "paused": shown(&ops::pause(&ctx, job_ref()?)?) })),
            "resume" => {
                let job = ops::resume(&ctx, job_ref()?)?;
                if let Some(wake) = &self.wake {
                    wake.notify_one();
                }
                Ok(json!({ "resumed": shown(&job) }))
            }
            "remove" => {
                let job = ops::remove(&ctx, job_ref()?)?;
                Ok(json!({ "removed": {"id": job.id, "name": job.name} }))
            }
            "run" => {
                let job = ops::run_now(&ctx, job_ref()?)?;
                let note = match &self.wake {
                    Some(wake) => {
                        wake.notify_one();
                        "It starts now; the result goes where the job delivers.".to_string()
                    }
                    None => match Self::scheduler_note(store, now.timestamp()).as_str() {
                        Some("running") => {
                            "The scheduler picks it up within a minute; the result goes where \
                             the job delivers."
                                .to_string()
                        }
                        _ => "It is due now, but no scheduler is running: it runs when \
                              `casper gateway serve` starts."
                            .to_string(),
                    },
                };
                Ok(json!({ "queued": shown(&job), "note": note }))
            }
            "" => {
                Err("action is required: create, list, update, pause, resume, remove or run".into())
            }
            other => Err(format!(
                "unknown action `{other}`: create, list, update, pause, resume, remove or run"
            )),
        }
    }
}

#[async_trait]
impl Tool for CronTool {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "cronjob".into(),
            description: format!(
                "Scheduled jobs: a prompt Casper runs on a schedule, unattended, with its tools; \
                 the final answer is delivered to a chat. Always `list` before changing a job; \
                 never guess ids. Prefer updating a job to creating a near-duplicate. \
                 schedule: a cron expression (`0 9 * * 1-5`), days and a time (`every day at \
                 9am`, `weekdays at 8:30`, `every monday 9am`), an interval (`every 30m`, \
                 `30m`, `every 2 hours`), or one time (`in 20 minutes`, `tomorrow at 9am`, \
                 `2026-12-01 09:00`); local times are in {tz} unless the job sets timezone. \
                 Each run is a fresh conversation that knows nothing of this chat, so the prompt \
                 must say everything (what to check, where, what to report). Runs cannot ask \
                 questions; tools that need approval are refused unless the approval mode is \
                 auto, and dangerous commands always are. If a run has nothing worth reporting \
                 it can answer exactly [SILENT] and nothing is sent; a run that failed answers \
                 [CRON_FAILURE] first, then why. deliver: `origin` (this chat, the default \
                 here), `none` (store only), `all` (every home channel), a platform (its home \
                 channel) or `platform:chat_id`, several separated by commas. repeat: stop \
                 after that many runs. catch_up (default true): after Casper was not running, \
                 still run a missed job once; false skips runs later than grace_minutes. \
                 Optional per job: skills (loaded for the run), model (`model` or \
                 `provider:model`), reasoning, workdir (a folder in the workspace), timezone, \
                 toolsets (e.g. `web,files`), wrap (false: deliver the answer without the \
                 header and footer), context_from (a job whose last result is put before the \
                 prompt; `self` for the job's own last result), check (a shell command run \
                 first: exit 0 wakes the model with its output as context, exit 1 or a last \
                 line {{\"wake\": false}} skips the run quietly), script (a shell command run \
                 instead of the model; its output is delivered).",
                tz = self.tz.name()
            ),
            parameters: json!({
                "type": "object",
                "properties": {
                    "action": {
                        "type": "string",
                        "enum": ["create", "list", "update", "pause", "resume", "remove", "run"]
                    },
                    "job_id": {"type": "string", "description": "The job's id (or its exact name); every action but create and list"},
                    "name": {"type": "string", "description": "A short name (default: the prompt's first words)"},
                    "prompt": {"type": "string", "description": "What to do each run, self-contained"},
                    "schedule": {"type": "string", "description": "When to run (see above)"},
                    "deliver": {"type": "string", "description": "origin, none, all, a platform, or platform:chat_id; several separated by commas"},
                    "repeat": {"type": ["integer", "null"], "description": "Stop after this many runs; null removes the limit (update)"},
                    "catch_up": {"type": "boolean"},
                    "skills": {"type": ["array", "string", "null"], "items": {"type": "string"}, "description": "Skills loaded in full for each run"},
                    "model": {"type": ["string", "null"], "description": "model or provider:model for the runs (default: cron_model, else the main model)"},
                    "reasoning": {"type": ["string", "null"], "enum": ["none", "minimal", "low", "medium", "high", "xhigh", "max", null]},
                    "workdir": {"type": ["string", "null"], "description": "The folder runs work in (relative to the workspace)"},
                    "timezone": {"type": ["string", "null"], "description": "IANA zone for the schedule's local times"},
                    "grace_minutes": {"type": ["integer", "null"], "description": "With catch_up false: how late a missed run may still start"},
                    "toolsets": {"type": ["string", "null"], "description": "Tools for the runs, e.g. web,files or -bash"},
                    "wrap": {"type": ["boolean", "string", "null"], "description": "false: deliver the answer alone (no header or footer); null: the default"},
                    "context_from": {"type": ["string", "null"], "description": "A job id whose last result goes before the prompt, or self"},
                    "check": {"type": ["string", "null"], "description": "Shell command run before the model; exit 1 or {\"wake\": false} skips the run"},
                    "script": {"type": ["string", "null"], "description": "Shell command run instead of the model; its output is the result"}
                },
                "required": ["action"],
                "additionalProperties": false
            }),
            needs_approval: true,
        }
    }

    async fn run(&self, args: Value, ctx: &ToolContext) -> Result<ToolOutput, ToolError> {
        if ctx.depth > 0 {
            return Ok(ToolOutput::error(
                json!({"error": "scheduled jobs are managed by the main conversation, not by helpers"})
                    .to_string(),
            ));
        }
        // Before the store is locked: checking a chat reads the store.
        let deliver = self.deliver(args.get("deliver").and_then(Value::as_str));
        let store = self
            .store
            .lock()
            .map_err(|_| ToolError::Failed("session store poisoned".into()))?;
        Ok(match self.act(&store, &args, deliver) {
            Ok(value) => ToolOutput::ok(value.to_string()),
            Err(message) => ToolOutput::error(json!({ "error": message }).to_string()),
        })
    }
}
