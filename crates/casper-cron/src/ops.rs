//! Creating and changing jobs: one set of rules for the `cronjob` tool,
//! `casper cron` and the `!cron` chat command.

use crate::schedule::{Schedule, human_duration, local_time};
use crate::scheduler::{Limits, Target, deliver_entries};
use casper_state::{Job, JobSettings, NewJob, Store};
use chrono::{DateTime, TimeZone, Utc};
use chrono_tz::Tz;
use serde_json::{Value, json};

/// Longest prompt a job may have.
pub const MAX_PROMPT_CHARS: usize = 8_000;
const MAX_NAME_CHARS: usize = 80;
/// Longest script or check command.
pub const MAX_COMMAND_CHARS: usize = 4_000;
/// Skills a job may load.
const MAX_SKILLS: usize = 10;
/// Reasoning efforts a job may ask for.
/// The levels a job takes (the same as `--reasoning` and `reasoning_effort`).
pub const REASONING: [&str; 7] = ["none", "minimal", "low", "medium", "high", "xhigh", "max"];

/// What only the host can check about a job's settings: the folder is
/// there and within reach, the skills exist, the model's provider is
/// configured. The CLI implements it; without one only the form is checked
/// (the scheduler's preflight checks the rest before each run).
pub trait HostChecks: Send + Sync {
    /// The folder as the run will use it (absolute), or why not.
    fn workdir(&self, dir: &str) -> Result<String, String>;
    fn skill(&self, name: &str) -> Result<(), String>;
    fn model(&self, spec: &str) -> Result<(), String>;
}

/// What the rules need: the store, the time, the zone and the limits.
pub struct Ctx<'a> {
    pub store: &'a Store,
    pub now: DateTime<Utc>,
    pub tz: Tz,
    pub limits: Limits,
}

/// A new job.
#[derive(Debug, Clone, Default)]
pub struct Spec {
    pub name: Option<String>,
    pub prompt: String,
    pub schedule: String,
    /// Where results go; `None` stores them only.
    pub deliver: Option<Target>,
    /// Where it was created (`telegram:5`, `tui`, `cli`).
    pub origin: Option<String>,
    /// Stop after this many runs.
    pub repeat: Option<i64>,
    pub catch_up: Option<bool>,
    pub paused: bool,
    pub created_session: Option<String>,
    /// Skills, model, folder, zone, scripts… (see [`JobSettings`]).
    pub settings: JobSettings,
    /// Deliver to every home channel too (`all`), besides `deliver`.
    pub deliver_all: bool,
    /// More chats to deliver to, after `deliver`.
    pub deliver_more: Vec<Target>,
}

/// Changes to a job; `None` leaves a field as it is, `Some(None)` clears
/// it (back to the global setting).
#[derive(Debug, Clone, Default)]
pub struct Changes {
    pub name: Option<String>,
    pub prompt: Option<String>,
    pub schedule: Option<String>,
    pub deliver: Option<Option<Target>>,
    /// The whole `deliver` list as stored (`telegram:5,discord:7`, `all`),
    /// instead of `deliver`.
    pub deliver_list: Option<Option<String>>,
    /// `Some(None)` removes the run limit.
    pub repeat: Option<Option<i64>>,
    pub catch_up: Option<bool>,
    pub skills: Option<Vec<String>>,
    pub model: Option<Option<String>>,
    pub reasoning: Option<Option<String>>,
    pub workdir: Option<Option<String>>,
    pub timezone: Option<Option<String>>,
    pub grace_secs: Option<Option<i64>>,
    pub toolsets: Option<Option<String>>,
    pub script: Option<Option<String>>,
    pub check: Option<Option<String>>,
    pub context_from: Option<Option<String>>,
    pub wrap: Option<Option<bool>>,
}

/// A script or check command: plain text a person can read in full.
pub fn check_command(what: &str, command: &str) -> Result<String, String> {
    let command = command.trim();
    if command.is_empty() {
        return Err(format!("the {what} is empty"));
    }
    if command.chars().count() > MAX_COMMAND_CHARS {
        return Err(format!(
            "the {what} is longer than {MAX_COMMAND_CHARS} characters; put it in a file in the \
             workspace and run that"
        ));
    }
    if command.chars().any(|c| hidden_char(c) && c != '\n') {
        return Err(format!(
            "the {what} contains invisible or control characters; write it in plain text"
        ));
    }
    Ok(command.to_string())
}

fn plain(what: &str, value: &str, max: usize) -> Result<String, String> {
    let value = value.trim();
    if value.is_empty() {
        return Err(format!("{what} is empty"));
    }
    if value.chars().count() > max || value.chars().any(hidden_char) {
        return Err(format!("{what} `{value}` is not usable here"));
    }
    Ok(value.to_string())
}

/// Check a job's settings and put them in their stored form (`self` and
/// names in `context_from` become ids). `own` is the job's id when it
/// exists already.
pub fn check_settings(
    store: &Store,
    settings: &mut JobSettings,
    own: Option<&str>,
    host: Option<&dyn HostChecks>,
) -> Result<(), String> {
    let mut skills = Vec::new();
    for name in &settings.skills {
        let name = name.trim();
        if name.is_empty() {
            continue;
        }
        if name.len() > 64
            || !name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '/'))
        {
            return Err(format!("`{name}` is not a skill name"));
        }
        if let Some(host) = host {
            host.skill(name)?;
        }
        if !skills.iter().any(|s: &String| s == name) {
            skills.push(name.to_string());
        }
    }
    if skills.len() > MAX_SKILLS {
        return Err(format!("a job loads at most {MAX_SKILLS} skills"));
    }
    settings.skills = skills;
    if let Some(model) = settings.model.take().filter(|m| !m.trim().is_empty()) {
        let model = plain("the model", &model, 200)?;
        if model.chars().any(char::is_whitespace) {
            return Err(format!(
                "the model `{model}` has spaces; write `model` or `provider:model`"
            ));
        }
        if let Some(host) = host {
            host.model(&model)?;
        }
        settings.model = Some(model);
    }
    if let Some(level) = settings.reasoning.take().filter(|r| !r.trim().is_empty()) {
        // The parser every other surface uses: the same levels, stored by
        // their usual name.
        let Some(effort) = casper_core::ReasoningEffort::parse(&level) else {
            return Err(format!(
                "reasoning `{}` is not one of {}",
                level.trim(),
                REASONING.join(", ")
            ));
        };
        settings.reasoning = Some(effort.as_str().to_string());
    }
    if let Some(dir) = settings.workdir.take().filter(|d| !d.trim().is_empty()) {
        let dir = plain("the working folder", &dir, 4096)?;
        settings.workdir = Some(match host {
            Some(host) => host.workdir(&dir)?,
            None => dir,
        });
    }
    if let Some(zone) = settings.timezone.take().filter(|z| !z.trim().is_empty()) {
        let tz = crate::zone::zone(Some(&zone))?;
        settings.timezone = Some(tz.name().to_string());
    }
    if let Some(grace) = settings.grace_secs
        && !(0..=86_400).contains(&grace)
    {
        return Err("grace is from 0 to 1440 minutes".into());
    }
    if let Some(spec) = settings.toolsets.take().filter(|t| !t.trim().is_empty()) {
        settings.toolsets = Some(plain("the toolsets", &spec, 500)?);
    }
    if let Some(script) = settings.script.take().filter(|s| !s.trim().is_empty()) {
        settings.script = Some(check_command("script", &script)?);
    }
    if let Some(check) = settings.check.take().filter(|s| !s.trim().is_empty()) {
        settings.check = Some(check_command("check", &check)?);
    }
    if let Some(source) = settings
        .context_from
        .take()
        .filter(|s| !s.trim().is_empty())
    {
        let source = source.trim();
        settings.context_from = Some(if source.eq_ignore_ascii_case("self") {
            "self".into()
        } else {
            let job = resolve(store, source)?;
            if Some(job.id.as_str()) == own {
                "self".into()
            } else {
                job.id
            }
        });
    }
    Ok(())
}

/// Characters that hide or reorder text (zero-width, bidi overrides): a
/// prompt with them could show the person approving it something other
/// than what runs.
fn hidden_char(c: char) -> bool {
    matches!(
        c,
        '\u{200b}'..='\u{200f}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{2069}'
            | '\u{feff}'
    ) || (c.is_control() && c != '\n' && c != '\t')
}

pub fn check_prompt(prompt: &str) -> Result<String, String> {
    let prompt = prompt.trim();
    if prompt.is_empty() {
        return Err("a job needs a prompt: what to do each time it runs".into());
    }
    if prompt.chars().count() > MAX_PROMPT_CHARS {
        return Err(format!(
            "the prompt is longer than {MAX_PROMPT_CHARS} characters; put the details in a file \
             in the workspace and have the prompt read it"
        ));
    }
    if prompt.chars().any(hidden_char) {
        return Err(
            "the prompt contains invisible or control characters; write it in plain text".into(),
        );
    }
    Ok(prompt.to_string())
}

fn check_name(name: &str) -> Result<String, String> {
    let name = name.split_whitespace().collect::<Vec<_>>().join(" ");
    if name.is_empty() {
        return Err("the name is empty".into());
    }
    if name.chars().any(hidden_char) {
        return Err("the name contains invisible or control characters".into());
    }
    Ok(name.chars().take(MAX_NAME_CHARS).collect())
}

/// A name from the prompt's first words.
fn name_from(prompt: &str) -> String {
    let words: Vec<&str> = prompt.split_whitespace().take(6).collect();
    let mut name = words.join(" ");
    if name.chars().count() > 40 {
        name = name.chars().take(40).collect::<String>() + "…";
    }
    name
}

/// A schedule the limits allow, read in `tz`, with its first run.
fn checked_schedule(
    ctx: &Ctx,
    tz: Tz,
    text: &str,
) -> Result<(Schedule, Option<DateTime<Utc>>), String> {
    let schedule = Schedule::parse(text, ctx.now, tz)?;
    if let Schedule::Once(at) = &schedule
        && *at < ctx.now - chrono::Duration::seconds(crate::schedule::PAST_TOLERANCE_SECS)
    {
        return Err(format!("{} is in the past", local_time(*at, tz)));
    }
    if let Some(gap) = schedule.shortest_gap(ctx.now, tz)
        && gap < ctx.limits.min_interval
    {
        return Err(format!(
            "`{text}` would run every {}; the shortest allowed is {} (cron_min_interval)",
            human_duration(gap),
            human_duration(ctx.limits.min_interval)
        ));
    }
    let first = schedule.first(ctx.now, tz);
    if first.is_none() {
        return Err(format!("`{text}` never comes in the next years"));
    }
    Ok((schedule, first))
}

fn check_repeat(repeat: i64) -> Result<i64, String> {
    if repeat < 1 {
        Err("repeat is the number of runs before the job stops: 1 or more".into())
    } else {
        Ok(repeat.min(100_000))
    }
}

/// A fresh job id: `j` and six hex digits.
fn new_id(store: &Store) -> Result<String, String> {
    for _ in 0..20 {
        let raw = uuid::Uuid::new_v4().simple().to_string();
        let id = format!("j{}", &raw[..6]);
        if store.job(&id).map_err(|e| e.to_string())?.is_none() {
            return Ok(id);
        }
    }
    Err("could not find a free job id".into())
}

/// The stored `deliver` for a first target, more targets and `all`.
fn deliver_text(first: Option<&Target>, more: &[Target], all: bool) -> Option<String> {
    let mut entries: Vec<String> = first
        .into_iter()
        .chain(more)
        .map(Target::to_string)
        .collect();
    entries.dedup();
    if all {
        entries.push("all".into());
    }
    (!entries.is_empty()).then(|| entries.join(","))
}

pub fn create(ctx: &Ctx, spec: Spec) -> Result<Job, String> {
    create_checked(ctx, spec, None)
}

/// [`create`], with the checks only the host can make.
pub fn create_checked(
    ctx: &Ctx,
    mut spec: Spec,
    host: Option<&dyn HostChecks>,
) -> Result<Job, String> {
    let count = ctx.store.job_count().map_err(|e| e.to_string())?;
    if count >= ctx.limits.max_jobs {
        return Err(format!(
            "there are already {count} jobs, the most allowed (cron_max_jobs); remove one first"
        ));
    }
    check_settings(ctx.store, &mut spec.settings, None, host)?;
    // A script job runs a command, not a prompt: its prompt may be empty
    // (it is shown as the script).
    let prompt = match (&spec.settings.script, spec.prompt.trim().is_empty()) {
        (Some(script), true) => format!("(script) {script}"),
        _ => check_prompt(&spec.prompt)?,
    };
    let tz = crate::zone::zone_or(spec.settings.timezone.as_deref(), ctx.tz);
    let (schedule, first) = checked_schedule(ctx, tz, &spec.schedule)?;
    let name = match spec
        .name
        .as_deref()
        .map(str::trim)
        .filter(|n| !n.is_empty())
    {
        Some(n) => check_name(n)?,
        None => name_from(&prompt),
    };
    let max_runs = spec.repeat.map(check_repeat).transpose()?;
    let id = new_id(ctx.store)?;
    ctx.store
        .insert_job_with(
            &NewJob {
                id: id.clone(),
                name,
                prompt,
                schedule: schedule.canonical(),
                origin: spec.origin,
                deliver: deliver_text(spec.deliver.as_ref(), &spec.deliver_more, spec.deliver_all),
                next_run: first.map(|t| t.timestamp()),
                max_runs,
                catch_up: spec.catch_up.unwrap_or(true),
                enabled: !spec.paused,
                created_session: spec.created_session,
            },
            &spec.settings,
        )
        .map_err(|e| e.to_string())?;
    ctx.store
        .job(&id)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "the job vanished after it was saved".into())
}

/// The job a reference names (id, or a name that is not ambiguous).
pub fn resolve(store: &Store, reference: &str) -> Result<Job, String> {
    let reference = reference.trim();
    if reference.is_empty() {
        return Err("name the job: its id (from the list) or its name".into());
    }
    let mut found = store.find_jobs(reference).map_err(|e| e.to_string())?;
    match found.len() {
        0 => Err(format!(
            "no job `{reference}`; list the jobs to see their ids"
        )),
        1 => Ok(found.remove(0)),
        _ => Err(format!(
            "`{reference}` names several jobs ({}); use the id",
            found
                .iter()
                .map(|j| j.id.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        )),
    }
}

pub fn update(ctx: &Ctx, reference: &str, changes: Changes) -> Result<Job, String> {
    update_checked(ctx, reference, changes, None)
}

/// [`update`], with the checks only the host can make.
pub fn update_checked(
    ctx: &Ctx,
    reference: &str,
    changes: Changes,
    host: Option<&dyn HostChecks>,
) -> Result<Job, String> {
    let mut job = resolve(ctx.store, reference)?;
    if let Some(name) = changes
        .name
        .as_deref()
        .map(str::trim)
        .filter(|n| !n.is_empty())
    {
        job.name = check_name(name)?;
    }
    let mut settings = job.settings.clone();
    let before_zone = settings.timezone.clone();
    if let Some(skills) = changes.skills {
        settings.skills = skills;
    }
    macro_rules! set {
        ($field:ident) => {
            if let Some(value) = changes.$field {
                settings.$field = value;
            }
        };
    }
    set!(model);
    set!(reasoning);
    set!(workdir);
    set!(timezone);
    set!(grace_secs);
    set!(toolsets);
    set!(script);
    set!(check);
    set!(context_from);
    set!(wrap);
    // Every setting is checked again: a skill removed since, say, is
    // reported now rather than at the next run.
    let mut fresh = settings.clone();
    check_settings(ctx.store, &mut fresh, Some(&job.id), host)?;
    job.settings = fresh;
    if let Some(prompt) = &changes.prompt {
        job.prompt = match (&job.settings.script, prompt.trim().is_empty()) {
            (Some(script), true) => format!("(script) {script}"),
            _ => check_prompt(prompt)?,
        };
    }
    let tz = crate::zone::zone_or(job.settings.timezone.as_deref(), ctx.tz);
    if let Some(text) = &changes.schedule {
        let (schedule, first) = checked_schedule(ctx, tz, text)?;
        job.schedule = schedule.canonical();
        job.next_run = first.map(|t| t.timestamp());
    } else if job.settings.timezone != before_zone
        && job.next_run.is_some()
        && let Ok(schedule) = Schedule::parse(&job.schedule, ctx.now, tz)
        && schedule.is_recurring()
    {
        // Another zone: the local times move.
        job.next_run = schedule.first(ctx.now, tz).map(|t| t.timestamp());
    }
    if let Some(deliver) = changes.deliver {
        job.deliver = deliver.map(|t| t.to_string());
    }
    if let Some(list) = changes.deliver_list {
        job.deliver = list.filter(|l| !deliver_entries(l).is_empty());
    }
    if let Some(repeat) = changes.repeat {
        job.max_runs = repeat.map(check_repeat).transpose()?;
        // More runs allowed again: a finished recurring job resumes.
        if job.next_run.is_none()
            && job.max_runs.is_none_or(|m| job.run_count < m)
            && let Ok(schedule) = Schedule::parse(&job.schedule, ctx.now, tz)
            && schedule.is_recurring()
        {
            job.next_run = schedule.first(ctx.now, tz).map(|t| t.timestamp());
        }
    }
    if let Some(catch_up) = changes.catch_up {
        job.catch_up = catch_up;
    }
    ctx.store.update_job(&job).map_err(|e| e.to_string())?;
    resolve(ctx.store, &job.id)
}

pub fn pause(ctx: &Ctx, reference: &str) -> Result<Job, String> {
    let mut job = resolve(ctx.store, reference)?;
    job.enabled = false;
    ctx.store.update_job(&job).map_err(|e| e.to_string())?;
    resolve(ctx.store, &job.id)
}

/// Resume a paused job: it continues from now (occurrences that fell due
/// while it was paused are not run); a one-time job whose time passed
/// while paused runs at once.
pub fn resume(ctx: &Ctx, reference: &str) -> Result<Job, String> {
    let mut job = resolve(ctx.store, reference)?;
    if job.enabled {
        return Ok(job);
    }
    job.enabled = true;
    let tz = crate::zone::zone_or(job.settings.timezone.as_deref(), ctx.tz);
    let schedule = Schedule::parse(&job.schedule, ctx.now, tz)?;
    let limit_reached = job.max_runs.is_some_and(|m| job.run_count >= m);
    job.next_run = match &schedule {
        _ if limit_reached => None,
        Schedule::Once(_) if job.run_count > 0 => None,
        s => s.first(ctx.now, tz).map(|t| t.timestamp()),
    };
    ctx.store.update_job(&job).map_err(|e| e.to_string())?;
    resolve(ctx.store, &job.id)
}

/// Pause every job; returns how many were running on a schedule.
pub fn pause_all(ctx: &Ctx) -> Result<usize, String> {
    ctx.store.pause_all_jobs().map_err(|e| e.to_string())
}

/// Resume every paused job (each from now, as [`resume`] does); returns
/// the jobs resumed.
pub fn resume_all(ctx: &Ctx) -> Result<Vec<Job>, String> {
    let paused: Vec<Job> = ctx
        .store
        .jobs()
        .map_err(|e| e.to_string())?
        .into_iter()
        .filter(|j| !j.enabled)
        .collect();
    let mut resumed = Vec::new();
    for job in paused {
        resumed.push(resume(ctx, &job.id)?);
    }
    Ok(resumed)
}

/// Ask the scheduler to stop the job's run in flight (it notices within a
/// second or two, also from another process).
pub fn cancel(ctx: &Ctx, reference: &str) -> Result<Job, String> {
    let job = resolve(ctx.store, reference)?;
    if job.running_since.is_none() {
        return Err(format!("job {} is not running right now", job.id));
    }
    ctx.store
        .request_job_cancel(&job.id)
        .map_err(|e| e.to_string())?;
    resolve(ctx.store, &job.id)
}

/// The scheduler's state for people: heartbeat, the next runs, what is
/// running, failing or blocked. `stale` is how old a heartbeat may be.
pub fn status_lines(ctx: &Ctx, stale: i64) -> Vec<String> {
    status_lines_for(ctx, stale, &|_| true)
}

/// [`status_lines`] about the jobs `show` picks only (a chat's own).
pub fn status_lines_for(ctx: &Ctx, stale: i64, show: &dyn Fn(&Job) -> bool) -> Vec<String> {
    let mut out = Vec::new();
    let now = ctx.now.timestamp();
    out.push(match ctx.store.last_scheduler_heartbeat().ok().flatten() {
        Some(beat) if now - beat <= stale => format!(
            "Scheduler: running (last check {} ago).",
            human_duration(now - beat)
        ),
        Some(beat) => format!(
            "Scheduler: not running — no check for {}; jobs run only while `casper gateway \
                 serve` runs.",
            human_duration(now - beat)
        ),
        None => "Scheduler: has never run; jobs run only while `casper gateway serve` runs.".into(),
    });
    let jobs: Vec<Job> = ctx
        .store
        .jobs()
        .unwrap_or_default()
        .into_iter()
        .filter(|j| show(j))
        .collect();
    let paused = jobs.iter().filter(|j| !j.enabled).count();
    out.push(format!(
        "Jobs: {} ({} scheduled, {paused} paused), time zone {}.",
        jobs.len(),
        jobs.iter().filter(|j| j.state() == "scheduled").count(),
        ctx.tz
    ));
    let running: Vec<&Job> = jobs.iter().filter(|j| j.running_since.is_some()).collect();
    for job in &running {
        out.push(format!(
            "Running: {} {} (since {}){}",
            job.id,
            job.name,
            when(job.running_since, ctx.tz).unwrap_or_default(),
            if job.cancel_requested {
                ", cancel requested"
            } else {
                ""
            }
        ));
    }
    let mut next: Vec<&Job> = jobs
        .iter()
        .filter(|j| j.enabled && j.next_run.is_some())
        .collect();
    next.sort_by_key(|j| j.next_run);
    if !next.is_empty() {
        out.push("Next runs:".into());
        for job in next.iter().take(5) {
            out.push(format!(
                "  {}  {} {}",
                when(job.next_run, job_tz(job, ctx.tz)).unwrap_or_default(),
                job.id,
                job.name
            ));
        }
    }
    for job in jobs.iter().filter(|j| j.retry_at.is_some()) {
        out.push(format!(
            "Re-run planned: {} {} at {} (its provider was unreachable; re-run {} of 3)",
            job.id,
            job.name,
            when(job.retry_at, ctx.tz).unwrap_or_default(),
            job.retry_attempt
        ));
    }
    let troubled: Vec<&Job> = jobs
        .iter()
        .filter(|j| {
            j.fail_streak > 0
                || matches!(
                    j.last_status.as_deref(),
                    Some("blocked_config" | "delivery_failed")
                )
        })
        .collect();
    if troubled.is_empty() {
        out.push("Failures: none.".into());
    } else {
        out.push("Failures:".into());
        for job in troubled {
            let what = match job.last_status.as_deref() {
                Some("blocked_config") => "blocked: the configuration lacks what it needs",
                Some("delivery_failed") => "its result reached no chat",
                Some("timeout") => "stopped at the time limit",
                _ => "failed",
            };
            let streak = if job.fail_streak > 1 {
                format!(" ({} runs in a row)", job.fail_streak)
            } else {
                String::new()
            };
            out.push(format!(
                "  {} {} — {what}{streak}, last run {}",
                job.id,
                job.name,
                when(job.last_run, ctx.tz).unwrap_or_else(|| "never".into())
            ));
        }
    }
    out
}

fn job_tz(job: &Job, default: Tz) -> Tz {
    crate::zone::zone_or(job.settings.timezone.as_deref(), default)
}

pub fn remove(ctx: &Ctx, reference: &str) -> Result<Job, String> {
    let job = resolve(ctx.store, reference)?;
    ctx.store.delete_job(&job.id).map_err(|e| e.to_string())?;
    Ok(job)
}

/// Make a job due now (the scheduler runs it at its next check). Its
/// schedule continues after this run.
pub fn run_now(ctx: &Ctx, reference: &str) -> Result<Job, String> {
    let mut job = resolve(ctx.store, reference)?;
    if job.running_since.is_some() {
        return Err(format!("job {} is running right now", job.id));
    }
    if !job.enabled {
        return Err(format!("job {} is paused; resume it first", job.id));
    }
    job.next_run = Some(ctx.now.timestamp());
    ctx.store.update_job(&job).map_err(|e| e.to_string())?;
    resolve(ctx.store, &job.id)
}

fn when(secs: Option<i64>, tz: Tz) -> Option<String> {
    secs.and_then(|s| Utc.timestamp_opt(s, 0).single())
        .map(|t| local_time(t, tz))
}

/// How a job's schedule reads, or the raw text when it no longer parses.
pub fn schedule_text(job: &Job, now: DateTime<Utc>, tz: Tz) -> String {
    let tz = job_tz(job, tz);
    Schedule::parse(&job.schedule, now, tz)
        .map(|s| s.describe(tz))
        .unwrap_or_else(|_| job.schedule.clone())
}

/// A job's settings that differ from the defaults, one `key: value` each.
pub fn settings_lines(job: &Job) -> Vec<String> {
    let s = &job.settings;
    let mut out = Vec::new();
    if !s.skills.is_empty() {
        out.push(format!("skills: {}", s.skills.join(", ")));
    }
    let pairs = [
        ("model", &s.model),
        ("reasoning", &s.reasoning),
        ("workdir", &s.workdir),
        ("timezone", &s.timezone),
        ("toolsets", &s.toolsets),
        ("context_from", &s.context_from),
        ("check", &s.check),
        ("script", &s.script),
    ];
    for (key, value) in pairs {
        if let Some(value) = value {
            out.push(format!("{key}: {value}"));
        }
    }
    if let Some(grace) = s.grace_secs {
        out.push(format!("grace: {}", human_duration(grace)));
    }
    if let Some(wrap) = s.wrap {
        out.push(format!("wrap: {}", if wrap { "on" } else { "off" }));
    }
    out
}

/// A job for the model.
pub fn to_json(job: &Job, now: DateTime<Utc>, tz: Tz) -> Value {
    let zone = job_tz(job, tz);
    let s = &job.settings;
    let mut value = json!({
        "id": job.id,
        "name": job.name,
        "schedule": schedule_text(job, now, tz),
        "state": job.state(),
        "next_run": when(job.next_run, zone),
        "deliver": job.deliver.clone().unwrap_or_else(|| "stored only (no chat)".into()),
        "created_in": job.origin,
        "runs": job.run_count,
        "repeat": job.max_runs,
        "catch_up": job.catch_up,
        "last_run": when(job.last_run, zone),
        "last_status": job.last_status,
        "prompt": job.prompt,
    });
    let extra = json!({
        "skills": (!s.skills.is_empty()).then(|| s.skills.clone()),
        "model": s.model,
        "reasoning": s.reasoning,
        "workdir": s.workdir,
        "timezone": s.timezone,
        "grace_minutes": s.grace_secs.map(|g| g / 60),
        "toolsets": s.toolsets,
        "script": s.script,
        "check": s.check,
        "context_from": s.context_from,
        "wrap": s.wrap,
        "failing_runs_in_a_row": (job.fail_streak > 0).then_some(job.fail_streak),
        "rerun_at": when(job.retry_at, zone),
    });
    if let (Some(map), Value::Object(more)) = (value.as_object_mut(), extra) {
        for (k, v) in more {
            if !v.is_null() {
                map.insert(k, v);
            }
        }
    }
    value
}

/// A job on one line, for terminals and chats.
pub fn line(job: &Job, now: DateTime<Utc>, tz: Tz) -> String {
    let next = match job.state() {
        "scheduled" => format!(
            "next {}",
            when(job.next_run, job_tz(job, tz)).unwrap_or_default()
        ),
        state => state.to_string(),
    };
    let next = match job.last_status.as_deref() {
        Some(s @ ("blocked_config" | "delivery_failed")) => format!("{next} [{s}]"),
        _ if job.fail_streak > 0 => format!("{next} [failing]"),
        _ => next,
    };
    let next = if job.settings.script.is_some() {
        format!("{next} (script)")
    } else {
        next
    };
    let deliver = job
        .deliver
        .as_deref()
        .map(|d| format!(" → {d}"))
        .unwrap_or_else(|| " → stored".into());
    format!(
        "{}  {} — {}; {next}{deliver}",
        job.id,
        job.name,
        schedule_text(job, now, tz)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ctx<'a>(store: &'a Store, now: &str) -> Ctx<'a> {
        Ctx {
            store,
            now: DateTime::parse_from_rfc3339(now)
                .unwrap()
                .with_timezone(&Utc),
            tz: "Europe/Berlin".parse().unwrap(),
            limits: Limits {
                max_jobs: 3,
                ..Limits::default()
            },
        }
    }

    fn spec(schedule: &str) -> Spec {
        Spec {
            prompt: "Summarise the news about Rust".into(),
            schedule: schedule.into(),
            ..Default::default()
        }
    }

    #[test]
    fn every_reasoning_level_is_taken_and_stored_by_its_usual_name() {
        let store = Store::in_memory().unwrap();
        for (given, stored) in [
            ("max", "max"),
            ("minimal", "minimal"),
            (" XHigh ", "xhigh"),
            ("none", "none"),
        ] {
            let mut settings = JobSettings {
                reasoning: Some(given.into()),
                ..Default::default()
            };
            check_settings(&store, &mut settings, None, None).unwrap();
            assert_eq!(settings.reasoning.as_deref(), Some(stored), "{given}");
        }
        let mut bad = JobSettings {
            reasoning: Some("bogus".into()),
            ..Default::default()
        };
        let err = check_settings(&store, &mut bad, None, None).unwrap_err();
        assert!(err.contains("minimal") && err.contains("max"), "{err}");
    }

    #[test]
    fn limits_and_checks_apply_to_new_jobs() {
        let store = Store::in_memory().unwrap();
        let c = ctx(&store, "2026-11-23T10:00:00Z");
        let job = create(&c, spec("every day at 9am")).unwrap();
        assert!(job.id.starts_with('j') && job.id.len() == 7, "{}", job.id);
        assert_eq!(job.name, "Summarise the news about Rust");
        assert_eq!(job.schedule, "every day at 9am");
        assert_eq!(
            job.next_run,
            Some(
                DateTime::parse_from_rfc3339("2026-11-24T08:00:00Z")
                    .unwrap()
                    .timestamp()
            )
        );
        // The shortest gap allowed is one minute by default.
        assert_eq!(Limits::default().min_interval, 60);
        let err = create(&c, spec("every 30s")).unwrap_err();
        assert!(err.contains("cron_min_interval"), "{err}");
        let err = create(&c, spec("*/1 * * * * ")).map(|j| j.id);
        assert!(err.is_ok(), "every minute is allowed: {err:?}");
        remove(&c, &err.unwrap()).unwrap();
        let err = create(&c, spec("2026-11-01 09:00")).unwrap_err();
        assert!(err.contains("in the past"), "{err}");
        let mut hidden = spec("every 1h");
        hidden.prompt = "do this\u{202e}gnihtemos".into();
        assert!(create(&c, hidden).unwrap_err().contains("invisible"));
        let mut empty = spec("every 1h");
        empty.prompt = "  ".into();
        assert!(create(&c, empty).is_err());
        let mut zero = spec("every 1h");
        zero.repeat = Some(0);
        assert!(create(&c, zero).is_err());

        create(&c, spec("every 1h")).unwrap();
        create(&c, spec("every 2h")).unwrap();
        let err = create(&c, spec("every 3h")).unwrap_err();
        assert!(err.contains("cron_max_jobs"), "{err}");
    }

    #[test]
    fn pause_resume_run_and_update() {
        let store = Store::in_memory().unwrap();
        let c = ctx(&store, "2026-11-23T10:00:00Z");
        let mut s = spec("every 2h");
        s.name = Some("News".into());
        let job = create(&c, s).unwrap();
        assert_eq!(pause(&c, "news").unwrap().state(), "paused");
        assert!(run_now(&c, &job.id).unwrap_err().contains("paused"));
        let later = ctx(&store, "2026-11-23T15:00:00Z");
        let resumed = resume(&later, &job.id).unwrap();
        assert_eq!(resumed.state(), "scheduled");
        assert_eq!(
            resumed.next_run,
            Some(later.now.timestamp() + 7200),
            "continues from now"
        );
        let now = run_now(&later, &job.id).unwrap();
        assert_eq!(now.next_run, Some(later.now.timestamp()));
        let updated = update(
            &later,
            &job.id,
            Changes {
                schedule: Some("every monday at 9am".into()),
                deliver: Some(Some(Target::parse("telegram:5").unwrap())),
                repeat: Some(Some(3)),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(updated.deliver.as_deref(), Some("telegram:5"));
        assert_eq!(updated.max_runs, Some(3));
        assert_eq!(updated.schedule, "every monday at 9am");
        assert!(line(&updated, later.now, later.tz).contains("→ telegram:5"));
        assert_eq!(to_json(&updated, later.now, later.tz)["state"], "scheduled");
        assert_eq!(remove(&later, "News").unwrap().id, job.id);
        assert!(resolve(&store, &job.id).is_err());
    }
}
