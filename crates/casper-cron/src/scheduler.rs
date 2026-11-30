//! The scheduler: runs due jobs and delivers their results.
//!
//! It runs inside `casper gateway serve`. Each check:
//! 1. records a heartbeat (so `casper cron` can tell whether a scheduler is
//!    running);
//! 2. claims due jobs, as many as there are free run slots (`cron_parallel`,
//!    default one at a time), and runs each as an agent turn with a time
//!    limit (`cron_timeout`); re-runs planned after the model's provider
//!    could not be reached are claimed the same way;
//! 3. retries deliveries that waited for their chat's platform to come up
//!    (for a day; then they are given up).
//!
//! Claiming moves a job to its next time in the same transaction, so an
//! occurrence runs at most once, also across a crash or a second scheduler
//! on the same database.
//!
//! Missed runs (the gateway was not running when a job was due): the job
//! runs once when the scheduler next checks, however many occurrences were
//! missed (they are counted in the run's note). A job with `catch_up` off
//! is instead skipped when it is later than its grace window — its own
//! `grace` when set, else half its period, between 2 minutes and 2 hours;
//! 2 minutes for a one-time job — and the miss is recorded as one `missed`
//! run.
//!
//! Reliability:
//! - before a run, the runner's preflight checks the configuration (a key,
//!   the model, the skills); a job that cannot run is `blocked_config`, with
//!   no model call;
//! - a run that failed because the model's provider was unreachable runs
//!   again after 5, 15 and 30 minutes (`cron_retry_unreachable`); the
//!   failures in between are stored, not sent;
//! - failures are reported once per streak: the first failure is delivered,
//!   later ones in a row are stored, and the next good run says it works
//!   again;
//! - a run whose result reached no chat leaves the job `delivery_failed`
//!   (it does not count as a failure of the job);
//! - a run can be cancelled while it runs (`casper cron cancel`, `!cron
//!   cancel`): the request is a flag in the database, so it works from
//!   another process.

use crate::schedule::{Schedule, human_duration, local_time};
use async_trait::async_trait;
use casper_core::Attachment;
use casper_state::{Job, JobRun, RunFinish, Store};
use chrono::{DateTime, TimeZone, Utc};
use chrono_tz::Tz;
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// The time, injectable so tests move it by hand.
pub trait Clock: Send + Sync {
    fn now(&self) -> DateTime<Utc>;
}

/// The real clock.
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> DateTime<Utc> {
        Utc::now()
    }
}

/// A clock that only moves when told to.
pub struct ManualClock(Mutex<DateTime<Utc>>);

impl ManualClock {
    pub fn new(start: DateTime<Utc>) -> Self {
        Self(Mutex::new(start))
    }

    pub fn set(&self, t: DateTime<Utc>) {
        *self.0.lock().unwrap_or_else(|e| e.into_inner()) = t;
    }

    pub fn advance(&self, secs: i64) {
        let mut t = self.0.lock().unwrap_or_else(|e| e.into_inner());
        *t += chrono::Duration::seconds(secs);
    }
}

impl Clock for ManualClock {
    fn now(&self) -> DateTime<Utc> {
        *self.0.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// The limits on jobs and how runs are handled (`cron_*` in the
/// configuration).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Jobs that may exist at once.
    pub max_jobs: usize,
    /// Shortest gap between two runs of a recurring job, in seconds.
    pub min_interval: i64,
    /// A run that takes longer is stopped.
    pub timeout: Duration,
    /// Runs at the same time.
    pub parallel: usize,
    /// Results go out with a header line (the job's name) and a footer (how
    /// to stop it) unless a job says otherwise (`cron_wrap`).
    pub wrap: bool,
    /// Run again after 5, 15 and 30 minutes when the model's provider could
    /// not be reached (`cron_retry_unreachable`).
    pub retry_unreachable: bool,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_jobs: 50,
            min_interval: 60,
            timeout: Duration::from_secs(600),
            parallel: 1,
            wrap: true,
            retry_unreachable: true,
        }
    }
}

/// Seconds after a failed run before each re-run when the provider was
/// unreachable.
pub const RETRY_DELAYS: [i64; 3] = [300, 900, 1800];

/// A chat on a platform: where a result goes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub platform: String,
    pub room: String,
}

impl Target {
    /// `telegram:5`, `matrix:!room:server` (the room keeps its colons).
    pub fn parse(text: &str) -> Option<Self> {
        let (platform, room) = text.trim().split_once(':')?;
        let platform = platform.trim().to_ascii_lowercase();
        let room = room.trim();
        (!platform.is_empty() && !room.is_empty()).then(|| Self {
            platform,
            room: room.to_string(),
        })
    }
}

impl std::fmt::Display for Target {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}:{}", self.platform, self.room)
    }
}

/// The entries of a stored `deliver` (`telegram:5`, `telegram:5,discord:7`,
/// `all`), as written.
pub fn deliver_entries(deliver: &str) -> Vec<String> {
    deliver
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .collect()
}

/// The chats a stored `deliver` names: each `platform:room`, and for `all`
/// every home channel `deliver` knows, each chat once.
pub fn delivery_targets(deliver: &str, chats: &dyn Deliver) -> Vec<Target> {
    let mut out: Vec<Target> = Vec::new();
    for entry in deliver_entries(deliver) {
        let found = if entry.eq_ignore_ascii_case("all") {
            chats.home_channels()
        } else {
            Target::parse(&entry).into_iter().collect()
        };
        for target in found {
            if !out.contains(&target) {
                out.push(target);
            }
        }
    }
    out
}

/// One run to do.
#[derive(Debug, Clone)]
pub struct RunRequest {
    pub job: Job,
    pub run_id: i64,
    /// The conversation the run is recorded in.
    pub session: String,
    pub scheduled_for: DateTime<Utc>,
    /// How late it starts (seconds after it was due).
    pub late_by: i64,
    /// Occurrences that fell due before it ran (1 when on time).
    pub occurrences: u64,
    pub tz: Tz,
    /// Re-runs before this one after the provider was unreachable (0 for
    /// a first run).
    pub attempt: i64,
    /// What the job's `context_from` job last produced, when it names one.
    pub context: Option<String>,
}

/// What a run produced.
#[derive(Debug, Clone, Default)]
pub struct RunOutput {
    /// `false` when the turn failed (the provider, an error).
    pub ok: bool,
    /// The final answer, or the error.
    pub text: String,
    /// Tool calls refused because nobody was there to approve them, one
    /// line each.
    pub refused: Vec<String>,
    /// Files the turn produced for the user.
    pub attachments: Vec<Attachment>,
    /// The run failed because the model's provider could not be reached
    /// (network, time-out, overloaded): worth running again later.
    pub unreachable: bool,
    /// Nothing to report: the check script said not to wake the agent, or
    /// a script printed nothing. Stored, not delivered.
    pub skipped: bool,
}

/// Runs a job's prompt as an agent turn.
#[async_trait]
pub trait Runner: Send + Sync {
    async fn run(&self, request: &RunRequest) -> RunOutput;

    /// Before a run: what the configuration lacks for this job (a key, a
    /// model, a skill), as one line; `None` when it can run.
    async fn preflight(&self, job: &Job) -> Option<String> {
        let _ = job;
        None
    }
}

/// A result to post.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    /// Idempotency key: a retried delivery does not post twice where the
    /// platform can tell.
    pub key: String,
    pub text: String,
    /// The job, for the "how to stop this" line the deliverer adds (`None`
    /// for a result delivered without its wrapper).
    pub job_id: Option<String>,
    pub attachments: Vec<Attachment>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeliverError {
    /// The platform is not up right now: try again later.
    Unavailable(String),
    /// It will not work (the chat is no longer allowed, the platform
    /// refused): give up.
    Failed(String),
}

/// Posts results into chats.
#[async_trait]
pub trait Deliver: Send + Sync {
    async fn deliver(&self, target: &Target, message: &Message) -> Result<(), DeliverError>;

    /// [`Deliver::deliver`], returning the ids of the messages posted (so a
    /// reply to one can be matched to its run). Default: no ids.
    async fn deliver_ids(
        &self,
        target: &Target,
        message: &Message,
    ) -> Result<Vec<String>, DeliverError> {
        self.deliver(target, message).await.map(|()| Vec::new())
    }

    /// Every platform's home channel, for `deliver: all`.
    fn home_channels(&self) -> Vec<Target> {
        Vec::new()
    }
}

/// Deliveries that wait longer than this are given up.
const DELIVERY_RETRY_SECS: i64 = 24 * 3600;

/// How often a run checks whether it was asked to stop.
const CANCEL_POLL: Duration = Duration::from_secs(1);

/// The answer that means "nothing to report": nothing is sent.
pub const SILENT: &str = "[SILENT]";

/// The marker a run puts first to say it failed (what follows is why).
pub const FAILURE: &str = "[CRON_FAILURE]";

/// Is this answer the silent marker (alone, or leading the text)?
pub fn is_silent(text: &str) -> bool {
    let t = text.trim_start();
    // `get`: no slice through a multi-byte character at the marker's length.
    t.get(..SILENT.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(SILENT))
}

/// When the answer starts with [`FAILURE`]: what follows it (the
/// evidence), else `None`.
pub fn failure_marker(text: &str) -> Option<String> {
    let t = text.trim_start();
    if t.get(..FAILURE.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(FAILURE))
    {
        let rest = t[FAILURE.len()..].trim();
        Some(if rest.is_empty() {
            "The run reported a failure without saying why.".into()
        } else {
            rest.to_string()
        })
    } else {
        None
    }
}

/// The grace window of an occurrence, in seconds.
pub fn grace_secs(schedule: &Schedule, scheduled: DateTime<Utc>, tz: Tz) -> i64 {
    match schedule.period_at(scheduled, tz) {
        Some(period) => (period / 2).clamp(120, 7200),
        None => 120,
    }
}

/// The session a run is recorded in.
pub fn run_session(job_id: &str, at: DateTime<Utc>) -> String {
    format!("cron-{job_id}-{}", at.format("%Y%m%d-%H%M%S"))
}

/// The zone a job's schedule is read in.
pub fn job_zone(job: &Job, default: Tz) -> Tz {
    crate::zone::zone_or(job.settings.timezone.as_deref(), default)
}

/// The longest result of another job put into a prompt (`context_from`).
pub const CONTEXT_CHARS: usize = 8_000;

/// `text` cut to `max` characters, keeping its start and end.
pub fn head_and_tail(text: &str, max: usize) -> String {
    let count = text.chars().count();
    if count <= max {
        return text.to_string();
    }
    let half = max / 2;
    let head: String = text.chars().take(half).collect();
    let tail: String = text.chars().skip(count - half).collect();
    format!(
        "{head}\n[… {} characters left out …]\n{tail}",
        count - 2 * half
    )
}

fn ts(t: DateTime<Utc>) -> i64 {
    t.timestamp()
}

fn at(secs: i64) -> DateTime<Utc> {
    Utc.timestamp_opt(secs, 0).single().unwrap_or_else(Utc::now)
}

/// What one check did (for the log and the tests).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Checked {
    /// Jobs started.
    pub started: Vec<String>,
    /// Jobs skipped as missed.
    pub missed: Vec<String>,
    /// Deliveries retried and sent.
    pub delivered: usize,
    /// Jobs run again after their provider was unreachable.
    pub retried: Vec<String>,
}

pub struct Scheduler {
    store: Arc<Mutex<Store>>,
    clock: Arc<dyn Clock>,
    runner: Arc<dyn Runner>,
    deliver: Arc<dyn Deliver>,
    tz: Tz,
    limits: Limits,
    wake: Arc<tokio::sync::Notify>,
    slots: Arc<tokio::sync::Semaphore>,
    /// While this says so, no run starts (an emergency stop); running
    /// ones finish.
    hold: std::sync::OnceLock<Hold>,
}

/// See [`Scheduler::hold_while`].
type Hold = Arc<dyn Fn() -> bool + Send + Sync>;

fn db<T>(r: Result<T, casper_state::StateError>) -> Option<T> {
    match r {
        Ok(v) => Some(v),
        Err(e) => {
            tracing::warn!("scheduler: {e}");
            None
        }
    }
}

/// How a finished run is reported.
struct Verdict {
    status: &'static str,
    /// The text stored (and, wrapped, delivered).
    text: String,
    /// Delivered at all (failures after the first in a streak, re-runs
    /// pending and skipped runs are not).
    deliver: bool,
    /// A note for the delivered text (a recovery, a muted streak).
    note: Option<String>,
}

impl Scheduler {
    pub fn new(
        store: Arc<Mutex<Store>>,
        clock: Arc<dyn Clock>,
        runner: Arc<dyn Runner>,
        deliver: Arc<dyn Deliver>,
        tz: Tz,
        limits: Limits,
    ) -> Arc<Self> {
        Self::with_wake(
            store,
            clock,
            runner,
            deliver,
            tz,
            limits,
            Arc::new(tokio::sync::Notify::new()),
        )
    }

    /// [`Scheduler::new`], woken through `wake` (shared with the tools that
    /// create jobs in the same process).
    pub fn with_wake(
        store: Arc<Mutex<Store>>,
        clock: Arc<dyn Clock>,
        runner: Arc<dyn Runner>,
        deliver: Arc<dyn Deliver>,
        tz: Tz,
        limits: Limits,
        wake: Arc<tokio::sync::Notify>,
    ) -> Arc<Self> {
        Arc::new(Self {
            store,
            clock,
            runner,
            deliver,
            tz,
            limits,
            wake,
            slots: Arc::new(tokio::sync::Semaphore::new(limits.parallel.max(1))),
            hold: std::sync::OnceLock::new(),
        })
    }

    /// Start no run while `held` says so (checked before every look at the
    /// jobs); runs already going finish. Set once.
    pub fn hold_while(&self, held: impl Fn() -> bool + Send + Sync + 'static) {
        let _ = self.hold.set(Arc::new(held));
    }

    /// Whether runs are held now.
    pub fn held(&self) -> bool {
        self.hold.get().is_some_and(|held| held())
    }

    /// Notify this to make the scheduler check now (a job was created or
    /// asked to run).
    pub fn wake_handle(&self) -> Arc<tokio::sync::Notify> {
        self.wake.clone()
    }

    fn with_store<T>(
        &self,
        f: impl FnOnce(&Store) -> Result<T, casper_state::StateError>,
    ) -> Option<T> {
        let store = self.store.lock().ok()?;
        db(f(&store))
    }

    /// At start: runs a dead process left `running` become `interrupted`
    /// (not run again), and their chats are told.
    pub async fn recover(&self) -> usize {
        let now = ts(self.clock.now());
        let stale = self
            .with_store(|s| {
                s.interrupt_stale_runs(
                    now,
                    "Casper stopped while this job was running; it was not run again.",
                )
            })
            .unwrap_or_default();
        stale.len()
    }

    /// What `context_from` brings into a run: the named job's last result.
    fn context_for(&self, job: &Job) -> Option<String> {
        let source = job.settings.context_from.as_deref()?.trim();
        if source.is_empty() {
            return None;
        }
        let id = if source.eq_ignore_ascii_case("self") {
            job.id.clone()
        } else {
            source.to_string()
        };
        let (name, run) = self.with_store(|s| {
            let name = s.job(&id)?.map(|j| j.name);
            Ok((name, s.last_ok_run(&id)?))
        })?;
        let run = run?;
        let output = run.output.trim();
        if output.is_empty() || is_silent(output) {
            return None;
        }
        let label = if id == job.id {
            "Your previous run's result".to_string()
        } else {
            format!(
                "The last result of job {id}{}",
                name.map(|n| format!(" (\"{n}\")")).unwrap_or_default()
            )
        };
        let when = run
            .finished_at
            .map(|t| format!(", from {}", local_time(at(t), job_zone(job, self.tz))))
            .unwrap_or_default();
        Some(format!(
            "## {label}{when}\n{}",
            head_and_tail(output, CONTEXT_CHARS)
        ))
    }

    /// One check: heartbeat, start due jobs (as many as there are free
    /// slots), retry waiting deliveries. Returns the started runs, to be
    /// awaited by whoever needs them finished (tests); the loop does not.
    pub async fn check(self: &Arc<Self>) -> (Checked, Vec<tokio::task::JoinHandle<()>>) {
        let now = self.clock.now();
        let mut checked = Checked::default();
        let mut handles = Vec::new();
        self.with_store(|s| s.scheduler_heartbeat(ts(now)));
        let due = self.with_store(|s| s.due_jobs(ts(now))).unwrap_or_default();
        for job in due {
            let Some(due_at) = job.next_run else { continue };
            let tz = job_zone(&job, self.tz);
            let schedule = match Schedule::parse(&job.schedule, now, tz) {
                Ok(s) => s,
                Err(e) => {
                    // A schedule this build cannot read: stop the job
                    // rather than retry it every check.
                    let mut stopped = job.clone();
                    stopped.next_run = None;
                    self.with_store(|s| s.update_job(&stopped));
                    tracing::warn!(
                        "job {}: schedule `{}` unreadable: {e}",
                        job.id,
                        job.schedule
                    );
                    continue;
                }
            };
            let scheduled = at(due_at);
            let late = (now - scheduled).num_seconds().max(0);
            let occurrences = schedule.occurrences_between(scheduled, now, tz);
            let mut next = schedule.following(scheduled, now, tz).map(ts);
            if job.max_runs.is_some_and(|max| job.run_count + 1 >= max) {
                next = None;
            }
            let grace = job
                .settings
                .grace_secs
                .unwrap_or_else(|| grace_secs(&schedule, scheduled, tz));
            let run_it = job.catch_up || late <= grace;
            if !run_it {
                let note = format!(
                    "missed {} while Casper was not running (due {}); skipped because catch_up \
                     is off",
                    if occurrences == 1 {
                        "once".to_string()
                    } else {
                        format!("{occurrences} times")
                    },
                    local_time(scheduled, tz)
                );
                let next = schedule.following(scheduled, now, tz).map(ts);
                if self
                    .with_store(|s| s.skip_missed(&job.id, due_at, next, ts(now), &note))
                    .unwrap_or(false)
                {
                    checked.missed.push(job.id.clone());
                }
                continue;
            }
            // A free slot first: a job is claimed only when it can start.
            let Ok(permit) = self.slots.clone().try_acquire_owned() else {
                break;
            };
            let session = run_session(&job.id, now);
            let Some(Some(run_id)) =
                self.with_store(|s| s.claim_job_run(&job.id, due_at, next, ts(now), &session))
            else {
                continue;
            };
            checked.started.push(job.id.clone());
            let request = RunRequest {
                context: self.context_for(&job),
                job,
                run_id,
                session,
                scheduled_for: scheduled,
                late_by: late,
                occurrences,
                tz,
                attempt: 0,
            };
            handles.push(self.start(request, permit));
        }
        // Re-runs after the provider was unreachable.
        let retries = self
            .with_store(|s| s.due_retries(ts(now)))
            .unwrap_or_default();
        for job in retries {
            let Some(retry_at) = job.retry_at else {
                continue;
            };
            let Ok(permit) = self.slots.clone().try_acquire_owned() else {
                break;
            };
            let session = run_session(&job.id, now);
            let Some(Some(run_id)) =
                self.with_store(|s| s.claim_job_retry(&job.id, retry_at, ts(now), &session))
            else {
                continue;
            };
            checked.retried.push(job.id.clone());
            let tz = job_zone(&job, self.tz);
            let request = RunRequest {
                context: self.context_for(&job),
                attempt: job.retry_attempt,
                job,
                run_id,
                session,
                scheduled_for: at(retry_at),
                late_by: 0,
                occurrences: 1,
                tz,
            };
            handles.push(self.start(request, permit));
        }
        checked.delivered = self.retry_deliveries().await;
        (checked, handles)
    }

    fn start(
        self: &Arc<Self>,
        request: RunRequest,
        permit: tokio::sync::OwnedSemaphorePermit,
    ) -> tokio::task::JoinHandle<()> {
        let me = self.clone();
        tokio::spawn(async move {
            me.execute(request).await;
            drop(permit);
            // The slot is free: other due jobs may start now.
            me.wake.notify_one();
        })
    }

    /// Resolves when someone asks to stop `job`'s run.
    async fn cancelled(&self, job: &str) {
        loop {
            tokio::time::sleep(CANCEL_POLL).await;
            if self
                .with_store(|s| s.job_cancel_requested(job))
                .unwrap_or(false)
            {
                return;
            }
        }
    }

    /// The run itself, within the time limit, unless cancelled. `Err` with
    /// the status when it did not finish.
    async fn attempt_run(&self, request: &RunRequest) -> Result<RunOutput, &'static str> {
        let run = tokio::time::timeout(self.limits.timeout, self.runner.run(request));
        tokio::select! {
            outcome = run => outcome.map_err(|_| "timeout"),
            () = self.cancelled(&request.job.id) => Err("cancelled"),
        }
    }

    /// Decide how a run's outcome is recorded and reported.
    fn judge(
        &self,
        request: &RunRequest,
        outcome: Result<RunOutput, &'static str>,
    ) -> (Verdict, RunOutput) {
        let job = &request.job;
        let now = self.clock.now();
        let (status, output): (&'static str, RunOutput) = match outcome {
            Err("timeout") => (
                "timeout",
                RunOutput {
                    text: format!(
                        "Stopped after {}: the run took longer than the limit (cron_timeout).",
                        human_duration(self.limits.timeout.as_secs() as i64)
                    ),
                    ..Default::default()
                },
            ),
            Err(_) => (
                "cancelled",
                RunOutput {
                    text: "Cancelled while it was running (casper cron cancel).".into(),
                    ..Default::default()
                },
            ),
            Ok(output) if output.skipped => ("skipped", output),
            Ok(output) if output.ok => match failure_marker(&output.text) {
                Some(evidence) => (
                    "error",
                    RunOutput {
                        text: evidence,
                        ..output
                    },
                ),
                None => ("ok", output),
            },
            Ok(output) => ("error", output),
        };
        let mut verdict = Verdict {
            status,
            text: output.text.clone(),
            deliver: true,
            note: None,
        };
        match status {
            "skipped" | "cancelled" => verdict.deliver = false,
            "ok" => {
                if job.fail_streak > 0 && job.alerted {
                    verdict.note = Some(format!(
                        "✅ It works again after {} failed run{}.",
                        job.fail_streak,
                        if job.fail_streak == 1 { "" } else { "s" }
                    ));
                }
                self.with_store(|s| s.set_job_health(&job.id, 0, false));
                if request.attempt > 0 || job.retry_at.is_some() {
                    self.with_store(|s| s.set_job_retry(&job.id, None, 0));
                }
            }
            _ => {
                // A failure: the provider may only have been out of reach.
                if status == "error"
                    && output.unreachable
                    && self.limits.retry_unreachable
                    && (request.attempt as usize) < RETRY_DELAYS.len()
                {
                    let delay = RETRY_DELAYS[request.attempt as usize];
                    let when = now + chrono::Duration::seconds(delay);
                    self.with_store(|s| {
                        s.set_job_retry(&job.id, Some(ts(when)), request.attempt + 1)
                    });
                    verdict.deliver = false;
                    verdict.text = format!(
                        "{}\n\nThe model's provider could not be reached; trying again at {} \
                         (re-run {} of {}).",
                        output.text.trim(),
                        local_time(when, request.tz),
                        request.attempt + 1,
                        RETRY_DELAYS.len()
                    );
                    return (verdict, output);
                }
                if request.attempt > 0 || job.retry_at.is_some() {
                    self.with_store(|s| s.set_job_retry(&job.id, None, 0));
                }
                let streak = job.fail_streak + 1;
                if job.alerted {
                    verdict.deliver = false;
                    verdict.text = format!(
                        "{}\n\n(Failure {streak} in a row; not sent: the first one was \
                         reported.)",
                        output.text.trim()
                    );
                } else {
                    verdict.note = Some(
                        "Further failures of this job are not sent until it works again; \
                         `casper cron status` lists them."
                            .into(),
                    );
                }
                self.with_store(|s| s.set_job_health(&job.id, streak, true));
            }
        }
        (verdict, output)
    }

    /// Run one claimed job, record the result and deliver it.
    async fn execute(&self, request: RunRequest) {
        let job = &request.job;
        // The configuration first: a job that cannot run makes no call.
        if let Some(why) = self.runner.preflight(job).await {
            self.blocked(&request, &why).await;
            return;
        }
        let outcome = self.attempt_run(&request).await;
        let (verdict, output) = self.judge(&request, outcome);
        let silent = verdict.status == "ok" && is_silent(&output.text);
        let wrap = job.settings.wrap.unwrap_or(self.limits.wrap);
        let message = compose_with(&request, &output, &verdict, wrap);
        let targets = job
            .deliver
            .as_deref()
            .map(|d| delivery_targets(d, self.deliver.as_ref()))
            .unwrap_or_default();
        let delivery = match (targets.is_empty(), silent, verdict.deliver) {
            (true, _, _) => "none".to_string(),
            (false, true, _) => "silent".to_string(),
            (false, false, false) if matches!(verdict.status, "skipped" | "cancelled") => {
                "none".to_string()
            }
            (false, false, false) => "muted".to_string(),
            (false, false, true) => "pending".to_string(),
        };
        let attachments = (!output.attachments.is_empty())
            .then(|| serde_json::to_string(&output.attachments).ok())
            .flatten();
        let mut stored_output = verdict.text.clone();
        if !output.refused.is_empty() {
            stored_output.push_str("\n\nRefused (nobody to approve):\n");
            stored_output.push_str(&output.refused.join("\n"));
        }
        let now = ts(self.clock.now());
        self.with_store(|s| {
            s.finish_job_run(
                request.run_id,
                &job.id,
                now,
                &RunFinish {
                    status: verdict.status.into(),
                    output: stored_output,
                    refused: output.refused.len() as i64,
                    delivery: delivery.clone(),
                    attachments,
                },
            )
        });
        if delivery == "pending" {
            let message = Message {
                key: format!("cron-run-{}", request.run_id),
                text: message,
                job_id: wrap.then(|| job.id.clone()),
                attachments: output.attachments,
            };
            let state = self
                .deliver_to(request.run_id, &targets, &[], &message)
                .await;
            if state.starts_with("failed") && verdict.status == "ok" {
                self.with_store(|s| s.set_job_status(&job.id, "delivery_failed"));
            }
        }
    }

    /// The configuration lacks what the job needs: record `blocked_config`
    /// and report it once (until a run works again).
    async fn blocked(&self, request: &RunRequest, why: &str) {
        let job = &request.job;
        let streak = job.fail_streak + 1;
        let first = !job.alerted;
        self.with_store(|s| s.set_job_health(&job.id, streak, true));
        let text = format!(
            "Not run: the configuration is missing something this job needs — {why}. Fix \
             it (`casper doctor` helps), then `casper cron run {}` tries again.",
            job.id
        );
        let targets = job
            .deliver
            .as_deref()
            .map(|d| delivery_targets(d, self.deliver.as_ref()))
            .unwrap_or_default();
        let delivery = match (targets.is_empty(), first) {
            (true, _) => "none",
            (false, true) => "pending",
            (false, false) => "muted",
        };
        let now = ts(self.clock.now());
        self.with_store(|s| {
            s.finish_job_run(
                request.run_id,
                &job.id,
                now,
                &RunFinish {
                    status: "blocked_config".into(),
                    output: text.clone(),
                    refused: 0,
                    delivery: delivery.into(),
                    attachments: None,
                },
            )
        });
        if delivery == "pending" {
            let wrap = job.settings.wrap.unwrap_or(self.limits.wrap);
            let body = if wrap {
                format!(
                    "⚠️ {} could not run (job {})\n\n{text}\nFurther runs that cannot start are \
                     not sent until it works again.",
                    job.name, job.id
                )
            } else {
                text
            };
            let message = Message {
                key: format!("cron-run-{}", request.run_id),
                text: body,
                job_id: wrap.then(|| job.id.clone()),
                attachments: Vec::new(),
            };
            self.deliver_to(request.run_id, &targets, &[], &message)
                .await;
        }
    }

    /// Deliver to each of `targets` not in `already` (targets marked done
    /// before), record the messages posted, and return the run's delivery
    /// state: `sent`, `pending` (some wait for their platform), `failed:
    /// …` or `partly failed: …`.
    async fn deliver_to(
        &self,
        run: i64,
        targets: &[Target],
        already: &[String],
        message: &Message,
    ) -> String {
        let several = targets.len() > 1;
        let mut waiting = false;
        let mut failed: Vec<String> = Vec::new();
        let mut reached = 0usize;
        // Targets given up on before are marked `!target`.
        for done in already {
            match done.strip_prefix('!') {
                Some(target) => failed.push(format!("{target}: gave up earlier")),
                None => reached += 1,
            }
        }
        for target in targets {
            let name = target.to_string();
            if already
                .iter()
                .any(|d| d.trim_start_matches('!') == name.as_str())
            {
                continue;
            }
            match self.deliver.deliver_ids(target, message).await {
                Ok(ids) => {
                    reached += 1;
                    let now = ts(self.clock.now());
                    self.with_store(|s| {
                        if several {
                            s.mark_run_delivered(run, &name)?;
                        }
                        s.record_job_messages(run, &target.platform, &target.room, &ids, now)
                    });
                }
                Err(DeliverError::Unavailable(why)) => {
                    tracing::info!("job run {run}: delivery to {target} waits: {why}");
                    waiting = true;
                }
                Err(DeliverError::Failed(why)) => {
                    tracing::warn!("job run {run}: delivery to {target} failed: {why}");
                    if several {
                        self.with_store(|s| s.mark_run_delivered(run, &format!("!{name}")));
                        failed.push(format!("{name}: {why}"));
                    } else {
                        failed.push(why);
                    }
                }
            }
        }
        let state = if waiting {
            "pending".to_string()
        } else if failed.is_empty() {
            "sent".to_string()
        } else if reached > 0 {
            format!("partly failed: {}", failed.join("; "))
        } else {
            format!("failed: {}", failed.join("; "))
        };
        self.with_store(|s| s.set_run_delivery(run, &state));
        state
    }

    /// Deliveries that waited for their platform: try again; give up on
    /// ones older than a day.
    async fn retry_deliveries(&self) -> usize {
        let now = ts(self.clock.now());
        self.with_store(|s| s.expire_deliveries(now - DELIVERY_RETRY_SECS));
        let pending = self
            .with_store(|s| s.pending_deliveries(now - DELIVERY_RETRY_SECS))
            .unwrap_or_default();
        let mut sent = 0;
        for run in pending {
            let targets = run
                .deliver_to
                .as_deref()
                .map(|d| delivery_targets(d, self.deliver.as_ref()))
                .unwrap_or_default();
            if targets.is_empty() {
                self.with_store(|s| s.set_run_delivery(run.id, "none"));
                continue;
            }
            let job = self.with_store(|s| s.job(&run.job_id)).flatten();
            let wrap = job
                .as_ref()
                .and_then(|j| j.settings.wrap)
                .unwrap_or(self.limits.wrap);
            let message = Message {
                key: format!("cron-run-{}", run.id),
                text: recompose(job.as_ref(), &run, self.tz, wrap),
                job_id: wrap.then(|| run.job_id.clone()),
                attachments: run
                    .attachments
                    .as_deref()
                    .and_then(|a| serde_json::from_str(a).ok())
                    .unwrap_or_default(),
            };
            let state = self
                .deliver_to(run.id, &targets, &run.delivered, &message)
                .await;
            if state == "sent" {
                sent += 1;
            }
            if state.starts_with("failed") && run.status == "ok" {
                self.with_store(|s| s.set_job_status(&run.job_id, "delivery_failed"));
            }
        }
        sent
    }

    /// Check now, then whenever the next job is due (at least every
    /// `poll`), or when woken; forever.
    pub async fn run_forever(self: Arc<Self>, poll: Duration) {
        let recovered = self.recover().await;
        if recovered > 0 {
            eprintln!("cron: {recovered} interrupted run(s) noticed");
        }
        loop {
            // Held (the emergency stop): look again soon, start nothing.
            if self.held() {
                tokio::select! {
                    _ = tokio::time::sleep(poll.min(Duration::from_secs(5))) => {}
                    _ = self.wake.notified() => {}
                }
                continue;
            }
            let (checked, _running) = self.check().await;
            for id in &checked.started {
                tracing::info!("cron: job {id} started");
            }
            for id in &checked.retried {
                tracing::info!("cron: job {id} started again (its provider was unreachable)");
            }
            for id in &checked.missed {
                eprintln!("cron: job {id} missed a run while Casper was not running; skipped");
            }
            let now = self.clock.now();
            let wait = self
                .with_store(|s| s.next_due())
                .flatten()
                .map(|next| (next - ts(now)).max(1) as u64)
                .map(Duration::from_secs)
                .unwrap_or(poll)
                .min(poll);
            tokio::select! {
                _ = tokio::time::sleep(wait) => {}
                _ = self.wake.notified() => {}
            }
        }
    }
}

/// The text a chat gets for a run.
pub fn compose(request: &RunRequest, output: &RunOutput, status: &str) -> String {
    let verdict = Verdict {
        status: match status {
            "ok" => "ok",
            "timeout" => "timeout",
            _ => "error",
        },
        text: output.text.clone(),
        deliver: true,
        note: None,
    };
    compose_with(request, output, &verdict, true)
}

/// [`compose`] for a verdict; without the header (and the late-run note)
/// when `wrap` is off.
fn compose_with(request: &RunRequest, output: &RunOutput, verdict: &Verdict, wrap: bool) -> String {
    let job = &request.job;
    let mut text = String::new();
    if wrap {
        text = match verdict.status {
            "ok" => format!("⏰ {} (job {})", job.name, job.id),
            "timeout" => format!("⚠️ {} was stopped (job {})", job.name, job.id),
            _ => format!("⚠️ {} failed (job {})", job.name, job.id),
        };
        if request.late_by > 120 {
            text.push_str(&format!(
                "\nRan {} late: Casper was not running when it was due ({}).",
                human_duration(request.late_by),
                local_time(request.scheduled_for, request.tz)
            ));
            if request.occurrences > 1 {
                text.push_str(&format!(
                    " It was due {} times meanwhile; it ran once.",
                    request.occurrences
                ));
            }
        }
        if let Some(note) = &verdict.note {
            text.push('\n');
            text.push_str(note);
        }
        text.push_str("\n\n");
    } else if verdict.status != "ok" {
        // Even unwrapped, a failure says it is one.
        text.push_str("⚠️ ");
    }
    text.push_str(verdict.text.trim());
    if !output.refused.is_empty() {
        text.push_str("\n\nNot done — these need approval and nobody was there to give it:\n");
        for line in &output.refused {
            text.push_str(&format!("• {line}\n"));
        }
        while text.ends_with('\n') {
            text.pop();
        }
    }
    text
}

/// The text for a delivery retried later (from what was stored).
fn recompose(job: Option<&Job>, run: &JobRun, tz: Tz, wrap: bool) -> String {
    if !wrap {
        return run.output.trim().to_string();
    }
    let name = job.map(|j| j.name.as_str()).unwrap_or("A scheduled job");
    let head = match run.status.as_str() {
        "ok" => format!("⏰ {name} (job {})", run.job_id),
        "interrupted" => format!("⚠️ {name} was interrupted (job {})", run.job_id),
        "timeout" => format!("⚠️ {name} was stopped (job {})", run.job_id),
        "blocked_config" => format!("⚠️ {name} could not run (job {})", run.job_id),
        _ => format!("⚠️ {name} failed (job {})", run.job_id),
    };
    let when = run
        .scheduled_for
        .map(|s| format!("\nFrom the run due {}.", local_time(at(s), tz)))
        .unwrap_or_default();
    format!("{head}{when}\n\n{}", run.output.trim())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn markers_are_read_through_multi_byte_answers() {
        for text in [
            "Casper’s report",
            "Résumé prêt",
            "日本語の報告です。",
            "aé",
            "[CRON_FAILURÉ",
        ] {
            assert!(!is_silent(text), "{text}");
            assert_eq!(failure_marker(text), None, "{text}");
        }
        assert_eq!(
            failure_marker("[cron_failure] le disque est plein"),
            Some("le disque est plein".into())
        );
    }

    #[test]
    fn markers_and_targets() {
        assert!(is_silent("[silent] nothing new"));
        assert_eq!(
            failure_marker("[CRON_FAILURE]\nthe disk is full").as_deref(),
            Some("the disk is full")
        );
        assert!(failure_marker("all good [CRON_FAILURE]").is_none());
        assert!(failure_marker("[cron_failure]").is_some());
        assert_eq!(
            deliver_entries("telegram:5, discord:7,,all"),
            ["telegram:5", "discord:7", "all"]
        );
        let long = "x".repeat(10_000);
        let cut = head_and_tail(&long, 100);
        assert!(cut.len() < 200 && cut.contains("left out"), "{cut}");
    }
}
