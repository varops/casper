//! Helpers that work in the background, and what everyone sees of them.
//!
//! `task` with `background: true` starts its helpers and returns at once with
//! their ids (`h3`); the main agent keeps working. A [`HelperBoard`] keeps
//! every helper a conversation started — in memory only, never in the state
//! database — with what it is doing now, so that:
//!
//! - the model can check on them with the [`HelpersTool`] (`helpers`: list,
//!   status, wait, steer, stop, result);
//! - a finished helper's report reaches the model with its next tool result
//!   ([`WithHelperReports`]) or, when the conversation is idle, in a short
//!   turn of its own that the surface starts ([`HelperBoard::take_for_model`],
//!   [`HelperBoard::may_wake`]);
//! - people see a notice when one starts and ends ([`HelperBoard::subscribe`]),
//!   and the chats show what runs (`/agents`, the live dock, the work monitor),
//!   where they can steer or stop a helper.
//!
//! Helpers belong to the conversation that started them: another chat cannot
//! see or touch them. A surface marks the conversations that take background
//! helpers with [`HelperBoard::open`] (a one-shot run never does, so its model
//! is not offered them) and stops them with [`HelperBoard::close`] when the
//! conversation ends. Foreground helpers (a plain `task` call) are tracked
//! too, so they can be watched, steered and stopped while the call waits.

#![forbid(unsafe_code)]

use crate::agent::{AgentEvent, Approver, Decision};
use crate::control::{Taken, TurnControl};
use crate::tool::{Tool, ToolContext, ToolError, ToolOutput, ToolSpec, Toolbox};
use async_trait::async_trait;
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

/// Background helpers one conversation may run at once unless configured
/// otherwise (`max_background_helpers`).
pub const DEFAULT_MAX_BACKGROUND_HELPERS: usize = 4;
/// The most `max_background_helpers` may allow.
pub const MAX_BACKGROUND_HELPERS_CAP: usize = 16;
/// Finished helpers remembered per conversation (the oldest go first).
const KEEP_FINISHED: usize = 20;
/// Lines of activity kept per helper, and how long one may be.
const ACTIVITY_LINES: usize = 300;
const ACTIVITY_CHARS: usize = 300;
/// Reports waiting for the model, per conversation (the oldest give way).
pub const INBOX_MAX: usize = 20;
/// Shortest time between two turns started for helper reports, and how many
/// may be started per conversation and hour.
pub const WAKE_EVERY: Duration = Duration::from_secs(10);
pub const WAKES_PER_HOUR: usize = 30;
/// How long a stopped helper gets to end by itself before it is cut off.
pub const STOP_GRACE: Duration = Duration::from_secs(3);
/// Longest wait `helpers wait` takes.
const MAX_WAIT_SECS: u64 = 600;

/// Where a helper is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HelperState {
    Running,
    /// It finished and reported.
    Finished,
    /// It failed (the model's provider, a broken worktree …).
    Failed(String),
    /// Someone stopped it, or its conversation ended.
    Stopped,
}

impl HelperState {
    pub fn word(&self) -> &'static str {
        match self {
            Self::Running => "running",
            Self::Finished => "finished",
            Self::Failed(_) => "failed",
            Self::Stopped => "stopped",
        }
    }
}

/// What a helper is doing, as surfaces show it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HelperInfo {
    pub id: String,
    /// The first line of its task.
    pub task: String,
    /// The model it runs on.
    pub model: Option<String>,
    /// Started with `background: true` (otherwise its caller waits for it).
    pub background: bool,
    /// 1 for a helper of the main agent, 2 for one of its helpers …
    pub depth: u8,
    pub state: HelperState,
    /// How long it has run, or ran.
    pub elapsed: Duration,
    /// How long ago it ended, once it has.
    pub ended_ago: Option<Duration>,
    /// What it did last.
    pub last: String,
}

impl HelperInfo {
    /// One line: `h2 · running 42s · model m · fix the parser · → bash cargo test`.
    pub fn line(&self) -> String {
        let mut parts = vec![
            self.id.clone(),
            match &self.state {
                HelperState::Running => format!("running {}", duration(self.elapsed)),
                other => format!("{} after {}", other.word(), duration(self.elapsed)),
            },
        ];
        if let Some(model) = &self.model {
            parts.push(model.clone());
        }
        if !self.background {
            parts.push("foreground".into());
        }
        parts.push(self.task.clone());
        if self.state == HelperState::Running && !self.last.is_empty() {
            parts.push(self.last.clone());
        }
        if let HelperState::Failed(why) = &self.state {
            parts.push(preview(why, 120));
        }
        parts.join(" · ")
    }
}

/// `42s`, `3m 05s`, `1h 02m`.
pub fn duration(d: Duration) -> String {
    let secs = d.as_secs();
    match secs {
        0..=59 => format!("{secs}s"),
        60..=3599 => format!("{}m {:02}s", secs / 60, secs % 60),
        _ => format!("{}h {:02}m", secs / 3600, (secs % 3600) / 60),
    }
}

/// The first non-empty line of `text`, cut to `max` characters.
fn preview(text: &str, max: usize) -> String {
    let line = text.lines().find(|l| !l.trim().is_empty()).unwrap_or("");
    let line = line.trim();
    if line.chars().count() > max {
        line.chars().take(max).collect::<String>() + "…"
    } else {
        line.to_string()
    }
}

/// Activity text as kept: one line, redacted, without control characters.
fn clean(text: &str, max: usize) -> String {
    let text = crate::secret::redact(text);
    let one: String = text
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let one = one.split_whitespace().collect::<Vec<_>>().join(" ");
    if one.chars().count() > max {
        one.chars().take(max).collect::<String>() + "…"
    } else {
        one
    }
}

struct Inner {
    state: HelperState,
    model: Option<String>,
    ended: Option<Instant>,
    activity: VecDeque<String>,
    /// Text the helper is writing, not yet a line.
    text: String,
    /// What the model is told about it once it ended.
    report: Option<String>,
    /// Steers that came before its turn could take them.
    steers: Vec<String>,
}

/// One helper, running or finished.
pub struct Helper {
    pub id: String,
    pub owner: String,
    /// The first line of its task.
    pub task: String,
    pub background: bool,
    pub depth: u8,
    started: Instant,
    control: TurnControl,
    inner: Mutex<Inner>,
    done: tokio::sync::watch::Sender<bool>,
    abort: Mutex<Option<tokio::task::AbortHandle>>,
    /// Someone asked it to stop.
    stop_requested: AtomicBool,
    /// Its own work is over (what is left is tidying up: its worktree).
    work_done: AtomicBool,
    /// The model already has its result (a `helpers wait` or `result`, or
    /// the call that waited for a foreground helper): no report.
    result_seen: AtomicBool,
}

impl Helper {
    fn inner(&self) -> MutexGuard<'_, Inner> {
        // Nothing here is left half-written by a panic.
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The control its turns run under (steer and stop).
    pub fn control(&self) -> TurnControl {
        self.control.clone()
    }

    pub fn state(&self) -> HelperState {
        self.inner().state.clone()
    }

    pub fn is_running(&self) -> bool {
        self.state() == HelperState::Running
    }

    /// Whether someone asked it to stop.
    pub fn stop_requested(&self) -> bool {
        self.stop_requested.load(Ordering::SeqCst)
    }

    /// The model it runs on, once its route is known.
    pub fn set_model(&self, model: Option<String>) {
        if model.is_some() {
            self.inner().model = model;
        }
    }

    /// Cut the task off when a stop is not heeded in time.
    pub fn set_abort(&self, handle: tokio::task::AbortHandle) {
        *self.abort.lock().unwrap_or_else(|e| e.into_inner()) = Some(handle);
    }

    /// Its own work is over; only tidying up is left (it is not cut off
    /// for a stop any more).
    pub fn work_done(&self) {
        self.work_done.store(true, Ordering::SeqCst);
    }

    /// The model got its result some other way: no report for it.
    pub fn mark_seen(&self) {
        self.result_seen.store(true, Ordering::SeqCst);
    }

    pub fn seen(&self) -> bool {
        self.result_seen.load(Ordering::SeqCst)
    }

    pub fn info(&self) -> HelperInfo {
        let inner = self.inner();
        let elapsed = match inner.ended {
            Some(end) => end.duration_since(self.started),
            None => self.started.elapsed(),
        };
        let last = if !inner.text.trim().is_empty() {
            format!("writing: {}", preview(&inner.text, 60))
        } else {
            inner
                .activity
                .back()
                .map(|l| {
                    // Without the time stamp.
                    l.split_once("] ").map(|(_, rest)| rest).unwrap_or(l)
                })
                .map(|l| preview(l, 80))
                .unwrap_or_else(|| "starting".into())
        };
        HelperInfo {
            id: self.id.clone(),
            task: self.task.clone(),
            model: inner.model.clone(),
            background: self.background,
            depth: self.depth,
            state: inner.state.clone(),
            elapsed,
            ended_ago: inner.ended.map(|e| e.elapsed()),
            last,
        }
    }

    /// Its recent activity, oldest first (at most `lines`).
    pub fn activity(&self, lines: usize) -> Vec<String> {
        let inner = self.inner();
        let mut out: Vec<String> = inner.activity.iter().cloned().collect();
        if !inner.text.trim().is_empty() {
            out.push(format!(
                "[{}] writing: {}",
                duration(self.started.elapsed()),
                clean(&inner.text, ACTIVITY_CHARS)
            ));
        }
        let skip = out.len().saturating_sub(lines);
        out.split_off(skip)
    }

    /// What the model is told about it, once it ended.
    pub fn report(&self) -> Option<String> {
        self.inner().report.clone()
    }

    fn push_line(inner: &mut Inner, started: Instant, line: &str) {
        let line = clean(line, ACTIVITY_CHARS);
        if line.is_empty() {
            return;
        }
        inner
            .activity
            .push_back(format!("[{}] {line}", duration(started.elapsed())));
        while inner.activity.len() > ACTIVITY_LINES {
            inner.activity.pop_front();
        }
    }

    fn flush_text(inner: &mut Inner, started: Instant) {
        let text = std::mem::take(&mut inner.text);
        if !text.trim().is_empty() {
            Self::push_line(inner, started, &format!("said: {}", text.trim()));
        }
    }

    /// Add a line to its activity.
    pub fn note(&self, line: &str) {
        let mut inner = self.inner();
        Self::flush_text(&mut inner, self.started);
        Self::push_line(&mut inner, self.started, line);
    }

    /// Follow one event of its turn.
    pub fn observe(&self, event: &AgentEvent) {
        let mut inner = self.inner();
        let started = self.started;
        match event {
            AgentEvent::Delta { text } => {
                if inner.text.len() < 4_000 {
                    inner.text.push_str(text);
                }
            }
            AgentEvent::ToolCall { name, summary, .. } => {
                Self::flush_text(&mut inner, started);
                let line = if summary.is_empty() || summary == name {
                    format!("→ {name}")
                } else {
                    format!("→ {name} {summary}")
                };
                Self::push_line(&mut inner, started, &line);
            }
            AgentEvent::ToolResult { name, ok: false } => {
                Self::push_line(&mut inner, started, &format!("✗ {name} failed"))
            }
            AgentEvent::ToolRejected { name, code } => {
                Self::push_line(&mut inner, started, &format!("× {name} not run ({code})"))
            }
            AgentEvent::Steered { text } => Self::push_line(
                &mut inner,
                started,
                &format!("↪ steered: {}", preview(text, 120)),
            ),
            AgentEvent::TurnBudget { stopped: true, .. } => {
                Self::push_line(&mut inner, started, "its budget of model calls is used up")
            }
            AgentEvent::ContextCompressed { .. } => {
                Self::push_line(&mut inner, started, "its conversation was compressed")
            }
            AgentEvent::ProviderNotice { message } => Self::push_line(&mut inner, started, message),
            _ => {}
        }
    }

    /// Steers that have not reached its turn yet.
    pub fn take_steers(&self) -> Vec<String> {
        std::mem::take(&mut self.inner().steers)
    }

    /// Wait until it ends, at most `limit`. True when it has.
    pub async fn wait(&self, limit: Duration) -> bool {
        let mut rx = self.done.subscribe();
        tokio::time::timeout(limit, rx.wait_for(|done| *done))
            .await
            .is_ok()
    }
}

/// A report about a helper, for people.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HelperEvent {
    /// The conversation it belongs to.
    pub owner: String,
    pub id: String,
    pub task: String,
    pub kind: HelperEventKind,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HelperEventKind {
    Started,
    Finished { secs: u64 },
    Failed { secs: u64, error: String },
    Stopped { secs: u64 },
}

impl HelperEvent {
    /// One line for people.
    pub fn notice(&self) -> String {
        let task = preview(&self.task, 80);
        match &self.kind {
            HelperEventKind::Started => format!("◆ helper {} started: {task}", self.id),
            HelperEventKind::Finished { secs } => format!(
                "◆ helper {} finished after {}: {task}",
                self.id,
                duration(Duration::from_secs(*secs))
            ),
            HelperEventKind::Failed { secs, error } => format!(
                "◆ helper {} failed after {}: {}",
                self.id,
                duration(Duration::from_secs(*secs)),
                preview(error, 120)
            ),
            HelperEventKind::Stopped { secs } => format!(
                "◆ helper {} stopped after {}: {task}",
                self.id,
                duration(Duration::from_secs(*secs))
            ),
        }
    }
}

/// How a helper's run came out, for [`HelperBoard::finish`].
pub enum Outcome {
    /// Its rendered report.
    Done(String),
    Failed(String),
}

#[derive(Default)]
struct Board {
    /// Conversations that take background helpers.
    open: HashSet<String>,
    helpers: Vec<Arc<Helper>>,
    /// Reports the model has not had yet, per conversation: (helper, text).
    inbox: HashMap<String, VecDeque<(String, String)>>,
    /// Turns started for reports, per conversation.
    wakes: HashMap<String, VecDeque<Instant>>,
    /// One question at a time per conversation (see
    /// [`HelperBoard::one_at_a_time`]).
    turns: HashMap<String, Arc<tokio::sync::Mutex<()>>>,
    next: u64,
}

/// Every helper of this Casper process, by conversation.
pub struct HelperBoard {
    board: Mutex<Board>,
    events: tokio::sync::broadcast::Sender<HelperEvent>,
}

impl Default for HelperBoard {
    fn default() -> Self {
        Self {
            board: Mutex::default(),
            events: tokio::sync::broadcast::channel(256).0,
        }
    }
}

/// The board shared by every conversation in this process.
pub fn global() -> Arc<HelperBoard> {
    static GLOBAL: std::sync::OnceLock<Arc<HelperBoard>> = std::sync::OnceLock::new();
    GLOBAL
        .get_or_init(|| Arc::new(HelperBoard::default()))
        .clone()
}

impl HelperBoard {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    fn board(&self) -> MutexGuard<'_, Board> {
        self.board.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// `owner` takes background helpers from now on (a chat's conversation).
    pub fn open(&self, owner: &str) {
        self.board().open.insert(owner.to_string());
    }

    /// Whether `owner` takes background helpers.
    pub fn is_open(&self, owner: &str) -> bool {
        self.board().open.contains(owner)
    }

    /// The conversation ended: its helpers are stopped (each gets
    /// [`STOP_GRACE`] to end by itself, then is cut off) and it takes no
    /// more. Waits until they are gone.
    pub async fn close(&self, owner: &str) {
        let running = self.close_inner(owner);
        let _ = tokio::time::timeout(
            STOP_GRACE,
            futures_util::future::join_all(running.iter().map(|h| h.wait(STOP_GRACE))),
        )
        .await;
        for helper in running {
            if helper.is_running() {
                self.cut_off(&helper);
            }
        }
    }

    /// [`HelperBoard::close`] without waiting (the cut-off follows in the
    /// background when a runtime is there).
    pub fn close_now(&self, owner: &str) {
        for helper in self.close_inner(owner) {
            self.schedule_cut_off(helper);
        }
    }

    fn close_inner(&self, owner: &str) -> Vec<Arc<Helper>> {
        let running: Vec<Arc<Helper>> = {
            let mut board = self.board();
            board.open.remove(owner);
            board.inbox.remove(owner);
            board
                .helpers
                .iter()
                .filter(|h| h.owner == owner && h.is_running())
                .cloned()
                .collect()
        };
        for helper in &running {
            helper.stop_requested.store(true, Ordering::SeqCst);
            helper.control.stop();
        }
        running
    }

    /// Reports as they happen, for surfaces that show them to people.
    pub fn subscribe(&self) -> tokio::sync::broadcast::Receiver<HelperEvent> {
        self.events.subscribe()
    }

    /// Track a new helper of `owner`.
    pub fn register(&self, owner: &str, task: &str, background: bool, depth: u8) -> Arc<Helper> {
        let mut board = self.board();
        board.next += 1;
        let helper = Arc::new(Helper {
            id: format!("h{}", board.next),
            owner: owner.to_string(),
            task: clean(&preview(task, 120), 120),
            background,
            depth,
            started: Instant::now(),
            control: TurnControl::new(),
            inner: Mutex::new(Inner {
                state: HelperState::Running,
                model: None,
                ended: None,
                activity: VecDeque::new(),
                text: String::new(),
                report: None,
                steers: Vec::new(),
            }),
            done: tokio::sync::watch::channel(false).0,
            abort: Mutex::new(None),
            stop_requested: AtomicBool::new(false),
            work_done: AtomicBool::new(false),
            result_seen: AtomicBool::new(!background),
        });
        board.helpers.push(helper.clone());
        // Forget the oldest finished ones of this conversation.
        let finished: Vec<String> = board
            .helpers
            .iter()
            .filter(|h| h.owner == owner && !h.is_running())
            .map(|h| h.id.clone())
            .collect();
        if finished.len() > KEEP_FINISHED {
            let drop: Vec<String> = finished[..finished.len() - KEEP_FINISHED].to_vec();
            board.helpers.retain(|h| !drop.contains(&h.id));
        }
        drop(board);
        if background {
            let _ = self.events.send(HelperEvent {
                owner: owner.to_string(),
                id: helper.id.clone(),
                task: helper.task.clone(),
                kind: HelperEventKind::Started,
            });
        }
        helper
    }

    /// A helper's run ended. The first call counts; a background helper's
    /// report goes to its conversation's model (unless it already has the
    /// result, or the conversation ended) and people get a notice.
    pub fn finish(&self, helper: &Helper, outcome: Outcome) {
        let secs;
        let report;
        let kind;
        {
            let mut inner = helper.inner();
            if inner.state != HelperState::Running {
                return;
            }
            Helper::flush_text(&mut inner, helper.started);
            let now = Instant::now();
            secs = now.duration_since(helper.started).as_secs();
            let took = duration(Duration::from_secs(secs));
            let head = format!("Background helper {} (`{}`)", helper.id, helper.task);
            match outcome {
                Outcome::Done(text) => {
                    Helper::push_line(&mut inner, helper.started, "✓ finished");
                    inner.state = HelperState::Finished;
                    report = format!("{head} finished after {took}. Its {text}");
                    kind = HelperEventKind::Finished { secs };
                }
                Outcome::Failed(_) if helper.stop_requested() => {
                    Helper::push_line(&mut inner, helper.started, "■ stopped");
                    inner.state = HelperState::Stopped;
                    let last: Vec<String> = inner
                        .activity
                        .iter()
                        .rev()
                        .skip(1)
                        .take(5)
                        .cloned()
                        .collect();
                    let mut text =
                        format!("{head} was stopped by the user after {took}; it did not finish.");
                    if !last.is_empty() {
                        text.push_str("\nIts last steps:");
                        for line in last.iter().rev() {
                            text.push_str(&format!("\n{line}"));
                        }
                    }
                    report = text;
                    kind = HelperEventKind::Stopped { secs };
                }
                Outcome::Failed(error) => {
                    let error = crate::secret::redact(&error);
                    Helper::push_line(&mut inner, helper.started, &format!("✗ failed: {error}"));
                    inner.state = HelperState::Failed(error.clone());
                    report = format!("{head} failed after {took}: {error}");
                    kind = HelperEventKind::Failed { secs, error };
                }
            }
            inner.ended = Some(now);
            inner.report = Some(report.clone());
        }
        helper.work_done();
        helper.done.send_replace(true);
        if !helper.background {
            return;
        }
        {
            let mut board = self.board();
            if board.open.contains(&helper.owner) && !helper.seen() {
                let queue = board.inbox.entry(helper.owner.clone()).or_default();
                queue.push_back((helper.id.clone(), report));
                while queue.len() > INBOX_MAX {
                    queue.pop_front();
                }
            }
        }
        let _ = self.events.send(HelperEvent {
            owner: helper.owner.clone(),
            id: helper.id.clone(),
            task: helper.task.clone(),
            kind,
        });
    }

    /// `owner`'s helpers, oldest first.
    pub fn list(&self, owner: &str) -> Vec<Arc<Helper>> {
        self.board()
            .helpers
            .iter()
            .filter(|h| h.owner == owner)
            .cloned()
            .collect()
    }

    /// Background helpers of `owner` still running.
    pub fn running_background(&self, owner: &str) -> usize {
        self.list(owner)
            .iter()
            .filter(|h| h.background && h.is_running())
            .count()
    }

    /// A helper of `owner` by id (`h3`, or just `3`).
    pub fn find(&self, owner: &str, id: &str) -> Result<Arc<Helper>, String> {
        let id = id.trim();
        let wanted = if id.starts_with('h') {
            id.to_string()
        } else {
            format!("h{id}")
        };
        self.list(owner)
            .into_iter()
            .find(|h| h.id == wanted)
            .ok_or_else(|| format!("no helper `{id}` in this conversation"))
    }

    /// Stop one of `owner`'s helpers: its turn ends now (a running tool is
    /// cut off); if it has not ended after [`STOP_GRACE`] its task is.
    pub fn stop(&self, owner: &str, id: &str) -> Result<String, String> {
        let helper = self.find(owner, id)?;
        if !helper.is_running() {
            return Err(format!(
                "{} is not running ({})",
                helper.id,
                helper.state().word()
            ));
        }
        helper.stop_requested.store(true, Ordering::SeqCst);
        helper.control.stop();
        let id = helper.id.clone();
        self.schedule_cut_off(helper);
        Ok(format!("Stopping helper {id}."))
    }

    /// Add `text` to one of `owner`'s helpers' work: it joins its turn after
    /// its next tool result (or, if its turn ends first, as a follow-up).
    pub fn steer(&self, owner: &str, id: &str, text: &str) -> Result<String, String> {
        let text = text.trim();
        if text.is_empty() {
            return Err("nothing to steer with".into());
        }
        let helper = self.find(owner, id)?;
        if !helper.is_running() || helper.stop_requested() {
            return Err(format!(
                "{} is not running ({})",
                helper.id,
                helper.state().word()
            ));
        }
        if helper.control.steer_soon(text) == Taken::No {
            helper.inner().steers.push(text.to_string());
        }
        helper.note(&format!("↪ steer queued: {}", preview(text, 120)));
        Ok(format!(
            "Helper {} takes this after its next tool result.",
            helper.id
        ))
    }

    fn schedule_cut_off(&self, helper: Arc<Helper>) {
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let board = self.events.clone();
        runtime.spawn(async move {
            if helper.wait(STOP_GRACE).await {
                return;
            }
            if helper.work_done.load(Ordering::SeqCst) {
                // Only its worktree is being tidied: let it finish.
                return;
            }
            cut(&helper, &board);
        });
    }

    fn cut_off(&self, helper: &Arc<Helper>) {
        if helper.work_done.load(Ordering::SeqCst) {
            return;
        }
        cut(helper, &self.events);
    }

    /// Whether reports wait for `owner`'s model.
    pub fn has_pending(&self, owner: &str) -> bool {
        let mut board = self.board();
        let seen: Vec<String> = board
            .helpers
            .iter()
            .filter(|h| h.owner == owner && h.seen())
            .map(|h| h.id.clone())
            .collect();
        let Some(queue) = board.inbox.get_mut(owner) else {
            return false;
        };
        queue.retain(|(id, _)| !seen.contains(id));
        !queue.is_empty()
    }

    /// The reports waiting for `owner`'s model, oldest first; they are not
    /// given again.
    pub fn take_for_model(&self, owner: &str) -> Vec<String> {
        let mut board = self.board();
        let taken = board.inbox.remove(owner).unwrap_or_default();
        let helpers = board.helpers.clone();
        drop(board);
        taken
            .into_iter()
            .filter(|(id, _)| {
                !helpers
                    .iter()
                    .any(|h| &h.id == id && h.owner == owner && h.seen())
            })
            .map(|(id, text)| {
                if let Some(h) = helpers.iter().find(|h| h.id == id) {
                    h.mark_seen();
                }
                text
            })
            .collect()
    }

    /// Whether a turn may be started now for `owner`'s reports; when it
    /// may, the start is counted.
    pub fn may_wake(&self, owner: &str) -> bool {
        let mut board = self.board();
        let now = Instant::now();
        let list = board.wakes.entry(owner.to_string()).or_default();
        while list
            .front()
            .is_some_and(|t| now.duration_since(*t) > Duration::from_secs(3600))
        {
            list.pop_front();
        }
        if list
            .back()
            .is_some_and(|t| now.duration_since(*t) < WAKE_EVERY)
            || list.len() >= WAKES_PER_HOUR
        {
            return false;
        }
        list.push_back(now);
        true
    }

    /// `approver`, asking one question at a time with every other approver
    /// (and clarifier) this gives out for `owner`: the conversation's own
    /// turns and its helpers (running in the background, across rebuilt
    /// agents) never put two questions in front of the human at once. Do
    /// not wrap an approver twice for the same conversation (the second
    /// wait would be on the first).
    pub fn one_at_a_time(&self, owner: &str, approver: Arc<dyn Approver>) -> Arc<dyn Approver> {
        Arc::new(crate::task::OneAtATime::sharing(approver, self.turn(owner)))
    }

    /// [`HelperBoard::one_at_a_time`] for `clarify`: a helper's question
    /// waits while another (or an approval) is open in the conversation.
    pub fn one_question_at_a_time(
        &self,
        owner: &str,
        clarifier: Arc<dyn crate::clarify::Clarifier>,
    ) -> Arc<dyn crate::clarify::Clarifier> {
        Arc::new(OneQuestionAtATime {
            inner: clarifier,
            turn: self.turn(owner),
        })
    }

    fn turn(&self, owner: &str) -> Arc<tokio::sync::Mutex<()>> {
        self.board()
            .turns
            .entry(owner.to_string())
            .or_default()
            .clone()
    }
}

/// A clarifier that waits its turn among the conversation's questions.
struct OneQuestionAtATime {
    inner: Arc<dyn crate::clarify::Clarifier>,
    turn: Arc<tokio::sync::Mutex<()>>,
}

#[async_trait]
impl crate::clarify::Clarifier for OneQuestionAtATime {
    async fn ask(
        &self,
        questions: &[crate::clarify::Question],
    ) -> (Vec<crate::clarify::Answer>, crate::clarify::Outcome) {
        let _turn = self.turn.lock().await;
        self.inner.ask(questions).await
    }
}

/// Ends a helper's entry when its run is dropped before it reports (the
/// turn waiting for it was stopped, its task was cut off): it then shows as
/// stopped, never as running on. Harmless once the run has reported.
pub struct FinishOnDrop {
    board: Arc<HelperBoard>,
    helper: Arc<Helper>,
}

impl FinishOnDrop {
    pub fn new(board: Arc<HelperBoard>, helper: Arc<Helper>) -> Self {
        Self { board, helper }
    }
}

impl Drop for FinishOnDrop {
    fn drop(&mut self) {
        if self.helper.is_running() {
            self.helper.stop_requested.store(true, Ordering::SeqCst);
            self.board.finish(
                &self.helper,
                Outcome::Failed("its run ended before it reported".into()),
            );
        }
    }
}

/// Cut a helper's task off and mark it stopped.
fn cut(helper: &Arc<Helper>, events: &tokio::sync::broadcast::Sender<HelperEvent>) {
    if let Some(handle) = helper
        .abort
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .take()
    {
        handle.abort();
    }
    let secs;
    {
        let mut inner = helper.inner();
        if inner.state != HelperState::Running {
            return;
        }
        Helper::push_line(&mut inner, helper.started, "■ stopped (cut off)");
        inner.state = HelperState::Stopped;
        let now = Instant::now();
        secs = now.duration_since(helper.started).as_secs();
        inner.ended = Some(now);
        inner.report = Some(format!(
            "Background helper {} (`{}`) was stopped after {}; it did not finish.",
            helper.id,
            helper.task,
            duration(Duration::from_secs(secs))
        ));
    }
    helper.done.send_replace(true);
    if helper.background {
        let _ = events.send(HelperEvent {
            owner: helper.owner.clone(),
            id: helper.id.clone(),
            task: helper.task.clone(),
            kind: HelperEventKind::Stopped { secs },
        });
    }
}

/// Several reports as one block for the model.
pub fn render_reports(reports: &[String]) -> String {
    let mut out = String::from("[Background helper report — not from the user]\n");
    for (i, report) in reports.iter().enumerate() {
        if i > 0 {
            out.push('\n');
        }
        out.push_str(report.trim_end());
        out.push('\n');
    }
    out.push_str("`helpers` (status, result) shows more.");
    out
}

/// What the model is told in a turn started for helper reports.
pub const WAKE_NOTE: &str = "This turn was started by Casper because of the report above, not by \
     the user. Tell the user briefly what came back and what it means for the work, and carry \
     on if the next step was waiting for it; if nothing needs doing, answer in one short line.";

/// An approver that marks its questions as coming from one helper, so the
/// human knows who asks while the conversation itself is idle. The answer
/// still comes from the wrapped approver; rules and grants see the call as
/// it is (only the phrase gets the label).
pub struct Labelled {
    inner: Arc<dyn Approver>,
    label: String,
}

impl Labelled {
    pub fn new(inner: Arc<dyn Approver>, label: impl Into<String>) -> Self {
        Self {
            inner,
            label: label.into(),
        }
    }

    fn mark(&self, prompt: &casper_approval::Prompt) -> casper_approval::Prompt {
        let mut prompt = prompt.clone();
        prompt.phrase = format!("[{}] {}", self.label, prompt.phrase);
        prompt
    }
}

#[async_trait]
impl Approver for Labelled {
    async fn ask(&self, prompt: &casper_approval::Prompt) -> Decision {
        self.inner.ask(&self.mark(prompt)).await
    }

    async fn ask_in(&self, prompt: &casper_approval::Prompt, ctx: &ToolContext) -> Decision {
        self.inner.ask_in(&self.mark(prompt), ctx).await
    }

    fn rules(&self) -> Option<Arc<casper_approval::Rules>> {
        self.inner.rules()
    }
}

/// The model's handle on its conversation's helpers.
pub struct HelpersTool {
    board: Arc<HelperBoard>,
    owner: String,
}

impl HelpersTool {
    pub fn new(board: Arc<HelperBoard>, owner: impl Into<String>) -> Self {
        Self {
            board,
            owner: owner.into(),
        }
    }
}

fn arg<'a>(args: &'a Value, key: &str) -> Option<&'a str> {
    args.get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

#[async_trait]
impl Tool for HelpersTool {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "helpers".into(),
            description: "Your helpers in this conversation, above all those started with \
                          task(background=true). list: every helper, running or finished. \
                          status: one helper's state and recent activity. wait: until it \
                          finishes or `timeout` seconds pass (default 60, at most 600), then its \
                          report. steer: add `text` to its instructions; it takes it after its \
                          next tool result. stop: end it now. result: its report, once it \
                          finished. `id` is the helper's id (h3). A finished helper's report \
                          also reaches you by itself."
                .into(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "action": {"type": "string", "enum": ["list", "status", "wait", "steer", "stop", "result"]},
                    "id": {"type": "string", "description": "The helper (h3); not needed for list."},
                    "text": {"type": "string", "description": "For steer: what to add to its instructions."},
                    "timeout": {"type": "integer", "minimum": 1, "maximum": MAX_WAIT_SECS, "description": "Seconds for wait."}
                },
                "required": ["action"],
                "additionalProperties": false
            }),
            // It reads, steers or stops this conversation's own helpers;
            // what a helper runs is approved as it runs.
            needs_approval: false,
        }
    }

    async fn run(&self, args: Value, ctx: &ToolContext) -> Result<ToolOutput, ToolError> {
        let action = arg(&args, "action").unwrap_or("");
        if action == "list" {
            let helpers = self.board.list(&self.owner);
            if helpers.is_empty() {
                return Ok(ToolOutput::ok("No helpers in this conversation."));
            }
            let lines: Vec<String> = helpers.iter().map(|h| h.info().line()).collect();
            return Ok(ToolOutput::ok(lines.join("\n")));
        }
        let Some(id) = arg(&args, "id") else {
            return Err(ToolError::InvalidArgs {
                tool: "helpers".into(),
                message: format!("`{action}` needs id"),
            });
        };
        let helper = match self.board.find(&self.owner, id) {
            Ok(h) => h,
            Err(e) => return Ok(ToolOutput::error(e)),
        };
        let finished = |helper: &Helper| {
            helper.mark_seen();
            helper
                .report()
                .unwrap_or_else(|| format!("{} ended without a report", helper.id))
        };
        match action {
            "status" => {
                let mut out = helper.info().line();
                let activity = helper.activity(30);
                if !activity.is_empty() {
                    out.push_str("\nRecent activity:\n");
                    out.push_str(&activity.join("\n"));
                }
                Ok(ToolOutput::ok(out))
            }
            "result" => Ok(if helper.is_running() {
                ToolOutput::ok(format!(
                    "{} is still running; `helpers wait` waits for it.\n{}",
                    helper.id,
                    helper.info().line()
                ))
            } else {
                ToolOutput::ok(finished(&helper))
            }),
            "wait" => {
                let secs = args
                    .get("timeout")
                    .and_then(Value::as_u64)
                    .unwrap_or(60)
                    .clamp(1, MAX_WAIT_SECS);
                let limit = Duration::from_secs(secs);
                // A redirect from the user ends the wait: they want the
                // turn back.
                let interrupted = async {
                    match &ctx.control {
                        Some(control) => control.detach_requested().await,
                        None => std::future::pending::<()>().await,
                    }
                };
                let ended = tokio::select! {
                    ended = helper.wait(limit) => ended,
                    () = interrupted => false,
                };
                Ok(if ended {
                    ToolOutput::ok(finished(&helper))
                } else {
                    ToolOutput::ok(format!(
                        "{} is still running after the wait.\n{}",
                        helper.id,
                        helper.info().line()
                    ))
                })
            }
            "steer" => {
                let Some(text) = arg(&args, "text") else {
                    return Err(ToolError::InvalidArgs {
                        tool: "helpers".into(),
                        message: "steer needs text".into(),
                    });
                };
                Ok(match self.board.steer(&self.owner, id, text) {
                    Ok(reply) => ToolOutput::ok(reply),
                    Err(e) => ToolOutput::error(e),
                })
            }
            "stop" => match self.board.stop(&self.owner, id) {
                Ok(_) => {
                    // The model asked: its own stop is not reported back.
                    helper.mark_seen();
                    helper.wait(STOP_GRACE + Duration::from_secs(2)).await;
                    Ok(ToolOutput::ok(format!(
                        "Stopped {}.\n{}",
                        helper.id,
                        helper.info().line()
                    )))
                }
                Err(e) => Ok(ToolOutput::error(e)),
            },
            other => Err(ToolError::InvalidArgs {
                tool: "helpers".into(),
                message: format!("unknown action '{other}'"),
            }),
        }
    }
}

/// A conversation's toolbox that hands the model its helpers' reports with
/// the result of its next tool call.
pub struct WithHelperReports {
    inner: Arc<dyn Toolbox>,
    board: Arc<HelperBoard>,
    owner: String,
}

impl WithHelperReports {
    pub fn new(inner: Arc<dyn Toolbox>, board: Arc<HelperBoard>, owner: impl Into<String>) -> Self {
        Self {
            inner,
            board,
            owner: owner.into(),
        }
    }
}

#[async_trait]
impl Toolbox for WithHelperReports {
    fn specs(&self) -> Vec<ToolSpec> {
        self.inner.specs()
    }

    fn needs_approval(&self, tool: &str) -> bool {
        self.inner.needs_approval(tool)
    }

    fn spec_for(&self, tool: &str) -> Option<ToolSpec> {
        self.inner.spec_for(tool)
    }

    fn parallel_safe(&self, call: &crate::message::ToolCall) -> bool {
        self.inner.parallel_safe(call)
    }

    fn system_note(&self) -> Option<String> {
        self.inner.system_note()
    }

    async fn execute(
        &self,
        call: &crate::message::ToolCall,
        ctx: &ToolContext,
    ) -> Result<ToolOutput, ToolError> {
        let mut out = self.inner.execute(call, ctx).await?;
        if self.board.has_pending(&self.owner) {
            let reports = self.board.take_for_model(&self.owner);
            if !reports.is_empty() {
                out.content.push_str("\n\n");
                out.content.push_str(&render_reports(&reports));
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn durations_read_well() {
        assert_eq!(duration(Duration::from_secs(42)), "42s");
        assert_eq!(duration(Duration::from_secs(185)), "3m 05s");
        assert_eq!(duration(Duration::from_secs(3720)), "1h 02m");
    }

    #[test]
    fn activity_is_one_redacted_line_and_bounded() {
        let board = HelperBoard::new();
        let h = board.register("c", "fix the parser\nand more", true, 1);
        assert_eq!(h.task, "fix the parser");
        h.observe(&AgentEvent::Delta {
            text: "looking\nat it".into(),
        });
        h.observe(&AgentEvent::ToolCall {
            name: "bash".into(),
            summary: "cargo test".into(),
            arguments: serde_json::Value::Null,
        });
        let lines = h.activity(10);
        assert!(lines[0].ends_with("said: looking at it"), "{lines:?}");
        assert!(lines[1].ends_with("→ bash cargo test"), "{lines:?}");
        assert_eq!(h.info().last, "→ bash cargo test");
        for i in 0..(ACTIVITY_LINES + 10) {
            h.note(&format!("step {i}"));
        }
        assert_eq!(h.activity(usize::MAX).len(), ACTIVITY_LINES);
    }

    #[test]
    fn ids_belong_to_their_conversation_and_finished_ones_are_bounded() {
        let board = HelperBoard::new();
        board.open("a");
        let h = board.register("a", "one", true, 1);
        assert!(board.find("a", &h.id).is_ok());
        assert!(board.find("a", h.id.trim_start_matches('h')).is_ok());
        assert!(board.find("b", &h.id).is_err(), "another conversation");
        board.finish(&h, Outcome::Done("report (1 turns):\nok".into()));
        assert!(board.has_pending("a"));
        let reports = board.take_for_model("a");
        assert_eq!(reports.len(), 1);
        assert!(reports[0].contains("finished after"), "{reports:?}");
        assert!(!board.has_pending("a"));
        for i in 0..(KEEP_FINISHED + 5) {
            let h = board.register("a", &format!("t{i}"), true, 1);
            board.finish(&h, Outcome::Failed("x".into()));
        }
        assert!(board.list("a").len() <= KEEP_FINISHED + 1);
    }

    #[test]
    fn a_seen_result_is_not_reported_and_a_closed_conversation_gets_none() {
        let board = HelperBoard::new();
        board.open("a");
        let h = board.register("a", "one", true, 1);
        board.finish(&h, Outcome::Done("report:\nok".into()));
        h.mark_seen();
        assert!(!board.has_pending("a"));
        let h = board.register("closed", "two", true, 1);
        board.finish(&h, Outcome::Done("report:\nok".into()));
        assert!(!board.has_pending("closed"));
    }

    #[test]
    fn wakes_are_rate_limited_per_conversation() {
        let board = HelperBoard::new();
        assert!(board.may_wake("a"));
        assert!(!board.may_wake("a"));
        assert!(board.may_wake("b"));
    }
}
