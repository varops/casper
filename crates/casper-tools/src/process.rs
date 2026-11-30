//! Background processes: `bash` with `background: true` starts a command and
//! returns at once; `process_manage` polls, waits on, feeds and stops it.
//!
//! Processes belong to the conversation that started them: another chat or
//! room cannot see or touch them. They live while Casper runs: a one-shot run
//! or a chat stops them when it ends; the gateway keeps them. Output is kept
//! as a rolling window of recent lines.
//!
//! **Notifications.** A process started with `notify_on_complete` reports
//! when it exits, and one started with `watch` patterns reports output lines
//! that match them. Each report is an [`ProcessEvent`]: surfaces subscribe
//! to show it to people ([`ProcessRegistry::subscribe`]), and the model gets
//! it at its next tool call ([`WithProcessNotices`]) or, when no turn is
//! running, in a short turn of its own started by the surface
//! ([`ProcessRegistry::take_for_model`], [`ProcessRegistry::may_wake`]).
//! Nothing floods: a process reports a watch match at most every
//! [`WATCH_EVERY`] (later matches are gathered into the next report) and at
//! most [`WATCH_MAX`] times, after which it reports only its exit; at most
//! [`INBOX_MAX`] reports wait per conversation, and a conversation is woken
//! at most once every [`WAKE_EVERY`] and [`WAKES_PER_HOUR`] times an hour.

#![forbid(unsafe_code)]

use casper_core::{Tool, ToolCall, ToolContext, ToolError, ToolOutput, ToolSpec, Toolbox};
use serde_json::{Value, json};
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// Lines of output kept per process.
const KEEP_LINES: usize = 5_000;
/// Processes remembered per registry (finished ones are dropped first).
const KEEP_PROCESSES: usize = 64;
/// Characters returned by one poll/log/wait.
const MAX_CHARS: usize = 20_000;
/// Shortest time between two watch reports of one process.
pub const WATCH_EVERY: Duration = Duration::from_secs(10);
/// Watch reports one process may make; then only its exit is reported.
pub const WATCH_MAX: usize = 10;
/// Patterns one process may watch for, and how long one may be.
const WATCH_PATTERNS: usize = 8;
const WATCH_PATTERN_CHARS: usize = 200;
/// Reports waiting for the model, per conversation (the oldest go first).
pub const INBOX_MAX: usize = 20;
/// Shortest time between two turns started for a conversation's reports.
pub const WAKE_EVERY: Duration = Duration::from_secs(30);
/// Turns started for reports, per conversation and hour.
pub const WAKES_PER_HOUR: usize = 20;
/// Output shown with a report.
const REPORT_TAIL_CHARS: usize = 1_500;
/// Matching lines shown with one watch report.
const REPORT_LINES: usize = 10;

#[derive(Default)]
struct Output {
    lines: VecDeque<String>,
    /// Number of the first line still kept (lines before it scrolled away).
    first: usize,
    /// A line still being written.
    partial: String,
    /// The next line a poll has not returned yet.
    polled: usize,
    /// Everything written (up to the cap) while the process runs in the
    /// foreground, for its call's result; dropped once it is moved to the
    /// background.
    attached: Option<String>,
    attached_cap: usize,
}

impl Output {
    /// Append output; the lines it completed.
    fn push(&mut self, text: &str) -> Vec<String> {
        if let Some(all) = self.attached.as_mut()
            && all.len() < self.attached_cap
        {
            all.push_str(text);
        }
        let mut done = Vec::new();
        self.partial.push_str(text);
        while let Some(pos) = self.partial.find('\n') {
            let line: String = self.partial.drain(..=pos).collect();
            let line = line.trim_end_matches(['\n', '\r']).to_string();
            done.push(line.clone());
            self.lines.push_back(line);
            if self.lines.len() > KEEP_LINES {
                self.lines.pop_front();
                self.first += 1;
            }
        }
        done
    }

    fn end(&self) -> usize {
        self.first + self.lines.len()
    }

    /// Lines `from..` (clamped to what is kept), plus the unfinished line.
    fn from(&self, from: usize) -> (usize, String) {
        let start = from.max(self.first);
        let mut out = String::new();
        for line in self.lines.iter().skip(start - self.first) {
            out.push_str(line);
            out.push('\n');
        }
        if !self.partial.is_empty() {
            out.push_str(&self.partial);
        }
        (start, cap(out))
    }

    /// The last `chars` characters of output.
    fn tail(&self, chars: usize) -> String {
        let (_, text) = self.from(self.end().saturating_sub(60));
        let count = text.chars().count();
        if count <= chars {
            return text;
        }
        let tail: String = text.chars().skip(count - chars).collect();
        format!("…{tail}")
    }
}

fn cap(text: String) -> String {
    if text.chars().count() <= MAX_CHARS {
        return text;
    }
    // Keep the end: the most recent output matters most.
    let skip = text.chars().count() - MAX_CHARS;
    format!(
        "… [{skip} earlier characters not shown]\n{}",
        text.chars().skip(skip).collect::<String>()
    )
}

/// One thing to watch for in a process's output: plain text (case
/// sensitive), or a regular expression written as `/…/`.
#[derive(Debug, Clone)]
pub enum Pattern {
    Text(String),
    Regex(String, regex::Regex),
}

impl Pattern {
    pub fn parse(raw: &str) -> Result<Self, String> {
        let raw = raw.trim();
        if raw.is_empty() {
            return Err("a watch pattern is empty".into());
        }
        if raw.chars().count() > WATCH_PATTERN_CHARS {
            return Err(format!(
                "a watch pattern is longer than {WATCH_PATTERN_CHARS} characters"
            ));
        }
        if raw.len() > 2 && raw.starts_with('/') && raw.ends_with('/') {
            let source = &raw[1..raw.len() - 1];
            let re = regex::RegexBuilder::new(source)
                .size_limit(1 << 20)
                .build()
                .map_err(|e| format!("bad watch regex {raw}: {e}"))?;
            return Ok(Pattern::Regex(raw.to_string(), re));
        }
        Ok(Pattern::Text(raw.to_string()))
    }

    fn label(&self) -> &str {
        match self {
            Pattern::Text(t) => t,
            Pattern::Regex(raw, _) => raw,
        }
    }

    fn matches(&self, line: &str) -> bool {
        match self {
            Pattern::Text(t) => line.contains(t.as_str()),
            Pattern::Regex(_, re) => re.is_match(line),
        }
    }
}

/// `bash`'s `watch` argument: at most [`WATCH_PATTERNS`] patterns.
pub fn parse_watch(args: &Value) -> Result<Vec<Pattern>, String> {
    let Some(list) = args.get("watch") else {
        return Ok(Vec::new());
    };
    let items: Vec<&str> = match list {
        Value::Null => Vec::new(),
        Value::String(s) => vec![s.as_str()],
        Value::Array(items) => items
            .iter()
            .map(|v| v.as_str().ok_or("watch patterns are strings"))
            .collect::<Result<_, _>>()?,
        _ => return Err("`watch` is a list of strings".into()),
    };
    if items.len() > WATCH_PATTERNS {
        return Err(format!("at most {WATCH_PATTERNS} watch patterns"));
    }
    items.into_iter().map(Pattern::parse).collect()
}

/// Watching one process's output.
struct Watch {
    patterns: Vec<Pattern>,
    /// When the last report went out, and how many have.
    last: Option<Instant>,
    sent: usize,
    /// Matches not reported yet: (pattern, line).
    held: Vec<(String, String)>,
    /// Matches beyond what one report shows.
    more: usize,
    /// A report of the held matches is due once the interval passes.
    flush_due: bool,
}

/// What a report is about.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EventKind {
    /// It ended (`refused`: it broke a rule checked at the end).
    Exited {
        code: i32,
        secs: u64,
        refused: Option<String>,
    },
    /// Output matched a watch pattern.
    Matched {
        pattern: String,
        lines: Vec<String>,
        more: usize,
    },
    /// Watching stopped (too many reports); only the exit will be reported.
    WatchStopped,
    /// `heartbeat_seconds`: output it printed since the last report (the
    /// newest lines of it), while it keeps running.
    Heartbeat {
        /// New lines since the last report (all of them, not only shown).
        new_lines: usize,
        lines: Vec<String>,
        secs: u64,
    },
}

/// A report about a background process, for people and for the model.
#[derive(Debug, Clone)]
pub struct ProcessEvent {
    /// The conversation the process belongs to.
    pub owner: String,
    pub process_id: String,
    /// The command (redacted, first line, shortened).
    pub command: String,
    pub kind: EventKind,
    /// Recent output (redacted).
    pub tail: String,
}

impl ProcessEvent {
    /// One line for people.
    pub fn notice(&self) -> String {
        let short = |s: &str| {
            let s: String = s.chars().take(80).collect();
            s
        };
        match &self.kind {
            EventKind::Exited {
                refused: Some(why), ..
            } => format!(
                "⚙ {} was refused: {} ({})",
                self.process_id,
                short(why),
                short(&self.command)
            ),
            EventKind::Exited { code, secs, .. } => format!(
                "⚙ {} {} after {secs}s: {}",
                self.process_id,
                if *code == 0 {
                    "finished".to_string()
                } else {
                    format!("exited with status {code}")
                },
                short(&self.command)
            ),
            EventKind::Matched { pattern, lines, .. } => format!(
                "⚙ {} matched \"{}\": {}",
                self.process_id,
                short(pattern),
                short(lines.first().map(String::as_str).unwrap_or(""))
            ),
            EventKind::WatchStopped => format!(
                "⚙ {}: watch stopped after {WATCH_MAX} reports; its exit will still be reported",
                self.process_id
            ),
            EventKind::Heartbeat {
                new_lines, lines, ..
            } => format!(
                "⚙ {} still running, {new_lines} new line(s): {}",
                self.process_id,
                short(lines.last().map(String::as_str).unwrap_or(""))
            ),
        }
    }

    /// The report as the model reads it.
    pub fn for_model(&self) -> String {
        let head = format!(
            "Background process {} (`{}`)",
            self.process_id, self.command
        );
        match &self.kind {
            EventKind::Exited {
                refused: Some(why), ..
            } => format!("{head} ended and was refused: {why}."),
            EventKind::Exited { code, secs, .. } => {
                let mut text = format!("{head} exited with status {code} after {secs}s.");
                if !self.tail.trim().is_empty() {
                    text.push_str(&format!("\nLast output:\n{}", self.tail.trim_end()));
                }
                text
            }
            EventKind::Matched {
                pattern,
                lines,
                more,
            } => {
                let mut text = format!(
                    "{head} printed output matching \"{pattern}\":\n{}",
                    lines.join("\n")
                );
                if *more > 0 {
                    text.push_str(&format!("\n(+{more} more matching lines)"));
                }
                text
            }
            EventKind::WatchStopped => format!(
                "{head}: watching stopped after {WATCH_MAX} reports; you will be told when it exits."
            ),
            EventKind::Heartbeat {
                new_lines,
                lines,
                secs,
            } => {
                let mut text = format!(
                    "{head} is still running after {secs}s and printed {new_lines} new line(s) \
                     since the last report"
                );
                if lines.is_empty() {
                    text.push('.');
                } else {
                    let shown = if lines.len() < *new_lines {
                        format!(" (the last {}):", lines.len())
                    } else {
                        ":".to_string()
                    };
                    text.push_str(&format!("{shown}\n{}", lines.join("\n")));
                }
                text
            }
        }
    }
}

/// Several reports as one block for the model.
pub fn render_for_model(events: &[ProcessEvent]) -> String {
    let mut out = String::from("[Background process report — not from the user]\n");
    for (i, e) in events.iter().enumerate() {
        if i > 0 {
            out.push('\n');
        }
        out.push_str(&e.for_model());
        out.push('\n');
    }
    out.push_str("process_manage log/poll shows more.");
    out
}

/// The message of a turn started for reports while no turn was running.
pub fn wake_message(events: &[ProcessEvent]) -> String {
    format!(
        "{}\n\nThis turn was started by Casper because of the report above, not by the user. \
         If it needs something from you (tell the user what happened, fix and rerun, start \
         the next step), do it; otherwise answer in one short line.",
        render_for_model(events)
    )
}

/// How a background process is started.
#[derive(Default)]
pub struct StartOptions {
    /// Report when it exits.
    pub notify_on_complete: bool,
    /// Report output lines matching these.
    pub watch: Vec<Pattern>,
    /// Stops it where it really runs (a container, a remote host), before
    /// the local process is stopped.
    pub killer: Option<Box<dyn Fn() + Send + Sync>>,
    /// Runs once when it exits; may return a reason to mark it refused.
    pub finish: Option<Box<dyn FnOnce() -> Option<String> + Send>>,
    /// A foreground command (its call waits for it), keeping up to this
    /// many bytes of output for the result: unlisted and unreported until
    /// [`Proc::reveal`] moves it to the background.
    pub attached: Option<usize>,
    /// `heartbeat_seconds`: every this often while it runs, report the
    /// output printed since the last report (nothing when there is none).
    /// (`bash` keeps it within [`HEARTBEAT_MIN`]..[`HEARTBEAT_MAX`].)
    pub heartbeat: Option<Duration>,
}

/// The shortest heartbeat interval.
pub const HEARTBEAT_MIN: Duration = Duration::from_secs(10);
/// The longest heartbeat interval.
pub const HEARTBEAT_MAX: Duration = Duration::from_secs(86_400);
/// Lines one heartbeat report shows (the newest).
const HEARTBEAT_LINES: usize = 15;

/// `bash`'s `heartbeat_seconds` argument: `None` when it is not given (or
/// is 0); otherwise clamped to [`HEARTBEAT_MIN`]..[`HEARTBEAT_MAX`].
pub fn parse_heartbeat(args: &Value) -> Result<Option<Duration>, String> {
    let Some(value) = args.get("heartbeat_seconds").filter(|v| !v.is_null()) else {
        return Ok(None);
    };
    let secs = value
        .as_f64()
        .filter(|n| n.is_finite() && *n >= 0.0)
        .ok_or("heartbeat_seconds is a number of seconds")?;
    if secs == 0.0 {
        return Ok(None);
    }
    let every = Duration::from_secs_f64(secs.min(HEARTBEAT_MAX.as_secs_f64()));
    Ok(Some(every.clamp(HEARTBEAT_MIN, HEARTBEAT_MAX)))
}

/// Where a process's input goes: its stdin pipe, or the terminal of a
/// command started under a pseudo-terminal.
pub type Input = Box<dyn tokio::io::AsyncWrite + Unpin + Send>;

/// Where a process's output comes from.
pub type OutputStream = Box<dyn tokio::io::AsyncRead + Unpin + Send>;

/// A started command as the registry tracks it: the child to wait for, its
/// input, and its output streams (stdout and stderr, or one terminal).
pub struct Spawned {
    pub child: tokio::process::Child,
    pub input: Option<Input>,
    pub outputs: Vec<OutputStream>,
}

impl From<tokio::process::Child> for Spawned {
    fn from(mut child: tokio::process::Child) -> Self {
        let input = child.stdin.take().map(|s| Box::new(s) as Input);
        let outputs = [
            child.stdout.take().map(|s| Box::new(s) as OutputStream),
            child.stderr.take().map(|s| Box::new(s) as OutputStream),
        ]
        .into_iter()
        .flatten()
        .collect();
        Self {
            child,
            input,
            outputs,
        }
    }
}

/// One background process.
pub struct Proc {
    pub id: String,
    owner: String,
    pub command: String,
    pub pid: Option<u32>,
    started: Instant,
    /// When it exited.
    ended: Mutex<Option<Instant>>,
    output: Mutex<Output>,
    stdin: tokio::sync::Mutex<Option<Input>>,
    exit: tokio::sync::watch::Receiver<Option<i32>>,
    /// Set when the command broke a rule only checkable at the end (a new
    /// `.git` entry in the sandbox).
    refused: Mutex<Option<String>>,
    notify: AtomicBool,
    watch: Mutex<Option<Watch>>,
    /// The model saw that it exited (wait, poll, log, list): no report.
    exit_seen: AtomicBool,
    /// Stopped on request (kill, or Casper ending): no report.
    stopped: AtomicBool,
    killer: Option<Box<dyn Fn() + Send + Sync>>,
    /// A foreground command not (yet) moved to the background.
    hidden: AtomicBool,
}

impl Proc {
    pub fn exit_code(&self) -> Option<i32> {
        *self.exit.borrow()
    }

    fn status(&self) -> String {
        if let Some(why) = self.refused.lock().ok().and_then(|r| r.clone()) {
            return format!("refused: {why}");
        }
        match self.exit_code() {
            None => format!("running for {}s", self.started.elapsed().as_secs()),
            Some(code) => format!("exited with {code}"),
        }
    }

    /// `running for 12s`, `exited with 0`, `refused: …`.
    pub fn status_text(&self) -> String {
        self.status()
    }

    pub fn is_running(&self) -> bool {
        self.exit_code().is_none()
    }

    /// How long it has run, or ran.
    pub fn elapsed(&self) -> Duration {
        match self.ended.lock().ok().and_then(|e| *e) {
            Some(end) => end.duration_since(self.started),
            None => self.started.elapsed(),
        }
    }

    /// How long ago it exited, once it has.
    pub fn ended_ago(&self) -> Option<Duration> {
        self.ended.lock().ok().and_then(|e| *e).map(|e| e.elapsed())
    }

    /// It was stopped on request (kill, or Casper ending).
    pub fn was_stopped(&self) -> bool {
        self.stopped.load(Ordering::SeqCst)
    }

    /// The command as shown to people: redacted, first line, shortened.
    pub fn label(&self) -> String {
        self.short_command()
    }

    /// Wait until it exits; its output is all read by then.
    pub async fn wait_exit(&self) -> i32 {
        let mut rx = self.exit.clone();
        match rx.wait_for(|c| c.is_some()).await {
            Ok(code) => code.unwrap_or(-1),
            Err(_) => -1,
        }
    }

    /// Why the run was refused at its end (a `.git` entry made in the
    /// sandbox), if it was.
    pub fn refused_reason(&self) -> Option<String> {
        self.refused.lock().ok().and_then(|r| r.clone())
    }

    /// What a foreground command wrote (up to its cap).
    pub fn attached_output(&self) -> String {
        self.output
            .lock()
            .ok()
            .and_then(|o| o.attached.clone())
            .unwrap_or_default()
    }

    /// The last `lines` lines of output.
    pub fn last_lines(&self, lines: usize) -> String {
        self.output
            .lock()
            .map(|o| o.from(o.end().saturating_sub(lines)).1)
            .unwrap_or_default()
    }

    /// Move a foreground command to the background: listed from now on,
    /// and its exit reported like a process started with
    /// `notify_on_complete` (once, through the registry's reports).
    pub fn reveal(&self) {
        if let Ok(mut out) = self.output.lock() {
            out.attached = None;
        }
        self.notify.store(true, Ordering::SeqCst);
        self.hidden.store(false, Ordering::SeqCst);
    }

    fn is_hidden(&self) -> bool {
        self.hidden.load(Ordering::SeqCst)
    }

    /// Stop the process and everything it started (its process group, and
    /// wherever it really runs).
    pub fn kill(&self) {
        if self.exit_code().is_some() {
            return;
        }
        self.stopped.store(true, Ordering::SeqCst);
        if let Some(killer) = &self.killer {
            killer();
        }
        if let Some(pid) = self.pid {
            crate::signal_group(pid, rustix::process::Signal::TERM);
            std::thread::sleep(Duration::from_millis(300));
            if self.exit_code().is_none() {
                crate::signal_group(pid, rustix::process::Signal::KILL);
            }
        }
    }

    fn short_command(&self) -> String {
        let first = casper_core::redact(self.command.lines().next().unwrap_or(""));
        let mut s: String = first.chars().take(120).collect();
        if first.chars().count() > 120 || self.command.lines().count() > 1 {
            s.push('…');
        }
        s
    }
}

/// Every background process of this Casper process.
pub struct ProcessRegistry {
    procs: Mutex<Vec<Arc<Proc>>>,
    events: tokio::sync::broadcast::Sender<ProcessEvent>,
    /// Reports the model has not had yet, per conversation.
    inbox: SharedInbox,
    /// Turns started for reports, per conversation.
    wakes: Mutex<HashMap<String, VecDeque<Instant>>>,
}

impl Default for ProcessRegistry {
    fn default() -> Self {
        Self {
            procs: Mutex::default(),
            events: tokio::sync::broadcast::channel(256).0,
            inbox: SharedInbox::default(),
            wakes: Mutex::default(),
        }
    }
}

/// The registry shared by every conversation in this process.
pub fn global() -> Arc<ProcessRegistry> {
    static GLOBAL: std::sync::OnceLock<Arc<ProcessRegistry>> = std::sync::OnceLock::new();
    GLOBAL.get_or_init(Default::default).clone()
}

fn new_id() -> String {
    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or_default();
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in format!("{nanos}-{}-{n}", std::process::id()).bytes() {
        hash ^= byte as u64;
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("proc_{:012x}", hash & 0xffff_ffff_ffff)
}

impl ProcessRegistry {
    /// Track a spawned child. `finish` runs once when it exits and may
    /// return a reason to mark the run refused.
    pub fn start(
        &self,
        owner: &str,
        command: &str,
        child: impl Into<Spawned>,
        finish: Option<Box<dyn FnOnce() -> Option<String> + Send>>,
    ) -> Arc<Proc> {
        self.start_with(
            owner,
            command,
            child,
            StartOptions {
                finish,
                ..Default::default()
            },
        )
    }

    /// [`ProcessRegistry::start`] with reports and a remote killer.
    pub fn start_with(
        &self,
        owner: &str,
        command: &str,
        spawned: impl Into<Spawned>,
        options: StartOptions,
    ) -> Arc<Proc> {
        let Spawned {
            mut child,
            input,
            outputs: readers,
        } = spawned.into();
        let (tx, rx) = tokio::sync::watch::channel(None);
        let watch = (!options.watch.is_empty()).then(|| Watch {
            patterns: options.watch,
            last: None,
            sent: 0,
            held: Vec::new(),
            more: 0,
            flush_due: false,
        });
        let proc = Arc::new(Proc {
            id: new_id(),
            owner: owner.to_string(),
            command: command.to_string(),
            pid: child.id(),
            started: Instant::now(),
            ended: Mutex::new(None),
            output: Mutex::new(Output {
                attached: options.attached.map(|_| String::new()),
                attached_cap: options.attached.unwrap_or(0),
                ..Output::default()
            }),
            stdin: tokio::sync::Mutex::new(input),
            exit: rx,
            refused: Mutex::new(None),
            notify: AtomicBool::new(options.notify_on_complete),
            watch: Mutex::new(watch),
            exit_seen: AtomicBool::new(false),
            stopped: AtomicBool::new(false),
            killer: options.killer,
            hidden: AtomicBool::new(options.attached.is_some()),
        });
        let mut tasks = Vec::new();
        let sink = Reports {
            events: self.events.clone(),
            inbox: self.inbox.clone(),
        };
        for mut reader in readers {
            let p = proc.clone();
            let sink = sink.clone();
            tasks.push(tokio::spawn(async move {
                let mut buf = [0u8; 8192];
                while let Ok(n) = reader.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    let text = casper_core::redact(&String::from_utf8_lossy(&buf[..n]));
                    let lines = match p.output.lock() {
                        Ok(mut out) => out.push(&text),
                        Err(_) => Vec::new(),
                    };
                    if !lines.is_empty() {
                        watch_lines(&p, &lines, &sink);
                    }
                }
            }));
        }
        if let Some(every) = options.heartbeat {
            heartbeat(
                proc.clone(),
                sink.clone(),
                every.max(Duration::from_millis(10)),
            );
        }
        let p = proc.clone();
        let finish = options.finish;
        tokio::spawn(async move {
            let code = child
                .wait()
                .await
                .map(|s| s.code().unwrap_or(-1))
                .unwrap_or(-1);
            for task in tasks {
                let _ = task.await;
            }
            if let Some(finish) = finish
                && let Some(why) = finish()
                && let Ok(mut r) = p.refused.lock()
            {
                *r = Some(why);
            }
            if let Ok(mut ended) = p.ended.lock() {
                *ended = Some(Instant::now());
            }
            let _ = tx.send(Some(code));
            let refused = p.refused.lock().ok().and_then(|r| r.clone());
            // A foreground command reports through its call's result.
            if !p.is_hidden()
                && (p.notify.load(Ordering::SeqCst) && !p.stopped.load(Ordering::SeqCst)
                    || refused.is_some())
            {
                // Matches still held are reported with the exit.
                if let Ok(mut w) = p.watch.lock()
                    && let Some(w) = w.as_mut()
                {
                    w.held.clear();
                }
                let tail = p
                    .output
                    .lock()
                    .map(|o| o.tail(REPORT_TAIL_CHARS))
                    .unwrap_or_default();
                sink.send(ProcessEvent {
                    owner: p.owner.clone(),
                    process_id: p.id.clone(),
                    command: p.short_command(),
                    kind: EventKind::Exited {
                        code,
                        secs: p.started.elapsed().as_secs(),
                        refused,
                    },
                    tail,
                });
            }
        });
        if let Ok(mut procs) = self.procs.lock() {
            procs.push(proc.clone());
            while procs.len() > KEEP_PROCESSES {
                match procs.iter().position(|p| p.exit_code().is_some()) {
                    Some(i) => {
                        procs.remove(i);
                    }
                    None => break,
                }
            }
        }
        proc
    }

    /// Track a command that runs in the foreground (its call waits for it),
    /// keeping up to `cap` bytes of its output for the result: unlisted
    /// and unreported until [`Proc::reveal`] moves it to the background or
    /// [`Self::forget`] drops it once it is done.
    pub fn start_attached(
        &self,
        owner: &str,
        command: &str,
        child: impl Into<Spawned>,
        cap: usize,
        options: StartOptions,
    ) -> Arc<Proc> {
        self.start_with(
            owner,
            command,
            child,
            StartOptions {
                attached: Some(cap),
                ..options
            },
        )
    }

    /// Stop tracking a process (a foreground command that finished).
    pub fn forget(&self, id: &str) {
        if let Ok(mut procs) = self.procs.lock() {
            procs.retain(|p| p.id != id);
        }
    }

    /// Reports as they happen, for surfaces that show them to people.
    pub fn subscribe(&self) -> tokio::sync::broadcast::Receiver<ProcessEvent> {
        self.events.subscribe()
    }

    /// Whether reports wait for `owner`'s model.
    pub fn has_pending(&self, owner: &str) -> bool {
        let seen: Vec<String> = self
            .procs
            .lock()
            .map(|p| {
                p.iter()
                    .filter(|p| p.exit_seen.load(Ordering::SeqCst))
                    .map(|p| p.id.clone())
                    .collect()
            })
            .unwrap_or_default();
        let Ok(mut inbox) = self.inbox.lock() else {
            return false;
        };
        let Some(queue) = inbox.get_mut(owner) else {
            return false;
        };
        // Exits the model already saw through process_manage are dropped.
        queue.retain(|e| {
            !matches!(e.kind, EventKind::Exited { .. }) || !seen.contains(&e.process_id)
        });
        !queue.is_empty()
    }

    /// Whether reports that warrant a turn of their own wait for `owner`'s
    /// model: anything but heartbeats, which only ride along with the next
    /// tool result or message.
    pub fn has_urgent(&self, owner: &str) -> bool {
        self.has_pending(owner)
            && self.inbox.lock().is_ok_and(|inbox| {
                inbox.get(owner).is_some_and(|queue| {
                    queue
                        .iter()
                        .any(|e| !matches!(e.kind, EventKind::Heartbeat { .. }))
                })
            })
    }

    /// The reports waiting for `owner`'s model, oldest first; they are not
    /// given again.
    pub fn take_for_model(&self, owner: &str) -> Vec<ProcessEvent> {
        let taken: Vec<ProcessEvent> = self
            .inbox
            .lock()
            .ok()
            .and_then(|mut i| i.remove(owner))
            .map(Vec::from)
            .unwrap_or_default();
        // An exit the model already saw through process_manage is dropped.
        let procs = self.procs.lock().map(|p| p.clone()).unwrap_or_default();
        taken
            .into_iter()
            .filter(|e| {
                !matches!(e.kind, EventKind::Exited { .. })
                    || !procs
                        .iter()
                        .any(|p| p.id == e.process_id && p.exit_seen.load(Ordering::SeqCst))
            })
            .collect()
    }

    /// Whether a turn may be started now for `owner`'s reports; when it
    /// may, the start is counted.
    pub fn may_wake(&self, owner: &str) -> bool {
        let Ok(mut wakes) = self.wakes.lock() else {
            return false;
        };
        let now = Instant::now();
        let list = wakes.entry(owner.to_string()).or_default();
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

    pub fn list(&self, owner: &str) -> Vec<Arc<Proc>> {
        self.procs
            .lock()
            .map(|p| {
                p.iter()
                    .filter(|p| p.owner == owner && !p.is_hidden())
                    .cloned()
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Whether any process of this registry is still running.
    pub fn any_running(&self) -> bool {
        self.procs
            .lock()
            .map(|p| p.iter().any(|p| p.exit_code().is_none()))
            .unwrap_or(false)
    }

    /// A process of `owner` by id or unique id prefix.
    pub fn find(&self, owner: &str, id: &str) -> Result<Arc<Proc>, String> {
        let id = id.trim();
        let wanted = if id.starts_with("proc_") {
            id.to_string()
        } else {
            format!("proc_{id}")
        };
        let matches: Vec<Arc<Proc>> = self
            .list(owner)
            .into_iter()
            .filter(|p| p.id.starts_with(&wanted))
            .collect();
        match matches.len() {
            1 => Ok(matches[0].clone()),
            0 => Err(format!(
                "no background process '{id}' in this conversation (process_manage list shows them)"
            )),
            _ => Err(format!(
                "'{id}' matches several processes; give more of the id"
            )),
        }
    }

    /// Stop every running process (a one-shot run or a chat ending).
    pub fn kill_all(&self) {
        for p in self.procs.lock().map(|p| p.clone()).unwrap_or_default() {
            p.kill();
        }
    }

    /// Stop `owner`'s running processes.
    pub fn kill_owned(&self, owner: &str) {
        for p in self.list(owner) {
            p.kill();
        }
    }
}

type SharedInbox = Arc<Mutex<HashMap<String, VecDeque<ProcessEvent>>>>;

/// Where reports go: to subscribers, and into the owner's inbox (at most
/// [`INBOX_MAX`] waiting; the oldest give way).
#[derive(Clone)]
struct Reports {
    events: tokio::sync::broadcast::Sender<ProcessEvent>,
    inbox: SharedInbox,
}

impl Reports {
    fn send(&self, event: ProcessEvent) {
        if let Ok(mut inbox) = self.inbox.lock() {
            let queue = inbox.entry(event.owner.clone()).or_default();
            // A heartbeat the model has not had yet joins the new one: one
            // report per process, counting every line since it was read.
            let mut queued = event.clone();
            if let EventKind::Heartbeat {
                new_lines, lines, ..
            } = &mut queued.kind
                && let Some(at) = queue.iter().position(|e| {
                    e.process_id == event.process_id
                        && matches!(e.kind, EventKind::Heartbeat { .. })
                })
                && let Some(older) = queue.remove(at)
                && let EventKind::Heartbeat {
                    new_lines: before,
                    lines: earlier,
                    ..
                } = older.kind
            {
                *new_lines += before;
                let mut all = earlier;
                all.append(lines);
                let skip = all.len().saturating_sub(HEARTBEAT_LINES);
                *lines = all.split_off(skip);
            }
            queue.push_back(queued);
            while queue.len() > INBOX_MAX {
                queue.pop_front();
            }
        }
        let _ = self.events.send(event);
    }
}

/// Every `every` while `p` runs: the output it printed since the last
/// report, as a heartbeat (nothing when it printed nothing). A foreground
/// command reports through its call; its heartbeats start once it is moved
/// to the background.
fn heartbeat(p: Arc<Proc>, sink: Reports, every: Duration) {
    tokio::spawn(async move {
        let mut exit = p.exit.clone();
        // Where the last report ended: complete lines, and the line being
        // written then.
        let (mut seen, mut partial) = p
            .output
            .lock()
            .map(|o| (o.end(), o.partial.clone()))
            .unwrap_or_default();
        loop {
            tokio::select! {
                () = tokio::time::sleep(every) => {}
                _ = exit.wait_for(|c| c.is_some()) => return,
            }
            if p.exit_code().is_some() || p.was_stopped() {
                return;
            }
            let fresh = {
                let Ok(out) = p.output.lock() else {
                    return;
                };
                let end = out.end();
                if end == seen && out.partial == partial {
                    None
                } else {
                    let start = seen.max(out.first);
                    let mut lines: Vec<String> = out
                        .lines
                        .iter()
                        .skip(start - out.first)
                        .map(|l| l.chars().take(300).collect())
                        .collect();
                    // Lines that scrolled away count too.
                    let mut new_lines = end.saturating_sub(seen);
                    if !out.partial.is_empty() && out.partial != partial {
                        lines.push(out.partial.chars().take(300).collect());
                        new_lines += 1;
                    }
                    let skip = lines.len().saturating_sub(HEARTBEAT_LINES);
                    let lines = lines.split_off(skip);
                    seen = end;
                    partial = out.partial.clone();
                    Some((new_lines, lines))
                }
            };
            let Some((new_lines, lines)) = fresh else {
                continue;
            };
            if p.is_hidden() || new_lines == 0 {
                continue;
            }
            sink.send(ProcessEvent {
                owner: p.owner.clone(),
                process_id: p.id.clone(),
                command: p.short_command(),
                kind: EventKind::Heartbeat {
                    new_lines,
                    lines,
                    secs: p.started.elapsed().as_secs(),
                },
                tail: String::new(),
            });
        }
    });
}

/// Check new output lines against a process's watch patterns.
fn watch_lines(p: &Arc<Proc>, lines: &[String], sink: &Reports) {
    let mut report = None;
    let mut schedule = false;
    {
        let Ok(mut guard) = p.watch.lock() else {
            return;
        };
        let Some(w) = guard.as_mut() else {
            return;
        };
        for line in lines {
            if let Some(pat) = w.patterns.iter().find(|pat| pat.matches(line)) {
                if w.held.len() < REPORT_LINES {
                    let shown: String = line.chars().take(300).collect();
                    w.held.push((pat.label().to_string(), shown));
                } else {
                    w.more += 1;
                }
            }
        }
        if w.held.is_empty() {
            return;
        }
        let due = w.last.is_none_or(|t| t.elapsed() >= WATCH_EVERY);
        if due {
            report = take_report(p, w);
        } else if !w.flush_due {
            w.flush_due = true;
            schedule = true;
        }
        if report.as_ref().is_some_and(|(_, stop)| *stop) {
            *guard = None;
            p.notify.store(true, Ordering::SeqCst);
        }
    }
    if let Some((events, _)) = report {
        for e in events {
            sink.send(e);
        }
    }
    if schedule {
        let (p, sink) = (p.clone(), sink.clone());
        tokio::spawn(async move {
            let wait = p
                .watch
                .lock()
                .ok()
                .and_then(|w| w.as_ref().and_then(|w| w.last))
                .map(|t| WATCH_EVERY.saturating_sub(t.elapsed()))
                .unwrap_or_default();
            tokio::time::sleep(wait).await;
            let report = {
                let Ok(mut guard) = p.watch.lock() else {
                    return;
                };
                let Some(w) = guard.as_mut() else {
                    return;
                };
                w.flush_due = false;
                if w.held.is_empty() || p.exit_code().is_some() {
                    None
                } else {
                    let r = take_report(&p, w);
                    if r.as_ref().is_some_and(|(_, stop)| *stop) {
                        *guard = None;
                        p.notify.store(true, Ordering::SeqCst);
                    }
                    r
                }
            };
            if let Some((events, _)) = report {
                for e in events {
                    sink.send(e);
                }
            }
        });
    }
}

/// The report for a process's held matches; `true` when watching stops.
fn take_report(p: &Proc, w: &mut Watch) -> Option<(Vec<ProcessEvent>, bool)> {
    if w.held.is_empty() {
        return None;
    }
    let held = std::mem::take(&mut w.held);
    let more = std::mem::take(&mut w.more);
    w.last = Some(Instant::now());
    w.sent += 1;
    let pattern = held[0].0.clone();
    let lines: Vec<String> = held.into_iter().map(|(_, line)| line).collect();
    let tail = p
        .output
        .lock()
        .map(|o| o.tail(REPORT_TAIL_CHARS))
        .unwrap_or_default();
    let base = |kind| ProcessEvent {
        owner: p.owner.clone(),
        process_id: p.id.clone(),
        command: p.short_command(),
        kind,
        tail: tail.clone(),
    };
    let mut events = vec![base(EventKind::Matched {
        pattern,
        lines,
        more,
    })];
    let stop = w.sent >= WATCH_MAX;
    if stop {
        events.push(base(EventKind::WatchStopped));
    }
    Some((events, stop))
}

/// The model's handle on its background processes.
pub struct ProcessManage {
    registry: Arc<ProcessRegistry>,
    owner: String,
}

impl ProcessManage {
    pub fn new(registry: Arc<ProcessRegistry>, owner: impl Into<String>) -> Self {
        Self {
            registry,
            owner: owner.into(),
        }
    }
}

fn arg<'a>(args: &'a Value, key: &str) -> Option<&'a str> {
    args.get(key).and_then(Value::as_str)
}

/// The model was shown that `proc` exited: its exit is not reported again.
fn saw(proc: &Proc) {
    if proc.exit_code().is_some() {
        proc.exit_seen.store(true, Ordering::SeqCst);
    }
}

#[async_trait::async_trait]
impl Tool for ProcessManage {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "process_manage".into(),
            description: "Manage processes started with bash(background=true). list: this \
                          conversation's processes. poll: status and output since the last \
                          poll. log: output from line `offset` (default: the last 200 lines). \
                          wait: until it exits or `timeout` seconds (default 60, max 600). \
                          write: send `data` to its input as is; submit: send `data` plus Enter \
                          (to answer a prompt); close: end its input. kill: stop it and \
                          everything it started. `process_id` takes a unique prefix. Sending \
                          input asks for approval like a command does."
                .into(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "action": {"type": "string", "enum": ["list", "poll", "log", "wait", "write", "submit", "close", "kill"]},
                    "process_id": {"type": "string", "description": "From bash's background result; a unique prefix works. Not needed for list."},
                    "data": {"type": "string", "description": "Input for write/submit."},
                    "offset": {"type": "integer", "minimum": 0, "description": "First line for log."},
                    "timeout": {"type": "integer", "minimum": 1, "maximum": 600, "description": "Seconds for wait."}
                },
                "required": ["action"],
                "additionalProperties": false
            }),
            // write/submit are gated by the approval policy itself (they can
            // drive a shell); the rest only read or stop our own processes.
            needs_approval: false,
        }
    }

    async fn run(&self, args: Value, _ctx: &ToolContext) -> Result<ToolOutput, ToolError> {
        let action = arg(&args, "action").unwrap_or("");
        if action == "list" {
            let procs = self.registry.list(&self.owner);
            if procs.is_empty() {
                return Ok(ToolOutput::ok(
                    "No background processes in this conversation.",
                ));
            }
            let rows: Vec<Value> = procs
                .iter()
                .map(|p| {
                    saw(p);
                    json!({
                        "process_id": p.id,
                        "status": p.status(),
                        "command": casper_core::redact(&p.command).chars().take(200).collect::<String>(),
                    })
                })
                .collect();
            return Ok(ToolOutput::ok(json!({ "processes": rows }).to_string()));
        }
        let id = arg(&args, "process_id").ok_or_else(|| ToolError::InvalidArgs {
            tool: "process_manage".into(),
            message: format!("`{action}` needs process_id"),
        })?;
        let proc = match self.registry.find(&self.owner, id) {
            Ok(p) => p,
            Err(e) => return Ok(ToolOutput::error(e)),
        };
        let reply = |extra: Value| {
            let mut v = json!({"process_id": proc.id, "status": proc.status()});
            if let (Some(obj), Some(more)) = (v.as_object_mut(), extra.as_object()) {
                obj.extend(more.clone());
            }
            Ok(ToolOutput::ok(v.to_string()))
        };
        match action {
            "poll" => {
                saw(&proc);
                let (output, next) = {
                    let mut out = proc
                        .output
                        .lock()
                        .map_err(|_| ToolError::Failed("output lock".into()))?;
                    let (_, text) = out.from(out.polled);
                    out.polled = out.end();
                    (text, out.end())
                };
                reply(json!({"new_output": output, "lines": next}))
            }
            "log" => {
                saw(&proc);
                let out = proc
                    .output
                    .lock()
                    .map_err(|_| ToolError::Failed("output lock".into()))?;
                let offset = args
                    .get("offset")
                    .and_then(Value::as_u64)
                    .map(|n| n as usize)
                    .unwrap_or_else(|| out.end().saturating_sub(200));
                let (start, text) = out.from(offset);
                let end = out.end();
                drop(out);
                reply(json!({"from_line": start, "to_line": end, "output": text}))
            }
            "wait" => {
                let secs = args
                    .get("timeout")
                    .and_then(Value::as_u64)
                    .unwrap_or(60)
                    .clamp(1, 600);
                let mut rx = proc.exit.clone();
                let _ =
                    tokio::time::timeout(Duration::from_secs(secs), rx.wait_for(|c| c.is_some()))
                        .await;
                saw(&proc);
                let tail = {
                    let out = proc
                        .output
                        .lock()
                        .map_err(|_| ToolError::Failed("output lock".into()))?;
                    out.from(out.end().saturating_sub(100)).1
                };
                reply(json!({"waited_seconds": secs, "output_tail": tail}))
            }
            "write" | "submit" => {
                let mut data = arg(&args, "data").unwrap_or("").to_string();
                if action == "submit" {
                    data.push('\n');
                }
                let mut stdin = proc.stdin.lock().await;
                match stdin.as_mut() {
                    Some(pipe) => match pipe.write_all(data.as_bytes()).await {
                        Ok(()) => {
                            let _ = pipe.flush().await;
                            reply(json!({"sent_bytes": data.len()}))
                        }
                        Err(e) => Ok(ToolOutput::error(format!("could not write: {e}"))),
                    },
                    None => Ok(ToolOutput::error("its input is closed")),
                }
            }
            "close" => {
                proc.stdin.lock().await.take();
                reply(json!({"input": "closed"}))
            }
            "kill" => {
                let p = proc.clone();
                let _ = tokio::task::spawn_blocking(move || p.kill()).await;
                let mut rx = proc.exit.clone();
                let _ = tokio::time::timeout(Duration::from_secs(3), rx.wait_for(|c| c.is_some()))
                    .await;
                saw(&proc);
                reply(json!({}))
            }
            other => Err(ToolError::InvalidArgs {
                tool: "process_manage".into(),
                message: format!("unknown action '{other}'"),
            }),
        }
    }
}

/// A conversation's toolbox that hands the model its background-process
/// reports with the result of its next tool call.
pub struct WithProcessNotices {
    inner: Arc<dyn Toolbox>,
    registry: Arc<ProcessRegistry>,
    owner: String,
}

impl WithProcessNotices {
    pub fn new(
        inner: Arc<dyn Toolbox>,
        registry: Arc<ProcessRegistry>,
        owner: impl Into<String>,
    ) -> Self {
        Self {
            inner,
            registry,
            owner: owner.into(),
        }
    }
}

#[async_trait::async_trait]
impl Toolbox for WithProcessNotices {
    fn specs(&self) -> Vec<ToolSpec> {
        self.inner.specs()
    }

    fn needs_approval(&self, tool: &str) -> bool {
        self.inner.needs_approval(tool)
    }

    fn spec_for(&self, tool: &str) -> Option<ToolSpec> {
        self.inner.spec_for(tool)
    }

    fn parallel_safe(&self, call: &ToolCall) -> bool {
        self.inner.parallel_safe(call)
    }

    async fn execute(&self, call: &ToolCall, ctx: &ToolContext) -> Result<ToolOutput, ToolError> {
        let mut out = self.inner.execute(call, ctx).await?;
        if self.registry.has_pending(&self.owner) {
            let events = self.registry.take_for_model(&self.owner);
            if !events.is_empty() {
                out.content.push_str("\n\n");
                out.content.push_str(&render_for_model(&events));
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn output_keeps_a_rolling_window_and_partial_lines() {
        let mut out = Output::default();
        out.push("a\nb\nhalf");
        assert_eq!(out.from(0), (0, "a\nb\nhalf".into()));
        out.push(" line\n");
        assert_eq!(out.end(), 3);
        for i in 0..KEEP_LINES {
            out.push(&format!("{i}\n"));
        }
        assert_eq!(out.lines.len(), KEEP_LINES);
        assert_eq!(out.first, 3);
        let (start, _) = out.from(0);
        assert_eq!(start, 3, "lines that scrolled away are skipped");
    }

    #[test]
    fn patterns_are_text_or_slashed_regexes() {
        assert!(Pattern::parse("ERROR").unwrap().matches("an ERROR here"));
        assert!(!Pattern::parse("ERROR").unwrap().matches("an error here"));
        let re = Pattern::parse("/listening on :\\d+/").unwrap();
        assert!(re.matches("listening on :8080"));
        assert!(Pattern::parse("/(/").is_err());
        assert!(Pattern::parse("  ").is_err());
        assert!(Pattern::parse(&"x".repeat(WATCH_PATTERN_CHARS + 1)).is_err());
    }

    #[test]
    fn wakes_are_rate_limited_per_conversation() {
        let reg = ProcessRegistry::default();
        assert!(reg.may_wake("a"));
        assert!(!reg.may_wake("a"), "too soon");
        assert!(reg.may_wake("b"), "another conversation");
    }

    #[test]
    fn reports_read_well() {
        let e = ProcessEvent {
            owner: "o".into(),
            process_id: "proc_1".into(),
            command: "make".into(),
            kind: EventKind::Exited {
                code: 2,
                secs: 3,
                refused: None,
            },
            tail: "boom\n".into(),
        };
        assert_eq!(e.notice(), "⚙ proc_1 exited with status 2 after 3s: make");
        let text = render_for_model(&[e]);
        assert!(text.contains("not from the user"));
        assert!(text.contains("exited with status 2 after 3s.\nLast output:\nboom"));
    }
}
