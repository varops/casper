//! What every chat does while Casper works and between turns, shared by the
//! full-screen chat, the line chat and the chat gateways: what typing does
//! while a turn runs (`busy_input_mode`), the queue of messages for after
//! it, the approval mode changed at runtime, skills used as commands,
//! standing goals and background prompts.

use crate::{ApproveMode, Cfg, connectors};
use anyhow::{Result, anyhow};
use casper_core::BusyMode;
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Messages queued within this long of each other become one queue entry
/// (a burst of short messages is one turn, not several).
pub const FOLD_WINDOW: Duration = Duration::from_millis(1_500);

/// `busy_input_mode` (`CASPER_BUSY_INPUT_MODE`): interrupt (default), queue
/// or steer. Anything else falls back to interrupt, with a warning.
pub fn busy_mode(cfg: &Cfg) -> BusyMode {
    let raw = connectors::Lookup::load(&cfg.home).get("CASPER_BUSY_INPUT_MODE");
    match raw.as_deref().map(str::trim).filter(|r| !r.is_empty()) {
        None => BusyMode::Interrupt,
        Some(raw) => BusyMode::parse(raw).unwrap_or_else(|| {
            static WARNED: std::sync::Once = std::sync::Once::new();
            WARNED.call_once(|| {
                tracing::warn!(
                    "busy_input_mode `{raw}` is not interrupt, queue or steer; using interrupt"
                )
            });
            BusyMode::Interrupt
        }),
    }
}

/// The terminal chat's local queue of messages for after the running turn.
#[derive(Debug, Default)]
pub struct Queue {
    items: VecDeque<(String, Instant)>,
}

impl Queue {
    /// Add `text`; folded into the newest entry when that came within
    /// [`FOLD_WINDOW`]. Returns the number of entries now waiting.
    pub fn push(&mut self, text: &str) -> usize {
        self.push_at(text, Instant::now())
    }

    fn push_at(&mut self, text: &str, now: Instant) -> usize {
        match self.items.back_mut() {
            Some((last, at)) if now.duration_since(*at) < FOLD_WINDOW => {
                last.push_str("\n\n");
                last.push_str(text);
                *at = now;
            }
            _ => self.items.push_back((text.to_string(), now)),
        }
        self.items.len()
    }

    /// Add `text` as an entry of its own (`/queue add`: never folded into
    /// the one before). Returns the number of entries now waiting.
    pub fn push_spaced(&mut self, text: &str) -> usize {
        let at = Instant::now()
            .checked_sub(FOLD_WINDOW)
            .unwrap_or_else(Instant::now);
        self.items.push_back((text.to_string(), at));
        self.items.len()
    }

    pub fn pop(&mut self) -> Option<String> {
        self.items.pop_front().map(|(text, _)| text)
    }

    fn index(&self, n: usize) -> Result<usize, String> {
        if n == 0 || n > self.items.len() {
            return Err(format!(
                "There is no queued message {n} ({} waiting; /queue lists them).",
                self.items.len()
            ));
        }
        Ok(n - 1)
    }

    /// Entry `n` (from 1) becomes `text`.
    pub fn edit(&mut self, n: usize, text: &str) -> Result<(), String> {
        let at = self.index(n)?;
        self.items[at].0 = text.to_string();
        Ok(())
    }

    /// Take entry `n` (from 1) out; its text.
    pub fn remove(&mut self, n: usize) -> Result<String, String> {
        let at = self.index(n)?;
        Ok(self.items.remove(at).map(|(t, _)| t).unwrap_or_default())
    }

    /// Move entry `from` to place `to` (both from 1).
    pub fn move_to(&mut self, from: usize, to: usize) -> Result<(), String> {
        let at = self.index(from)?;
        let to = self.index(to)?;
        if let Some(item) = self.items.remove(at) {
            self.items.insert(to, item);
        }
        Ok(())
    }

    pub fn len(&self) -> usize {
        self.items.len()
    }

    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    pub fn clear(&mut self) -> usize {
        let n = self.items.len();
        self.items.clear();
        n
    }

    /// Each entry's first line, shortened (the full-screen chat's dock).
    pub fn previews(&self, max: usize) -> Vec<String> {
        self.items
            .iter()
            .map(|(text, _)| preview(text, max))
            .collect()
    }

    /// The queue as numbered lines, for `/queue`.
    pub fn listing(&self) -> String {
        if self.items.is_empty() {
            return "Nothing is queued.".into();
        }
        let mut out = format!(
            "{} queued (they run in order after the current turn):",
            self.len()
        );
        for (i, (text, _)) in self.items.iter().enumerate() {
            out.push_str(&format!("\n{}. {}", i + 1, preview(text, 100)));
        }
        out
    }
}

/// The first line of `text`, cut to `max` characters.
pub fn preview(text: &str, max: usize) -> String {
    let first = text.lines().find(|l| !l.trim().is_empty()).unwrap_or("");
    let short: String = first.chars().take(max).collect();
    let more = short.len() < first.len() || text.trim().lines().nth(1).is_some();
    format!("{short}{}", if more { "…" } else { "" })
}

// ---- the approval mode, changed at runtime ----

/// The approval mode a chat's approvers read on every request, so
/// `/approvals` changes it for the running session without a rebuild.
#[derive(Debug, Clone)]
pub struct LiveMode(Arc<Mutex<ApproveMode>>);

impl LiveMode {
    pub fn new(mode: ApproveMode) -> Self {
        Self(Arc::new(Mutex::new(mode)))
    }

    pub fn get(&self) -> ApproveMode {
        *self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn set(&self, mode: ApproveMode) {
        *self.0.lock().unwrap_or_else(|e| e.into_inner()) = mode;
    }
}

pub fn mode_name(mode: ApproveMode) -> &'static str {
    match mode {
        ApproveMode::Ask => "ask",
        ApproveMode::Auto => "auto",
        ApproveMode::Smart => "smart",
        ApproveMode::Never => "never",
    }
}

/// An approval mode by name: `ask` (or `manual`), `auto` (or `off`),
/// `smart`, `never`. `off` is `auto`, never more: calls that need approval
/// run with an audit line, and dangerous commands still ask a person.
pub fn parse_mode(name: &str) -> Option<ApproveMode> {
    Some(match name.trim().to_ascii_lowercase().as_str() {
        "ask" | "manual" => ApproveMode::Ask,
        "auto" | "off" => ApproveMode::Auto,
        "smart" => ApproveMode::Smart,
        "never" => ApproveMode::Never,
        _ => return None,
    })
}

/// `/approvals [ask|auto|smart|never] [save]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApprovalsCommand {
    Show,
    Set { mode: ApproveMode, save: bool },
}

pub fn parse_approvals(args: &str) -> Result<ApprovalsCommand, String> {
    let words: Vec<String> = args
        .split_whitespace()
        .map(|w| w.to_ascii_lowercase())
        .collect();
    let save = words.iter().any(|w| w == "save" || w == "--save");
    let modes: Vec<&String> = words
        .iter()
        .filter(|w| *w != "save" && *w != "--save")
        .collect();
    match modes.as_slice() {
        [] if !save => Ok(ApprovalsCommand::Show),
        [mode] => {
            let mode = match parse_mode(mode) {
                Some(mode) => mode,
                None => {
                    return Err(format!(
                        "`{mode}` is not ask, auto or never (or smart; manual = ask, off = auto)"
                    ));
                }
            };
            Ok(ApprovalsCommand::Set { mode, save })
        }
        _ => Err("usage: approvals [ask|auto|smart|never] [save]".into()),
    }
}

/// What a mode means, in a line.
pub fn mode_line(mode: ApproveMode) -> &'static str {
    match mode {
        ApproveMode::Ask => "ask: commands that change things ask first",
        ApproveMode::Auto => {
            "auto: commands run without asking and are written to the audit log; dangerous ones \
             still ask"
        }
        ApproveMode::Smart => {
            "smart: a reviewer model approves routine commands and refuses clearly harmful ones; \
             the rest, and dangerous ones always, ask first"
        }
        ApproveMode::Never => "never: anything that needs approval is refused",
    }
}

/// Make `mode` the default in config.toml.
pub fn save_approve(cfg: &Cfg, mode: ApproveMode) -> Result<()> {
    let mut file = crate::config::FileConfig::load(&cfg.home)
        .map_err(|e| anyhow!(e))?
        .unwrap_or_default();
    file.approve = Some(mode_name(mode).to_string());
    file.save(&cfg.home).map_err(|e| anyhow!(e))?;
    Ok(())
}

/// What `/yolo` (`!yolo` in chats) says, every time: it is `auto`, and
/// dangerous commands still ask.
pub const YOLO_NOTE: &str = "yolo is approvals auto: calls that need approval run without asking \
and are written to the audit log. It does NOT approve dangerous commands: those still ask a \
person (and are refused when nobody can answer), and refused commands stay refused.";

/// Apply `/yolo [save]` to `live`: the session switches to `auto`.
pub fn yolo_command(cfg: &Cfg, live: &LiveMode, args: &str) -> String {
    let save = args
        .split_whitespace()
        .any(|w| w.eq_ignore_ascii_case("save") || w == "--save");
    let rest: Vec<&str> = args
        .split_whitespace()
        .filter(|w| !w.eq_ignore_ascii_case("save") && *w != "--save")
        .collect();
    if !rest.is_empty() {
        return "usage: yolo [save] (approvals auto for this session)".to_string();
    }
    let reply = approvals_command(cfg, live, if save { "auto save" } else { "auto" });
    format!("{reply}\n{YOLO_NOTE}")
}

/// Apply `/approvals …` to `live`; the reply to show. `yolo` as the first
/// word is `/yolo`.
pub fn approvals_command(cfg: &Cfg, live: &LiveMode, args: &str) -> String {
    let mut words = args.split_whitespace();
    if words.next().is_some_and(|w| w.eq_ignore_ascii_case("yolo")) {
        return yolo_command(cfg, live, &words.collect::<Vec<_>>().join(" "));
    }
    match parse_approvals(args) {
        Err(why) => why,
        Ok(ApprovalsCommand::Show) => format!(
            "approvals {} for this session ({}). `approvals ask|auto|smart|never` changes it; add \
             `save` to keep it as the default.",
            mode_name(live.get()),
            mode_line(live.get())
        ),
        Ok(ApprovalsCommand::Set { mode, save }) => {
            live.set(mode);
            tracing::info!(
                mode = mode_name(mode),
                save,
                "approval mode changed in chat"
            );
            let saved = if save {
                match save_approve(cfg, mode) {
                    Ok(()) => " (saved as the default)".to_string(),
                    Err(e) => format!(" (not saved: {e})"),
                }
            } else {
                " for this session".to_string()
            };
            format!("approvals {}{saved}: {}", mode_name(mode), mode_line(mode))
        }
    }
}

// ---- skills as commands ----

/// Skills a chat offers as commands: name and description.
pub fn skill_commands(cfg: &Cfg) -> Vec<(String, String)> {
    crate::library(cfg)
        .list()
        .map(|skills| {
            skills
                .into_iter()
                .map(|s| (s.name, s.description))
                .collect()
        })
        .unwrap_or_default()
}

/// The skills a line starts with (`/a /b do this`), and the rest of the
/// line as the prompt. `None` when the first word is not a skill (or is a
/// built-in command, which wins). `prefix` is `/` or `!`.
pub fn split_skills(
    line: &str,
    prefix: char,
    skills: &[(String, String)],
    builtin: impl Fn(&str) -> bool,
) -> Option<(Vec<String>, String)> {
    let mut names = Vec::new();
    let mut rest = line.trim_start();
    while let Some(word) = rest.split_whitespace().next() {
        let Some(name) = word.strip_prefix(prefix) else {
            break;
        };
        if names.is_empty() && builtin(name) {
            return None;
        }
        // `/my_skill` (a Telegram menu entry) finds `my-skill`.
        let Some((found, _)) = skills
            .iter()
            .find(|(s, _)| s == name || s.eq_ignore_ascii_case(name))
            .or_else(|| {
                let wanted = name.replace('_', "-");
                skills
                    .iter()
                    .find(|(s, _)| s.replace('_', "-").eq_ignore_ascii_case(&wanted))
            })
        else {
            break;
        };
        if !names.contains(found) {
            names.push(found.clone());
        }
        rest = rest[word.len()..].trim_start();
    }
    (!names.is_empty()).then(|| (names, rest.trim().to_string()))
}

/// The skills' text, as `skill_view` gives it, to go with the turn.
pub async fn skill_context(cfg: &Cfg, names: &[String]) -> Result<String, String> {
    use casper_core::Tool;
    let view = casper_tools::SkillView::new(Arc::new(crate::library(cfg)));
    let ctx = casper_core::ToolContext::new(cfg.workspace.clone()).with_reach(cfg.reach());
    let mut out = String::new();
    for name in names {
        let shown = view
            .run(serde_json::json!({ "name": name }), &ctx)
            .await
            .map_err(|e| format!("skill {name}: {e}"))?;
        if shown.is_error {
            return Err(format!("skill {name}: {}", shown.content));
        }
        out.push_str(&format!(
            "[The user loaded the skill `{name}` for this message. Follow it.]\n\n{}\n\n",
            shown.content
        ));
    }
    Ok(out.trim_end().to_string())
}

/// The prompt for a skill command with no words after it.
pub fn skill_prompt(names: &[String], rest: &str) -> String {
    if rest.trim().is_empty() {
        format!("Use the skill {} now.", names.join(", "))
    } else {
        rest.to_string()
    }
}

/// Skills to load for a whole session (`--skill` at launch), for the
/// system prompt. Unknown names are an error.
/// The skills `skills_auto_load` names, in full, for every prompt (a
/// skill that is not found is left out, with a warning once).
pub fn auto_skills(cfg: &Cfg) -> String {
    let Some(list) = connectors::Lookup::load(&cfg.home).get("CASPER_SKILLS_AUTO_LOAD") else {
        return String::new();
    };
    let names: Vec<&str> = list
        .split(',')
        .map(str::trim)
        .filter(|n| !n.is_empty())
        .collect();
    if names.is_empty() {
        return String::new();
    }
    let library = crate::library(cfg);
    let mut out = String::new();
    let mut missing = Vec::new();
    for name in names {
        match library.get_enabled(name) {
            Ok(skill) => out.push_str(&format!("\n## {}\n\n{}\n", skill.name, skill.body.trim())),
            Err(e) => missing.push(format!("{name} ({e})")),
        }
    }
    if !missing.is_empty() {
        static WARNED: std::sync::Once = std::sync::Once::new();
        WARNED.call_once(|| {
            tracing::warn!("skills_auto_load: not loaded: {}", missing.join(", "));
        });
    }
    if out.is_empty() {
        return String::new();
    }
    format!(
        "\n\n# Skills always loaded\nThe user's configuration loads these skills into every \
         conversation (skills_auto_load). Follow them where they apply.\n{out}"
    )
}

/// The skills a room's (or topic's) table loads (`skills = [...]`), in
/// full, for that room's prompts; `from` names the table. A skill that is
/// not found is left out, with a warning.
pub fn room_skills(cfg: &Cfg, names: &[String], from: &str) -> String {
    let library = crate::library(cfg);
    let mut out = String::new();
    for name in names {
        match library.get_enabled(name) {
            Ok(skill) => out.push_str(&format!("\n## {}\n\n{}\n", skill.name, skill.body.trim())),
            Err(e) => tracing::warn!("{from}: skill {name} not loaded: {e}"),
        }
    }
    if out.is_empty() {
        return String::new();
    }
    format!(
        "\n\n# Skills for this chat\nThis chat's settings ({from}) load these skills into its \
         conversations. Follow them where they apply.\n{out}"
    )
}

pub fn session_skills(cfg: &Cfg, names: &[String]) -> Result<String> {
    if names.is_empty() {
        return Ok(String::new());
    }
    let library = crate::library(cfg);
    let mut out = String::from("\n\n# Skills loaded for this session\n");
    for name in names {
        let skill = library
            .get(name)
            .map(|skill| library.with_notes(skill))
            .map_err(|e| anyhow!("--skill {name}: {e}"))?;
        library.record_use(&skill.name, skill.agent_managed);
        out.push_str(&format!(
            "\n## {}\nThe user started this session with this skill loaded. Follow it.\n\n{}\n",
            skill.name, skill.body
        ));
    }
    Ok(out)
}

// ---- standing goals ----

/// `goal_max_turns` and `goal_max_minutes`: how far Casper may go on its own
/// toward a goal before it stops and asks.
pub fn goal_limits(cfg: &Cfg) -> (usize, Duration) {
    let lookup = connectors::Lookup::load(&cfg.home);
    let number = |var: &str, default: u64, max: u64| {
        lookup
            .get(var)
            .and_then(|v| v.trim().parse::<u64>().ok())
            .filter(|n| (1..=max).contains(n))
            .unwrap_or(default)
    };
    (
        number("CASPER_GOAL_MAX_TURNS", 20, 200) as usize,
        Duration::from_secs(60 * number("CASPER_GOAL_MAX_MINUTES", 60, 24 * 60)),
    )
}

/// A standing goal and how far its budget went.
#[derive(Debug, Clone)]
pub struct Goal {
    pub text: String,
    pub paused: bool,
    /// Turns Casper started on its own toward it.
    pub turns: usize,
    pub started: Instant,
    pub max_turns: usize,
    pub max_time: Duration,
    /// Criteria the user added with `/subgoal`: the goal is reached only
    /// when they are met too.
    pub subgoals: Vec<String>,
}

impl Goal {
    pub fn new(text: &str, (max_turns, max_time): (usize, Duration)) -> Self {
        Self {
            text: text.trim().to_string(),
            paused: false,
            turns: 0,
            started: Instant::now(),
            max_turns,
            max_time,
            subgoals: Vec::new(),
        }
    }

    /// The goal as the judge and the next turn see it: its text, and its
    /// sub-goals when there are any.
    pub fn judged_text(&self) -> String {
        if self.subgoals.is_empty() {
            return self.text.clone();
        }
        let list: Vec<String> = self.subgoals.iter().map(|s| format!("- {s}")).collect();
        format!(
            "{}\nIt is reached only when these sub-goals, added by the user, are met too:\n{}",
            self.text,
            list.join("\n")
        )
    }

    /// Why the goal may not continue on its own now, if it may not.
    pub fn over_budget(&self) -> Option<String> {
        if self.turns >= self.max_turns {
            return Some(format!("it used its {} turns on its own", self.max_turns));
        }
        if self.started.elapsed() >= self.max_time {
            return Some(format!(
                "it has run for {} minutes",
                self.max_time.as_secs() / 60
            ));
        }
        None
    }

    /// For the status line: `ship v2 · 3/10` (`paused` when it is).
    pub fn status(&self) -> String {
        format!(
            "{} · {}{}",
            preview(&self.text, 30),
            if self.paused { "paused " } else { "" },
            format_args!("{}/{}", self.turns, self.max_turns)
        )
    }

    /// For `/goal status`.
    pub fn describe(&self) -> String {
        format!(
            "Goal: {}\n{} · {} of {} turns on my own · {} of {} minutes",
            self.text,
            if self.paused { "paused" } else { "active" },
            self.turns,
            self.max_turns,
            self.started.elapsed().as_secs() / 60,
            self.max_time.as_secs() / 60
        )
    }

    /// Start a fresh budget (on resume).
    pub fn renew(&mut self) {
        self.paused = false;
        self.turns = 0;
        self.started = Instant::now();
    }
}

/// `/goal …`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GoalCommand {
    Set(String),
    Status,
    Pause,
    Resume,
    Clear,
}

pub fn parse_goal(args: &str) -> GoalCommand {
    match args.trim().to_ascii_lowercase().as_str() {
        "" | "status" | "show" => GoalCommand::Status,
        "pause" | "stop" => GoalCommand::Pause,
        "resume" | "continue" => GoalCommand::Resume,
        "clear" | "drop" | "done" | "cancel" => GoalCommand::Clear,
        _ => GoalCommand::Set(args.trim().to_string()),
    }
}

/// The first turn toward a new goal.
pub fn goal_start_prompt(goal: &str) -> String {
    format!(
        "[Standing goal set by the user: {goal}]\nWork toward it. After each of your turns I \
         check whether it is reached and, if not, you carry on. If it cannot be reached or you \
         need the user, say so plainly."
    )
}

// ---- background prompts ----

/// One background prompt (`/bg`).
pub struct BgJob {
    pub id: u32,
    pub prompt: String,
    pub session: String,
    pub started: Instant,
    pub control: casper_core::TurnControl,
    pub task: tokio::task::JoinHandle<()>,
}

/// The background prompts of one chat.
#[derive(Default)]
pub struct BgJobs {
    next: u32,
    jobs: Vec<BgJob>,
}

impl BgJobs {
    pub fn next_id(&mut self) -> u32 {
        self.next += 1;
        self.next
    }

    pub fn add(&mut self, job: BgJob) {
        self.jobs.push(job);
    }

    /// Drop the finished ones; how many still run.
    pub fn running(&mut self) -> usize {
        self.jobs.retain(|j| !j.task.is_finished());
        self.jobs.len()
    }

    pub fn listing(&mut self, prefix: &str) -> String {
        if self.running() == 0 {
            return format!("No background prompts are running. {prefix}bg <prompt> starts one.");
        }
        let mut out = String::from("Background prompts:");
        for job in &self.jobs {
            out.push_str(&format!(
                "\n#{} · {}s · {} (session {})",
                job.id,
                job.started.elapsed().as_secs(),
                preview(&job.prompt, 80),
                job.session
            ));
        }
        out.push_str(&format!("\n{prefix}bg stop <id> stops one."));
        out
    }

    /// Stop `#id`: its turn ends (a running command with it).
    pub fn stop(&mut self, id: &str) -> String {
        let id = id.trim().trim_start_matches('#');
        let Ok(id) = id.parse::<u32>() else {
            return format!("`{id}` is not a background prompt number.");
        };
        match self.jobs.iter().position(|j| j.id == id) {
            Some(i) => {
                let job = self.jobs.remove(i);
                if !job.control.stop() {
                    job.task.abort();
                }
                format!("Stopped background prompt #{id}.")
            }
            None => format!("No background prompt #{id} is running."),
        }
    }

    /// Stop them all (the chat is closing).
    pub fn stop_all(&mut self) {
        for job in self.jobs.drain(..) {
            job.control.stop();
            job.task.abort();
        }
    }
}

/// `/bg …`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BgCommand {
    List,
    Stop(String),
    Run(String),
}

pub fn parse_bg(args: &str) -> BgCommand {
    let args = args.trim();
    if args.is_empty() || args.eq_ignore_ascii_case("list") {
        return BgCommand::List;
    }
    let mut words = args.split_whitespace();
    if words
        .next()
        .is_some_and(|w| w.eq_ignore_ascii_case("stop") || w.eq_ignore_ascii_case("kill"))
        && let Some(id) = words.next()
        && words.next().is_none()
    {
        return BgCommand::Stop(id.to_string());
    }
    BgCommand::Run(args.to_string())
}

/// What a background prompt reports when it ends.
pub fn bg_report(id: u32, prompt: &str, result: &Result<String, String>) -> String {
    match result {
        Ok(text) => format!(
            "Background prompt #{id} ({}) finished:\n\n{text}",
            preview(prompt, 60)
        ),
        Err(e) => format!(
            "Background prompt #{id} ({}) failed: {e}",
            preview(prompt, 60)
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_burst_folds_into_one_queue_entry() {
        let mut q = Queue::default();
        let t0 = Instant::now();
        assert_eq!(q.push_at("one", t0), 1);
        assert_eq!(q.push_at("two", t0 + Duration::from_millis(300)), 1);
        assert_eq!(q.push_at("three", t0 + Duration::from_secs(5)), 2);
        assert!(q.listing().contains("1. one…"));
        assert_eq!(q.pop().as_deref(), Some("one\n\ntwo"));
        assert_eq!(q.pop().as_deref(), Some("three"));
        assert!(q.is_empty());
        assert_eq!(q.listing(), "Nothing is queued.");
    }

    #[test]
    fn approvals_commands_parse() {
        assert_eq!(parse_approvals(""), Ok(ApprovalsCommand::Show));
        assert_eq!(
            parse_approvals("auto"),
            Ok(ApprovalsCommand::Set {
                mode: ApproveMode::Auto,
                save: false
            })
        );
        assert_eq!(
            parse_approvals("never --save"),
            Ok(ApprovalsCommand::Set {
                mode: ApproveMode::Never,
                save: true
            })
        );
        assert!(parse_approvals("yolo").is_err());
        assert!(parse_approvals("ask auto").is_err());
        // `manual` is ask; `off` is auto, never more than auto.
        assert_eq!(
            parse_approvals("manual"),
            Ok(ApprovalsCommand::Set {
                mode: ApproveMode::Ask,
                save: false
            })
        );
        assert_eq!(
            parse_approvals("OFF save"),
            Ok(ApprovalsCommand::Set {
                mode: ApproveMode::Auto,
                save: true
            })
        );
        assert_eq!(parse_mode("off"), Some(ApproveMode::Auto));
        assert_eq!(parse_mode("manual"), Some(ApproveMode::Ask));
        assert_eq!(parse_mode("yes"), None);
        assert!(parse_approvals("loud").unwrap_err().contains("off = auto"));
        assert_eq!(
            parse_approvals("smart save"),
            Ok(ApprovalsCommand::Set {
                mode: ApproveMode::Smart,
                save: true
            })
        );
        let live = LiveMode::new(ApproveMode::Ask);
        let other = live.clone();
        other.set(ApproveMode::Never);
        assert_eq!(
            live.get(),
            ApproveMode::Never,
            "every clone sees the change"
        );
    }

    #[test]
    fn leading_skills_are_split_from_the_prompt_and_built_ins_win() {
        let skills = vec![
            ("deploy".to_string(), "d".to_string()),
            ("review".to_string(), "r".to_string()),
            (
                "new".to_string(),
                "a skill named like a command".to_string(),
            ),
        ];
        let builtin = |n: &str| n == "new" || n == "model";
        assert_eq!(
            split_skills("/deploy /review ship it", '/', &skills, builtin),
            Some((vec!["deploy".into(), "review".into()], "ship it".into()))
        );
        assert_eq!(
            split_skills("!review", '!', &skills, builtin),
            Some((vec!["review".into()], String::new()))
        );
        assert_eq!(split_skills("/new", '/', &skills, builtin), None);
        assert_eq!(split_skills("/unknown x", '/', &skills, builtin), None);
        assert_eq!(split_skills("deploy it", '/', &skills, builtin), None);
        assert_eq!(
            skill_prompt(&["deploy".into()], ""),
            "Use the skill deploy now."
        );
    }

    #[test]
    fn goals_parse_and_keep_to_their_budget() {
        assert_eq!(parse_goal("status"), GoalCommand::Status);
        assert_eq!(parse_goal(" Pause"), GoalCommand::Pause);
        assert_eq!(
            parse_goal("make the tests pass"),
            GoalCommand::Set("make the tests pass".into())
        );
        let mut goal = Goal::new("make the tests pass", (2, Duration::from_secs(600)));
        assert!(goal.over_budget().is_none());
        goal.turns = 2;
        assert!(goal.over_budget().unwrap().contains("2 turns"));
        assert!(goal.status().contains("2/2"));
        goal.renew();
        assert!(goal.over_budget().is_none());
        let goal = Goal::new("x", (5, Duration::ZERO));
        assert!(goal.over_budget().unwrap().contains("minutes"));
    }

    #[test]
    fn bg_commands_parse() {
        assert_eq!(parse_bg(""), BgCommand::List);
        assert_eq!(parse_bg("stop 3"), BgCommand::Stop("3".into()));
        assert_eq!(
            parse_bg("stop the server and report"),
            BgCommand::Run("stop the server and report".into())
        );
        assert_eq!(
            parse_bg("summarise the logs"),
            BgCommand::Run("summarise the logs".into())
        );
    }
}
