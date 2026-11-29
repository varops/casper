//! Delegation to helper agents.
//!
//! `task` runs a helper agent with the same provider, tools and approver, one
//! level deeper than its caller. Depth is bounded twice, so a bad toolbox
//! assembly cannot produce unbounded recursion:
//! - a helper at depth `d` is given the `task` tool only while `d` is below
//!   the configured maximum (so its own helpers stay within it);
//! - the tool itself refuses when its caller is already at the maximum.
//!
//! The default maximum is [`MAX_DELEGATION_DEPTH`] (one level), configurable
//! up to [`MAX_SPAWN_DEPTH_CAP`]. One call may carry several `tasks`; they run
//! concurrently, at most `max_concurrency` at a time, and their reports come
//! back in the order given. Helpers share the caller's approver, so every
//! approval still reaches the same human, one prompt at a time.
//!
//! What the surface may add:
//! - a [`HelperRouter`]: helpers on a cheaper model or another provider, and
//!   the models a call may name with `model`;
//! - [`HelperPlaces`]: a git worktree per helper (`worktree: true`), so a
//!   helper's edits land on a branch of their own, never in the checkout;
//! - tool groups, so `tools` can name `files` or `web` as well as tools.
//!
//! A call can also narrow a helper's tools (`tools`: a subset of the caller's,
//! never more), ask for a structured answer (`output_schema`: checked, one
//! retry with the error, then handed back with a note), and forward the
//! pictures attached to the user's message (`images: true`).
//!
//! With a wall-clock limit (`with_timeout`, `helper_timeout`), a helper that
//! runs past it is stopped and its partial work comes back with a
//! structured timeout note instead of an error.
//!
//! With a [`HelperBoard`] (see [`crate::background`]) every helper is tracked
//! — what it does, steer and stop from outside — and the main agent of a
//! conversation the board has open may pass `background: true`: the helpers
//! start and the call returns at once with their ids; their reports come
//! later (at most `max_background_helpers` run at once).

#![forbid(unsafe_code)]

use crate::agent::{Agent, Approver, CallSettings, DEFAULT_HELPER_MAX_TURNS, Decision};
use crate::background::{
    DEFAULT_MAX_BACKGROUND_HELPERS, FinishOnDrop, Helper, HelperBoard, Labelled,
    MAX_BACKGROUND_HELPERS_CAP, Outcome,
};
use crate::compress::CompressionPolicy;
use crate::provider::Provider;
use crate::tool::{
    MAX_DELEGATION_DEPTH, MAX_SPAWN_DEPTH_CAP, Registry, Tool, ToolContext, ToolError, ToolOutput,
    ToolSpec, Toolbox,
};
use async_trait::async_trait;
use serde_json::json;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// Helpers one call runs at the same time unless configured otherwise.
pub const DEFAULT_MAX_CONCURRENT_TASKS: usize = 10;
/// Largest batch one call accepts; beyond it the model is told to split.
pub const MAX_TASKS_PER_CALL: usize = 32;
/// Longest report one helper hands back.
const REPORT_LIMIT: usize = 8_000;
/// Total report budget for a batch, shared between its helpers.
const BATCH_REPORT_BUDGET: usize = 24_000;
/// Model calls the one retry for a structured answer may take.
const SCHEMA_RETRY_TURNS: usize = 3;
/// Follow-up runs a tracked helper gets for steers its turn never took.
const STEER_FOLLOW_UPS: usize = 3;
/// After the time limit, how long a stopped helper gets to wind down
/// before its run is dropped.
const TIMEOUT_GRACE: std::time::Duration = std::time::Duration::from_secs(10);

/// The provider and model one helper runs on, when not the caller's.
#[derive(Clone)]
pub struct HelperRoute {
    pub provider: Arc<dyn Provider>,
    pub model: String,
    /// How reports name it (`openrouter:some-model`).
    pub label: String,
    /// Output cap, reasoning and caching for this model; `None`: the
    /// caller's.
    pub call: Option<CallSettings>,
}

/// Picks the provider and model each helper runs on. Implemented by the
/// surface from its configuration; without one, helpers use the caller's.
pub trait HelperRouter: Send + Sync {
    /// Models a call may name with `model`, as it should name them.
    fn choices(&self) -> Vec<String>;
    /// Kinds of work that pick a model of their own (`kind`).
    fn kinds(&self) -> Vec<String>;
    /// The route for one helper: `model` is a name from [`Self::choices`]
    /// (already checked), `kind` what the call said the work is.
    /// `Ok(None)`: the caller's provider and model.
    fn route(&self, model: Option<&str>, kind: Option<&str>)
    -> Result<Option<HelperRoute>, String>;
}

/// Worktrees for helpers: a folder of their own on a new branch.
#[async_trait]
pub trait HelperPlaces: Send + Sync {
    /// Whether helpers working in `workspace` can get a worktree; `Err` says
    /// why not (not a git repository, a backend where it does not work).
    fn available(&self, workspace: &Path) -> Result<(), String>;
    /// A new worktree for one helper of a caller working in `workspace`,
    /// with the tools that work in it (asking through `approver`).
    async fn open(
        &self,
        workspace: &Path,
        label: &str,
        approver: Arc<dyn Approver>,
    ) -> Result<Box<dyn HelperPlace>, String>;
}

/// One helper's worktree, open while the helper works.
#[async_trait]
pub trait HelperPlace: Send + Sync {
    /// Where the helper works (inside the worktree).
    fn workspace(&self) -> PathBuf;
    /// The helper's tools, working in the worktree: the caller's set, without
    /// `task` (added by the task tool while the depth allows).
    fn toolbox(&self) -> Arc<dyn Toolbox>;
    /// Called when the helper is done: removes the worktree when nothing
    /// changed, and says what happened (the branch, a summary of the
    /// changes, where it was kept).
    async fn close(self: Box<Self>) -> String;
}

/// Maps a tool name to its group (`read_file` → `files`), so `tools` can
/// name groups.
pub type ToolGroups = Arc<dyn Fn(&str) -> String + Send + Sync>;

#[derive(Clone)]
pub struct TaskTool {
    provider: Arc<dyn Provider>,
    /// The helpers' tools, without `task`: it is added per helper while the
    /// depth allows.
    toolbox: Arc<dyn Toolbox>,
    approver: Arc<dyn Approver>,
    model: String,
    system: String,
    /// Each helper's budget of model calls, and the most a call may ask for.
    max_turns: usize,
    max_depth: u8,
    max_concurrency: usize,
    /// Output cap, reasoning and caching, as the parent has them.
    call: CallSettings,
    compression: Option<CompressionPolicy>,
    router: Option<Arc<dyn HelperRouter>>,
    places: Option<Arc<dyn HelperPlaces>>,
    /// `helper_worktree = auto`: a worktree for tasks that read like code
    /// changes, when the workspace can have one.
    worktree_auto: bool,
    /// Set for the task tool of a helper already in a worktree: its own
    /// helpers share it.
    in_worktree: bool,
    groups: Option<ToolGroups>,
    /// Where helpers are tracked, and the conversation they belong to.
    board: Option<(Arc<HelperBoard>, String)>,
    /// Background helpers one conversation may run at once.
    max_background: usize,
    /// Wall clock one helper may run (`helper_timeout`); `None`: no limit.
    timeout: Option<std::time::Duration>,
    /// No progress for this long stops a helper (`helper_stall_seconds`,
    /// see [`crate::stall`]); `None`: never.
    stall: Option<std::time::Duration>,
}

impl TaskTool {
    pub fn new(
        provider: Arc<dyn Provider>,
        toolbox: Arc<dyn Toolbox>,
        approver: Arc<dyn Approver>,
        model: impl Into<String>,
        system: impl Into<String>,
    ) -> Self {
        Self {
            provider,
            toolbox,
            approver,
            model: model.into(),
            system: system.into(),
            max_turns: DEFAULT_HELPER_MAX_TURNS,
            max_depth: MAX_DELEGATION_DEPTH,
            max_concurrency: DEFAULT_MAX_CONCURRENT_TASKS,
            call: CallSettings::default(),
            compression: None,
            router: None,
            places: None,
            worktree_auto: false,
            in_worktree: false,
            groups: None,
            board: None,
            max_background: DEFAULT_MAX_BACKGROUND_HELPERS,
            timeout: None,
            stall: Some(crate::stall::DEFAULT_HELPER_STALL),
        }
    }

    /// Stop a helper that runs longer than `limit` (wall clock) and hand back
    /// its partial work with a timeout note. `None`: no limit (the default).
    pub fn with_timeout(mut self, limit: Option<std::time::Duration>) -> Self {
        self.timeout = limit.filter(|d| !d.is_zero());
        self
    }

    /// Stop a helper that shows no progress (no streamed output, no call
    /// starting or finishing) for `limit`, and hand back its partial work
    /// with a structured `stalled` note. A call that runs gets
    /// [`crate::stall::IN_TOOL_FACTOR`] times longer; a question to a
    /// person never stalls. `None` (or zero): never. Default:
    /// [`crate::stall::DEFAULT_HELPER_STALL`].
    pub fn with_stall(mut self, limit: Option<std::time::Duration>) -> Self {
        self.stall = limit.filter(|d| !d.is_zero());
        self
    }

    /// Track helpers on `board` as `owner`'s (a conversation): they can be
    /// watched, steered and stopped, and while the board has `owner` open
    /// the main agent may start them in the background.
    pub fn with_board(mut self, board: Arc<HelperBoard>, owner: impl Into<String>) -> Self {
        self.board = Some((board, owner.into()));
        self
    }

    /// Background helpers one conversation may run at once (1 to
    /// [`MAX_BACKGROUND_HELPERS_CAP`]; default
    /// [`DEFAULT_MAX_BACKGROUND_HELPERS`]).
    pub fn with_max_background(mut self, limit: usize) -> Self {
        self.max_background = limit.clamp(1, MAX_BACKGROUND_HELPERS_CAP);
        self
    }

    /// The board and conversation, when this conversation takes background
    /// helpers now.
    fn background_board(&self) -> Option<(&Arc<HelperBoard>, &str)> {
        self.board
            .as_ref()
            .filter(|(board, owner)| board.is_open(owner))
            .map(|(board, owner)| (board, owner.as_str()))
    }

    /// Track one helper of a caller at `ctx`, when there is a board.
    fn track(&self, job: &Job, ctx: &ToolContext, background: bool) -> Option<Arc<Helper>> {
        let (board, owner) = self.board.as_ref()?;
        let helper = board.register(owner, &job.task, background, ctx.depth.saturating_add(1));
        helper.set_model(Some(self.model.clone()));
        Some(helper)
    }

    /// Keeps a tracked helper's entry honest if its run is dropped (the turn
    /// waiting for it was stopped).
    fn guard(&self, tracker: Option<&Arc<Helper>>) -> Option<FinishOnDrop> {
        let (board, _) = self.board.as_ref()?;
        Some(FinishOnDrop::new(board.clone(), tracker?.clone()))
    }

    /// The approver for a tracked helper: its questions say which helper
    /// asks.
    fn approver_for(
        approver: &Arc<dyn Approver>,
        helper: Option<&Arc<Helper>>,
    ) -> Arc<dyn Approver> {
        match helper {
            Some(helper) => Arc::new(Labelled::new(
                approver.clone(),
                format!("helper {}", helper.id),
            )),
            None => approver.clone(),
        }
    }

    /// Each helper's budget of model calls (at least 1). A call may ask for
    /// fewer, never more. A helper that reaches it reports where it stopped.
    pub fn with_max_turns(mut self, max: usize) -> Self {
        self.max_turns = max.max(1);
        self
    }

    /// The parent's output cap, reasoning effort and caching, for every
    /// helper's requests.
    pub fn with_call_settings(mut self, call: CallSettings) -> Self {
        self.call = call;
        self
    }

    /// Compress a helper's conversation the way the parent's is.
    pub fn with_compression(mut self, policy: Option<CompressionPolicy>) -> Self {
        self.compression = policy;
        self
    }

    /// Longest delegation chain: 1 (default) lets only the main agent
    /// delegate; 2 lets its helpers delegate once more. Clamped to
    /// `1..=MAX_SPAWN_DEPTH_CAP`.
    pub fn with_max_depth(mut self, depth: u8) -> Self {
        self.max_depth = depth.clamp(1, MAX_SPAWN_DEPTH_CAP);
        self
    }

    /// Helpers one call may run at the same time (at least 1).
    pub fn with_max_concurrency(mut self, limit: usize) -> Self {
        self.max_concurrency = limit.max(1);
        self
    }

    /// Route helpers to other models (see [`HelperRouter`]).
    pub fn with_router(mut self, router: Arc<dyn HelperRouter>) -> Self {
        self.router = Some(router);
        self
    }

    /// Worktrees for helpers (see [`HelperPlaces`]); `auto` gives one to
    /// tasks that read like code changes without being asked.
    pub fn with_places(mut self, places: Arc<dyn HelperPlaces>, auto: bool) -> Self {
        self.places = Some(places);
        self.worktree_auto = auto;
        self
    }

    /// Let `tools` name groups as well as tools.
    pub fn with_tool_groups(mut self, groups: ToolGroups) -> Self {
        self.groups = Some(groups);
        self
    }

    pub fn max_depth(&self) -> u8 {
        self.max_depth
    }

    /// The tools a helper at `depth` gets: `base`, plus `task` while a
    /// helper at that depth may still delegate (and `delegate` allows it).
    /// Its own helpers get `base` too: never more than it has.
    fn helper_toolbox(
        &self,
        depth: u8,
        approver: &Arc<dyn Approver>,
        base: Arc<dyn Toolbox>,
        delegate: bool,
        in_worktree: bool,
    ) -> Arc<dyn Toolbox> {
        if depth < self.max_depth && delegate {
            let mut nested = self.clone();
            nested.approver = approver.clone();
            nested.toolbox = base.clone();
            nested.in_worktree = in_worktree;
            Arc::new(CompositeToolbox::new(vec![
                base,
                Arc::new(Registry::new().with(nested)),
            ]))
        } else {
            base
        }
    }

    /// Run one helper to completion. `tracker`: its entry on the board.
    async fn run_helper(
        &self,
        job: &Job,
        ctx: &ToolContext,
        approver: &Arc<dyn Approver>,
        tracker: Option<&Arc<Helper>>,
    ) -> Result<Report, String> {
        let route = match &self.router {
            Some(router) => router.route(job.model.as_deref(), job.kind.as_deref())?,
            None => None,
        };
        if let (Some(helper), Some(route)) = (tracker, &route) {
            helper.set_model(Some(route.label.clone()));
        }
        let place = if job.worktree {
            match &self.places {
                Some(places) => Some(
                    places
                        .open(&ctx.workspace, &headline(&job.task), approver.clone())
                        .await
                        .map_err(|e| format!("could not make a worktree for the helper: {e}"))?,
                ),
                None => return Err("worktrees are not available here".into()),
            }
        } else {
            None
        };
        let result = self
            .run_in(
                job,
                ctx,
                approver,
                route.as_ref(),
                place.as_deref(),
                tracker,
            )
            .await;
        if let Some(helper) = tracker {
            // From here it only tidies up; a stop no longer cuts it off.
            helper.work_done();
        }
        let place_note = match place {
            Some(place) => {
                if let Some(helper) = tracker {
                    helper.note("closing its worktree");
                }
                Some(place.close().await)
            }
            None => None,
        };
        let mut report = result?;
        report.model = route.map(|r| r.label);
        report.place = place_note;
        Ok(report)
    }

    async fn run_in(
        &self,
        job: &Job,
        ctx: &ToolContext,
        approver: &Arc<dyn Approver>,
        route: Option<&HelperRoute>,
        place: Option<&dyn HelperPlace>,
        tracker: Option<&Arc<Helper>>,
    ) -> Result<Report, String> {
        // What the helper does, for the stall watch; its questions to a
        // person are marked so a slow answer is not a stall.
        let activity = crate::stall::Activity::new();
        let watched: Arc<dyn Approver>;
        let approver = if self.stall.is_some() {
            watched = Arc::new(crate::stall::Watching::new(
                approver.clone(),
                activity.clone(),
            ));
            &watched
        } else {
            approver
        };
        let mut child = ctx.child();
        let mut base = self.toolbox.clone();
        if let Some(place) = place {
            child.workspace = place.workspace();
            base = place.toolbox();
        }
        let delegate = match &job.tools {
            Some(names) => {
                base = Arc::new(Only::new(base, names.iter().cloned()));
                names.iter().any(|n| n == "task")
            }
            None => true,
        };
        let can_delegate = child.depth < self.max_depth && delegate;
        let mut helper_system = format!(
            "{}\n\nYou are a helper handling one delegated task. Work only on it, verify what \
             you can, and finish with a short report. {}",
            self.system,
            if can_delegate {
                "You may hand self-contained parts to your own helpers with `task` when that \
                 clearly helps."
            } else {
                "You cannot delegate."
            }
        );
        if place.is_some() {
            helper_system.push_str(&format!(
                "\n\nYou work in a git worktree of your own at {}, on a new branch: change files \
                 freely there; the user's checkout is not touched. Your changes are kept on the \
                 branch for the user to review.",
                child.workspace.display()
            ));
        }
        if let Some(schema) = &job.output_schema {
            helper_system.push_str(&format!(
                "\n\nYour final answer must be only a JSON value matching this JSON schema, with \
                 no other text:\n{schema}"
            ));
        }
        let in_worktree = self.in_worktree || place.is_some();
        let (provider, model, call) = match route {
            Some(r) => (
                r.provider.clone(),
                r.model.clone(),
                r.call.unwrap_or(self.call),
            ),
            None => (self.provider.clone(), self.model.clone(), self.call),
        };
        let mut agent = Agent::new(
            provider,
            self.helper_toolbox(child.depth, approver, base, delegate, in_worktree),
            approver.clone(),
            model,
            helper_system,
            child,
        )
        .with_max_turns(job.max_turns)
        .with_call_settings(call);
        if let Some(policy) = &self.compression {
            agent = agent.with_compression(policy.clone());
        }
        // A tracked helper runs under its own control (steer and stop from
        // the board) and its events become its activity; an untracked one
        // gets a control of its own, for the time limit.
        let control = match tracker {
            Some(helper) => helper.control(),
            None => crate::control::TurnControl::new(),
        };
        agent = agent.with_control(control.clone());
        let events = (tracker.is_some() || self.stall.is_some()).then(|| {
            let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<crate::AgentEvent>();
            let watched = tracker.cloned();
            let activity = activity.clone();
            tokio::spawn(async move {
                while let Some(event) = rx.recv().await {
                    activity.saw(&event);
                    if let Some(helper) = &watched {
                        helper.observe(&event);
                    }
                }
            });
            tx
        });
        let mut input = match &job.context {
            Some(context) => format!("{}\n\nContext:\n{context}", job.task),
            None => job.task.clone(),
        };
        if let Some(helper) = tracker {
            // Steers that came before it started go with its task.
            let early = helper.take_steers();
            if !early.is_empty() {
                input = format!(
                    "{input}\n\n{}",
                    crate::control::steer_message(&early.join("\n\n"))
                );
            }
        }
        // The user's pictures of this turn, when the call asked for them.
        let images = if job.images {
            ctx.images.as_ref().clone()
        } else {
            Vec::new()
        };
        let started = std::time::Instant::now();
        let outcome = {
            let run = agent.run_with(&input, images, events.clone());
            tokio::pin!(run);
            let limit = async {
                match self.timeout {
                    Some(limit) => tokio::time::sleep(limit).await,
                    None => std::future::pending().await,
                }
            };
            let ended = tokio::select! {
                result = &mut run => Ended::Ran(result),
                () = limit => Ended::TimedOut,
                () = activity.stalled(self.stall) => Ended::Stalled,
            };
            if !matches!(ended, Ended::Ran(_)) {
                // Stopped at a step boundary (or mid-request, its calls cut
                // off with their processes); a run that does not wind down
                // is dropped here, with everything it started.
                control.stop();
                let _ = tokio::time::timeout(TIMEOUT_GRACE, &mut run).await;
            }
            ended
        };
        let outcome = match outcome {
            Ended::Ran(outcome) => outcome,
            Ended::TimedOut => {
                return Ok(timed_out(
                    agent.history(),
                    started.elapsed(),
                    self.timeout.unwrap_or_default(),
                ));
            }
            Ended::Stalled => {
                return Ok(stalled(
                    agent.history(),
                    started.elapsed(),
                    self.stall.unwrap_or_default(),
                ));
            }
        };
        let outcome = outcome.map_err(|e| format!("helper failed: {e}"))?;
        let mut turns = outcome.turns;
        let mut text = outcome.text.trim().to_string();
        let mut stopped_at_limit = outcome.stopped_at_limit;
        // Steers its turn never took (it ended first) run as follow-ups.
        if let Some(helper) = tracker {
            for _ in 0..STEER_FOLLOW_UPS {
                if helper.stop_requested() {
                    return Err("helper failed: stopped by the user".into());
                }
                let mut left: Vec<String> = helper.control().take_leftover().into_iter().collect();
                left.extend(helper.take_steers());
                if left.is_empty() {
                    break;
                }
                let again = agent
                    .run(
                        &crate::control::steer_message(&left.join("\n\n")),
                        events.clone(),
                    )
                    .await
                    .map_err(|e| format!("helper failed: {e}"))?;
                turns += again.turns;
                text = again.text.trim().to_string();
                stopped_at_limit = again.stopped_at_limit;
            }
        }
        let mut note = None;
        if stopped_at_limit {
            note = Some(format!(
                "the helper used its whole budget of {} model calls and stopped; its report says \
                 where",
                job.max_turns
            ));
        }
        if let Some(schema) = &job.output_schema {
            match structured(&text, schema) {
                Ok(value) => text = value,
                Err(problem) => {
                    if tracker.is_some_and(|h| h.stop_requested()) {
                        return Err("helper failed: stopped by the user".into());
                    }
                    // One retry: the helper sees exactly what is wrong.
                    let mut agent = agent.with_max_turns(SCHEMA_RETRY_TURNS);
                    let retry = format!(
                        "Your answer does not match the required JSON schema: {problem}. Reply \
                         with only the corrected JSON value, nothing else."
                    );
                    match agent.run(&retry, events.clone()).await {
                        Ok(again) => {
                            turns += again.turns;
                            match structured(again.text.trim(), schema) {
                                Ok(value) => text = value,
                                Err(problem) => {
                                    text = again.text.trim().to_string();
                                    note = Some(format!(
                                        "the answer still does not match output_schema after one \
                                         retry: {problem}"
                                    ));
                                }
                            }
                        }
                        Err(e) => {
                            note = Some(format!(
                                "the answer does not match output_schema ({problem}) and the \
                                 retry failed: {e}"
                            ));
                        }
                    }
                }
            }
        }
        Ok(Report {
            text,
            turns,
            note,
            model: None,
            place: None,
        })
    }

    /// `background: true`: each job starts as a helper of its own and the
    /// call returns at once with their ids. Only the main agent of a
    /// conversation the board has open may, and only up to
    /// `max_background` running at once.
    fn start_background(&self, jobs: Vec<Job>, ctx: &ToolContext) -> Result<ToolOutput, ToolError> {
        let Some((board, owner)) = self.background_board() else {
            return Err(invalid(
                "background helpers work only in a chat (the full-screen or line chat, or a \
                 chat gateway); leave out `background` to run the helper and wait for it",
            ));
        };
        if ctx.depth > 0 {
            return Err(invalid(
                "only the main agent starts background helpers; leave out `background` to run \
                 this one and wait for it",
            ));
        }
        let running = board.running_background(owner);
        if running + jobs.len() > self.max_background {
            return Err(ToolError::Failed(format!(
                "{running} background helper(s) already running and {} more asked for; at most \
                 {} run at once (max_background_helpers). Wait for one (`helpers` action wait), \
                 stop one, or leave out `background` to run this one and wait for it.",
                jobs.len(),
                self.max_background
            )));
        }
        let mut started = Vec::new();
        for job in jobs {
            let helper = board.register(owner, &job.task, true, ctx.depth.saturating_add(1));
            helper.set_model(Some(self.model.clone()));
            let approver = Self::approver_for(&self.approver, Some(&helper));
            let (this, ctx, board, tracked) =
                (self.clone(), ctx.clone(), board.clone(), helper.clone());
            let guard = FinishOnDrop::new(board.clone(), tracked.clone());
            let handle = tokio::spawn(async move {
                let _guard = guard;
                let result = this.run_helper(&job, &ctx, &approver, Some(&tracked)).await;
                board.finish(&tracked, outcome_of(&result, REPORT_LIMIT));
            });
            helper.set_abort(handle.abort_handle());
            started.push(format!("{} — {}", helper.id, helper.task));
        }
        Ok(ToolOutput::ok(format!(
            "Started {} background helper(s):\n{}\nThey work on their own while you carry on. \
             Each report reaches you by itself when it is done (with a later tool result, or in \
             a turn of its own), and the user sees a notice. `helpers` lists them, shows what \
             one is doing (status), waits for one (wait), adds to its instructions (steer), \
             stops it (stop) or gets its report (result). Do not start the same work again.",
            started.len(),
            started.join("\n")
        )))
    }

    /// The tools a helper of a caller at `depth` could be given, by name.
    fn offered(&self, depth: u8) -> Vec<String> {
        let mut names: Vec<String> = self.toolbox.specs().into_iter().map(|s| s.name).collect();
        if depth.saturating_add(1) < self.max_depth {
            names.push("task".into());
        }
        names
    }

    /// `tools` from a call, as tool names: each entry a tool, a group or a
    /// `prefix*`, and every one of them among the caller's own.
    fn resolve_tools(&self, entries: &[String], depth: u8) -> Result<Vec<String>, String> {
        let offered = self.offered(depth);
        let mut out: Vec<String> = Vec::new();
        for entry in entries {
            let entry = entry.trim();
            let hits: Vec<&String> = offered
                .iter()
                .filter(|name| {
                    *name == entry
                        || entry
                            .strip_suffix('*')
                            .is_some_and(|prefix| name.starts_with(prefix))
                        || self.groups.as_ref().is_some_and(|g| g(name) == entry)
                })
                .collect();
            if hits.is_empty() {
                return Err(format!(
                    "tools: `{entry}` is not one of your tools or groups (a helper can only get \
                     tools you have)"
                ));
            }
            for hit in hits {
                if !out.contains(hit) {
                    out.push(hit.clone());
                }
            }
        }
        if out.is_empty() {
            return Err("tools: the list is empty; leave it out for all your tools".into());
        }
        Ok(out)
    }

    /// One unit of work from its arguments, with the call's top-level
    /// options as defaults (`defaults` is the whole call for a batch).
    fn job_from(
        &self,
        value: &serde_json::Value,
        defaults: Option<&serde_json::Value>,
        default_turns: usize,
        ctx: &ToolContext,
    ) -> Result<Job, String> {
        let pick = |key: &str| {
            value
                .get(key)
                .filter(|v| !v.is_null())
                .or_else(|| defaults.and_then(|d| d.get(key)).filter(|v| !v.is_null()))
        };
        let task = value
            .get("task")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .ok_or("missing 'task'")?;
        let context = value
            .get("context")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|c| !c.is_empty())
            .map(String::from);
        let model = pick("model")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|m| !m.is_empty())
            .map(String::from);
        if let Some(model) = &model {
            let choices = self
                .router
                .as_ref()
                .map(|r| r.choices())
                .unwrap_or_default();
            if !choices.iter().any(|c| c == model) {
                return Err(if choices.is_empty() {
                    format!("model `{model}`: no other models are allowed for helpers here")
                } else {
                    format!(
                        "model `{model}` is not allowed for helpers; allowed: {}",
                        choices.join(", ")
                    )
                });
            }
        }
        let kind = pick("kind")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|k| !k.is_empty())
            .map(String::from);
        let tools = match pick("tools").and_then(|v| v.as_array()) {
            Some(list) => {
                let entries: Vec<String> = list
                    .iter()
                    .filter_map(|v| v.as_str().map(String::from))
                    .collect();
                Some(self.resolve_tools(&entries, ctx.depth)?)
            }
            None => None,
        };
        let output_schema = pick("output_schema").cloned();
        if let Some(schema) = &output_schema
            && !schema.is_object()
        {
            return Err("output_schema must be a JSON schema object".into());
        }
        let worktree = match pick("worktree").and_then(|v| v.as_bool()) {
            // A helper already in a worktree: its helpers share it.
            _ if self.in_worktree => false,
            Some(true) => {
                let places = self
                    .places
                    .as_ref()
                    .ok_or("worktree: worktrees are not available here")?;
                places
                    .available(&ctx.workspace)
                    .map_err(|e| format!("worktree: {e}"))?;
                true
            }
            Some(false) => false,
            None => {
                self.worktree_auto
                    && looks_like_code_change(task)
                    && self
                        .places
                        .as_ref()
                        .is_some_and(|p| p.available(&ctx.workspace).is_ok())
            }
        };
        let images = pick("images").and_then(|v| v.as_bool()).unwrap_or(false);
        Ok(Job {
            task: task.to_string(),
            context,
            max_turns: turns_from(value.get("max_turns"), default_turns, self.max_turns),
            model,
            kind,
            tools,
            output_schema,
            worktree,
            images,
        })
    }
}

/// One unit of delegated work, parsed from the arguments.
struct Job {
    task: String,
    context: Option<String>,
    max_turns: usize,
    model: Option<String>,
    kind: Option<String>,
    /// Only these tools (resolved names); `None`: all of the caller's.
    tools: Option<Vec<String>>,
    output_schema: Option<serde_json::Value>,
    worktree: bool,
    /// Forward the pictures attached to the user's message.
    images: bool,
}

/// How a helper's run came to an end.
enum Ended<T> {
    Ran(T),
    /// Past `helper_timeout`.
    TimedOut,
    /// No progress for `helper_stall_seconds`.
    Stalled,
}

/// The report of a helper stopped because it showed no progress: what it
/// said and did so far, under a structured `stalled` note.
fn stalled(
    history: &[crate::message::Message],
    ran: std::time::Duration,
    limit: std::time::Duration,
) -> Report {
    let mut report = partial(history);
    let detail = serde_json::json!({
        "status": "stalled",
        "stall_seconds": limit.as_secs(),
        "ran_seconds": ran.as_secs(),
        "model_calls": report.turns,
        "tool_calls": history.iter().map(|m| m.tool_calls.len()).sum::<usize>(),
    });
    report.note = Some(format!(
        "stalled: the helper showed no progress for {}s (helper_stall_seconds: no streamed \
         output and no tool call) and was stopped; what it did so far is below and may be \
         incomplete. {detail}",
        limit.as_secs()
    ));
    report
}

/// What a helper stopped part-way said and did: its own words so far and
/// the tools it called.
fn partial(history: &[crate::message::Message]) -> Report {
    use crate::message::Role;
    let calls = history.iter().filter(|m| m.role == Role::Assistant).count();
    let said: Vec<String> = history
        .iter()
        .filter(|m| m.role == Role::Assistant && !m.content.trim().is_empty())
        .map(|m| m.content.trim().to_string())
        .collect();
    let done: Vec<String> = history
        .iter()
        .flat_map(|m| m.tool_calls.iter())
        .map(|c| c.name.clone())
        .collect();
    let mut text = String::new();
    if said.is_empty() {
        text.push_str("(the helper had not written anything yet)");
    } else {
        text.push_str("Partial work (the helper's own words so far):\n");
        text.push_str(&said.join("\n\n"));
    }
    if !done.is_empty() {
        text.push_str(&format!("\n\nTools it called: {}", done.join(", ")));
    }
    Report {
        text,
        turns: calls,
        note: None,
        model: None,
        place: None,
    }
}

/// The report of a helper stopped at its time limit: what it said and did
/// so far, under a structured note.
fn timed_out(
    history: &[crate::message::Message],
    ran: std::time::Duration,
    limit: std::time::Duration,
) -> Report {
    use crate::message::Role;
    let calls = history.iter().filter(|m| m.role == Role::Assistant).count();
    let tools = history.iter().map(|m| m.tool_calls.len()).sum::<usize>();
    let said: Vec<String> = history
        .iter()
        .filter(|m| m.role == Role::Assistant && !m.content.trim().is_empty())
        .map(|m| m.content.trim().to_string())
        .collect();
    let done: Vec<String> = history
        .iter()
        .flat_map(|m| m.tool_calls.iter())
        .map(|c| c.name.clone())
        .collect();
    let mut text = String::new();
    if said.is_empty() {
        text.push_str("(the helper had not written anything yet)");
    } else {
        text.push_str("Partial work (the helper's own words so far):\n");
        text.push_str(&said.join("\n\n"));
    }
    if !done.is_empty() {
        text.push_str(&format!("\n\nTools it called: {}", done.join(", ")));
    }
    let detail = serde_json::json!({
        "status": "timeout",
        "timeout_seconds": limit.as_secs(),
        "ran_seconds": ran.as_secs(),
        "model_calls": calls,
        "tool_calls": tools,
    });
    Report {
        text,
        turns: calls,
        note: Some(format!(
            "timeout: the helper ran past helper_timeout ({}s) and was stopped; what it did so far \
             is below and may be incomplete. {detail}",
            limit.as_secs()
        )),
        model: None,
        place: None,
    }
}

/// What one helper handed back.
struct Report {
    text: String,
    turns: usize,
    /// Something the caller should know about the answer.
    note: Option<String>,
    /// The model it ran on, when not the caller's.
    model: Option<String>,
    /// What happened to its worktree.
    place: Option<String>,
}

impl Report {
    fn render(&self, limit: usize) -> String {
        let mut head = format!("report ({} turns", self.turns);
        if let Some(model) = &self.model {
            head.push_str(&format!(", model {model}"));
        }
        head.push_str("):\n");
        if let Some(note) = &self.note {
            head.push_str(&format!("[{note}]\n"));
        }
        let mut out = head + &cap(&self.text, limit);
        if let Some(place) = &self.place {
            out.push_str(&format!("\n[worktree] {place}"));
        }
        out
    }
}

/// How a run came out, for the board.
fn outcome_of(result: &Result<Report, String>, limit: usize) -> Outcome {
    match result {
        Ok(report) => Outcome::Done(report.render(limit)),
        Err(e) => Outcome::Failed(e.clone()),
    }
}

/// Words that mark a task as a change to code, for `helper_worktree = auto`.
const CODE_CHANGE_WORDS: [&str; 18] = [
    "implement",
    "fix",
    "refactor",
    "edit",
    "modify",
    "change",
    "write",
    "add ",
    "update",
    "rename",
    "remove",
    "delete",
    "migrate",
    "patch",
    "bug",
    "test",
    "rewrite",
    "port ",
];

/// Whether a task reads like a change to code (`helper_worktree = auto`).
pub fn looks_like_code_change(task: &str) -> bool {
    let lower = task.to_lowercase();
    CODE_CHANGE_WORDS.iter().any(|w| lower.contains(w))
}

/// The helper's answer as JSON matching `schema`, pretty-printed, or what
/// is wrong with it. A fenced block (```json … ```) is read too.
fn structured(text: &str, schema: &serde_json::Value) -> Result<String, String> {
    let body = text.trim();
    let body = body
        .strip_prefix("```json")
        .or_else(|| body.strip_prefix("```"))
        .and_then(|rest| rest.trim_end().strip_suffix("```"))
        .unwrap_or(body)
        .trim();
    let value: serde_json::Value =
        serde_json::from_str(body).map_err(|e| format!("the answer is not valid JSON ({e})"))?;
    crate::schema::validate(&value, schema)?;
    serde_json::to_string_pretty(&value).map_err(|e| e.to_string())
}

fn invalid(message: impl Into<String>) -> ToolError {
    ToolError::InvalidArgs {
        tool: "task".into(),
        message: message.into(),
    }
}

/// The budget a call asked for, within `1..=cap`; `default` when it asked
/// for none.
fn turns_from(value: Option<&serde_json::Value>, default: usize, cap: usize) -> usize {
    value
        .and_then(|v| v.as_u64())
        .unwrap_or(default as u64)
        .clamp(1, cap.max(1) as u64) as usize
}

fn cap(text: &str, limit: usize) -> String {
    if text.is_empty() {
        return "(helper returned no text)".into();
    }
    if text.chars().count() > limit {
        text.chars().take(limit).collect::<String>() + "\n… [truncated]"
    } else {
        text.to_string()
    }
}

fn headline(task: &str) -> String {
    let line = task.lines().next().unwrap_or("").trim();
    if line.chars().count() > 80 {
        line.chars().take(80).collect::<String>() + "…"
    } else {
        line.to_string()
    }
}

impl TaskTool {
    /// The per-helper options, for the spec (the same at the top level and
    /// in each of `tasks`).
    fn option_schemas(&self) -> serde_json::Map<String, serde_json::Value> {
        let mut props = serde_json::Map::new();
        let choices = self
            .router
            .as_ref()
            .map(|r| r.choices())
            .unwrap_or_default();
        if !choices.is_empty() {
            props.insert(
                "model".into(),
                json!({"type":"string","description":format!(
                    "Optional: run the helper on one of these models instead of the default: {}",
                    choices.join(", ")
                )}),
            );
        }
        let kinds = self.router.as_ref().map(|r| r.kinds()).unwrap_or_default();
        if !kinds.is_empty() {
            props.insert(
                "kind".into(),
                json!({"type":"string","description":format!(
                    "Optional: what kind of work this is; these kinds run on a model chosen for \
                     them: {}",
                    kinds.join(", ")
                )}),
            );
        }
        props.insert(
            "tools".into(),
            json!({"type":"array","items":{"type":"string"},"description":
                "Optional: give the helper only these of your tools (tool names, groups such as \
                 files or web, or a prefix ending in *); never more than you have"}),
        );
        props.insert(
            "output_schema".into(),
            json!({"type":"object","description":
                "Optional: a JSON schema the helper's final answer must match (type, properties, \
                 required, items, enum, additionalProperties); the answer comes back as that JSON"}),
        );
        props.insert(
            "images".into(),
            json!({"type":"boolean","description":
                "Optional: give the helper the pictures attached to the user's message this turn \
                 (a screenshot, a mock-up), for work it must see"}),
        );
        if self.places.is_some() {
            props.insert(
                "worktree".into(),
                json!({"type":"boolean","description":
                    "Optional: run the helper in its own git worktree on a new branch, so its \
                     edits never touch the checkout; the report names the branch and summarises \
                     the changes (an unchanged worktree is removed)"}),
            );
        }
        props
    }
}

#[async_trait]
impl Tool for TaskTool {
    fn spec(&self) -> ToolSpec {
        let reach = if self.max_depth <= 1 {
            "Helpers cannot delegate further.".to_string()
        } else {
            format!(
                "Helpers may delegate again, up to {} levels below you in total.",
                self.max_depth
            )
        };
        let options = self.option_schemas();
        let mut item = serde_json::Map::new();
        item.insert(
            "task".into(),
            json!({"type":"string","description":"Complete, self-contained instruction"}),
        );
        item.insert(
            "context".into(),
            json!({"type":"string","description":"Background this helper needs; helpers do not see each other's"}),
        );
        item.insert(
            "max_turns".into(),
            json!({"type":"integer","description":"Optional budget of model calls for this helper"}),
        );
        item.extend(options.clone());
        let mut props = serde_json::Map::new();
        props.insert(
            "task".into(),
            json!({"type":"string","description":"Complete, self-contained instruction for one helper"}),
        );
        props.insert(
            "context".into(),
            json!({"type":"string","description":"Background for that helper: paths, errors, constraints"}),
        );
        props.insert(
            "max_turns".into(),
            json!({"type":"integer","description":format!(
                "Optional budget of model calls per helper (default and most: {})",
                self.max_turns
            )}),
        );
        props.insert(
            "tasks".into(),
            json!({
                "type":"array",
                "description":format!(
                    "Several independent tasks, one helper each (at most {MAX_TASKS_PER_CALL}). \
                     Use instead of `task`, not with it. Options given next to `tasks` apply to \
                     each of them unless the task sets its own."
                ),
                "items":{
                    "type":"object",
                    "properties": item,
                    "required":["task"],
                    "additionalProperties":false
                }
            }),
        );
        props.extend(options);
        let mut background = String::new();
        if self.background_board().is_some() {
            props.insert(
                "background".into(),
                json!({"type":"boolean","description":format!(
                    "Optional: start the helper(s) and return at once with their ids (h3) \
                     instead of waiting; you keep working and each report reaches you when it \
                     is done. At most {} run in the background at once.",
                    self.max_background
                )}),
            );
            background = " With `background: true` they work while you carry on; `helpers` \
                          lists them, shows what one is doing, waits for one, steers or stops it."
                .to_string();
        }
        ToolSpec {
            name: "task".into(),
            description: format!(
                "Delegate self-contained work to helper agents. A helper has the same tools and \
                 workspace but no conversation history, so the instruction must say everything \
                 it needs. Pass `task` for one helper, or `tasks` for several independent ones: \
                 they run at the same time (at most {} at once) and their reports come back in \
                 the order given.{background} {reach}",
                self.max_concurrency
            ),
            parameters: json!({
                "type":"object",
                "properties": props,
                "additionalProperties":false
            }),
            needs_approval: true,
        }
    }

    async fn run(
        &self,
        args: serde_json::Value,
        ctx: &ToolContext,
    ) -> Result<ToolOutput, ToolError> {
        if ctx.depth >= self.max_depth {
            return Err(ToolError::Failed(format!(
                "delegation depth exceeded: a helper at depth {} cannot delegate further \
                 (max_spawn_depth = {})",
                ctx.depth, self.max_depth
            )));
        }
        let default_turns = turns_from(args.get("max_turns"), self.max_turns, self.max_turns);
        let batch = args
            .get("tasks")
            .and_then(|v| v.as_array())
            .filter(|tasks| !tasks.is_empty());
        let single = args.get("task").filter(|v| !v.is_null());
        let background = args
            .get("background")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);

        let Some(batch) = batch else {
            if single.is_none() {
                return Err(invalid("missing 'task' (or 'tasks' for several helpers)"));
            }
            let job = self
                .job_from(&args, None, self.max_turns, ctx)
                .map_err(invalid)?;
            if background {
                return self.start_background(vec![job], ctx);
            }
            let tracker = self.track(&job, ctx, false);
            let _guard = self.guard(tracker.as_ref());
            let approver = Self::approver_for(&self.approver, tracker.as_ref());
            let result = self
                .run_helper(&job, ctx, &approver, tracker.as_ref())
                .await;
            if let (Some((board, _)), Some(helper)) = (&self.board, &tracker) {
                board.finish(helper, outcome_of(&result, REPORT_LIMIT));
            }
            let report = result.map_err(ToolError::Failed)?;
            return Ok(ToolOutput::ok(format!(
                "helper {}",
                report.render(REPORT_LIMIT)
            )));
        };

        if single.is_some() {
            return Err(invalid("pass either 'task' or 'tasks', not both"));
        }
        if batch.len() > MAX_TASKS_PER_CALL {
            return Err(invalid(format!(
                "too many tasks: {} given, at most {MAX_TASKS_PER_CALL} per call; split them \
                 over several calls",
                batch.len()
            )));
        }
        let jobs = batch
            .iter()
            .enumerate()
            .map(|(i, value)| {
                self.job_from(value, Some(&args), default_turns, ctx)
                    .map_err(|e| format!("tasks[{i}]: {e}"))
            })
            .collect::<Result<Vec<_>, _>>()
            .map_err(invalid)?;
        if background {
            return self.start_background(jobs, ctx);
        }

        // Helpers running side by side would otherwise put several prompts in
        // front of the human at once, and an answer could land on the wrong
        // one. Their approvals (and their own helpers') queue instead.
        let approver: Arc<dyn Approver> = Arc::new(OneAtATime::new(self.approver.clone()));
        let slots = tokio::sync::Semaphore::new(self.max_concurrency);
        let results = futures_util::future::join_all(jobs.iter().map(|job| {
            let (slots, approver) = (&slots, &approver);
            async move {
                let _slot = slots
                    .acquire()
                    .await
                    .map_err(|_| "helper slots closed".to_string())?;
                let tracker = self.track(job, ctx, false);
                let _guard = self.guard(tracker.as_ref());
                let approver = Self::approver_for(approver, tracker.as_ref());
                let result = self.run_helper(job, ctx, &approver, tracker.as_ref()).await;
                if let (Some((board, _)), Some(helper)) = (&self.board, &tracker) {
                    board.finish(helper, outcome_of(&result, REPORT_LIMIT));
                }
                result
            }
        }))
        .await;

        let total = jobs.len();
        let limit = (BATCH_REPORT_BUDGET / total).clamp(2_000, REPORT_LIMIT);
        let failed = results.iter().filter(|r| r.is_err()).count();
        let mut out = format!(
            "{total} helper reports ({} ok, {failed} failed), in the order given:",
            total - failed
        );
        for (i, (job, result)) in jobs.iter().zip(&results).enumerate() {
            out.push_str(&format!(
                "\n\n[{}/{total}] {}\n",
                i + 1,
                headline(&job.task)
            ));
            match result {
                Ok(report) => out.push_str(&report.render(limit)),
                Err(e) => out.push_str(&format!("failed: {e}")),
            }
        }
        Ok(if failed == total {
            ToolOutput::error(out)
        } else {
            ToolOutput::ok(out)
        })
    }
}

/// A toolbox narrowed to some of its tools: the others are not listed, have
/// no spec and do not run. Used for a helper given only part of its
/// caller's tools.
pub struct Only {
    inner: Arc<dyn Toolbox>,
    shown: Vec<String>,
}

impl Only {
    pub fn new<S: Into<String>>(
        inner: Arc<dyn Toolbox>,
        shown: impl IntoIterator<Item = S>,
    ) -> Self {
        Self {
            inner,
            shown: shown.into_iter().map(Into::into).collect(),
        }
    }

    fn shows(&self, tool: &str) -> bool {
        self.shown.iter().any(|s| s == tool)
    }
}

#[async_trait]
impl Toolbox for Only {
    fn specs(&self) -> Vec<ToolSpec> {
        self.inner
            .specs()
            .into_iter()
            .filter(|s| self.shows(&s.name))
            .collect()
    }

    fn needs_approval(&self, tool: &str) -> bool {
        self.spec_for(tool)
            .map(|s| s.needs_approval)
            .unwrap_or(false)
    }

    fn spec_for(&self, tool: &str) -> Option<ToolSpec> {
        if self.shows(tool) {
            self.inner.spec_for(tool)
        } else {
            None
        }
    }

    fn parallel_safe(&self, call: &crate::message::ToolCall) -> bool {
        self.shows(&call.name) && self.inner.parallel_safe(call)
    }

    async fn execute(
        &self,
        call: &crate::message::ToolCall,
        ctx: &ToolContext,
    ) -> Result<ToolOutput, ToolError> {
        if !self.shows(&call.name) {
            return Err(ToolError::NotFound(call.name.clone()));
        }
        self.inner.execute(call, ctx).await
    }
}

/// An approver that lets one question through at a time; the others wait
/// their turn. The answer still comes from the wrapped approver.
pub struct OneAtATime {
    inner: Arc<dyn Approver>,
    turn: Arc<tokio::sync::Mutex<()>>,
}

impl OneAtATime {
    pub fn new(inner: Arc<dyn Approver>) -> Self {
        Self::sharing(inner, Arc::default())
    }

    /// Taking turns with every other approver that shares `turn`.
    pub fn sharing(inner: Arc<dyn Approver>, turn: Arc<tokio::sync::Mutex<()>>) -> Self {
        Self { inner, turn }
    }
}

#[async_trait]
impl Approver for OneAtATime {
    async fn ask(&self, prompt: &oscar_approval::Prompt) -> Decision {
        let _turn = self.turn.lock().await;
        self.inner.ask(prompt).await
    }

    async fn ask_in(&self, prompt: &oscar_approval::Prompt, ctx: &ToolContext) -> Decision {
        let _turn = self.turn.lock().await;
        self.inner.ask_in(prompt, ctx).await
    }

    fn rules(&self) -> Option<Arc<oscar_approval::Rules>> {
        self.inner.rules()
    }
}

/// A toolbox assembled from parts. Specs are concatenated; execution asks each
/// part until one recognises the tool.
pub struct CompositeToolbox {
    parts: Vec<Arc<dyn Toolbox>>,
}

impl CompositeToolbox {
    pub fn new(parts: Vec<Arc<dyn Toolbox>>) -> Self {
        Self { parts }
    }
}

#[async_trait]
impl Toolbox for CompositeToolbox {
    fn specs(&self) -> Vec<ToolSpec> {
        self.parts.iter().flat_map(|p| p.specs()).collect()
    }

    fn needs_approval(&self, tool: &str) -> bool {
        self.spec_for(tool)
            .map(|s| s.needs_approval)
            .unwrap_or(false)
    }

    fn spec_for(&self, tool: &str) -> Option<ToolSpec> {
        self.parts.iter().find_map(|p| p.spec_for(tool))
    }

    fn parallel_safe(&self, call: &crate::message::ToolCall) -> bool {
        self.parts
            .iter()
            .find(|p| p.spec_for(&call.name).is_some())
            .is_some_and(|p| p.parallel_safe(call))
    }

    fn system_note(&self) -> Option<String> {
        let notes: Vec<String> = self.parts.iter().filter_map(|p| p.system_note()).collect();
        (!notes.is_empty()).then(|| notes.join("\n\n"))
    }

    async fn execute(
        &self,
        call: &crate::message::ToolCall,
        ctx: &ToolContext,
    ) -> Result<ToolOutput, ToolError> {
        for part in &self.parts {
            match part.execute(call, ctx).await {
                Err(ToolError::NotFound(_)) => continue,
                other => return other,
            }
        }
        Err(ToolError::NotFound(call.name.clone()))
    }
}

/// A toolbox with some tools left out: they are not listed, have no spec, and
/// do not run. Used to keep tools that belong to the main agent (its session's
/// task list) away from helpers.
pub struct Without {
    inner: Arc<dyn Toolbox>,
    hidden: Vec<String>,
}

impl Without {
    pub fn new<S: Into<String>>(
        inner: Arc<dyn Toolbox>,
        hidden: impl IntoIterator<Item = S>,
    ) -> Self {
        Self {
            inner,
            hidden: hidden.into_iter().map(Into::into).collect(),
        }
    }

    fn hides(&self, tool: &str) -> bool {
        self.hidden.iter().any(|h| h == tool)
    }
}

#[async_trait]
impl Toolbox for Without {
    fn specs(&self) -> Vec<ToolSpec> {
        self.inner
            .specs()
            .into_iter()
            .filter(|s| !self.hides(&s.name))
            .collect()
    }

    fn needs_approval(&self, tool: &str) -> bool {
        self.spec_for(tool)
            .map(|s| s.needs_approval)
            .unwrap_or(false)
    }

    fn spec_for(&self, tool: &str) -> Option<ToolSpec> {
        if self.hides(tool) {
            None
        } else {
            self.inner.spec_for(tool)
        }
    }

    fn parallel_safe(&self, call: &crate::message::ToolCall) -> bool {
        !self.hides(&call.name) && self.inner.parallel_safe(call)
    }

    fn system_note(&self) -> Option<String> {
        self.inner.system_note()
    }

    async fn execute(
        &self,
        call: &crate::message::ToolCall,
        ctx: &ToolContext,
    ) -> Result<ToolOutput, ToolError> {
        if self.hides(&call.name) {
            return Err(ToolError::NotFound(call.name.clone()));
        }
        self.inner.execute(call, ctx).await
    }
}
