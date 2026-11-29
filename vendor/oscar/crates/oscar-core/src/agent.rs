use crate::compress::{self, CompressionPolicy};
use crate::message::{Attachment, ImagePart, Message, Role, StopReason, ToolCall, Usage};
use crate::provider::{
    CacheTtl, Completion, CompletionRequest, DEFAULT_MAX_OUTPUT_TOKENS, Delta, Provider,
    ProviderError, ReasoningEffort,
};
use crate::tool::{ToolContext, Toolbox};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum AgentError {
    #[error("provider error: {0}")]
    Provider(#[from] crate::provider::ProviderError),
    #[error("tool error: {0}")]
    Tool(#[from] crate::tool::ToolError),
    /// No longer returned by the loop, which ends a turn at its budget with
    /// a summary instead (see [`RunOutcome::stopped_at_limit`]). Kept for
    /// callers that match on it.
    #[error("turn limit reached after {0} model calls without a final answer")]
    TurnLimit(usize),
    #[error("loop guard: tool {tool} called {count} times with identical arguments")]
    LoopGuard { tool: String, count: usize },
    /// The stall guard: the model made this many steps in a row in which
    /// no call ran (every one refused, malformed or unknown).
    #[error(
        "stall guard: {steps} steps in a row ran nothing (every call was refused or malformed)"
    )]
    Stalled { steps: usize },
    /// The user stopped the turn ([`crate::TurnControl::stop`]). The history
    /// is left consistent: every call has its result.
    #[error("stopped by the user")]
    Stopped,
}

/// The result a call gets when the user redirected the turn before it ran.
pub const INTERRUPTED_RESULT: &str =
    "Not run: the user interrupted with a new message before this call started.";

/// The result a call gets when the user stopped the turn.
pub const STOPPED_RESULT: &str = "Stopped by the user before this finished.";

/// Messages after which a plain HTTP 400 is taken for an overflow the
/// provider worded in its own way.
const LONG_CONVERSATION: usize = 50;

/// `max_turns` that sets no limit: the turn runs until the model answers,
/// the user stops it, or a guard (repeats, stalls) ends it.
pub const NO_TURN_LIMIT: usize = 0;

/// Model calls one turn may make when nothing else is said: the finite
/// budget of runs nobody watches (scheduled jobs, webhooks, the HTTP API).
/// The chats run without a limit unless one is configured (the CLI sets
/// [`NO_TURN_LIMIT`] there). A turn that reaches its limit ends with a
/// summary the user can answer with "continue" rather than an error; the
/// loop guard still stops a model that repeats itself.
pub const DEFAULT_MAX_TURNS: usize = 150;

/// Model calls a helper (`task`) may make unless configured otherwise: its
/// own budget, independent of its parent's.
pub const DEFAULT_HELPER_MAX_TURNS: usize = 250;

/// Calls of one reply that run at the same time, at most, when every one of
/// them is safe to (see [`crate::Tool::parallel_safe`]).
pub const DEFAULT_PARALLEL_TOOLS: usize = 8;

/// The longest a provider's `Retry-After` may make an automatic recovery wait.
pub const MAX_RECOVERY_WAIT: std::time::Duration = std::time::Duration::from_secs(120);

/// How many times a reply cut off at the output limit is continued before
/// the pieces are given back as they are.
pub const MAX_CONTINUATIONS: usize = 3;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum AgentEvent {
    Delta {
        text: String,
    },
    /// Reasoning the model shared while it worked (a summary of its
    /// thinking), streamed. Shown, dimmed, only where the user asked to see
    /// it; never sent to chat gateways.
    Reasoning {
        text: String,
    },
    ToolCall {
        name: String,
        summary: String,
        /// The call's arguments as the model wrote them, for surfaces that
        /// show what a call does (the chat activity message). Not redacted:
        /// whoever shows them redacts first.
        #[serde(default)]
        arguments: serde_json::Value,
    },
    ToolResult {
        name: String,
        ok: bool,
    },
    /// Right after [`AgentEvent::ToolResult`]: the call's arguments and what
    /// it returned (already redacted), for surfaces that show a call in
    /// full (diffs of file edits, expandable output). Chat gateways ignore
    /// it.
    ToolOutput {
        name: String,
        ok: bool,
        arguments: serde_json::Value,
        output: String,
    },
    /// The user's message redirected the turn: the model is asked again
    /// with it. `cut` when a reply being written was dropped for it.
    Redirected {
        text: String,
        cut: bool,
    },
    /// A message the user sent while the turn worked joined it after a tool
    /// result.
    Steered {
        text: String,
    },
    /// A call that never ran: denied by policy/approval, rejected by schema
    /// validation, or cut off at the output limit. The client should see
    /// this instead of silence.
    ToolRejected {
        name: String,
        code: String,
    },
    ApprovalRequested {
        name: String,
        summary: String,
    },
    Usage(Usage),
    /// The conversation was compressed: the middle was replaced by a summary
    /// the model wrote (`summarized`), or by the fallback (elided tool
    /// outputs, and a marker when that was not enough).
    ContextCompressed {
        elided_tool_outputs: usize,
        summarized: bool,
        /// Messages the summary (or the marker) stands in for.
        #[serde(default)]
        replaced: usize,
        /// Estimated prompt tokens before and after.
        #[serde(default)]
        tokens_before: u64,
        #[serde(default)]
        tokens_after: u64,
    },
    /// A reply reached the output-token limit (`limit`). Text is continued
    /// (`continued`) up to [`MAX_CONTINUATIONS`] times and joined; a tool
    /// call cut off mid-way is not run and the model is told to split the
    /// work.
    OutputTruncated {
        tool_call: bool,
        continued: bool,
        limit: u32,
    },
    /// The turn's budget of model calls: a warning as it nears the end
    /// (`stopped: false`; the model is told to wrap up), or the stop at the
    /// limit (`stopped: true`; the turn ends with a summary of where it
    /// stopped, and "continue" carries on).
    TurnBudget {
        used: usize,
        max: usize,
        stopped: bool,
    },
    /// The memory provider recalled context for this turn.
    MemoryRecalled {
        provider: String,
        items: usize,
    },
    /// The memory provider failed or timed out; the turn went ahead without it.
    MemoryError {
        provider: String,
        error: String,
    },
    /// The provider refused the images in a request. The request was sent
    /// again without them, and images stay off for the rest of the run.
    ImagesRefused {
        error: String,
    },
    /// A tool produced a file for the user (spoken audio).
    Attachment {
        tool: String,
        path: std::path::PathBuf,
        mime: String,
    },
    /// How the model was reached changed for this turn (a fallback provider
    /// answered because the primary failed, a setting the model refused was
    /// dropped). Said once per turn; plain words with provider and model
    /// ids, never an error body or a key.
    ProviderNotice {
        message: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    Allow,
    Deny(String),
}

#[async_trait]
pub trait Approver: Send + Sync {
    /// Called only for `Gate::Ask`. The prompt carries everything the human
    /// needs; the approver never sees the `ToolCall` and cannot re-decide policy.
    async fn ask(&self, prompt: &oscar_approval::Prompt) -> Decision;

    /// [`Approver::ask`] with the context of the call: the workspace and the
    /// user's request this turn ([`ToolContext::request`]). The gate calls
    /// this one; approvers that judge a call against what was asked (smart
    /// approvals) override it. The default ignores the context.
    async fn ask_in(&self, prompt: &oscar_approval::Prompt, ctx: &ToolContext) -> Decision {
        let _ = ctx;
        self.ask(prompt).await
    }

    /// The user's standing allow and deny rules, applied by the gate before
    /// the tier's answer is final (see `oscar_approval::rules::apply`: a
    /// deny-tier refusal and a dangerous call are never lifted by a rule).
    fn rules(&self) -> Option<Arc<oscar_approval::Rules>> {
        None
    }
}

/// Approver that allows everything. Used by tests. (`--yolo` is not this:
/// it is `--approve auto`, where dangerous commands still ask a human.)
pub struct AlwaysAllow;

#[async_trait]
impl Approver for AlwaysAllow {
    async fn ask(&self, _prompt: &oscar_approval::Prompt) -> Decision {
        Decision::Allow
    }
}

#[async_trait]
impl<T: Approver + ?Sized> Approver for std::sync::Arc<T> {
    async fn ask(&self, prompt: &oscar_approval::Prompt) -> Decision {
        (**self).ask(prompt).await
    }

    async fn ask_in(&self, prompt: &oscar_approval::Prompt, ctx: &ToolContext) -> Decision {
        (**self).ask_in(prompt, ctx).await
    }

    fn rules(&self) -> Option<Arc<oscar_approval::Rules>> {
        (**self).rules()
    }
}

#[async_trait]
impl<T: Approver + ?Sized> Approver for Box<T> {
    async fn ask(&self, prompt: &oscar_approval::Prompt) -> Decision {
        (**self).ask(prompt).await
    }

    async fn ask_in(&self, prompt: &oscar_approval::Prompt, ctx: &ToolContext) -> Decision {
        (**self).ask_in(prompt, ctx).await
    }

    fn rules(&self) -> Option<Arc<oscar_approval::Rules>> {
        (**self).rules()
    }
}

pub struct AlwaysDeny(pub String);

#[async_trait]
impl Approver for AlwaysDeny {
    async fn ask(&self, _prompt: &oscar_approval::Prompt) -> Decision {
        Decision::Deny(self.0.clone())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunOutcome {
    pub text: String,
    pub messages: Vec<Message>,
    pub usage: Usage,
    pub turns: usize,
    /// Files tools produced for the user during the run, in order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attachments: Vec<Attachment>,
    /// The turn used its whole budget of model calls and ended with a
    /// summary of where it stopped; the user can say "continue".
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub stopped_at_limit: bool,
}

/// What a manual compression (`/compress`) did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CompressReport {
    /// Whether anything changed.
    pub compressed: bool,
    /// A model wrote the summary (otherwise the fallback elided).
    pub summarized: bool,
    pub replaced: usize,
    pub tokens_before: u64,
    pub tokens_after: u64,
    /// A summary was written but came out no shorter than the messages it
    /// would replace, so the conversation was left as it was.
    pub not_smaller: bool,
    /// Tokens the summary cost.
    pub usage: Usage,
}

/// What a manual compression would do, without doing it (`/compress
/// --preview`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CompressPreview {
    /// Messages that would become the summary.
    pub replaced: usize,
    /// The user's messages among them.
    pub exchanges: usize,
    /// Their estimated tokens.
    pub replaced_tokens: u64,
    /// Estimated tokens of what stays word for word (the start and the
    /// recent tail).
    pub kept_tokens: u64,
    /// The start of the first and the last user message that would go.
    pub first: Option<String>,
    pub last: Option<String>,
}

/// What the next request carries, estimated in tokens (`/context`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ContextParts {
    /// The system prompt, with the tools' note.
    pub system: u64,
    /// The tool definitions.
    pub tools: u64,
    pub tool_count: usize,
    /// The conversation as the model sees it (after compression).
    pub conversation: u64,
    /// The provider's count for the last request, when it reported one.
    pub reported: Option<u64>,
    /// The model's context window, when known.
    pub window: Option<u64>,
}

/// Persists messages as the loop produces them. Implemented by the state crate;
/// the loop never touches a database directly.
pub trait Recorder: Send + Sync {
    fn record(&self, msg: &Message);
}

/// What every request of an agent carries, shared with its helpers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CallSettings {
    /// Output cap per request: the model's real limit when the caller knows
    /// it. Lowered for the rest of the agent's life when the provider says
    /// it allows less.
    pub max_output_tokens: u32,
    /// How hard to think; `None` sends nothing (the provider's default).
    pub reasoning: Option<ReasoningEffort>,
    /// Mark the stable prefix for prompt caching where the API needs it.
    pub prompt_cache: bool,
    /// How long marked prefixes stay cached where the API lets the caller
    /// choose (Anthropic): an hour for a conversation a person paces, five
    /// minutes for a one-shot run.
    pub cache_ttl: CacheTtl,
    /// Ask for priority processing (`/fast`, `fast_mode`) where the
    /// provider offers it; dropped for the agent's life when it is refused.
    pub fast: bool,
    /// How long replies should be (`text_verbosity`: low, medium, high),
    /// where the model takes it; `None` sends nothing.
    pub verbosity: Option<crate::provider::Verbosity>,
}

impl Default for CallSettings {
    fn default() -> Self {
        Self {
            max_output_tokens: DEFAULT_MAX_OUTPUT_TOKENS,
            reasoning: None,
            prompt_cache: true,
            cache_ttl: CacheTtl::default(),
            fast: false,
            verbosity: None,
        }
    }
}

/// How the loop looks after itself: the repeat guard, calls run at the same
/// time, the watchdog, automatic recovery and the nudges. See
/// [`Agent::with_loop_policy`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoopPolicy {
    /// Someone watches and can step in (a chat). The same call made again
    /// and again with the same result is first answered with a warning, and
    /// the turn stops only on a longer repeat. Otherwise (scheduled jobs,
    /// the API) the fourth identical call in a row stops the turn. Polling
    /// a background process never counts as a repeat.
    pub attended: bool,
    /// Calls of one reply that are all safe together run at the same time,
    /// at most this many; 1 runs every call in order.
    pub parallel: usize,
    /// A model request with no visible progress (text, reasoning or a
    /// notice) for this long is given up like a dropped connection, so
    /// automatic recovery can try again. `None`: no watchdog.
    pub watchdog: Option<std::time::Duration>,
    /// When a request fails in a way that may pass (a server error, an
    /// overloaded or unreachable provider, a timeout, a rate limit) after
    /// the provider's own retries and fallbacks, wait and try again: once
    /// per entry, each the wait before that attempt. Empty: no recovery.
    pub recovery: Vec<std::time::Duration>,
    /// Nudge a model that says it is about to act but makes no call, once
    /// per turn (never when it asked the user something).
    pub intent_nudge: bool,
    /// Ask a model that edited code files and ran no test or build after
    /// the last edit to verify before it finishes, once per turn
    /// (`verify_on_stop`, off by default; see [`crate::verify`]).
    pub verify_on_stop: bool,
}

impl Default for LoopPolicy {
    fn default() -> Self {
        Self {
            attended: false,
            parallel: DEFAULT_PARALLEL_TOOLS,
            watchdog: None,
            recovery: Vec::new(),
            intent_nudge: true,
            verify_on_stop: false,
        }
    }
}

/// The waits of `cycles` automatic recovery attempts: 15 s, 30 s, then a
/// minute each.
pub fn recovery_waits(cycles: usize) -> Vec<std::time::Duration> {
    (0..cycles)
        .map(|i| std::time::Duration::from_secs([15, 30, 60][i.min(2)]))
        .collect()
}

type Events = Option<tokio::sync::mpsc::UnboundedSender<AgentEvent>>;

fn send(events: &Events, event: AgentEvent) {
    if let Some(tx) = events {
        let _ = tx.send(event);
    }
}

/// Why a compression runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Squeeze {
    /// Before a request, when the conversation is past the threshold.
    Auto,
    /// Asked for (`/compress`): whatever the size.
    Manual,
    /// The provider said the request does not fit: a smaller tail.
    Overflow,
    /// A session resumed after `idle_compact_after_seconds`: before the
    /// first request, unless already under what compaction leaves.
    Idle,
}

pub struct Agent<P, B, A> {
    provider: P,
    toolbox: B,
    approver: A,
    model: String,
    system: String,
    max_turns: usize,
    history: Vec<Message>,
    ctx: ToolContext,
    recorder: Option<Box<dyn Recorder>>,
    compression: Option<CompressionPolicy>,
    conversation: Option<String>,
    /// Told the context window learned from a provider's "too long" answer,
    /// so it can be kept for later agents (a gateway builds one per message).
    window_learned: Option<std::sync::Arc<dyn Fn(u64) + Send + Sync>>,
    memory: Option<std::sync::Arc<dyn crate::memory_provider::MemoryProvider>>,
    /// The provider's name as the user knows it (e.g. `opencode-go`), told to
    /// the model with the model id.
    provider_label: Option<String>,
    /// Saves to the memory provider still in flight.
    memory_saves: Vec<tokio::task::JoinHandle<()>>,
    /// Told when a conversation starts and about each turn (hooks).
    observer: Option<std::sync::Arc<dyn crate::observe::Observer>>,
    call: CallSettings,
    /// Writes compression summaries; `None`: this agent's own provider and
    /// model.
    summarizer: Option<(Arc<dyn Provider>, String)>,
    /// Prompt tokens the provider reported for the last request, and how
    /// long the history was then: the base of the next size estimate.
    last_prompt: Option<(u64, usize)>,
    /// Tokens spent outside the turn's own requests (summaries), not yet
    /// counted in a run's usage.
    side_usage: Usage,
    /// The summariser failed during this turn: until the next one, the
    /// elision fallback is used straight away instead of asking again.
    summary_failed: bool,
    /// A manual compression keeps the last this many exchanges word for
    /// word (`/compress here N`), while it runs.
    manual_keep: Option<usize>,
    /// Redirect, steer and stop from the surface (see [`crate::control`]).
    control: crate::control::TurnControl,
    /// Repeats, parallel calls, the watchdog, recovery and nudges.
    policy: LoopPolicy,
    /// Context files of subdirectories the tools reach into, added to the
    /// first result that touches each (see [`crate::identity::Discovery`]).
    discovery: Option<crate::identity::Discovery>,
    /// Added to the system prompt of every request and never recorded
    /// (`--system-ephemeral`, `ephemeral_system_prompt`).
    ephemeral_system: Option<String>,
    /// Messages put between the system prompt and the conversation in every
    /// request: never recorded, never compressed (`--prefill-file`).
    prefill: Vec<Message>,
    /// Compact the conversation before the next turn's first request (a
    /// session resumed after `idle_compact_after_seconds`).
    idle_compact: bool,
    /// This turn edited a code file and ran nothing that checks it since
    /// (`verify_on_stop`).
    unverified: std::sync::atomic::AtomicBool,
}

/// How long a recall may hold up the start of a turn.
const PREFETCH_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// Asked of the model after a reply was cut off at the output limit.
const CONTINUE_NUDGE: &str = "[Your reply was cut off at the output limit. Continue exactly \
where it stopped: no repetition, no preamble.]";

/// Summaries are written in at most this many passes; older parts of a
/// longer middle are left to the earlier summary.
const MAX_SUMMARY_PASSES: usize = 6;

impl<P, B, A> Agent<P, B, A>
where
    P: Provider,
    B: Toolbox,
    A: Approver,
{
    pub fn new(
        provider: P,
        toolbox: B,
        approver: A,
        model: impl Into<String>,
        system: impl Into<String>,
        ctx: ToolContext,
    ) -> Self {
        Self {
            provider,
            toolbox,
            approver,
            model: model.into(),
            system: system.into(),
            max_turns: DEFAULT_MAX_TURNS,
            history: Vec::new(),
            ctx,
            recorder: None,
            compression: None,
            conversation: None,
            window_learned: None,
            memory: None,
            provider_label: None,
            memory_saves: Vec::new(),
            observer: None,
            call: CallSettings::default(),
            summarizer: None,
            last_prompt: None,
            side_usage: Usage::default(),
            summary_failed: false,
            manual_keep: None,
            control: crate::control::TurnControl::new(),
            policy: LoopPolicy::default(),
            discovery: None,
            ephemeral_system: None,
            prefill: Vec::new(),
            idle_compact: false,
            unverified: std::sync::atomic::AtomicBool::new(false),
        }
    }

    /// How the loop guards repeats, runs calls together, watches for stalls
    /// and recovers from failures (see [`LoopPolicy`]).
    pub fn with_loop_policy(mut self, policy: LoopPolicy) -> Self {
        self.policy = policy;
        self
    }

    pub fn loop_policy(&self) -> &LoopPolicy {
        &self.policy
    }

    /// Add the context file (`AGENTS.md`, `CLAUDE.md`, …) of each
    /// subdirectory the tools first reach into to that call's result.
    pub fn with_context_discovery(mut self, discovery: crate::identity::Discovery) -> Self {
        self.discovery = Some(discovery);
        self
    }

    /// Steer this agent's turns through `control` (a surface keeps a clone
    /// across agent rebuilds).
    pub fn with_control(mut self, control: crate::control::TurnControl) -> Self {
        self.control = control;
        self
    }

    /// A handle to redirect, steer or stop this agent's turns from outside.
    pub fn control(&self) -> crate::control::TurnControl {
        self.control.clone()
    }

    /// Tell `observer` when a conversation starts and about each turn. It
    /// watches only; it cannot change a turn.
    pub fn with_observer(mut self, observer: std::sync::Arc<dyn crate::observe::Observer>) -> Self {
        self.observer = Some(observer);
        self
    }

    /// Add `extra` to the end of the system prompt (skills loaded for the
    /// whole session). Nothing when it is empty.
    pub fn with_extra_system(mut self, extra: &str) -> Self {
        if !extra.trim().is_empty() {
            self.system.push_str(extra);
        }
        self
    }

    /// Name the provider in the note that tells the model what it runs on.
    pub fn with_provider_label(mut self, label: impl Into<String>) -> Self {
        self.provider_label = Some(label.into());
        self
    }

    /// Add `text` to the system prompt of every request, after everything
    /// else. It is sent, never recorded: the stored session and exports do
    /// not have it. Nothing when it is empty; a second call adds more.
    pub fn with_ephemeral_system(mut self, text: &str) -> Self {
        let text = text.trim();
        if !text.is_empty() {
            self.ephemeral_system = Some(match self.ephemeral_system.take() {
                Some(earlier) => format!("{earlier}\n\n{text}"),
                None => text.to_string(),
            });
        }
        self
    }

    /// Put `messages` before the conversation in every request (examples
    /// for scripted runs and evaluations). They are sent, never recorded,
    /// and never part of the history: compression and exports leave them
    /// alone.
    pub fn with_prefill(mut self, messages: Vec<Message>) -> Self {
        self.prefill = messages;
        self
    }

    /// Compact the conversation before the next turn's first request,
    /// unless it is already under what compaction would leave (a quarter
    /// of the threshold). The same guards as automatic compaction apply;
    /// nothing happens when compression is off.
    pub fn compact_before_next_turn(&mut self) {
        self.idle_compact = true;
    }

    /// The system prompt as sent: the agent's prompt plus which model it runs
    /// on, so "which model are you?" has a true answer. It is built per request
    /// from the agent's current model.
    fn system_text(&self) -> String {
        let via = self
            .provider_label
            .as_deref()
            .map(|p| format!(" via {p}"))
            .unwrap_or_default();
        let note = self
            .toolbox
            .system_note()
            .map(|n| format!("\n\n{}", n.trim()))
            .unwrap_or_default();
        // The session a person can name (`/resume`, exports), stable for
        // the whole conversation.
        let session = self
            .conversation
            .as_deref()
            .map(|s| format!(" This conversation is session `{s}`."))
            .unwrap_or_default();
        let ephemeral = self
            .ephemeral_system
            .as_deref()
            .map(|e| format!("\n\n{e}"))
            .unwrap_or_default();
        format!(
            "{}{note}\n\nYou are running on the model `{}`{via}. If asked which model you are, say \
             so.{session}{ephemeral}",
            self.system.trim_end(),
            self.model
        )
    }

    /// Wait (at most `limit`) for saves to the memory provider that are still
    /// running. A one-shot process calls this before it exits, or the last
    /// exchange would be lost; long-running ones need not.
    pub async fn settle_memory(&mut self, limit: std::time::Duration) {
        let pending = std::mem::take(&mut self.memory_saves);
        let _ = tokio::time::timeout(limit, async {
            for save in pending {
                let _ = save.await;
            }
        })
        .await;
    }

    /// The conversation ends: the memory provider gets all of it for a last
    /// look (waiting at most `limit`), then pending saves are settled.
    pub async fn end_memory_session(&mut self, limit: std::time::Duration) {
        if let Some(memory) = self.memory.clone() {
            let session = self.conversation.clone();
            let _ =
                tokio::time::timeout(limit, memory.end_session(&self.history, session.as_deref()))
                    .await;
        }
        self.settle_memory(limit).await;
    }

    /// Use an external memory provider: recall before each turn, save the
    /// exchange after it. See [`crate::memory_provider`].
    pub fn with_memory(
        mut self,
        provider: std::sync::Arc<dyn crate::memory_provider::MemoryProvider>,
    ) -> Self {
        self.memory = Some(provider);
        self
    }

    /// Called with the window learned from a provider's "too long" answer.
    pub fn with_window_learned(
        mut self,
        learned: std::sync::Arc<dyn Fn(u64) + Send + Sync>,
    ) -> Self {
        self.window_learned = Some(learned);
        self
    }

    /// Tag every request with the session it belongs to, so relays that pin
    /// a conversation to one backend (OpenCode) can keep the turns together.
    pub fn with_conversation(mut self, session: impl Into<String>) -> Self {
        self.conversation = Some(session.into());
        self
    }

    pub fn with_compression(mut self, policy: CompressionPolicy) -> Self {
        self.compression = Some(policy);
        self
    }

    /// The compression policy in use, if any.
    pub fn compression(&self) -> Option<&CompressionPolicy> {
        self.compression.as_ref()
    }

    /// How close the conversation is to being compacted: (the estimated
    /// prompt tokens of the next request, the tokens at which compaction
    /// runs). `None` when compression is off.
    pub fn context_pressure(&self) -> Option<(u64, u64)> {
        let policy = self.compression.as_ref()?;
        Some((
            self.estimate_prompt_tokens(),
            policy.trigger_tokens(u64::from(self.call.max_output_tokens)),
        ))
    }

    /// Write compression summaries with `model` on `provider` (a cheaper
    /// model, say) instead of the agent's own.
    pub fn with_summarizer(
        mut self,
        provider: Arc<dyn Provider>,
        model: impl Into<String>,
    ) -> Self {
        self.summarizer = Some((provider, model.into()));
        self
    }

    pub fn with_recorder(mut self, recorder: Box<dyn Recorder>) -> Self {
        self.recorder = Some(recorder);
        self
    }

    fn record(&self, msg: &Message) {
        if let Some(rec) = &self.recorder {
            rec.record(msg);
        }
    }

    /// Model calls one turn may make; [`NO_TURN_LIMIT`] (0) for no limit.
    /// At a limit the turn ends with a summary of where it stopped.
    pub fn with_max_turns(mut self, max: usize) -> Self {
        self.max_turns = max;
        self
    }

    /// The limit on model calls per turn; 0 when there is none.
    pub fn max_turns(&self) -> usize {
        self.max_turns
    }

    pub fn with_call_settings(mut self, call: CallSettings) -> Self {
        self.call = call;
        self
    }

    pub fn call_settings(&self) -> CallSettings {
        self.call
    }

    /// Output cap per request (at least 256).
    pub fn with_max_output_tokens(mut self, max: u32) -> Self {
        self.call.max_output_tokens = max.max(256);
        self
    }

    pub fn with_reasoning(mut self, effort: Option<ReasoningEffort>) -> Self {
        self.call.reasoning = effort;
        self
    }

    /// Change how hard the model thinks from the next request on.
    pub fn set_reasoning(&mut self, effort: Option<ReasoningEffort>) {
        self.call.reasoning = effort;
    }

    /// Priority processing on or off from the next request (`/fast`).
    pub fn set_fast(&mut self, on: bool) {
        self.call.fast = on;
    }

    pub fn with_prompt_cache(mut self, on: bool) -> Self {
        self.call.prompt_cache = on;
        self
    }

    pub fn with_cache_ttl(mut self, ttl: CacheTtl) -> Self {
        self.call.cache_ttl = ttl;
        self
    }

    pub fn history(&self) -> &[Message] {
        &self.history
    }

    /// Start from a stored conversation. Compaction records in it are
    /// applied, so the model sees what it saw before. Items bound to the
    /// exact conversation (Anthropic's signed thinking) are dropped: the
    /// stored user messages are what the user typed, not the context the
    /// model got with them, so those items would no longer match.
    pub fn set_history(&mut self, history: Vec<Message>) {
        let mut view = compress::model_view(history);
        for m in &mut view {
            m.drop_prefix_bound_items();
        }
        self.history = view;
        self.last_prompt = None;
    }

    /// Estimated prompt tokens of the next request, and the context window
    /// when known: for status lines.
    pub fn context_estimate(&self) -> (u64, Option<u64>) {
        (
            self.estimate_prompt_tokens(),
            self.compression.as_ref().and_then(|p| p.context_window),
        )
    }

    pub async fn run(
        &mut self,
        input: &str,
        events: Option<tokio::sync::mpsc::UnboundedSender<AgentEvent>>,
    ) -> Result<RunOutcome, AgentError> {
        self.run_with(input, Vec::new(), events).await
    }

    /// [`Agent::run`] with images attached to the user's message (a picture
    /// sent in chat, `/image` in the terminal).
    pub async fn run_with(
        &mut self,
        input: &str,
        images: Vec<ImagePart>,
        events: Option<tokio::sync::mpsc::UnboundedSender<AgentEvent>>,
    ) -> Result<RunOutcome, AgentError> {
        self.run_with_context(input, None, images, events).await
    }

    /// [`Agent::run_with`] with extra context for the model (files the user
    /// referenced with `@path`). The context rides on the user message the
    /// model sees; the recorded message stays exactly what the user typed.
    /// Hooks (an observer) see the turn start and end.
    pub async fn run_with_context(
        &mut self,
        input: &str,
        context: Option<&str>,
        images: Vec<ImagePart>,
        events: Option<tokio::sync::mpsc::UnboundedSender<AgentEvent>>,
    ) -> Result<RunOutcome, AgentError> {
        let Some(observer) = self.observer.clone() else {
            return self.turn(input, context, images, events).await;
        };
        let session = self.conversation.clone();
        // No history: this is the conversation's first turn (every turn
        // leaves at least the user's message behind).
        if self.history.is_empty() {
            observer.session_start(session.as_deref()).await;
        }
        observer.turn_start(session.as_deref(), input).await;
        let result = self.turn(input, context, images, events).await;
        let end = match &result {
            Ok(outcome) => crate::observe::TurnEnd {
                ok: true,
                text: &outcome.text,
                error: None,
                turns: outcome.turns,
                usage: outcome.usage,
            },
            Err(e) => crate::observe::TurnEnd {
                ok: false,
                text: "",
                error: Some(e.to_string()),
                turns: 0,
                usage: Usage::default(),
            },
        };
        observer.turn_end(session.as_deref(), &end).await;
        result
    }

    /// One turn: the user's input, model calls and tool calls until the
    /// model answers without calling a tool.
    async fn turn(
        &mut self,
        input: &str,
        context: Option<&str>,
        images: Vec<ImagePart>,
        events: Option<tokio::sync::mpsc::UnboundedSender<AgentEvent>>,
    ) -> Result<RunOutcome, AgentError> {
        // Every run of the main agent is a new turn: tools that act once per
        // turn (automatic checkpoints) key on this. A helper works inside
        // its parent's turn and keeps the turn it inherited.
        if self.ctx.depth == 0 || self.ctx.turn == 0 {
            self.ctx.turn = crate::tool::next_turn();
        }
        // What the user asked, for approvals that judge a call against it.
        // A helper keeps its parent's: its own input is the model's words,
        // not the user's.
        if self.ctx.depth == 0 {
            self.ctx.request = Some(Arc::from(input));
            // The user's pictures of this turn, for helpers asked to see them.
            self.ctx.images = Arc::new(images.clone());
        }
        // A summariser that failed last turn gets another chance.
        self.summary_failed = false;
        // Verify-on-stop looks at this turn's calls only.
        self.unverified
            .store(false, std::sync::atomic::Ordering::Relaxed);
        // The turn runs until this is dropped, whichever way it ends; the
        // main agent's own calls can see it (a foreground command steps
        // aside on a redirect).
        let control = self.control.clone();
        let _running = control.begin();
        if self.ctx.depth == 0 {
            self.ctx.control = Some(control.clone());
        }

        // A model nobody vouched for that already refused images in this
        // process is not asked again.
        let vision_key = format!("{}/{}", self.provider.name(), self.model);
        if self.ctx.vision == crate::vision::Vision::Unknown
            && crate::vision::has_refused(&vision_key)
        {
            self.ctx.vision = crate::vision::Vision::No;
        }

        // Recalled memories ride on the user message the model sees; the
        // recorded message stays exactly what the user typed.
        let mut sent = match context.map(str::trim).filter(|c| !c.is_empty()) {
            Some(context) => format!("{input}\n\n{context}"),
            None => input.to_string(),
        };
        if let Some(memory) = &self.memory
            && !crate::memory_provider::is_trivial_prompt(input)
        {
            let provider = memory.name().to_string();
            match tokio::time::timeout(
                PREFETCH_TIMEOUT,
                memory.prefetch(input, self.conversation.as_deref()),
            )
            .await
            {
                Ok(Ok(recall)) if !recall.text.trim().is_empty() => {
                    send(
                        &events,
                        AgentEvent::MemoryRecalled {
                            provider,
                            items: recall.items,
                        },
                    );
                    sent = format!(
                        "{sent}\n\n{}",
                        crate::memory_provider::memory_context_block(&recall.text)
                    );
                }
                Ok(Ok(_)) => {}
                Ok(Err(error)) => send(&events, AgentEvent::MemoryError { provider, error }),
                Err(_) => send(
                    &events,
                    AgentEvent::MemoryError {
                        provider,
                        error: format!("recall timed out after {}s", PREFETCH_TIMEOUT.as_secs()),
                    },
                ),
            }
        }
        // Notes that came while the agent was idle (a background process
        // finished) go with this message.
        let notes = control.take_notes();
        if !notes.is_empty() {
            sent = format!("{sent}\n\n{}", crate::control::notes_message(&notes));
        }
        self.history
            .push(Message::user(sent).with_images(images.clone()));
        self.record(&Message::user(input).with_images(images));
        let mut usage = Usage::default();
        let mut attachments: Vec<Attachment> = Vec::new();
        let mut guard = Guard::default();
        let mut turns = 0usize;
        // One id for every request of this turn, and notices said once.
        let turn = Turn {
            id: crate::provider::next_turn(),
            said: Default::default(),
            vision_key,
            streamed: Default::default(),
        };
        // With a limit, the model is told to wrap up near its end, once.
        let limited = self.max_turns != NO_TURN_LIMIT;
        let warn_at = self
            .max_turns
            .saturating_sub((self.max_turns / 10).max(3))
            .max(2);
        let mut warned = false;
        // The intent nudge, at most once a turn. While its reply is awaited
        // the nudge sits at the end of the history, not yet recorded, with
        // the answer the model gave before it.
        let mut nudged = false;
        let mut pending_nudge: Option<(Message, String)> = None;
        // The verify-on-stop nudge, at most once a turn too.
        let mut verify_nudged = false;
        // A session resumed after a long pause is compacted first (the
        // same guards as automatic compaction).
        if std::mem::take(&mut self.idle_compact) {
            self.squeeze(&turn, &events, Squeeze::Idle, None).await;
        }

        loop {
            // The user typed while the last step ran: a stop ends the turn
            // here, a redirect goes in before the next request (and starts
            // the step count afresh: it is a new instruction).
            if control.interrupt_pending() {
                if control.stop_requested() {
                    self.drop_nudge(&mut pending_nudge);
                    return Err(AgentError::Stopped);
                }
                if let Some(text) = control.settled_redirect().await {
                    self.drop_nudge(&mut pending_nudge);
                    self.apply_redirect(&text, false, &events);
                    (turns, warned) = (0, false);
                    guard = Guard::default();
                } else if control.stop_requested() {
                    self.drop_nudge(&mut pending_nudge);
                    return Err(AgentError::Stopped);
                }
            }
            if limited && turns >= self.max_turns {
                let text = self.wrap_up(&turn, &events, &mut usage).await;
                send(
                    &events,
                    AgentEvent::TurnBudget {
                        used: turns,
                        max: self.max_turns,
                        stopped: true,
                    },
                );
                usage.add(std::mem::take(&mut self.side_usage));
                return Ok(RunOutcome {
                    text,
                    messages: self.history.clone(),
                    usage,
                    turns,
                    attachments,
                    stopped_at_limit: true,
                });
            }
            turns += 1;
            if limited && !warned && turns >= warn_at && turns > 1 && self.max_turns > 3 {
                warned = true;
                let left = self.max_turns - turns + 1;
                self.note_on_last_result(&format!(
                    "[Oscar: {left} of this turn's {} model calls are left. Start wrapping up: \
                     finish the step you are on, then reply with what is done and what is left. \
                     The user can say \"continue\" to give you more.]",
                    self.max_turns
                ));
                send(
                    &events,
                    AgentEvent::TurnBudget {
                        used: turns - 1,
                        max: self.max_turns,
                        stopped: false,
                    },
                );
            }

            // Not while a nudge waits unrecorded at the end: a compaction
            // record must count the messages the store has.
            if pending_nudge.is_none() {
                self.squeeze(&turn, &events, Squeeze::Auto, None).await;
            }
            // The request is cut off when the user redirects or stops; a
            // reply that finishes first wins.
            turn.streamed.store(0, std::sync::atomic::Ordering::Relaxed);
            let step = tokio::select! {
                biased;
                result = self.complete_turn(&turn, &events) => Some(result),
                () = control.interrupted() => None,
            };
            let completion = match step {
                Some(Ok(completion)) => completion,
                Some(Err(error)) => {
                    // The nudge got no reply: the turn ends with the answer
                    // the model gave before it, as it would have without it.
                    if let Some((_, text)) = pending_nudge.take() {
                        self.history.pop();
                        usage.add(std::mem::take(&mut self.side_usage));
                        return Ok(RunOutcome {
                            text,
                            messages: self.history.clone(),
                            usage,
                            turns,
                            attachments,
                            stopped_at_limit: false,
                        });
                    }
                    return Err(error);
                }
                None => {
                    self.drop_nudge(&mut pending_nudge);
                    if control.stop_requested() {
                        return Err(AgentError::Stopped);
                    }
                    let cut = turn.streamed.load(std::sync::atomic::Ordering::Relaxed) > 0;
                    if let Some(text) = control.settled_redirect().await {
                        self.apply_redirect(&text, cut, &events);
                        (turns, warned) = (0, false);
                        guard = Guard::default();
                    }
                    continue;
                }
            };
            // The nudge was answered: it joins the record before the reply.
            let after_nudge = pending_nudge.take().map(|(nudge, text)| {
                self.record(&nudge);
                text
            });
            usage.add(completion.usage);
            send(&events, AgentEvent::Usage(completion.usage));
            // The history as the request that answered saw it (a recovery
            // may have compressed it on the way).
            if completion.usage.prompt_tokens > 0 {
                self.last_prompt = Some((completion.usage.prompt_tokens, self.history.len()));
            }

            // Arguments that are not a JSON object never run: cut off at the
            // output limit, or malformed. They are stored as `{}` so the
            // history stays valid for every API.
            let mut message = completion.message;
            let cut_off = completion.stop == StopReason::MaxTokens;
            let broken: Vec<usize> = message
                .tool_calls
                .iter()
                .enumerate()
                .filter(|(_, c)| !c.arguments.is_object())
                .map(|(i, _)| i)
                .collect();
            for &i in &broken {
                message.tool_calls[i].arguments = serde_json::json!({});
            }
            self.history.push(message.clone());
            self.record(&message);

            if message.tool_calls.is_empty() {
                // Said it would act and did not: asked once to do it now
                // (or to say it is done). Never when it asked a question.
                if self.policy.intent_nudge
                    && !nudged
                    && !cut_off
                    && !(limited && turns >= self.max_turns)
                    && announces_action(&message.content)
                    && !self.toolbox.specs().is_empty()
                {
                    nudged = true;
                    let nudge = Message::user(INTENT_NUDGE);
                    self.history.push(nudge.clone());
                    pending_nudge = Some((nudge, message.content.clone()));
                    continue;
                }
                let text = match after_nudge {
                    Some(before) if !before.trim().is_empty() => {
                        format!("{}\n\n{}", before.trim_end(), message.content.trim_start())
                    }
                    _ => message.content.clone(),
                };
                // Code was edited and nothing checked it since: asked once
                // to verify before finishing (`verify_on_stop`).
                if self.policy.verify_on_stop
                    && !verify_nudged
                    && !cut_off
                    && !(limited && turns >= self.max_turns)
                    && self.unverified.load(std::sync::atomic::Ordering::Relaxed)
                    && !self.toolbox.specs().is_empty()
                {
                    verify_nudged = true;
                    tracing::debug!("verify_on_stop: code changed without a check; asking once");
                    let nudge = Message::user(crate::verify::VERIFY_NUDGE);
                    self.history.push(nudge.clone());
                    pending_nudge = Some((nudge, text));
                    continue;
                }
                if let Some(memory) = &self.memory
                    && !text.trim().is_empty()
                {
                    // Saving must never hold up the reply.
                    let memory = memory.clone();
                    let (user, assistant) = (input.to_string(), text.clone());
                    let session = self.conversation.clone();
                    self.memory_saves.retain(|save| !save.is_finished());
                    self.memory_saves.push(tokio::spawn(async move {
                        let _ = memory
                            .sync_turn(&user, &assistant, session.as_deref())
                            .await;
                    }));
                }
                // The agent keeps its history: a chat reuses it for the next
                // turn. (Taking it here once made every later turn start
                // without the conversation.)
                usage.add(std::mem::take(&mut self.side_usage));
                return Ok(RunOutcome {
                    text,
                    messages: self.history.clone(),
                    usage,
                    turns,
                    attachments,
                    stopped_at_limit: false,
                });
            }

            if cut_off && !broken.is_empty() {
                send(
                    &events,
                    AgentEvent::OutputTruncated {
                        tool_call: true,
                        continued: false,
                        limit: self.call.max_output_tokens,
                    },
                );
            }
            let batch = message.tool_calls.clone();
            // Tools are about to run, and a tool boundary follows them: what
            // the user sends from now on (a steer) joins this turn there,
            // the first batch's wait included.
            control.set_tool_loop();
            // Whether any call of this reply ran (the stall guard), and
            // whether the user cut the batch short.
            let mut ran = false;
            let mut interrupted = false;
            let mut index = 0usize;
            while index < batch.len() {
                // The user redirected or stopped: the rest of the batch does
                // not run, and each call says so.
                if control.interrupt_pending() {
                    let stopping = control.stop_requested();
                    self.close_batch(&batch[index..], stopping, &events);
                    if stopping {
                        return Err(AgentError::Stopped);
                    }
                    interrupted = true;
                    break;
                }
                // Reads that are safe together run at the same time.
                let end = self.parallel_end(&batch, index, &broken);
                if end > index + 1 {
                    let group = &batch[index..end];
                    match self
                        .run_together(group, &control, &events, &mut attachments, &mut guard)
                        .await
                    {
                        Together::Done { ran: any } => {
                            ran |= any;
                            index = end;
                            continue;
                        }
                        Together::Stopped => {
                            self.close_batch(&batch[end..], true, &events);
                            return Err(AgentError::Stopped);
                        }
                        Together::Guard { at, tool, count } => {
                            self.close_for_loop(&batch[index + at..]);
                            return Err(AgentError::LoopGuard { tool, count });
                        }
                    }
                }
                let call = batch[index].clone();
                if broken.contains(&index) {
                    let (code, text) = if cut_off {
                        (
                            "truncated",
                            format!(
                                "Not run: your reply reached the output limit ({} tokens) while \
                                 writing this call, so its arguments were cut off. Do the work \
                                 in smaller steps: write a large file in parts (create it, then \
                                 append or patch section by section), or split the edit into \
                                 several calls.",
                                self.call.max_output_tokens
                            ),
                        )
                    } else {
                        (
                            "invalid_json",
                            format!(
                                "Not run: the arguments for {} were not a valid JSON object. \
                                 Call it again with well-formed arguments.",
                                call.name
                            ),
                        )
                    };
                    send(
                        &events,
                        AgentEvent::ToolRejected {
                            name: call.name.clone(),
                            code: code.into(),
                        },
                    );
                    let msg = Message::tool_result(call.id.clone(), text);
                    self.history.push(msg.clone());
                    self.record(&msg);
                    index += 1;
                    continue;
                }

                let summary = summarize(&call);
                // The repeat guard of runs nobody watches, before the call.
                // Every tool_call must have a matching tool result, or a
                // resumed session is rejected by real providers: the rest
                // of the batch is closed before returning.
                if let Some(count) = guard.before(&call, self.policy.attended) {
                    self.close_for_loop(&batch[index..]);
                    return Err(AgentError::LoopGuard {
                        tool: call.name.clone(),
                        count,
                    });
                }

                // Validate, then gate, then ask: the shared path in `gate`,
                // the same one scripts and helpers go through. A stop cuts
                // the call off (its processes die with it); a redirect lets
                // it finish (a foreground command steps aside by itself).
                let run =
                    crate::gate::run_gated(&self.toolbox, &self.approver, &call, &self.ctx, || {
                        send(
                            &events,
                            AgentEvent::ToolCall {
                                name: call.name.clone(),
                                summary: summary.clone(),
                                arguments: call.arguments.clone(),
                            },
                        )
                    });
                let gated = tokio::select! {
                    biased;
                    gated = run => Some(gated),
                    () = control.stopped() => None,
                };
                let Some(gated) = gated else {
                    self.close_batch(&batch[index..], true, &events);
                    return Err(AgentError::Stopped);
                };
                let mut images = Vec::new();
                let mut verdict = Verdict::Fine;
                let content = match gated {
                    crate::gate::Gated::Rejected(rejection) => {
                        send(
                            &events,
                            AgentEvent::ToolRejected {
                                name: call.name.clone(),
                                code: rejection.code.into(),
                            },
                        );
                        rejection.message
                    }
                    crate::gate::Gated::Ran {
                        content,
                        ok,
                        images: produced_images,
                        attachments: produced,
                    } => {
                        ran = true;
                        self.announce_result(
                            &call,
                            ok,
                            &content,
                            produced,
                            &events,
                            &mut attachments,
                        );
                        images = produced_images;
                        let mut content = content;
                        self.discover(&call, &mut content);
                        verdict = guard.after(&call, &content, self.policy.attended);
                        if let Verdict::Warn(_) = verdict {
                            content.push_str(&repeat_warning());
                        }
                        content
                    }
                };
                // Images ride on the tool message; each adapter sends them
                // the way its API allows (see `oscar-providers`).
                let result_msg = Message::tool_result(call.id.clone(), content).with_images(images);
                self.history.push(result_msg.clone());
                self.record(&result_msg);
                index += 1;
                if let Verdict::Stop(count) = verdict {
                    self.close_for_loop(&batch[index..]);
                    return Err(AgentError::LoopGuard {
                        tool: call.name.clone(),
                        count,
                    });
                }
            }
            // The stall guard: steps in a row in which nothing ran (every
            // call refused, malformed or unknown) are told, then stopped.
            if !interrupted {
                if ran {
                    guard.idle_steps = 0;
                } else {
                    guard.idle_steps += 1;
                    if guard.idle_steps >= STALL_STOP {
                        return Err(AgentError::Stalled {
                            steps: guard.idle_steps,
                        });
                    }
                    if guard.idle_steps == STALL_WARN {
                        self.note_on_last_result(&format!(
                            "[Oscar: none of your last {STALL_WARN} steps ran anything: every \
                             call was refused, malformed or unknown. Do not try the same again. \
                             Change your approach, or tell the user what is in the way.]"
                        ));
                    }
                }
            }
            // Tools ran: what the user sent meanwhile joins the turn now.
            control.set_tool_loop();
            self.deliver_steers(&control, &events);
        }
    }

    /// Take back an intent nudge whose reply will not come (a redirect or
    /// a stop): it was never recorded, and leaves the history too.
    fn drop_nudge(&mut self, pending: &mut Option<(Message, String)>) {
        if pending.take().is_some()
            && self.history.last().is_some_and(|m| {
                m.role == Role::User
                    && (m.content == INTENT_NUDGE || m.content == crate::verify::VERIFY_NUDGE)
            })
        {
            self.history.pop();
        }
    }

    /// Calls the loop guard stopped: each gets its result, so the history
    /// stays valid.
    fn close_for_loop(&mut self, calls: &[ToolCall]) {
        for pending in calls {
            let msg = Message::tool_result(
                pending.id.clone(),
                format!(
                    "aborted by the loop guard: '{}' repeated with identical arguments",
                    pending.name
                ),
            );
            self.history.push(msg.clone());
            self.record(&msg);
        }
    }

    /// Where the run of calls from `start` that may go together ends (one
    /// past the last): calls the tools call safe together, none of them
    /// malformed. `start + 1` when the call at `start` runs alone.
    fn parallel_end(&self, batch: &[ToolCall], start: usize, broken: &[usize]) -> usize {
        if self.policy.parallel < 2 {
            return start + 1;
        }
        let mut end = start;
        while end < batch.len() && !broken.contains(&end) && self.toolbox.parallel_safe(&batch[end])
        {
            end += 1;
        }
        end.max(start + 1)
    }

    /// The events of a call that ran, and the files it produced.
    fn announce_result(
        &self,
        call: &ToolCall,
        ok: bool,
        content: &str,
        produced: Vec<Attachment>,
        events: &Events,
        attachments: &mut Vec<Attachment>,
    ) {
        // Verify-on-stop: an edit of code marks the turn, a check clears it.
        if self.policy.verify_on_stop {
            use std::sync::atomic::Ordering;
            if ok && crate::verify::edits_code(call) {
                self.unverified.store(true, Ordering::Relaxed);
            } else if crate::verify::checks_code(call) {
                self.unverified.store(false, Ordering::Relaxed);
            }
        }
        send(
            events,
            AgentEvent::ToolResult {
                name: call.name.clone(),
                ok,
            },
        );
        if events.is_some() {
            send(
                events,
                AgentEvent::ToolOutput {
                    name: call.name.clone(),
                    ok,
                    arguments: call.arguments.clone(),
                    output: content.to_string(),
                },
            );
        }
        for file in produced {
            send(
                events,
                AgentEvent::Attachment {
                    tool: call.name.clone(),
                    path: file.path.clone(),
                    mime: file.mime.clone(),
                },
            );
            attachments.push(file);
        }
    }

    /// Add the context files of subdirectories `call` first reaches into to
    /// its result (nothing on a remote host, or without discovery).
    fn discover(&mut self, call: &ToolCall, content: &mut String) {
        if matches!(self.ctx.reach, crate::tool::Reach::Remote(_)) {
            return;
        }
        let Some(discovery) = self.discovery.as_mut() else {
            return;
        };
        let mut found = Vec::new();
        for path in crate::identity::call_paths(&call.arguments) {
            found.extend(discovery.touch(&self.ctx.workspace, &path));
        }
        let rendered = crate::identity::render_discovered(&found);
        if !rendered.is_empty() {
            content.push_str("\n\n");
            content.push_str(&rendered);
        }
    }

    /// Several calls of one reply that are safe together: every one is
    /// gated first, in order (anything that asks a person asks before
    /// anything runs, one question at a time), then the cleared ones run at
    /// the same time, at most [`LoopPolicy::parallel`] at once. Their
    /// events and results follow in the order the model made the calls.
    async fn run_together(
        &mut self,
        calls: &[ToolCall],
        control: &crate::control::TurnControl,
        events: &Events,
        attachments: &mut Vec<Attachment>,
        guard: &mut Guard,
    ) -> Together {
        let attended = self.policy.attended;
        let mut cleared: Vec<Result<(), String>> = Vec::new();
        let mut limit = calls.len();
        let mut tripped = None;
        for (i, call) in calls.iter().enumerate() {
            if let Some(count) = guard.before(call, attended) {
                (limit, tripped) = (i, Some(count));
                break;
            }
            let auth = tokio::select! {
                biased;
                auth = crate::gate::authorize(&self.toolbox, &self.approver, call, &self.ctx) => Some(auth),
                () = control.stopped() => None,
            };
            match auth {
                None => {
                    self.close_batch(calls, true, events);
                    return Together::Stopped;
                }
                Some(Ok(())) => cleared.push(Ok(())),
                Some(Err(rejection)) => {
                    send(
                        events,
                        AgentEvent::ToolRejected {
                            name: call.name.clone(),
                            code: rejection.code.into(),
                        },
                    );
                    cleared.push(Err(rejection.message));
                }
            }
        }
        // The first call is shown running while they all run; the others
        // are shown as their results come in, so every surface sees each
        // call start and finish in turn.
        let first = (0..limit).find(|i| cleared[*i].is_ok());
        if let Some(i) = first {
            send(
                events,
                AgentEvent::ToolCall {
                    name: calls[i].name.clone(),
                    summary: summarize(&calls[i]),
                    arguments: calls[i].arguments.clone(),
                },
            );
        }
        let results = {
            let (toolbox, ctx) = (&self.toolbox, &self.ctx);
            let jobs =
                (0..limit)
                    .filter(|i| cleared[*i].is_ok())
                    .map(|i| async move {
                        crate::gate::execute_with_media(toolbox, &calls[i], ctx).await
                    });
            let all =
                futures_util::StreamExt::collect::<Vec<_>>(futures_util::StreamExt::buffered(
                    futures_util::stream::iter(jobs),
                    self.policy.parallel.max(1),
                ));
            tokio::select! {
                biased;
                all = all => Some(all),
                () = control.stopped() => None,
            }
        };
        let Some(results) = results else {
            self.close_batch(calls, true, events);
            return Together::Stopped;
        };
        let mut results = results.into_iter();
        let mut ran = false;
        let mut stop = None;
        for (i, call) in calls.iter().enumerate().take(limit) {
            let (content, images) = match &cleared[i] {
                Err(text) => (text.clone(), Vec::new()),
                Ok(()) => {
                    let (content, ok, images, produced) = results.next().unwrap_or_else(|| {
                        (
                            "tool failed: no result".to_string(),
                            false,
                            Vec::new(),
                            Vec::new(),
                        )
                    });
                    ran = true;
                    if first != Some(i) {
                        send(
                            events,
                            AgentEvent::ToolCall {
                                name: call.name.clone(),
                                summary: summarize(call),
                                arguments: call.arguments.clone(),
                            },
                        );
                    }
                    self.announce_result(call, ok, &content, produced, events, attachments);
                    let mut content = content;
                    self.discover(call, &mut content);
                    match guard.after(call, &content, attended) {
                        Verdict::Warn(_) => content.push_str(&repeat_warning()),
                        Verdict::Stop(count) => {
                            stop.get_or_insert((call.name.clone(), count));
                        }
                        Verdict::Fine => {}
                    }
                    (content, images)
                }
            };
            let msg = Message::tool_result(call.id.clone(), content).with_images(images);
            self.history.push(msg.clone());
            self.record(&msg);
        }
        if let Some(count) = tripped {
            return Together::Guard {
                at: limit,
                tool: calls[limit].name.clone(),
                count,
            };
        }
        if let Some((tool, count)) = stop {
            return Together::Guard {
                at: calls.len(),
                tool,
                count,
            };
        }
        Together::Done { ran }
    }

    /// The user's redirect goes in: the model is told it was interrupted
    /// and what the user wants now. The store keeps the message as typed.
    fn apply_redirect(&mut self, text: &str, cut: bool, events: &Events) {
        let shown = crate::control::redirect_message(text, cut);
        self.history.push(Message::user(shown));
        self.record(&Message::user(text));
        send(
            events,
            AgentEvent::Redirected {
                text: text.to_string(),
                cut,
            },
        );
    }

    /// Steers that arrived while tools ran, as one user message after the
    /// results; notes for the model ride on the newest result.
    fn deliver_steers(&mut self, control: &crate::control::TurnControl, events: &Events) {
        let notes = control.take_notes();
        if !notes.is_empty() {
            self.note_on_last_result(&crate::control::notes_message(&notes));
        }
        let steers = control.take_steers();
        if steers.is_empty() {
            return;
        }
        let text = steers.join("\n\n");
        self.history
            .push(Message::user(crate::control::steer_message(&text)));
        self.record(&Message::user(&text));
        send(events, AgentEvent::Steered { text });
    }

    /// Calls that will not run because the user redirected (`stopping`:
    /// stopped) the turn: each gets its result, so the history stays valid.
    fn close_batch(&mut self, calls: &[ToolCall], stopping: bool, events: &Events) {
        for call in calls {
            send(
                events,
                AgentEvent::ToolRejected {
                    name: call.name.clone(),
                    code: if stopping { "stopped" } else { "interrupted" }.into(),
                },
            );
            let msg = Message::tool_result(
                call.id.clone(),
                if stopping {
                    STOPPED_RESULT
                } else {
                    INTERRUPTED_RESULT
                },
            );
            self.history.push(msg.clone());
            self.record(&msg);
        }
    }

    /// Compress the conversation now, whatever its size (`/compress`).
    /// `focus` says what the summary must keep in particular.
    pub async fn compress_now(
        &mut self,
        focus: Option<&str>,
        events: Option<tokio::sync::mpsc::UnboundedSender<AgentEvent>>,
    ) -> CompressReport {
        self.compress_keeping(focus, None, events).await
    }

    /// [`Agent::compress_now`], keeping the last `keep` exchanges word for
    /// word when given (`/compress here 2`) instead of a recent tail sized
    /// by tokens.
    pub async fn compress_keeping(
        &mut self,
        focus: Option<&str>,
        keep: Option<usize>,
        events: Option<tokio::sync::mpsc::UnboundedSender<AgentEvent>>,
    ) -> CompressReport {
        let turn = Turn {
            id: crate::provider::next_turn(),
            said: Default::default(),
            vision_key: String::new(),
            streamed: Default::default(),
        };
        self.manual_keep = keep;
        let report = self.squeeze(&turn, &events, Squeeze::Manual, focus).await;
        self.manual_keep = None;
        let mut report = report.unwrap_or_default();
        if !report.compressed {
            report.tokens_before = self.estimate_prompt_tokens();
            report.tokens_after = report.tokens_before;
        }
        report.usage = std::mem::take(&mut self.side_usage);
        report
    }

    /// Append `note` to the newest tool result, which the model has not seen
    /// yet: the history stays append-only for the provider.
    fn note_on_last_result(&mut self, note: &str) {
        if let Some(last) = self.history.last_mut()
            && last.role == Role::Tool
        {
            last.content.push_str("\n\n");
            last.content.push_str(note);
        }
    }

    /// The end of a turn whose budget is used up: one more request, with
    /// tools off, for the model to say where it stopped. When that fails,
    /// a plain note says so. Either way the history ends consistently, so
    /// "continue" picks up from here.
    async fn wrap_up(&mut self, turn: &Turn, events: &Events, usage: &mut Usage) -> String {
        let max = self.max_turns;
        let note = format!(
            "[Oscar: this turn has used its budget of {max} model calls. Do not call any tools \
             now. Reply to the user: say briefly what you did, where you stopped and what is \
             left, and tell them they can reply \"continue\" to carry on.]"
        );
        if self.history.last().is_some_and(|m| m.role == Role::Tool) {
            self.note_on_last_result(&note);
        } else {
            let msg = Message::user(note);
            self.history.push(msg.clone());
            self.record(&msg);
        }
        let recent: Vec<String> = self
            .history
            .iter()
            .rev()
            .flat_map(|m| m.tool_calls.iter().rev().map(|c| c.name.clone()))
            .take(5)
            .collect();
        let fallback = format!(
            "I stopped here: this turn reached its limit of {max} steps before the work was \
             finished{}. Reply \"continue\" and I will pick up where I left off.",
            if recent.is_empty() {
                String::new()
            } else {
                format!(" (the last steps: {})", recent.join(", "))
            }
        );
        let completion = match self.request(turn, events, &[], true).await {
            Ok(completion) => completion,
            Err(_) => {
                let msg = Message::assistant(fallback.clone(), Vec::new());
                self.history.push(msg.clone());
                self.record(&msg);
                send(
                    events,
                    AgentEvent::Delta {
                        text: fallback.clone(),
                    },
                );
                return fallback;
            }
        };
        usage.add(completion.usage);
        send(events, AgentEvent::Usage(completion.usage));
        let mut message = completion.message;
        let calls = std::mem::take(&mut message.tool_calls);
        if message.content.trim().is_empty() {
            message.content = fallback;
            send(
                events,
                AgentEvent::Delta {
                    text: message.content.clone(),
                },
            );
        }
        let text = message.content.clone();
        if calls.is_empty() {
            self.history.push(message.clone());
            self.record(&message);
        } else {
            // Asked not to, the model called tools anyway: none of them run,
            // and each gets its result so the history stays valid.
            message.tool_calls = calls
                .into_iter()
                .map(|mut c| {
                    if !c.arguments.is_object() {
                        c.arguments = serde_json::json!({});
                    }
                    c
                })
                .collect();
            self.history.push(message.clone());
            self.record(&message);
            for call in &message.tool_calls {
                let msg = Message::tool_result(
                    call.id.clone(),
                    "Not run: this turn's budget of model calls is used up.",
                );
                self.history.push(msg.clone());
                self.record(&msg);
            }
        }
        text
    }

    /// One reply: a request, and when the reply was cut off at the output
    /// limit as plain text, up to [`MAX_CONTINUATIONS`] more that continue
    /// it. The pieces come back joined, as one message; usage is summed.
    async fn complete_turn(
        &mut self,
        turn: &Turn,
        events: &Events,
    ) -> Result<Completion, AgentError> {
        let first = self.complete_pieces(turn, events, &[]).await?;
        if !is_empty_reply(&first) {
            return Ok(first);
        }
        // An empty reply (no text, no call) is asked for once more, with a
        // nudge that is not kept in the history. When that fails or is
        // empty too, the empty reply stands.
        match self
            .complete_pieces(turn, events, &[Message::user(EMPTY_NUDGE)])
            .await
        {
            Ok(mut second) if !is_empty_reply(&second) => {
                second.usage.add(first.usage);
                Ok(second)
            }
            Ok(second) => {
                let mut first = first;
                first.usage.add(second.usage);
                Ok(first)
            }
            Err(_) => Ok(first),
        }
    }

    /// [`Agent::complete_turn`] without the retry: one reply, continued
    /// while it is cut off at the output limit. `lead` goes after the
    /// history, before the pieces (a nudge).
    async fn complete_pieces(
        &mut self,
        turn: &Turn,
        events: &Events,
        lead: &[Message],
    ) -> Result<Completion, AgentError> {
        let mut parts: Vec<Message> = Vec::new();
        let mut usage = Usage::default();
        loop {
            let extra: Vec<Message> = lead
                .iter()
                .cloned()
                .chain(
                    parts
                        .iter()
                        .flat_map(|p| [p.clone(), Message::user(CONTINUE_NUDGE)]),
                )
                .collect();
            let completion = self.request(turn, events, &extra, false).await?;
            usage.add(completion.usage);
            let cut_text = completion.stop == StopReason::MaxTokens
                && completion.message.tool_calls.is_empty();
            if cut_text {
                // A reply with no text at all (the limit went on thinking)
                // has nothing to continue from.
                let more = parts.len() < MAX_CONTINUATIONS
                    && !completion.message.content.trim().is_empty();
                send(
                    events,
                    AgentEvent::OutputTruncated {
                        tool_call: false,
                        continued: more,
                        limit: self.call.max_output_tokens,
                    },
                );
                if more {
                    parts.push(completion.message);
                    continue;
                }
            }
            if parts.is_empty() {
                return Ok(Completion {
                    usage,
                    ..completion
                });
            }
            // One message: the first piece's provider items (made with the
            // history as it is), every piece's text, the last piece's calls.
            let mut joined = parts[0].clone();
            for part in &parts[1..] {
                joined.content.push_str(&part.content);
            }
            joined.content.push_str(&completion.message.content);
            joined.tool_calls = completion.message.tool_calls;
            return Ok(Completion {
                message: joined,
                usage,
                stop: completion.stop,
            });
        }
    }

    /// The request for the next reply: the system prompt, the history,
    /// `extra` messages that are not part of it (a continuation), the tools
    /// and the call settings.
    fn build_request(&self, turn: &Turn, extra: &[Message], no_tools: bool) -> CompletionRequest {
        let mut messages = self.history.clone();
        messages.extend(extra.iter().cloned());
        let mut request = CompletionRequest::new(self.model.clone(), messages);
        request.tools = self.toolbox.specs();
        request.conversation = self.conversation.clone();
        request.turn = Some(turn.id);
        request.max_tokens = self.call.max_output_tokens;
        request.reasoning = self.call.reasoning;
        request.cache = self.call.prompt_cache;
        request.cache_ttl = self.call.cache_ttl;
        request.priority = self.call.fast;
        request.verbosity = self.call.verbosity;
        request.no_tools = no_tools;
        // Prefilled messages go first, before the conversation.
        if !self.prefill.is_empty() {
            request.messages.splice(0..0, self.prefill.iter().cloned());
        }
        if !self.system.is_empty() || self.ephemeral_system.is_some() {
            request
                .messages
                .insert(0, Message::system(self.system_text()));
        }
        // Only the newest images go out, and none to a blind model.
        crate::vision::shape_images(
            &mut request.messages,
            self.ctx.vision,
            crate::vision::MAX_IMAGES_IN_CONTEXT,
        );
        request
    }

    /// A request that reads the conversation as it stands (system prompt,
    /// tools, history: the prefix of the next reply's request) through the
    /// provider's prompt cache and asks for one token: sent while a person
    /// is idle, it keeps that cache from expiring. A short user line ends
    /// it, so no provider sees an assistant message last. `None` when
    /// caching is off or there is nothing to keep.
    pub fn warm_request(&self) -> Option<CompletionRequest> {
        if !self.call.prompt_cache || self.history.is_empty() {
            return None;
        }
        let turn = Turn {
            id: crate::provider::next_turn(),
            said: Default::default(),
            vision_key: String::new(),
            streamed: Default::default(),
        };
        let ping = Message::user("(Keeping the conversation ready: answer with one word.)");
        // Tools offered as in a turn: the tool choice is part of what the
        // cache keys messages by, and one token cannot make a call.
        let mut request = self.build_request(&turn, &[ping], false);
        request.max_tokens = 1;
        request.reasoning = None;
        request.priority = false;
        Some(request)
    }

    /// Send one request, recovering once from each refusal another request
    /// can fix: an output cap the model does not allow (lowered for good), a
    /// reasoning or caching setting it does not take (dropped for good),
    /// images it does not see (see `send_once`), a conversation too long for
    /// its window (compressed, with the window learned from the error).
    async fn request(
        &mut self,
        turn: &Turn,
        events: &Events,
        extra: &[Message],
        no_tools: bool,
    ) -> Result<Completion, AgentError> {
        let (mut output, mut reasoning, mut cache, mut overflow) = (false, false, false, false);
        let mut recovered = 0usize;
        loop {
            let request = self.build_request(turn, extra, no_tools);
            let error = match self.send_once(request, events, turn).await {
                Ok(completion) => return Ok(completion),
                Err(error) => error,
            };
            if !output
                && let Some(allowed) = error.allowed_output_tokens(self.call.max_output_tokens)
            {
                output = true;
                tracing::info!(
                    model = %self.model,
                    "the provider allows at most {allowed} output tokens; using that"
                );
                self.call.max_output_tokens = allowed;
                continue;
            }
            if !reasoning
                && let Some(effort) = self.call.reasoning
                && error.refused_mentioning(&["reasoning", "thinking", "effort", "budget_tokens"])
            {
                reasoning = true;
                self.call.reasoning = None;
                send(
                    events,
                    AgentEvent::ProviderNotice {
                        message: format!(
                            "{} refused reasoning effort `{effort}`; continuing without it",
                            self.model
                        ),
                    },
                );
                continue;
            }
            if !cache
                && self.call.prompt_cache
                && error.refused_mentioning(&["cache_control", "cachepoint", "cache point"])
            {
                cache = true;
                self.call.prompt_cache = false;
                send(
                    events,
                    AgentEvent::ProviderNotice {
                        message: format!(
                            "{} refused prompt-cache markers; continuing without them",
                            self.model
                        ),
                    },
                );
                continue;
            }
            if self.call.fast
                && error.refused_mentioning(&["service_tier", "service tier", "speed", "fast"])
            {
                self.call.fast = false;
                send(
                    events,
                    AgentEvent::ProviderNotice {
                        message: format!(
                            "{} refused priority processing (/fast); continuing at normal speed",
                            self.model
                        ),
                    },
                );
                continue;
            }
            // An overflow, or a plain 400 on a long conversation (an overflow
            // worded in a way Oscar does not know): compact and try again.
            let long = self.history.len() > LONG_CONVERSATION;
            if !overflow
                && (error.is_context_overflow() || (long && error.may_be_overflow()))
                && self.compression.is_some()
            {
                overflow = true;
                self.learn_window(&error);
                if self
                    .squeeze(turn, events, Squeeze::Overflow, None)
                    .await
                    .is_some_and(|r| r.compressed)
                {
                    continue;
                }
            }
            // A failure that may pass, after the provider's own retries and
            // fallbacks: wait and try again, saying so. A stop or a redirect
            // ends the wait (the turn's request is cut off then).
            if !no_tools
                && error.is_transient()
                && let Some(&planned) = self.policy.recovery.get(recovered)
            {
                recovered += 1;
                let wait = error
                    .retry_after()
                    .map(|asked| asked.min(MAX_RECOVERY_WAIT))
                    .unwrap_or_else(|| jitter(planned));
                send(
                    events,
                    AgentEvent::ProviderNotice {
                        message: format!(
                            "{} · {} failed ({}); retrying automatically in {}s (attempt {} of \
                             {}); stop the turn to cancel",
                            error.provider(),
                            self.model,
                            error.short_reason(),
                            wait.as_secs_f64().round() as u64,
                            recovered,
                            self.policy.recovery.len()
                        ),
                    },
                );
                tokio::time::sleep(wait).await;
                continue;
            }
            return Err(error.into());
        }
    }

    /// One provider call. A model nobody said was blind that refuses the
    /// images is told about once: images stay off for the rest of this
    /// agent's life and the request goes again without them.
    async fn send_once(
        &mut self,
        request: CompletionRequest,
        events: &Events,
        turn: &Turn,
    ) -> Result<Completion, ProviderError> {
        // Kept only when there are images, for a retry without them.
        let fallback = request
            .messages
            .iter()
            .any(|m| !m.images.is_empty())
            .then(|| request.clone());
        match (
            self.complete_streamed(request, events, turn).await,
            fallback,
        ) {
            (Ok(completion), _) => Ok(completion),
            (Err(e), Some(mut retry)) if crate::vision::refuses_images(&e) => {
                send(
                    events,
                    AgentEvent::ImagesRefused {
                        error: e.to_string(),
                    },
                );
                self.ctx.vision = crate::vision::Vision::No;
                crate::vision::remember_refusal(&turn.vision_key);
                crate::vision::shape_images(&mut retry.messages, crate::vision::Vision::No, 0);
                self.complete_streamed(retry, events, turn).await
            }
            (Err(e), _) => Err(e),
        }
    }

    /// The window an overflow error states, or (when it states none) a
    /// little less than what was just sent: compression then aims below it.
    fn learn_window(&mut self, error: &ProviderError) {
        let estimate = self.estimate_prompt_tokens();
        let Some(policy) = self.compression.as_mut() else {
            return;
        };
        let learned = error
            .stated_window()
            .unwrap_or((estimate as f64 * 0.8) as u64)
            .max(4_000);
        if policy.context_window.is_none_or(|w| learned < w) {
            tracing::info!("context window learned from the provider: {learned} tokens");
            policy.context_window = Some(learned);
            if let Some(tell) = &self.window_learned {
                tell(learned);
            }
        }
    }

    /// Estimated prompt tokens of the next request: the last reported count
    /// plus what was added since, or an estimate of everything.
    fn estimate_prompt_tokens(&self) -> u64 {
        match self.last_prompt {
            Some((reported, len)) if len <= self.history.len() => {
                reported + compress::estimate_tokens(&self.history[len..])
            }
            _ => {
                let tools = serde_json::to_string(&self.toolbox.specs())
                    .map(|s| s.len())
                    .unwrap_or(0);
                compress::estimate_tokens(&self.history)
                    + compress::estimate_tokens(&self.prefill)
                    + ((self.system_text().len() + tools) as u64).div_ceil(4)
            }
        }
    }

    /// Compress the conversation if `why` calls for it: the middle becomes a
    /// summary the model writes, or (when that fails) the elision fallback.
    /// A compaction that changes the number of messages is recorded, so the
    /// stored session replays as the model saw it. `None`: nothing to do.
    /// Where a compression for `why` cuts the history.
    fn split_for(
        &self,
        policy: &CompressionPolicy,
        why: Squeeze,
        trigger: u64,
    ) -> Option<compress::Split> {
        // Asked to keep the last exchanges (`/compress here N`).
        if why == Squeeze::Manual
            && let Some(keep) = self.manual_keep
        {
            return compress::plan_keeping(&self.history, policy, keep);
        }
        // The recent tail kept verbatim: a quarter of what triggers
        // compression (or of the conversation, when asked for sooner), an
        // eighth when the provider said it does not fit.
        let mut planning = policy.clone();
        let base = compress::estimate_tokens(&self.history).min(trigger);
        let tail_tokens = match why {
            Squeeze::Overflow => {
                planning.keep_tail = planning.keep_tail.min(2);
                base / 8
            }
            _ => base / 4,
        };
        compress::plan(&self.history, &planning, tail_tokens)
    }

    /// What `/compress` (keeping the last `keep` exchanges, when given)
    /// would replace, without asking any model or changing anything.
    /// `None` when there is nothing to compress.
    pub fn compress_preview(&mut self, keep: Option<usize>) -> Option<CompressPreview> {
        let policy = self.compression.clone().unwrap_or_default();
        let trigger = policy.trigger_tokens(u64::from(self.call.max_output_tokens));
        self.manual_keep = keep;
        let split = self.split_for(&policy, Squeeze::Manual, trigger);
        self.manual_keep = None;
        let split = split?;
        let middle = &self.history[split.head_end..split.tail_start];
        let users: Vec<&Message> = middle.iter().filter(|m| m.role == Role::User).collect();
        let start = |m: &&Message| m.content.chars().take(80).collect::<String>();
        let replaced_tokens = compress::estimate_tokens(middle);
        Some(CompressPreview {
            replaced: split.replaced(),
            exchanges: users.len(),
            replaced_tokens,
            kept_tokens: compress::estimate_tokens(&self.history).saturating_sub(replaced_tokens),
            first: users.first().map(start),
            last: users.last().map(start),
        })
    }

    /// What the next request carries, estimated (`/context`).
    pub fn context_parts(&self) -> ContextParts {
        let specs = self.toolbox.specs();
        let tools = serde_json::to_string(&specs).map(|s| s.len()).unwrap_or(0);
        ContextParts {
            system: (self.system_text().len() as u64).div_ceil(4),
            tools: (tools as u64).div_ceil(4),
            tool_count: specs.len(),
            conversation: compress::estimate_tokens(&self.history),
            reported: self
                .last_prompt
                .filter(|(_, len)| *len <= self.history.len())
                .map(|(reported, len)| reported + compress::estimate_tokens(&self.history[len..])),
            window: self.compression.as_ref().and_then(|p| p.context_window),
        }
    }

    /// The names of the tools this agent offers, sorted.
    pub fn tool_names(&self) -> Vec<String> {
        let mut names: Vec<String> = self.toolbox.specs().into_iter().map(|s| s.name).collect();
        names.sort();
        names
    }

    async fn squeeze(
        &mut self,
        turn: &Turn,
        events: &Events,
        why: Squeeze,
        focus: Option<&str>,
    ) -> Option<CompressReport> {
        let policy = match (&self.compression, why) {
            (Some(policy), _) => policy.clone(),
            (None, Squeeze::Manual) => CompressionPolicy::default(),
            (None, _) => return None,
        };
        let before = self.estimate_prompt_tokens();
        let trigger = policy.trigger_tokens(u64::from(self.call.max_output_tokens));
        if why == Squeeze::Auto && before < trigger {
            return None;
        }
        // Already as small as compaction would leave it (the recent tail
        // it keeps is a quarter of the trigger): nothing to gain.
        if why == Squeeze::Idle && before <= trigger / 4 {
            return None;
        }
        let split = self.split_for(&policy, why, trigger)?;
        let replaced = split.replaced();
        let tail = self.history.len() - split.tail_start;
        let middle = self.history[split.head_end..split.tail_start].to_vec();
        // The memory provider sees what is about to be summarised away
        // (in the background: compression does not wait for it).
        if let Some(memory) = &self.memory {
            let (memory, messages) = (memory.clone(), middle.clone());
            let session = self.conversation.clone();
            self.memory_saves.retain(|save| !save.is_finished());
            self.memory_saves.push(tokio::spawn(async move {
                let _ = memory.before_compress(&messages, session.as_deref()).await;
            }));
        }
        let latest = compress::latest_user_request(&self.history[split.tail_start..])
            .is_none()
            .then(|| compress::latest_user_request(&middle).map(str::to_string))
            .flatten();

        let mut report = CompressReport {
            tokens_before: before,
            ..CompressReport::default()
        };
        let mut elided = 0usize;
        // A manual compression always asks; an automatic one does not ask a
        // summariser again that already failed this turn.
        let summary = if self.summary_failed && why != Squeeze::Manual {
            Err("the summariser failed earlier in this turn".to_string())
        } else {
            self.summarize(&middle, focus, turn, trigger).await
        };
        self.summary_failed = summary.is_err();
        // A summary no shorter than what it replaces is not applied: asked
        // for, the conversation stays as it was; automatic, long tool
        // outputs are shortened instead.
        let summary = match summary {
            Ok((text, model)) => {
                let view = compress::summary_message(&text, replaced, latest.as_deref());
                let new = compress::estimate_tokens(std::slice::from_ref(&view));
                let old = compress::estimate_tokens(&middle);
                if new < old {
                    Ok((text, model))
                } else if why == Squeeze::Manual {
                    report.not_smaller = true;
                    report.tokens_after = before;
                    return Some(report);
                } else {
                    Err(format!(
                        "the summary ({new} tokens) was no shorter than what it replaced ({old})"
                    ))
                }
            }
            Err(e) => Err(e),
        };
        match summary {
            Ok((summary, model)) => {
                let view = compress::summary_message(&summary, replaced, latest.as_deref());
                self.history =
                    compress::apply_split(&self.history, split.head_end, tail, view.clone());
                self.record(&compress::compaction_marker(
                    &view,
                    split.head_end,
                    tail,
                    replaced,
                    true,
                    &model,
                ));
                report.summarized = true;
                report.replaced = replaced;
            }
            Err(reason) => {
                tracing::warn!("the summary could not be written ({reason}); eliding instead");
                // Aim at half the trigger; asked for, at half of what there is.
                let mut fallback = policy.clone();
                fallback.budget_chars = match why {
                    Squeeze::Manual => (compress::estimate_chars(&self.history) / 2).max(1_000),
                    _ => (trigger as usize).saturating_mul(2).max(4_000),
                };
                let outcome = compress::compress(&self.history, &fallback);
                let changed_len = outcome.messages.len() != self.history.len();
                if !changed_len && outcome.elided_tool_outputs == 0 {
                    return None;
                }
                elided = outcome.elided_tool_outputs;
                let mut messages = outcome.messages;
                let head = outcome.kept_head;
                for m in messages.iter_mut().skip(head) {
                    m.drop_prefix_bound_items();
                }
                if changed_len {
                    let tail = outcome.kept_tail;
                    let marker = &messages[head];
                    report.replaced = self.history.len() - head - tail;
                    self.record(&compress::compaction_marker(
                        marker,
                        head,
                        tail,
                        report.replaced,
                        false,
                        "",
                    ));
                }
                self.history = messages;
            }
        }
        self.last_prompt = None;
        report.compressed = true;
        report.tokens_after = self.estimate_prompt_tokens();
        send(
            events,
            AgentEvent::ContextCompressed {
                elided_tool_outputs: elided,
                summarized: report.summarized,
                replaced: report.replaced,
                tokens_before: report.tokens_before,
                tokens_after: report.tokens_after,
            },
        );
        if let Some(observer) = &self.observer {
            observer
                .compacted(
                    self.conversation.as_deref(),
                    report.summarized,
                    report.replaced,
                    (report.tokens_before, report.tokens_after),
                )
                .await;
        }
        Some(report)
    }

    /// A summary of `middle`, written by the summariser, in as many passes as
    /// it needs to read it all (each pass folds in the summary so far).
    /// Returns the text and the model that wrote it; tokens go to
    /// `side_usage`.
    async fn summarize(
        &mut self,
        middle: &[Message],
        focus: Option<&str>,
        turn: &Turn,
        trigger: u64,
    ) -> Result<(String, String), String> {
        let window = self
            .compression
            .as_ref()
            .and_then(|p| p.context_window)
            .unwrap_or(128_000);
        // Half the window per pass, at a careful ≈3 characters per token.
        let pass_chars = ((window / 2) as usize)
            .saturating_mul(3)
            .clamp(24_000, 600_000);
        let mut passes = compress::chunk(&compress::render_for_summary(middle), pass_chars);
        if passes.len() > MAX_SUMMARY_PASSES {
            passes.drain(..passes.len() - MAX_SUMMARY_PASSES);
            passes[0].insert_str(
                0,
                "[The earliest part of the conversation was left out.]\n\n",
            );
        }
        let summary_tokens = (trigger / 15).clamp(1_000, 8_000);
        let words = (summary_tokens * 2 / 3) as usize;
        let max_tokens = ((summary_tokens * 2) as u32)
            .max(2_048)
            .min(self.call.max_output_tokens.max(2_048));
        let model = self
            .summarizer
            .as_ref()
            .map(|(_, m)| m.clone())
            .unwrap_or_else(|| self.model.clone());
        let mut earlier: Option<String> = None;
        for pass in passes {
            let mut request = CompletionRequest::new(
                model.clone(),
                vec![
                    Message::system(compress::SUMMARY_SYSTEM),
                    Message::user(compress::summary_prompt(
                        &pass,
                        earlier.as_deref(),
                        focus,
                        words,
                    )),
                ],
            );
            request.max_tokens = max_tokens;
            request.cache = self.call.prompt_cache;
            request.cache_ttl = self.call.cache_ttl;
            request.conversation = self.conversation.clone();
            request.turn = Some(turn.id);
            let (tx, _rx) = tokio::sync::mpsc::unbounded_channel::<Delta>();
            let result = match &self.summarizer {
                Some((provider, _)) => provider.complete(request, tx).await,
                None => self.provider.complete(request, tx).await,
            };
            let completion = result.map_err(|e| e.to_string())?;
            self.side_usage.add(completion.usage);
            let text = completion.message.content.trim().to_string();
            if text.is_empty() {
                return Err("the summariser returned no text".into());
            }
            earlier = Some(text);
        }
        earlier
            .map(|s| (s, model))
            .ok_or_else(|| "nothing to summarise".to_string())
    }
}

/// What every request of one turn shares.
struct Turn {
    id: u64,
    /// Provider notices already shown in this turn.
    said: Said,
    /// `provider/model`, for remembering a refusal of images.
    vision_key: String,
    /// Text deltas the current request has streamed (a redirect says when
    /// it cut a reply off).
    streamed: Arc<std::sync::atomic::AtomicUsize>,
}

impl<P, B, A> Agent<P, B, A>
where
    P: Provider,
    B: Toolbox,
    A: Approver,
{
    /// One provider call, its text deltas forwarded as events. Provider
    /// notices are forwarded once per turn (`said` remembers them).
    async fn complete_streamed(
        &self,
        request: CompletionRequest,
        events: &Option<tokio::sync::mpsc::UnboundedSender<AgentEvent>>,
        turn: &Turn,
    ) -> Result<crate::provider::Completion, crate::provider::ProviderError> {
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Delta>();
        // When the model last showed progress, for the watchdog.
        let seen = Arc::new(std::sync::Mutex::new(std::time::Instant::now()));
        let pump = tokio::spawn({
            let events = events.clone();
            let said = turn.said.clone();
            let streamed = turn.streamed.clone();
            let seen = seen.clone();
            async move {
                while let Some(delta) = rx.recv().await {
                    *seen.lock().unwrap_or_else(|e| e.into_inner()) = std::time::Instant::now();
                    let event = match delta {
                        Delta::Text(text) => {
                            streamed.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            AgentEvent::Delta { text }
                        }
                        Delta::Reasoning(text) => AgentEvent::Reasoning { text },
                        Delta::Notice(message) => {
                            let fresh = said
                                .lock()
                                .map(|mut seen| seen.insert(message.clone()))
                                .unwrap_or(true);
                            if !fresh {
                                continue;
                            }
                            AgentEvent::ProviderNotice { message }
                        }
                    };
                    if let Some(tx) = &events {
                        let _ = tx.send(event);
                    }
                }
            }
        });
        // Hooks may refuse the request before it goes out (they can only
        // stop a turn, never widen it), and are told how it went.
        let watcher = self
            .observer
            .clone()
            .filter(|observer| observer.watches_model_calls());
        let model = request.model.clone();
        let mut request = request;
        if let Some(observer) = &watcher {
            match observer
                .before_model_call(self.conversation.as_deref(), &request)
                .await
            {
                Err(reason) => {
                    drop(tx);
                    let _ = pump.await;
                    return Err(ProviderError::Unsupported {
                        provider: self.provider.name().to_string(),
                        model,
                        reason: format!("was not called: {reason}"),
                    });
                }
                // Marked as hook output, for this request only.
                Ok(Some(context)) => crate::observe::add_hook_context(&mut request, &context),
                Ok(None) => {}
            }
        }
        let completion = match self.policy.watchdog {
            None => self.provider.complete(request, tx).await,
            Some(limit) => {
                let provider = self.provider.name().to_string();
                tokio::select! {
                    result = self.provider.complete(request, tx) => result,
                    () = watchdog(seen, limit) => Err(ProviderError::Transport {
                        provider,
                        message: format!(
                            "no progress from the model for {}s: the turn watchdog gave up on \
                             this request",
                            limit.as_secs()
                        ),
                    }),
                }
            }
        };
        let _ = pump.await;
        let mut completion = completion;
        if let Some(observer) = &watcher {
            // A reply that calls no tools may be rewritten by a hook first.
            if let Ok(done) = completion.as_mut()
                && done.message.tool_calls.is_empty()
                && !done.message.content.is_empty()
                && let Some(text) = observer
                    .transform_reply(self.conversation.as_deref(), &model, &done.message.content)
                    .await
            {
                done.message.content = text;
            }
            observer
                .after_model_call(self.conversation.as_deref(), &model, completion.as_ref())
                .await;
        }
        completion
    }
}

/// Provider notices already shown in this turn.
type Said = std::sync::Arc<std::sync::Mutex<std::collections::HashSet<String>>>;

/// Resolves once nothing was seen for `limit` (`seen` moves on with every
/// delta).
async fn watchdog(seen: Arc<std::sync::Mutex<std::time::Instant>>, limit: std::time::Duration) {
    loop {
        let last = *seen.lock().unwrap_or_else(|e| e.into_inner());
        let idle = last.elapsed();
        if idle >= limit {
            return;
        }
        tokio::time::sleep(limit - idle).await;
    }
}

/// `wait`, give or take a tenth, so clients that failed together do not
/// all come back at the same moment. Waits under a second are left alone.
fn jitter(wait: std::time::Duration) -> std::time::Duration {
    if wait < std::time::Duration::from_secs(1) {
        return wait;
    }
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    // -10% .. +10%
    let permille = 900 + u64::from(nanos % 201);
    std::time::Duration::from_millis(wait.as_millis() as u64 * permille / 1000)
}

/// A reply with nothing in it: no text, no call, and not cut off at the
/// output limit (that one is handled as a cut).
fn is_empty_reply(completion: &Completion) -> bool {
    completion.message.content.trim().is_empty()
        && completion.message.tool_calls.is_empty()
        && completion.stop != StopReason::MaxTokens
}

/// Asked of the model after an empty reply.
const EMPTY_NUDGE: &str = "[Oscar: your last reply was empty: no text and no tool call. Reply \
to the user now, or make the tool call you meant to make.]";

/// Asked of the model when it said what it would do and made no call.
const INTENT_NUDGE: &str = "[Oscar: you said what you would do next but made no tool call, so \
nothing happened. If there is more to do, make the call now. If you are finished, give your \
final answer.]";

/// The repeat guard of a chat: warned on this repeat of a call that gives
/// the same result, stopped on this one.
const ATTENDED_REPEAT_WARN: usize = 3;
const ATTENDED_REPEAT_STOP: usize = 6;

/// The stall guard: steps in a row in which nothing ran before the model is
/// told, and before the turn stops.
const STALL_WARN: usize = 3;
const STALL_STOP: usize = 6;

/// The note on the result of a call made [`ATTENDED_REPEAT_WARN`] times in
/// a row with the same result.
fn repeat_warning() -> String {
    format!(
        "\n\n[Oscar: this is the third time in a row you made exactly this call and got the \
         same result. Repeating it will not change anything: do something different, or tell \
         the user what is blocking you. {} more identical calls will stop the turn.]",
        ATTENDED_REPEAT_STOP - ATTENDED_REPEAT_WARN
    )
}

/// Calls made over and over on purpose: waiting on or reading a background
/// process or a helper. The repeat guard leaves them alone.
fn repeatable(call: &ToolCall) -> bool {
    let action = call
        .arguments
        .get("action")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    match call.name.as_str() {
        "process_manage" => matches!(action, "list" | "poll" | "log" | "wait"),
        "helpers" | "task" => matches!(action, "list" | "status" | "wait" | "poll" | "result"),
        name => name.ends_with("_poll") || name.ends_with("_status") || name.ends_with("_wait"),
    }
}

/// The repeat and stall guards' memory within one turn.
#[derive(Default)]
struct Guard {
    /// Unattended: the last call (name and arguments) and how many times in
    /// a row it came again.
    last: Option<(String, String)>,
    repeats: usize,
    /// Attended: the last call with a hash of its result, and how many
    /// times in a row both came again.
    last_outcome: Option<(String, String, u64)>,
    same: usize,
    /// Steps in a row in which no call ran.
    idle_steps: usize,
}

/// What the attended repeat guard says about a call that ran.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Verdict {
    Fine,
    /// Warn the model (the count of identical calls so far).
    Warn(usize),
    /// Stop the turn.
    Stop(usize),
}

impl Guard {
    /// Before a call runs, in a run nobody watches: the count when this is
    /// the fourth identical call in a row (the turn stops).
    fn before(&mut self, call: &ToolCall, attended: bool) -> Option<usize> {
        if attended || repeatable(call) {
            return None;
        }
        let sig = (call.name.clone(), canonical(&call.arguments));
        if self.last.as_ref() == Some(&sig) {
            self.repeats += 1;
            if self.repeats >= 3 {
                return Some(self.repeats + 1);
            }
        } else {
            self.last = Some(sig);
            self.repeats = 0;
        }
        None
    }

    /// After a call ran, in a chat: the same call with the same result
    /// again and again is warned about, then stopped.
    fn after(&mut self, call: &ToolCall, content: &str, attended: bool) -> Verdict {
        if !attended || repeatable(call) {
            return Verdict::Fine;
        }
        use std::hash::{Hash, Hasher};
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        content.hash(&mut hasher);
        let key = (
            call.name.clone(),
            canonical(&call.arguments),
            hasher.finish(),
        );
        if self.last_outcome.as_ref() == Some(&key) {
            self.same += 1;
        } else {
            self.last_outcome = Some(key);
            self.same = 0;
        }
        let count = self.same + 1;
        if count >= ATTENDED_REPEAT_STOP {
            Verdict::Stop(count)
        } else if count == ATTENDED_REPEAT_WARN {
            Verdict::Warn(count)
        } else {
            Verdict::Fine
        }
    }
}

/// How a group of calls run together ended.
enum Together {
    /// All ran (or were refused); `ran`: at least one ran.
    Done { ran: bool },
    /// The user stopped the turn; the group's calls are closed.
    Stopped,
    /// The repeat guard stopped the turn: calls from `at` on (within the
    /// group, or after it) did not run.
    Guard {
        at: usize,
        tool: String,
        count: usize,
    },
}

/// Whether a final reply ends by announcing an action the model did not
/// take ("Let me check the logs.") rather than answering or asking. Only a
/// short reply, judged on its last sentence; a question anywhere in that
/// last paragraph rules it out.
pub fn announces_action(text: &str) -> bool {
    let text = text.trim();
    if text.is_empty() || text.chars().count() > 600 {
        return false;
    }
    let paragraph = text.rsplit("\n\n").next().unwrap_or(text);
    if paragraph.contains('?') {
        return false;
    }
    let line = paragraph
        .lines()
        .rev()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .unwrap_or("");
    let line = line
        .trim_start_matches(['-', '*', '>', '#', ' '])
        .trim_end_matches(['*', '_', '`', ' ']);
    // The last sentence of the line.
    let body = line.trim_end_matches(['.', ':', '…', '!']);
    let sentence = body
        .rsplit(['.', '!'])
        .next()
        .unwrap_or(body)
        .trim()
        .to_lowercase();
    let mut rest = sentence.as_str();
    for lead in [
        "ok, ",
        "okay, ",
        "alright, ",
        "now, ",
        "next, ",
        "first, ",
        "so ",
    ] {
        if let Some(after) = rest.strip_prefix(lead) {
            rest = after;
        }
    }
    let Some(after) = [
        "let me ",
        "i'll ",
        "i will ",
        "i'm going to ",
        "i am going to ",
        "now i'll ",
        "next i'll ",
        "going to ",
    ]
    .iter()
    .find_map(|p| rest.strip_prefix(p)) else {
        return false;
    };
    let mut verb = after;
    for adverb in [
        "now ",
        "first ",
        "also ",
        "quickly ",
        "then ",
        "go ahead and ",
        "just ",
    ] {
        if let Some(next) = verb.strip_prefix(adverb) {
            verb = next;
        }
    }
    const ACTIONS: &[&str] = &[
        "check",
        "look",
        "read",
        "open",
        "run",
        "search",
        "find",
        "inspect",
        "examine",
        "verify",
        "test",
        "fix",
        "update",
        "edit",
        "write",
        "create",
        "add",
        "remove",
        "delete",
        "install",
        "build",
        "fetch",
        "grab",
        "pull",
        "review",
        "explore",
        "scan",
        "list",
        "try",
        "start",
        "implement",
        "apply",
        "patch",
        "refactor",
        "rename",
        "move",
        "investigate",
        "compile",
        "execute",
        "dig",
        "debug",
        "set up",
        "configure",
        "modify",
        "change",
        "make",
        "query",
        "download",
        "clone",
        "commit",
        "rerun",
        "re-run",
        "restart",
        "deploy",
        "grep",
        "view",
        "load",
        "call",
        "use",
    ];
    ACTIONS.iter().any(|a| {
        verb.strip_prefix(a)
            .is_some_and(|tail| tail.is_empty() || tail.starts_with([' ', ',', ':']))
    })
}

fn canonical(value: &serde_json::Value) -> String {
    serde_json::to_string(value).unwrap_or_default()
}

fn summarize(call: &ToolCall) -> String {
    match call.name.as_str() {
        "bash" => call
            .arguments
            .get("command")
            .and_then(|v| v.as_str())
            .map(|c| {
                let line = c.lines().next().unwrap_or("");
                let mut s: String = line.chars().take(80).collect();
                if line.len() > 80 {
                    s.push('…');
                }
                s
            })
            .unwrap_or_else(|| "shell command".into()),
        "read_file" | "write_file" | "edit_file" => call
            .arguments
            .get("path")
            .and_then(|v| v.as_str())
            .unwrap_or("file")
            .to_string(),
        "patch" => match call.arguments.get("path").and_then(|v| v.as_str()) {
            Some(path) => path.to_string(),
            None => {
                // A multi-file patch: the files it names.
                let text = call
                    .arguments
                    .get("patch")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let files: Vec<&str> = text
                    .lines()
                    .filter_map(|l| {
                        ["*** Add File:", "*** Update File:", "*** Delete File:"]
                            .iter()
                            .find_map(|h| l.strip_prefix(h))
                    })
                    .map(str::trim)
                    .collect();
                match files.len() {
                    0 => "patch".to_string(),
                    1..=3 => files.join(", "),
                    n => format!("{}, … ({n} files)", files[..3].join(", ")),
                }
            }
        },
        "search_files" => call
            .arguments
            .get("pattern")
            .and_then(|v| v.as_str())
            .map(|p| p.chars().take(80).collect())
            .unwrap_or_else(|| "search".into()),
        other => other.to_string(),
    }
}

/// Convenience: a history that starts with an assistant preamble, for tests.
pub fn seeded_history(system: &str) -> Vec<Message> {
    vec![Message::text(Role::System, system)]
}
