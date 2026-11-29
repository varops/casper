//! Oscar core: message model, provider and tool traits, and the turn loop.
//!
//! This crate deliberately has no I/O of its own. Everything that touches the
//! network, the filesystem, or a database arrives through a trait implemented
//! in another crate. That keeps the loop testable with a mock provider and a
//! mock tool set, which is how the end-to-end tests drive it.

#![forbid(unsafe_code)]

pub mod agent;
pub mod background;
pub mod clarify;
pub mod compress;
pub mod control;
pub mod cost;
pub mod gate;
pub mod history;
pub mod identity;
pub mod memory_provider;
pub mod message;
pub mod mime;
pub mod observe;
pub mod prompt;
pub mod provider;
pub mod schema;
pub mod secret;
pub mod secret_prompt;
pub mod side;
pub mod stall;
pub mod task;
pub mod tool;
pub mod tool_search;
pub mod verify;
pub mod vision;
pub mod website;

pub use agent::{
    Agent, AgentError, AgentEvent, AlwaysAllow, AlwaysDeny, Approver, CallSettings,
    CompressPreview, CompressReport, ContextParts, DEFAULT_HELPER_MAX_TURNS, DEFAULT_MAX_TURNS,
    DEFAULT_PARALLEL_TOOLS, Decision, INTERRUPTED_RESULT, LoopPolicy, MAX_CONTINUATIONS,
    MAX_RECOVERY_WAIT, NO_TURN_LIMIT, Recorder, RunOutcome, STOPPED_RESULT, recovery_waits,
};
pub use background::{
    HelperBoard, HelperEvent, HelperEventKind, HelperInfo, HelperState, HelpersTool,
    WithHelperReports,
};
pub use clarify::{Answer, Clarifier, ClarifyTool, NoOne, Outcome as ClarifyOutcome, Question};
pub use compress::{
    CompressionOutcome, CompressionPolicy, compress, estimate_chars, estimate_tokens, model_view,
};
pub use control::{BusyMode, Running as RunningTurn, Taken, TurnControl};
pub use cost::{
    Price, PriceSource, builtin_price, cost_usd, format_rate, format_usd, price_for,
    set_price_source,
};
pub use gate::{Gated, Rejection};
pub use history::{
    INTERRUPTED_TOOL_RESULT, MissingResults, missing_tool_results, with_interrupted_results,
};
pub use identity::{
    ContextFile, DEFAULT_SOUL, Discovery, Soul, context_cap, render_context, workspace_context,
    workspace_context_capped,
};
pub use memory_provider::{MemoryProvider, Recall};
pub use message::{
    Attachment, CHAT_REASONING_API, ImagePart, Message, PREFIX_BOUND_APIS, ProviderItems, Role,
    StopReason, ToolCall, Usage,
};
pub use observe::{Observer, TurnEnd};
pub use oscar_approval::{Gate, PathGuard, Prompt as ApprovalPrompt, Reason as DenyReason};
pub use prompt::SystemPrompt;
pub use provider::{
    CacheTtl, Completion, CompletionRequest, DEFAULT_MAX_OUTPUT_TOKENS, Delta, DeltaSink, Provider,
    ProviderError, ReasoningEffort, Verbosity, next_turn,
};
pub use secret::{Secret, StreamRedactor, redact, register_secret};
pub use secret_prompt::{
    ChatHistoryRefusal, NoSecretPrompt, SecretField, SecretPrompt, SecretReply, SecretRequest,
};
pub use task::{
    CompositeToolbox, HelperPlace, HelperPlaces, HelperRoute, HelperRouter, OneAtATime, Only,
    TaskTool, ToolGroups, Without, looks_like_code_change,
};
pub use tool::{
    Reach, Remote, RemoteFs, RemoteKind, RemoteStat, Tool, ToolContext, ToolError, ToolOutput,
    ToolSpec, Toolbox,
};
pub use tool_search::{CORE_TOOLS, TOOL_SEARCH, ToolSearch};
pub use vision::{MAX_IMAGES_IN_CONTEXT, Vision, shape_images};
