//! Context compression.
//!
//! When the conversation passes a share of the model's context window, the
//! agent keeps the start (the first exchange) and the most recent messages
//! verbatim and replaces everything between them with a summary the model
//! writes (see `Agent`). This module holds the pure parts: the policy, where
//! to cut, how the middle is shown to the summariser, and the record that
//! lets a stored session be replayed exactly as the model saw it.
//!
//! When summarising fails, [`compress`] is the fallback, cheapest first:
//!   1. elide large tool outputs in the middle (they are the bulk of a
//!      transcript and the least useful to re-read verbatim);
//!   2. if still over budget, replace the middle with a single marker.
//!
//! A cut never separates a tool call from its results. The persisted
//! transcript keeps every message as it was said; a compaction adds one
//! record (a [`compaction_marker`]) that [`model_view`] applies on load.

#![forbid(unsafe_code)]

use crate::message::{Message, ProviderItems, Role};
use serde_json::json;

#[derive(Debug, Clone)]
pub struct CompressionPolicy {
    /// Messages always kept verbatim at the start.
    pub keep_head: usize,
    /// Messages always kept verbatim at the end, at least.
    pub keep_tail: usize,
    /// Rough character budget (≈4 chars per token): the trigger when no
    /// context window is known, and the target of the elision fallback.
    pub budget_chars: usize,
    /// The model's context window in tokens, when known. Sizes the trigger.
    pub context_window: Option<u64>,
    /// Share of the window at which the conversation is compressed. `None`:
    /// [`default_threshold`].
    pub threshold: Option<f64>,
}

impl Default for CompressionPolicy {
    fn default() -> Self {
        Self {
            keep_head: 2,
            keep_tail: 6,
            budget_chars: 24_000,
            context_window: None,
            threshold: None,
        }
    }
}

/// Windows at least this large compress at half the window; smaller ones
/// wait until three quarters are used, so a mid-sized window is not
/// summarised while half of it is still free.
pub const LARGE_WINDOW: u64 = 512_000;

/// The share of the window at which to compress when none is configured:
/// 0.75, or 0.5 for windows of [`LARGE_WINDOW`] tokens and more (every
/// request re-sends the whole conversation, so a huge window filled to 75%
/// is slow and expensive long before it is full).
pub fn default_threshold(window: Option<u64>) -> f64 {
    match window {
        Some(w) if w >= LARGE_WINDOW => 0.5,
        _ => 0.75,
    }
}

impl CompressionPolicy {
    /// Compress at a share of `window` tokens.
    pub fn for_window(window: u64) -> Self {
        Self {
            context_window: Some(window),
            ..Self::default()
        }
    }

    pub fn with_threshold(mut self, share: f64) -> Self {
        self.threshold = Some(share);
        self
    }

    /// The share of the window that triggers compression, within 0.2–0.95.
    pub fn share(&self) -> f64 {
        self.threshold
            .filter(|t| t.is_finite())
            .unwrap_or_else(|| default_threshold(self.context_window))
            .clamp(0.2, 0.95)
    }

    /// Estimated prompt tokens at which to compress. `reserve` (the output
    /// cap) is kept free of the window as well.
    pub fn trigger_tokens(&self, reserve: u64) -> u64 {
        match self.context_window {
            Some(window) => {
                let by_share = (window as f64 * self.share()) as u64;
                let room = window.saturating_sub(reserve.saturating_add(1_024));
                by_share.min(room).max(2_000)
            }
            None => (self.budget_chars / 4) as u64,
        }
    }
}

#[derive(Debug, Clone)]
pub struct CompressionOutcome {
    pub messages: Vec<Message>,
    pub elided_tool_outputs: usize,
    /// The middle was replaced by one marker message (at `kept_head`).
    pub summarized: bool,
    /// Messages kept unchanged at the start and at the end.
    pub kept_head: usize,
    pub kept_tail: usize,
}

impl CompressionOutcome {
    fn unchanged(messages: &[Message]) -> Self {
        Self {
            messages: messages.to_vec(),
            elided_tool_outputs: 0,
            summarized: false,
            kept_head: messages.len(),
            kept_tail: 0,
        }
    }
}

pub fn estimate_chars(messages: &[Message]) -> usize {
    messages
        .iter()
        .map(|m| m.content.chars().count() + 16)
        .sum()
}

/// Tokens an image is counted as (a mid-sized screenshot).
const IMAGE_TOKENS: u64 = 1_600;

/// A rough token count for one message: ≈4 characters per token for text and
/// tool arguments, a flat amount per image.
pub fn estimate_message_tokens(m: &Message) -> u64 {
    let args: usize = m
        .tool_calls
        .iter()
        .map(|c| c.name.len() + c.arguments.to_string().len())
        .sum();
    // The model's reasoning that goes back with its reply (chat completions).
    let reasoning = m.provider_items.as_ref().map_or(0, |p| p.reasoning_chars());
    let chars = m.content.len() + args + reasoning;
    (chars as u64).div_ceil(4) + IMAGE_TOKENS * m.images.len() as u64 + 8
}

/// [`estimate_message_tokens`] over a slice.
pub fn estimate_tokens(messages: &[Message]) -> u64 {
    messages.iter().map(estimate_message_tokens).sum()
}

/// Where to cut: `messages[..head_end]` and `messages[tail_start..]` stay,
/// the rest is replaced.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Split {
    pub head_end: usize,
    pub tail_start: usize,
}

impl Split {
    pub fn replaced(&self) -> usize {
        self.tail_start - self.head_end
    }
}

/// Where to cut `messages`: the first `keep_head` messages, and a recent
/// tail of about `tail_tokens` (never fewer than `keep_tail` messages) stay.
/// Neither end separates an assistant's tool calls from their results.
/// `None` when nothing would be left to replace.
pub fn plan(messages: &[Message], policy: &CompressionPolicy, tail_tokens: u64) -> Option<Split> {
    let len = messages.len();
    let mut head_end = policy.keep_head.min(len);
    // The head must not end on calls whose results are cut away, nor in the
    // middle of a run of results.
    while head_end > 0
        && (!messages[head_end - 1].tool_calls.is_empty()
            || messages.get(head_end).is_some_and(|m| m.role == Role::Tool))
    {
        head_end -= 1;
    }
    let mut tail_start = len;
    let mut kept = 0u64;
    while tail_start > head_end {
        let next = estimate_message_tokens(&messages[tail_start - 1]);
        if len - tail_start >= policy.keep_tail && kept + next > tail_tokens {
            break;
        }
        kept += next;
        tail_start -= 1;
    }
    // The tail must not start on a tool result: its call would be gone.
    while tail_start > head_end && tail_start < len && messages[tail_start].role == Role::Tool {
        tail_start -= 1;
    }
    (tail_start > head_end).then_some(Split {
        head_end,
        tail_start,
    })
}

/// Where to cut so that the last `exchanges` exchanges stay word for word
/// (from the `exchanges`-th last user message on); the head as in [`plan`].
/// `None` when nothing would be left to replace.
pub fn plan_keeping(
    messages: &[Message],
    policy: &CompressionPolicy,
    exchanges: usize,
) -> Option<Split> {
    let len = messages.len();
    let mut head_end = policy.keep_head.min(len);
    while head_end > 0
        && (!messages[head_end - 1].tool_calls.is_empty()
            || messages.get(head_end).is_some_and(|m| m.role == Role::Tool))
    {
        head_end -= 1;
    }
    let tail_start = if exchanges == 0 {
        len
    } else {
        messages
            .iter()
            .enumerate()
            .filter(|(_, m)| m.role == Role::User)
            .map(|(i, _)| i)
            .rev()
            .nth(exchanges - 1)
            .unwrap_or(head_end)
    };
    (tail_start > head_end).then_some(Split {
        head_end,
        tail_start,
    })
}

/// The first line of every summary message, so a later compaction (and a
/// reader of the transcript) knows it for what it is.
pub const SUMMARY_PREFIX: &str = "[Summary of the earlier conversation]";

/// The message that stands in for the replaced middle. `latest_request` is
/// the user's newest message when it was among the replaced ones: it is kept
/// word for word, since the work is still about it.
pub fn summary_message(summary: &str, replaced: usize, latest_request: Option<&str>) -> Message {
    let mut text = format!(
        "{SUMMARY_PREFIX} {replaced} earlier messages were condensed into this summary to \
         save space. The full transcript is kept in the session store; session_search can \
         find details.\n\n{}",
        summary.trim()
    );
    if let Some(request) = latest_request.map(str::trim).filter(|r| !r.is_empty()) {
        text.push_str("\n\nThe user's latest request, verbatim:\n");
        text.push_str(request);
    }
    Message::user(text)
}

/// The newest message the user typed in `messages` (not a summary).
pub fn latest_user_request(messages: &[Message]) -> Option<&str> {
    messages
        .iter()
        .rev()
        .find(|m| m.role == Role::User && !m.content.starts_with(SUMMARY_PREFIX))
        .map(|m| m.content.as_str())
}

/// `text` cut to `limit` characters: its start and end, with a note of what
/// was left out between them.
fn clip(text: &str, limit: usize) -> String {
    let count = text.chars().count();
    if count <= limit {
        return text.to_string();
    }
    let head: String = text.chars().take(limit * 2 / 3).collect();
    let tail: String = text.chars().skip(count - limit / 3).collect();
    format!(
        "{head}\n[… {} characters left out …]\n{tail}",
        count - limit
    )
}

/// The messages to summarise, one entry each, in the words the summariser
/// reads: who spoke, what was called with which arguments, what came back
/// (long outputs clipped to their start and end).
pub fn render_for_summary(messages: &[Message]) -> Vec<String> {
    let mut names = std::collections::HashMap::new();
    let mut out = Vec::with_capacity(messages.len());
    for m in messages {
        let images = match m.images.len() {
            0 => String::new(),
            n => format!(" [{n} image(s)]"),
        };
        let entry = match m.role {
            Role::System => format!("SYSTEM NOTE: {}", clip(&m.content, 4_000)),
            Role::User => format!("USER{images}: {}", clip(&m.content, 6_000)),
            Role::Assistant => {
                let mut text = format!("ASSISTANT: {}", clip(&m.content, 6_000));
                for call in &m.tool_calls {
                    names.insert(call.id.clone(), call.name.clone());
                    text.push_str(&format!(
                        "\n  -> called {}({})",
                        call.name,
                        clip(&call.arguments.to_string(), 600)
                    ));
                }
                text
            }
            Role::Tool => {
                let name = m
                    .tool_call_id
                    .as_ref()
                    .and_then(|id| names.get(id))
                    .map(String::as_str)
                    .unwrap_or("tool");
                format!("RESULT of {name}{images}: {}", clip(&m.content, 2_000))
            }
        };
        out.push(entry);
    }
    out
}

/// The instructions for the summariser model.
pub const SUMMARY_SYSTEM: &str = "You condense the earlier part of a conversation between a \
user and an AI agent that works with tools (shell, files, the web). Your summary replaces \
those messages in the agent's context, so the agent must be able to carry on from it without \
them. Write in the language the conversation is in. Reply with the summary only.";

/// The request to the summariser: what to keep, the excerpt, and, when the
/// excerpt continues an earlier summary, that summary.
pub fn summary_prompt(
    excerpt: &str,
    earlier: Option<&str>,
    focus: Option<&str>,
    words: usize,
) -> String {
    let mut text = String::from(
        "Summarise the conversation excerpt below. Keep, as concretely as you can:\n\
         - the user's goals, requests and preferences (their own words where it matters);\n\
         - decisions that were made, and why;\n\
         - files, paths, commands, URLs, names and values that were used or changed;\n\
         - what was done and what it showed (results, test outcomes, findings);\n\
         - errors that came up, and how they were fixed or why they are still open;\n\
         - open tasks, next steps, and anything promised to the user.\n\
         Leave out pleasantries and tool output that no longer matters. Use short sections with \
         bullet points. Do not invent anything; if something is unclear, say so.",
    );
    text.push_str(&format!(" Keep it under about {words} words."));
    if let Some(focus) = focus.map(str::trim).filter(|f| !f.is_empty()) {
        text.push_str(&format!(
            "\nThe user asked that this be kept in particular: {focus}"
        ));
    }
    if let Some(earlier) = earlier.map(str::trim).filter(|e| !e.is_empty()) {
        text.push_str(
            "\n\nThe excerpt continues from this summary of what came before it; fold both \
             into one summary:\n<earlier-summary>\n",
        );
        text.push_str(earlier);
        text.push_str("\n</earlier-summary>");
    }
    text.push_str("\n\n<conversation>\n");
    text.push_str(excerpt);
    text.push_str("\n</conversation>");
    text
}

/// Split rendered entries into chunks of at most `limit` characters (an
/// entry longer than the limit is a chunk of its own).
pub fn chunk(entries: &[String], limit: usize) -> Vec<String> {
    let mut chunks = Vec::new();
    let mut current = String::new();
    for entry in entries {
        if !current.is_empty() && current.len() + entry.len() + 2 > limit {
            chunks.push(std::mem::take(&mut current));
        }
        if !current.is_empty() {
            current.push_str("\n\n");
        }
        current.push_str(entry);
    }
    if !current.is_empty() {
        chunks.push(current);
    }
    chunks
}

/// `ProviderItems::api` of a compaction record.
pub const COMPACTION_API: &str = "oscar-compaction";

/// The record of one compaction, appended to the stored transcript (never
/// sent to a model): the model saw the first `head` messages, then
/// `view_message`, then the last `tail` messages of the conversation as it
/// stood. `summarized` says whether a model wrote the summary (or the
/// fallback marker stood in).
pub fn compaction_marker(
    view_message: &Message,
    head: usize,
    tail: usize,
    replaced: usize,
    summarized: bool,
    model: &str,
) -> Message {
    let role = match view_message.role {
        Role::Assistant => "assistant",
        _ => "user",
    };
    Message::system(view_message.content.clone()).with_provider_items(Some(ProviderItems {
        api: COMPACTION_API.into(),
        issuer: String::new(),
        model: model.into(),
        items: vec![json!({
            "head": head,
            "tail": tail,
            "replaced": replaced,
            "summarized": summarized,
            "role": role,
        })],
    }))
}

/// `(head, tail, view message)` of a compaction record.
fn read_marker(m: &Message) -> Option<(usize, usize, Message)> {
    let items = m
        .provider_items
        .as_ref()
        .filter(|p| p.api == COMPACTION_API)?;
    let item = items.items.first()?;
    let count = |k: &str| item.get(k).and_then(|v| v.as_u64()).map(|n| n as usize);
    let role = match item.get("role").and_then(|v| v.as_str()) {
        Some("assistant") => Role::Assistant,
        _ => Role::User,
    };
    Some((
        count("head")?,
        count("tail")?,
        Message::text(role, m.content.clone()),
    ))
}

pub fn is_compaction_marker(m: &Message) -> bool {
    m.role == Role::System
        && m.provider_items
            .as_ref()
            .is_some_and(|p| p.api == COMPACTION_API)
}

/// The first `head` messages, `view_message`, and the last `tail` messages.
/// Items bound to the conversation before them are dropped from the tail:
/// what came before those messages has changed.
pub fn apply_split(
    history: &[Message],
    head: usize,
    tail: usize,
    view_message: Message,
) -> Vec<Message> {
    let len = history.len();
    let head = head.min(len);
    let tail = tail.min(len - head);
    let mut out = Vec::with_capacity(head + 1 + tail);
    out.extend_from_slice(&history[..head]);
    out.push(view_message);
    out.extend(history[len - tail..].iter().cloned().map(|mut m| {
        m.drop_prefix_bound_items();
        m
    }));
    out
}

/// What the model saw, from a stored transcript: each compaction record is
/// applied to the messages before it, in order. A transcript without
/// records comes back unchanged.
pub fn model_view(messages: Vec<Message>) -> Vec<Message> {
    if !messages.iter().any(is_compaction_marker) {
        return messages;
    }
    let mut view: Vec<Message> = Vec::with_capacity(messages.len());
    for m in messages {
        match read_marker(&m) {
            Some((head, tail, summary)) if m.role == Role::System => {
                view = apply_split(&view, head, tail, summary);
            }
            _ => view.push(m),
        }
    }
    view
}

pub fn compress(messages: &[Message], policy: &CompressionPolicy) -> CompressionOutcome {
    if messages.len() <= policy.keep_head + policy.keep_tail {
        return CompressionOutcome::unchanged(messages);
    }
    if estimate_chars(messages) <= policy.budget_chars {
        return CompressionOutcome::unchanged(messages);
    }

    // Cut on turn boundaries: never start the tail on a tool result (it would
    // lose the assistant message that called it), and never end the head on an
    // assistant whose tool calls are about to be elided.
    let mut tail_start = messages.len() - policy.keep_tail;
    while tail_start > policy.keep_head && messages[tail_start].role == Role::Tool {
        tail_start -= 1;
    }
    let mut head_end = policy.keep_head.min(tail_start);
    while head_end > 0
        && (!messages[head_end - 1].tool_calls.is_empty() || messages[head_end].role == Role::Tool)
    {
        head_end -= 1;
    }
    if tail_start <= head_end {
        return CompressionOutcome::unchanged(messages);
    }

    let (head, rest) = messages.split_at(head_end);
    let (middle, tail) = rest.split_at(tail_start - head_end);

    // Pass 1: elide tool outputs in the middle.
    let mut elided = 0usize;
    let pruned: Vec<Message> = middle
        .iter()
        .map(|m| {
            if m.role == Role::Tool && m.content.chars().count() > 240 {
                elided += 1;
                let mut replacement = m.clone();
                replacement.content =
                    format!("[tool output elided: {} chars]", m.content.chars().count());
                replacement
            } else {
                m.clone()
            }
        })
        .collect();

    let mut out = Vec::with_capacity(head.len() + 1 + tail.len());
    out.extend_from_slice(head);
    let pruned_len = pruned.len();

    if estimate_chars(&pruned).saturating_mul(1) > policy.budget_chars {
        // Pass 2: one marker for the whole middle.
        out.push(Message {
            role: Role::Assistant,
            content: format!(
                "[context compressed: {pruned_len} earlier messages elided to fit the budget. \
                 The full transcript is still on disk; ask if you need a detail.]"
            ),
            tool_calls: Vec::new(),
            tool_call_id: None,
            provider_items: None,
            images: Vec::new(),
        });
        out.extend_from_slice(tail);
        CompressionOutcome {
            messages: out,
            elided_tool_outputs: elided,
            summarized: true,
            kept_head: head.len(),
            kept_tail: tail.len(),
        }
    } else {
        out.extend(pruned);
        out.extend_from_slice(tail);
        CompressionOutcome {
            messages: out,
            elided_tool_outputs: elided,
            summarized: false,
            kept_head: head.len(),
            kept_tail: tail.len(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::message::ToolCall;

    fn call(id: &str) -> Message {
        Message::assistant(
            "",
            vec![ToolCall {
                id: id.into(),
                name: "read_file".into(),
                arguments: json!({"path": "a"}),
            }],
        )
    }

    #[test]
    fn the_trigger_follows_the_window() {
        let small = CompressionPolicy::for_window(200_000);
        assert_eq!(small.trigger_tokens(8_000), 150_000);
        let large = CompressionPolicy::for_window(1_000_000);
        assert_eq!(large.trigger_tokens(64_000), 500_000);
        let tight = CompressionPolicy::for_window(32_768);
        // 75% would leave no room for a 16k reply: the reply's room wins.
        assert_eq!(tight.trigger_tokens(16_384), 32_768 - 16_384 - 1_024);
        let set = CompressionPolicy::for_window(200_000).with_threshold(0.5);
        assert_eq!(set.trigger_tokens(0), 100_000);
        let silly = CompressionPolicy::for_window(200_000).with_threshold(5.0);
        assert_eq!(silly.share(), 0.95);
        // No window: the character budget, as before.
        assert_eq!(CompressionPolicy::default().trigger_tokens(0), 6_000);
    }

    #[test]
    fn plans_keep_calls_with_their_results() {
        let mut h = vec![
            Message::user("start"),
            call("c0"),
            Message::tool_result("c0", "x"),
        ];
        for i in 1..20 {
            h.push(call(&format!("c{i}")));
            h.push(Message::tool_result(format!("c{i}"), "y".repeat(400)));
        }
        let policy = CompressionPolicy::default();
        let split = plan(&h, &policy, 50).unwrap();
        // The head would end on a call: it shrinks to the first message.
        assert_eq!(split.head_end, 1);
        // The tail starts on a call, never on its result.
        assert!(!h[split.tail_start].tool_calls.is_empty());
        assert!(h.len() - split.tail_start >= policy.keep_tail);
        // Too short to cut: nothing.
        assert_eq!(plan(&h[..3], &policy, 50), None);
    }

    #[test]
    fn markers_replay_the_view_the_model_saw() {
        let mut transcript = vec![
            Message::user("first"),
            Message::assistant("hello", Vec::new()),
        ];
        for i in 0..6 {
            transcript.push(Message::user(format!("q{i}")));
            transcript.push(Message::assistant(format!("a{i}"), Vec::new()));
        }
        // A compaction keeping 2 at the head and 4 at the tail.
        let summary = summary_message("they talked", 8, None);
        let live = apply_split(&transcript, 2, 4, summary.clone());
        transcript.push(compaction_marker(&summary, 2, 4, 8, true, "m"));
        transcript.push(Message::user("after"));
        let mut expected = live.clone();
        expected.push(Message::user("after"));
        assert_eq!(model_view(transcript.clone()), expected);

        // A second compaction applies to the view, not the raw transcript.
        let second = summary_message("all of it", 5, None);
        let live2 = apply_split(&expected, 1, 2, second.clone());
        transcript.push(compaction_marker(&second, 1, 2, 5, true, "m"));
        assert_eq!(model_view(transcript), live2);
    }

    #[test]
    fn tails_lose_items_bound_to_the_old_conversation() {
        let mut thought = Message::assistant("a", Vec::new());
        thought.provider_items = Some(ProviderItems {
            api: "anthropic".into(),
            issuer: String::new(),
            model: "m".into(),
            items: vec![json!({"type": "thinking"})],
        });
        let mut sealed = Message::assistant("b", Vec::new());
        sealed.provider_items = Some(ProviderItems {
            api: "responses".into(),
            issuer: String::new(),
            model: "m".into(),
            items: vec![json!({"type": "reasoning"})],
        });
        let history = vec![thought.clone(), Message::user("x"), thought, sealed];
        let out = apply_split(&history, 1, 2, Message::user("sum"));
        assert!(out[0].provider_items.is_some(), "the head is unchanged");
        assert!(
            out[2].provider_items.is_none(),
            "signed thinking is dropped"
        );
        assert!(out[3].provider_items.is_some(), "other items stay");
    }

    #[test]
    fn rendering_names_calls_and_clips_long_output() {
        let h = vec![
            Message::user("fix the build"),
            call("c1"),
            Message::tool_result("c1", "z".repeat(10_000)),
        ];
        let entries = render_for_summary(&h);
        assert!(entries[1].contains("called read_file"));
        assert!(entries[2].starts_with("RESULT of read_file"));
        assert!(entries[2].len() < 3_000 && entries[2].contains("left out"));
        let chunks = chunk(&entries, 1_000);
        assert_eq!(chunks.len(), 2);
        assert!(chunks[0].contains("fix the build") && chunks[0].contains("called"));
    }
}
