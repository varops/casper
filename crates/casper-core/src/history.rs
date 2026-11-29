//! History shape checks.
//!
//! Provider APIs require every assistant tool call to be answered by a `tool`
//! message in the block that immediately follows it. A process that dies while
//! a call is pending (killed during an approval, crashed mid-tool) leaves an
//! assistant message whose calls have no result, followed by whatever the user
//! typed next. Sending that history is rejected by OpenAI-compatible APIs, so
//! every later turn of the session fails. This module finds those gaps; the
//! state crate fills them with a synthetic result when a session is loaded.

use crate::message::{Message, Role};
use std::collections::HashSet;

/// Content of the synthetic result inserted for an interrupted call. It tells
/// the model the call did not complete, rather than pretending it ran; that
/// it may have run all the same; and that why Casper stopped is not known to
/// it (a model once told the user their own message had cut the call off).
pub const INTERRUPTED_TOOL_RESULT: &str = "interrupted before completion: Casper stopped or was \
     restarted while this call was running, so its result was lost, and it may have run. Check \
     whether it took effect before doing it again. Why Casper stopped is not known here: do not \
     guess at a reason.";

/// Tool calls of one assistant message that have no result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MissingResults {
    /// Index of the last message of the assistant's tool block (the assistant
    /// message itself when no result followed). Synthetic results go right
    /// after it, before any later user or assistant message.
    pub after: usize,
    /// The unanswered call ids, in the order the assistant made the calls.
    pub call_ids: Vec<String>,
}

/// Find assistant tool calls without a matching `tool` message in the
/// contiguous block of tool messages that follows them.
pub fn missing_tool_results(history: &[Message]) -> Vec<MissingResults> {
    let mut gaps = Vec::new();
    let mut i = 0;
    while i < history.len() {
        let message = &history[i];
        if message.role != Role::Assistant || message.tool_calls.is_empty() {
            i += 1;
            continue;
        }
        let mut end = i + 1;
        let mut answered: HashSet<&str> = HashSet::new();
        while end < history.len() && history[end].role == Role::Tool {
            if let Some(id) = &history[end].tool_call_id {
                answered.insert(id.as_str());
            }
            end += 1;
        }
        let mut seen: HashSet<&str> = HashSet::new();
        let call_ids: Vec<String> = message
            .tool_calls
            .iter()
            .filter(|call| !answered.contains(call.id.as_str()) && seen.insert(call.id.as_str()))
            .map(|call| call.id.clone())
            .collect();
        if !call_ids.is_empty() {
            gaps.push(MissingResults {
                after: end - 1,
                call_ids,
            });
        }
        i = end;
    }
    gaps
}

/// The history with a synthetic result inserted for every unanswered call.
/// Nothing is removed or reordered. Returns the repaired call ids.
pub fn with_interrupted_results(history: Vec<Message>) -> (Vec<Message>, Vec<String>) {
    let gaps = missing_tool_results(&history);
    if gaps.is_empty() {
        return (history, Vec::new());
    }
    let mut repaired = Vec::new();
    let mut out = Vec::with_capacity(history.len() + gaps.len());
    let mut gaps = gaps.into_iter().peekable();
    for (index, message) in history.into_iter().enumerate() {
        out.push(message);
        if gaps.peek().is_some_and(|gap| gap.after == index) {
            let gap = gaps.next().expect("peeked");
            for id in gap.call_ids {
                out.push(Message::tool_result(id.clone(), INTERRUPTED_TOOL_RESULT));
                repaired.push(id);
            }
        }
    }
    (out, repaired)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::message::ToolCall;

    fn call(id: &str) -> ToolCall {
        ToolCall {
            id: id.into(),
            name: "write_file".into(),
            arguments: serde_json::json!({"path": "x"}),
        }
    }

    #[test]
    fn a_dangling_call_before_a_user_message_is_found_once() {
        let history = vec![
            Message::user("write x"),
            Message::assistant("", vec![call("c1")]),
            Message::user("done?"),
        ];
        let gaps = missing_tool_results(&history);
        assert_eq!(
            gaps,
            vec![MissingResults {
                after: 1,
                call_ids: vec!["c1".into()]
            }]
        );

        let (repaired, ids) = with_interrupted_results(history);
        assert_eq!(ids, vec!["c1".to_string()]);
        assert_eq!(repaired.len(), 4);
        assert_eq!(repaired[2].role, Role::Tool);
        assert_eq!(repaired[2].tool_call_id.as_deref(), Some("c1"));
        assert_eq!(repaired[2].content, INTERRUPTED_TOOL_RESULT);
        assert_eq!(repaired[3], Message::user("done?"));
        assert!(missing_tool_results(&repaired).is_empty(), "not idempotent");
    }

    #[test]
    fn only_the_unanswered_call_of_a_parallel_batch_is_filled() {
        let history = vec![
            Message::assistant("", vec![call("a"), call("b"), call("c")]),
            Message::tool_result("b", "ok"),
            Message::user("next"),
        ];
        let (repaired, ids) = with_interrupted_results(history);
        assert_eq!(ids, vec!["a".to_string(), "c".to_string()]);
        let roles: Vec<_> = repaired.iter().map(|m| m.role).collect();
        assert_eq!(
            roles,
            vec![
                Role::Assistant,
                Role::Tool,
                Role::Tool,
                Role::Tool,
                Role::User
            ]
        );
        assert_eq!(repaired[1].content, "ok", "existing result moved");
        assert_eq!(repaired[2].tool_call_id.as_deref(), Some("a"));
        assert_eq!(repaired[3].tool_call_id.as_deref(), Some("c"));
    }

    #[test]
    fn a_healthy_history_is_left_alone() {
        let history = vec![
            Message::user("read"),
            Message::assistant("", vec![call("r")]),
            Message::tool_result("r", "contents"),
            Message::assistant("it says hi", vec![]),
        ];
        assert!(missing_tool_results(&history).is_empty());
        let (same, ids) = with_interrupted_results(history.clone());
        assert_eq!(same, history);
        assert!(ids.is_empty());
    }

    #[test]
    fn a_dangling_call_at_the_end_and_a_second_gap_are_both_found() {
        let history = vec![
            Message::assistant("", vec![call("x")]),
            Message::user("hello?"),
            Message::assistant("", vec![call("y")]),
        ];
        let gaps = missing_tool_results(&history);
        assert_eq!(gaps.len(), 2);
        assert_eq!(gaps[0].after, 0);
        assert_eq!(gaps[1].after, 2);
    }
}
