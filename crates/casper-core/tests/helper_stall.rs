//! A helper that shows no progress for `helper_stall_seconds` is stopped
//! and hands back a structured `stalled` result with what it did so far;
//! a helper waiting for a person's approval is not stalled, and a slow but
//! progressing one is left alone.

use async_trait::async_trait;
use casper_core::{
    ApprovalPrompt, Approver, Completion, CompletionRequest, Decision, DeltaSink, Message,
    Provider, ProviderError, Role, StopReason, TaskTool, Tool, ToolCall, ToolContext, ToolError,
    ToolOutput, ToolSpec, Toolbox, Usage,
};
use serde_json::json;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Says something and calls `tool`, then (after the result) hangs for
/// `hang` before it answers.
struct Helper {
    tool: &'static str,
    hang: Duration,
}

#[async_trait]
impl Provider for Helper {
    fn name(&self) -> &str {
        "helper"
    }

    async fn complete(
        &self,
        request: CompletionRequest,
        _sink: DeltaSink,
    ) -> Result<Completion, ProviderError> {
        let tool_done = request.messages.iter().any(|m| m.role == Role::Tool);
        let message = if tool_done {
            tokio::time::sleep(self.hang).await;
            Message::assistant("All finished.", Vec::new())
        } else {
            Message::assistant(
                "Looked at the first file; checking the next.",
                vec![ToolCall {
                    id: "c1".into(),
                    name: self.tool.into(),
                    arguments: json!({}),
                }],
            )
        };
        let stop = if message.tool_calls.is_empty() {
            StopReason::EndTurn
        } else {
            StopReason::ToolUse
        };
        Ok(Completion {
            message,
            usage: Usage::default(),
            stop,
        })
    }
}

/// A read that returns at once; a write that needs approval.
struct Fake {
    name: &'static str,
    approval: bool,
}

#[async_trait]
impl Tool for Fake {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: self.name.into(),
            description: "fake".into(),
            parameters: json!({"type": "object"}),
            needs_approval: self.approval,
        }
    }

    async fn run(
        &self,
        _args: serde_json::Value,
        _ctx: &ToolContext,
    ) -> Result<ToolOutput, ToolError> {
        Ok(ToolOutput::ok("ok"))
    }
}

/// Approves after `delay` (a person taking their time).
struct SlowYes(Duration);

#[async_trait]
impl Approver for SlowYes {
    async fn ask(&self, _prompt: &ApprovalPrompt) -> Decision {
        tokio::time::sleep(self.0).await;
        Decision::Allow
    }
}

fn task(provider: Helper, approver: SlowYes, stall: Duration) -> TaskTool {
    let tools: Arc<dyn Toolbox> = Arc::new(
        casper_core::tool::Registry::new()
            .with(Fake {
                name: "look",
                approval: false,
            })
            .with(Fake {
                name: "change",
                approval: true,
            }),
    );
    TaskTool::new(Arc::new(provider), tools, Arc::new(approver), "m", "system")
        .with_stall(Some(stall))
}

#[tokio::test]
async fn a_silent_helper_is_stopped_with_a_structured_stalled_result() {
    let tool = task(
        Helper {
            tool: "look",
            hang: Duration::from_secs(60),
        },
        SlowYes(Duration::ZERO),
        Duration::from_millis(400),
    );
    let started = Instant::now();
    let out = tool
        .run(json!({"task": "inspect"}), &ToolContext::new("/work"))
        .await
        .unwrap();
    assert!(started.elapsed() < Duration::from_secs(20), "stopped");
    assert!(!out.is_error, "{}", out.content);
    assert!(out.content.contains("stalled:"), "{}", out.content);
    assert!(
        out.content.contains("\"status\":\"stalled\""),
        "{}",
        out.content
    );
    assert!(
        out.content
            .contains("Looked at the first file; checking the next."),
        "{}",
        out.content
    );
    assert!(
        out.content.contains("Tools it called: look"),
        "{}",
        out.content
    );
}

#[tokio::test]
async fn waiting_for_an_approval_is_not_a_stall_and_progress_resets_the_clock() {
    // The person takes three stall periods to approve; then the helper
    // answers quickly.
    let tool = task(
        Helper {
            tool: "change",
            hang: Duration::from_millis(50),
        },
        SlowYes(Duration::from_millis(900)),
        Duration::from_millis(300),
    );
    let out = tool
        .run(json!({"task": "change it"}), &ToolContext::new("/work"))
        .await
        .unwrap();
    assert!(!out.content.contains("stalled"), "{}", out.content);
    assert!(out.content.contains("All finished."), "{}", out.content);
}

#[tokio::test]
async fn without_a_stall_limit_a_slow_helper_finishes() {
    let tool = task(
        Helper {
            tool: "look",
            hang: Duration::from_millis(600),
        },
        SlowYes(Duration::ZERO),
        Duration::from_millis(200),
    )
    .with_stall(None);
    let out = tool
        .run(json!({"task": "inspect"}), &ToolContext::new("/work"))
        .await
        .unwrap();
    assert!(out.content.contains("All finished."), "{}", out.content);
}
