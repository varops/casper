//! A helper past its time limit is stopped and hands back its partial work
//! with a structured note. Helpers no longer accept image inputs.

use async_trait::async_trait;
use casper_core::{
    ApprovalPrompt, Approver, Completion, CompletionRequest, Decision, DeltaSink, Message,
    Provider, ProviderError, Role, StopReason, TaskTool, Tool, ToolCall, ToolContext, Toolbox,
    Usage,
};
use serde_json::json;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// The helper says something, calls a tool, then hangs on its next
/// request.
struct Slow;

#[async_trait]
impl Provider for Slow {
    fn name(&self) -> &str {
        "slow"
    }

    async fn complete(
        &self,
        request: CompletionRequest,
        _sink: DeltaSink,
    ) -> Result<Completion, ProviderError> {
        let user = request
            .messages
            .iter()
            .find(|m| m.role == Role::User)
            .map(|m| m.content.clone())
            .unwrap_or_default();
        let tool_done = request.messages.iter().any(|m| m.role == Role::Tool);
        let message = if user.contains("hang") && tool_done {
            tokio::time::sleep(Duration::from_secs(60)).await;
            Message::assistant("never", Vec::new())
        } else if user.contains("hang") {
            Message::assistant(
                "Checked the first half: all good so far.",
                vec![ToolCall {
                    id: "c1".into(),
                    name: "look".into(),
                    arguments: json!({}),
                }],
            )
        } else {
            Message::assistant("seen", Vec::new())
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

struct Look;

#[async_trait]
impl Tool for Look {
    fn spec(&self) -> casper_core::ToolSpec {
        casper_core::ToolSpec {
            name: "look".into(),
            description: "look".into(),
            parameters: json!({"type": "object"}),
            needs_approval: false,
        }
    }

    async fn run(
        &self,
        _args: serde_json::Value,
        _ctx: &ToolContext,
    ) -> Result<casper_core::ToolOutput, casper_core::ToolError> {
        Ok(casper_core::ToolOutput::ok("looked"))
    }
}

struct Yes;

#[async_trait]
impl Approver for Yes {
    async fn ask(&self, _prompt: &ApprovalPrompt) -> Decision {
        Decision::Allow
    }
}

fn tool(provider: Arc<Slow>) -> TaskTool {
    let tools: Arc<dyn Toolbox> = Arc::new(casper_core::tool::Registry::new().with(Look));
    TaskTool::new(provider, tools, Arc::new(Yes), "m", "system")
}

#[tokio::test]
async fn a_helper_past_its_time_limit_returns_its_partial_work() {
    let provider = Arc::new(Slow);
    let task = tool(provider).with_timeout(Some(Duration::from_millis(1500)));
    let started = Instant::now();
    let out = task
        .run(
            json!({"task": "hang after a step"}),
            &ToolContext::new("/work"),
        )
        .await
        .unwrap();
    assert!(
        started.elapsed() < Duration::from_secs(20),
        "it was stopped"
    );
    assert!(!out.is_error, "{}", out.content);
    assert!(out.content.contains("timeout:"), "{}", out.content);
    assert!(
        out.content.contains("\"status\":\"timeout\""),
        "{}",
        out.content
    );
    assert!(
        out.content
            .contains("Checked the first half: all good so far."),
        "{}",
        out.content
    );
    assert!(
        out.content.contains("Tools it called: look"),
        "{}",
        out.content
    );
}

#[test]
fn helpers_do_not_offer_or_accept_image_inputs() {
    let task = tool(Arc::new(Slow));
    let spec = task.spec();
    assert!(spec.parameters["properties"].get("images").is_none());
    for args in [
        json!({"task": "describe it", "images": true}),
        json!({"tasks": [{"task": "describe it", "images": true}]}),
    ] {
        assert!(casper_core::schema::validate(&args, &spec.parameters).is_err());
    }
}
