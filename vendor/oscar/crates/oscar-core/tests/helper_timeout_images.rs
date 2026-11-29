//! A helper past its time limit is stopped and hands back its partial work
//! with a structured note; `images: true` forwards the pictures of the
//! user's message to a helper.

use async_trait::async_trait;
use oscar_core::{
    ApprovalPrompt, Approver, Completion, CompletionRequest, Decision, DeltaSink, ImagePart,
    Message, Provider, ProviderError, Role, StopReason, TaskTool, Tool, ToolCall, ToolContext,
    Toolbox, Usage,
};
use serde_json::json;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// The helper says something, calls a tool, then hangs on its next
/// request; it records the images each request carried.
struct Slow {
    images: Mutex<Vec<usize>>,
}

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
        let pictures: usize = request.messages.iter().map(|m| m.images.len()).sum();
        self.images.lock().unwrap().push(pictures);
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
    fn spec(&self) -> oscar_core::ToolSpec {
        oscar_core::ToolSpec {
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
    ) -> Result<oscar_core::ToolOutput, oscar_core::ToolError> {
        Ok(oscar_core::ToolOutput::ok("looked"))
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
    let tools: Arc<dyn Toolbox> = Arc::new(oscar_core::tool::Registry::new().with(Look));
    TaskTool::new(provider, tools, Arc::new(Yes), "m", "system")
}

#[tokio::test]
async fn a_helper_past_its_time_limit_returns_its_partial_work() {
    let provider = Arc::new(Slow {
        images: Mutex::default(),
    });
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

#[tokio::test]
async fn images_reach_a_helper_only_when_asked() {
    let provider = Arc::new(Slow {
        images: Mutex::default(),
    });
    let task = tool(provider.clone());
    let mut ctx = ToolContext::new("/work");
    ctx.images = Arc::new(vec![ImagePart {
        mime: "image/png".into(),
        data: "iVBORw0KGgo=".into(),
        source: Some("screenshot".into()),
    }]);
    task.run(json!({"task": "describe it", "images": true}), &ctx)
        .await
        .unwrap();
    task.run(json!({"task": "describe it"}), &ctx)
        .await
        .unwrap();
    let seen = provider.images.lock().unwrap().clone();
    assert_eq!(seen.first(), Some(&1), "{seen:?}");
    assert_eq!(seen.last(), Some(&0), "{seen:?}");
    assert!(
        task.spec().parameters["properties"]["images"].is_object(),
        "the option is offered"
    );
}
