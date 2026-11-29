use async_trait::async_trait;
use casper_core::{
    AlwaysAllow, CompositeToolbox, Message, StopReason, TaskTool, Tool, ToolContext, ToolError,
    ToolOutput, ToolSpec, Toolbox, Usage,
};
use casper_providers::Mock;
use serde_json::json;
use std::sync::Arc;

fn say(text: &str) -> casper_core::Completion {
    casper_core::Completion {
        message: Message::assistant(text, Vec::new()),
        usage: Usage::default(),
        stop: StopReason::EndTurn,
    }
}

struct Noop;

#[async_trait]
impl Tool for Noop {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "noop".into(),
            description: "does nothing".into(),
            parameters: json!({"type":"object"}),
            needs_approval: false,
        }
    }
    async fn run(&self, _a: serde_json::Value, _c: &ToolContext) -> Result<ToolOutput, ToolError> {
        Ok(ToolOutput::ok("noop"))
    }
}

#[tokio::test]
async fn helper_runs_and_reports() {
    let provider = Arc::new(Mock::new(vec![say("helped with it")]));
    let toolbox = Arc::new(casper_core::tool::Registry::new().with(Noop));
    let tool = TaskTool::new(
        provider.clone(),
        toolbox,
        Arc::new(AlwaysAllow),
        "mock",
        "system",
    );

    let out = tool
        .run(json!({"task":"do the thing"}), &ToolContext::new("/tmp"))
        .await
        .unwrap();
    assert!(out.content.contains("helped with it"), "{}", out.content);
}

#[tokio::test]
async fn helper_cannot_delegate_further() {
    let provider = Arc::new(Mock::new(vec![say("should not run")]));
    let toolbox = Arc::new(casper_core::tool::Registry::new());
    let tool = TaskTool::new(provider, toolbox, Arc::new(AlwaysAllow), "mock", "system");

    let mut ctx = ToolContext::new("/tmp");
    ctx.depth = casper_core::tool::MAX_DELEGATION_DEPTH;
    let err = tool.run(json!({"task":"nested"}), &ctx).await.unwrap_err();
    assert!(format!("{err}").contains("depth"), "{err}");
}

#[tokio::test]
async fn composite_toolbox_dispatches_across_parts() {
    let a: Arc<dyn casper_core::Toolbox> = Arc::new(casper_core::tool::Registry::new().with(Noop));
    let b: Arc<dyn casper_core::Toolbox> = Arc::new(casper_core::tool::Registry::new());
    let composite = CompositeToolbox::new(vec![a, b]);
    assert_eq!(composite.specs().len(), 1);

    let call = casper_core::ToolCall {
        id: "c1".into(),
        name: "noop".into(),
        arguments: json!({}),
    };
    let out = composite
        .execute(&call, &ToolContext::new("/tmp"))
        .await
        .unwrap();
    assert_eq!(out.content, "noop");
}

#[test]
fn child_context_increments_depth() {
    let ctx = ToolContext::new("/tmp");
    assert_eq!(ctx.depth, 0);
    assert_eq!(ctx.child().depth, 1);
}

#[tokio::test]
async fn helper_history_does_not_leak_into_parent() {
    // The helper is a fresh Agent: same provider script, but its own history.
    let provider = Arc::new(Mock::new(vec![say("fresh helper")]));
    let toolbox = Arc::new(casper_core::tool::Registry::new());
    let tool = TaskTool::new(provider, toolbox, Arc::new(AlwaysAllow), "mock", "sys");
    let out = tool
        .run(json!({"task":"independent"}), &ToolContext::new("/tmp"))
        .await
        .unwrap();
    assert!(out.content.contains("fresh helper"));
    assert!(!out.content.contains("assistant"));
}
