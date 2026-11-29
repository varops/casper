//! Tool search through the agent loop: the first request lists the core
//! tools and `tool_search`, a found tool is listed in the next request, and
//! calling it goes through the same approval as always.

use async_trait::async_trait;
use casper_core::{
    Agent, Approver, Completion, CompletionRequest, Decision, DeltaSink, Message, Provider,
    ProviderError, StopReason, Tool, ToolCall, ToolContext, ToolError, ToolOutput, ToolSearch,
    ToolSpec, Usage,
};
use std::sync::{Arc, Mutex};

struct Fake(&'static str, &'static str, bool);

#[async_trait]
impl Tool for Fake {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: self.0.into(),
            description: self.1.into(),
            parameters: serde_json::json!({"type": "object", "properties": {}}),
            needs_approval: self.2,
        }
    }

    async fn run(&self, _: serde_json::Value, _: &ToolContext) -> Result<ToolOutput, ToolError> {
        Ok(ToolOutput::ok(format!("{} ran", self.0)))
    }
}

/// Replies in order and keeps every request.
struct Scripted {
    replies: Mutex<Vec<Message>>,
    seen: Arc<Mutex<Vec<CompletionRequest>>>,
}

#[async_trait]
impl Provider for Scripted {
    fn name(&self) -> &str {
        "scripted"
    }

    async fn complete(
        &self,
        request: CompletionRequest,
        _sink: DeltaSink,
    ) -> Result<Completion, ProviderError> {
        self.seen.lock().unwrap().push(request);
        let message = self.replies.lock().unwrap().remove(0);
        Ok(Completion {
            message,
            usage: Usage::default(),
            stop: StopReason::EndTurn,
        })
    }
}

#[derive(Default)]
struct Asked(Mutex<Vec<String>>);

#[async_trait]
impl Approver for Asked {
    async fn ask(&self, prompt: &casper_core::ApprovalPrompt) -> Decision {
        self.0.lock().unwrap().push(prompt.tool.clone());
        Decision::Allow
    }
}

fn call(id: &str, name: &str, args: serde_json::Value) -> Message {
    Message::assistant(
        String::new(),
        vec![ToolCall {
            id: id.into(),
            name: name.into(),
            arguments: args,
        }],
    )
}

fn names(request: &CompletionRequest) -> Vec<String> {
    request.tools.iter().map(|t| t.name.clone()).collect()
}

#[tokio::test]
async fn a_found_tool_is_listed_next_and_still_asks_for_approval() {
    let registry = casper_core::tool::Registry::new()
        .with(Fake("read_file", "Read a file.", false))
        .with(Fake(
            "mcp_tracker_open_ticket",
            "Open a ticket in the issue tracker.",
            true,
        ))
        .with(Fake("mcp_tracker_close_ticket", "Close a ticket.", true))
        .with(Fake("mcp_weather_forecast", "The weather forecast.", false));
    let toolbox = Arc::new(ToolSearch::new(
        Arc::new(registry),
        casper_core::CORE_TOOLS.iter().copied(),
    ));
    let seen = Arc::new(Mutex::new(Vec::new()));
    let provider = Scripted {
        replies: Mutex::new(vec![
            call(
                "c1",
                "tool_search",
                serde_json::json!({"query": "open a ticket"}),
            ),
            call("c2", "mcp_tracker_open_ticket", serde_json::json!({})),
            Message::assistant("done".to_string(), Vec::new()),
        ]),
        seen: seen.clone(),
    };
    let approver = Arc::new(Asked::default());
    let mut agent = Agent::new(
        provider,
        toolbox,
        approver.clone(),
        "m",
        "You are a test.",
        ToolContext::new("/tmp"),
    );
    let outcome = agent.run("open a ticket for me", None).await.unwrap();
    assert_eq!(outcome.text, "done");

    let requests = seen.lock().unwrap();
    assert_eq!(names(&requests[0]), vec!["read_file", "tool_search"]);
    let system = &requests[0].messages[0].content;
    assert!(system.contains("call `tool_search`"), "{system}");
    assert!(
        names(&requests[1]).contains(&"mcp_tracker_open_ticket".to_string()),
        "found tools are listed from the next request"
    );
    assert!(!names(&requests[1]).contains(&"mcp_weather_forecast".to_string()));
    // The found tool asked, exactly as it would when listed from the start;
    // the search itself did not.
    assert_eq!(*approver.0.lock().unwrap(), vec!["mcp_tracker_open_ticket"]);
    let result = outcome
        .messages
        .iter()
        .find(|m| m.content.contains("mcp_tracker_open_ticket ran"));
    assert!(result.is_some());
}
