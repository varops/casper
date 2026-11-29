//! Provider notices (a fallback answered) reach the client once per turn,
//! and every request of a turn carries the same turn id.

use async_trait::async_trait;
use casper_core::{
    Agent, AgentEvent, AlwaysAllow, Completion, CompletionRequest, Delta, DeltaSink, Message,
    Provider, ProviderError, StopReason, ToolCall, ToolContext, Usage,
};
use std::sync::{Arc, Mutex};

/// Says the same notice on every call; asks for a tool on odd calls.
struct Noisy {
    turns: Arc<Mutex<Vec<Option<u64>>>>,
}

#[async_trait]
impl Provider for Noisy {
    fn name(&self) -> &str {
        "noisy"
    }

    async fn complete(
        &self,
        request: CompletionRequest,
        sink: DeltaSink,
    ) -> Result<Completion, ProviderError> {
        let calls = {
            let mut turns = self.turns.lock().unwrap();
            turns.push(request.turn);
            turns.len()
        };
        let _ = sink.send(Delta::Notice("primary failed; using a fallback".into()));
        let tool_calls = if calls % 2 == 1 {
            vec![ToolCall {
                id: format!("c{calls}"),
                name: "no_such_tool".into(),
                arguments: serde_json::json!({}),
            }]
        } else {
            Vec::new()
        };
        Ok(Completion {
            message: Message::assistant("done", tool_calls),
            usage: Usage::default(),
            stop: StopReason::EndTurn,
        })
    }
}

#[tokio::test]
async fn a_notice_is_said_once_per_turn_and_turn_ids_hold_for_the_turn() {
    let turns = Arc::new(Mutex::new(Vec::new()));
    let mut agent = Agent::new(
        Noisy {
            turns: turns.clone(),
        },
        casper_core::tool::Registry::new(),
        AlwaysAllow,
        "m",
        "system",
        ToolContext::new(std::env::temp_dir()),
    )
    .with_conversation("s-1");

    for _ in 0..2 {
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        agent.run("hello", Some(tx)).await.unwrap();
        let mut notices = Vec::new();
        while let Ok(event) = rx.try_recv() {
            if let AgentEvent::ProviderNotice { message } = event {
                notices.push(message);
            }
        }
        assert_eq!(notices, ["primary failed; using a fallback"]);
    }

    let turns = turns.lock().unwrap().clone();
    assert_eq!(turns.len(), 4, "two requests per turn");
    assert!(turns.iter().all(Option::is_some));
    assert_eq!(turns[0], turns[1], "one id for the whole turn");
    assert_eq!(turns[2], turns[3]);
    assert_ne!(turns[0], turns[2], "a new turn gets a new id");
}
