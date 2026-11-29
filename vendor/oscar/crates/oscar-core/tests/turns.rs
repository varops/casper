//! Turn ids (what automatic checkpoints key on) and context attached to a
//! user message without changing what is recorded.

use async_trait::async_trait;
use oscar_core::{
    Agent, AlwaysAllow, Completion, CompletionRequest, DeltaSink, Message, Provider, ProviderError,
    Recorder, StopReason, Tool, ToolCall, ToolContext, ToolError, ToolOutput, ToolSpec, Usage,
};
use serde_json::json;
use std::sync::{Arc, Mutex};

/// Records the turn of every call it gets.
#[derive(Clone, Default)]
struct TurnSpy {
    turns: Arc<Mutex<Vec<u64>>>,
}

#[async_trait]
impl Tool for TurnSpy {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "spy".into(),
            description: "records the turn".into(),
            parameters: json!({"type": "object"}),
            needs_approval: false,
        }
    }

    async fn run(
        &self,
        _args: serde_json::Value,
        ctx: &ToolContext,
    ) -> Result<ToolOutput, ToolError> {
        self.turns.lock().unwrap().push(ctx.turn);
        Ok(ToolOutput::ok("noted"))
    }
}

/// Calls `spy` twice, then answers; remembers the user messages it saw.
#[derive(Clone, Default)]
struct Script {
    seen: Arc<Mutex<Vec<String>>>,
}

#[async_trait]
impl Provider for Script {
    fn name(&self) -> &str {
        "script"
    }

    async fn complete(
        &self,
        request: CompletionRequest,
        _sink: DeltaSink,
    ) -> Result<Completion, ProviderError> {
        let calls_so_far = request
            .messages
            .iter()
            .rev()
            .take_while(|m| m.role != oscar_core::Role::User)
            .filter(|m| m.role == oscar_core::Role::Tool)
            .count();
        if calls_so_far == 0
            && let Some(user) = request
                .messages
                .iter()
                .rev()
                .find(|m| m.role == oscar_core::Role::User)
        {
            self.seen.lock().unwrap().push(user.content.clone());
        }
        let message = if calls_so_far < 2 {
            Message::assistant(
                "",
                vec![ToolCall {
                    id: format!("c{calls_so_far}"),
                    name: "spy".into(),
                    arguments: json!({"n": calls_so_far}),
                }],
            )
        } else {
            Message::assistant("done", Vec::new())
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

#[derive(Clone, Default)]
struct Kept(Arc<Mutex<Vec<String>>>);

impl Recorder for Kept {
    fn record(&self, msg: &Message) {
        if msg.role == oscar_core::Role::User {
            self.0.lock().unwrap().push(msg.content.clone());
        }
    }
}

#[tokio::test]
async fn each_run_is_one_turn_and_helpers_keep_their_parents() {
    let spy = TurnSpy::default();
    let registry = oscar_core::tool::Registry::new().with(spy.clone());
    let mut agent = Agent::new(
        Script::default(),
        registry,
        AlwaysAllow,
        "m",
        "system",
        ToolContext::new("/tmp"),
    );
    agent.run("first", None).await.unwrap();
    agent.run("second", None).await.unwrap();
    let turns = spy.turns.lock().unwrap().clone();
    assert_eq!(turns.len(), 4);
    assert!(turns.iter().all(|t| *t != 0), "{turns:?}");
    assert_eq!(turns[0], turns[1], "one turn per run: {turns:?}");
    assert_eq!(turns[2], turns[3], "{turns:?}");
    assert_ne!(turns[0], turns[2], "a new run is a new turn");

    // A helper (depth 1) runs inside the turn it was given.
    let helper_spy = TurnSpy::default();
    let mut parent = ToolContext::new("/tmp");
    parent.turn = 4242;
    let mut helper = Agent::new(
        Script::default(),
        oscar_core::tool::Registry::new().with(helper_spy.clone()),
        AlwaysAllow,
        "m",
        "system",
        parent.child(),
    );
    helper.run("help", None).await.unwrap();
    assert_eq!(*helper_spy.turns.lock().unwrap(), vec![4242, 4242]);
}

#[tokio::test]
async fn attached_context_reaches_the_model_but_not_the_record() {
    let script = Script::default();
    let kept = Kept::default();
    let mut agent = Agent::new(
        script.clone(),
        oscar_core::tool::Registry::new().with(TurnSpy::default()),
        AlwaysAllow,
        "m",
        "system",
        ToolContext::new("/tmp"),
    )
    .with_recorder(Box::new(kept.clone()));
    agent
        .run_with_context(
            "explain @a.rs",
            Some("[Attached by Oscar]\n=== file a.rs ===\nfn a() {}"),
            Vec::new(),
            None,
        )
        .await
        .unwrap();
    let seen = script.seen.lock().unwrap().clone();
    assert_eq!(
        seen,
        vec!["explain @a.rs\n\n[Attached by Oscar]\n=== file a.rs ===\nfn a() {}".to_string()]
    );
    assert_eq!(*kept.0.lock().unwrap(), vec!["explain @a.rs".to_string()]);

    // No context: the message goes as typed.
    agent
        .run_with_context("plain", None, Vec::new(), None)
        .await
        .unwrap();
    assert_eq!(script.seen.lock().unwrap().last().unwrap(), "plain");
}
