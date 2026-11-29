//! A reused agent keeps the conversation between turns.

use async_trait::async_trait;
use casper_core::{
    Agent, AlwaysAllow, Completion, CompletionRequest, DeltaSink, Message, Provider, ProviderError,
    StopReason, ToolContext, Usage,
};
use std::sync::{Arc, Mutex};

struct Capture(Arc<Mutex<Vec<usize>>>);

#[async_trait]
impl Provider for Capture {
    fn name(&self) -> &str {
        "capture"
    }
    async fn complete(
        &self,
        r: CompletionRequest,
        _s: DeltaSink,
    ) -> Result<Completion, ProviderError> {
        self.0.lock().unwrap().push(r.messages.len());
        Ok(Completion {
            message: Message::assistant("ok", Vec::new()),
            usage: Usage::default(),
            stop: StopReason::EndTurn,
        })
    }
}

#[tokio::test]
async fn the_second_turn_sees_the_first() {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let mut agent = Agent::new(
        Capture(seen.clone()),
        casper_core::tool::Registry::new(),
        AlwaysAllow,
        "m",
        "system",
        ToolContext::new(std::env::temp_dir()),
    );
    agent.run("first", None).await.unwrap();
    agent.run("second", None).await.unwrap();
    let seen = seen.lock().unwrap();
    // system + user  /  system + user + assistant + user
    assert_eq!(
        *seen,
        vec![2, 4],
        "the second request must carry the first turn"
    );
}
