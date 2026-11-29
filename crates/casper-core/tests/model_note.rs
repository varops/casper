//! The model is told which model it runs on, so "which model are you?" has
//! a true answer on every surface.

use async_trait::async_trait;
use casper_core::{
    Agent, AlwaysAllow, Completion, CompletionRequest, DeltaSink, Message, Provider, ProviderError,
    StopReason, ToolContext, Usage,
};
use std::sync::{Arc, Mutex};

struct Capture(Arc<Mutex<String>>);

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
        *self.0.lock().unwrap() = r.messages[0].content.clone();
        Ok(Completion {
            message: Message::assistant("ok", Vec::new()),
            usage: Usage::default(),
            stop: StopReason::EndTurn,
        })
    }
}

#[tokio::test]
async fn the_system_prompt_names_the_model_and_provider() {
    let seen = Arc::new(Mutex::new(String::new()));
    let mut agent = Agent::new(
        Capture(seen.clone()),
        casper_core::tool::Registry::new(),
        AlwaysAllow,
        "deepseek-v4.1-flash",
        "You are Casper.",
        ToolContext::new(std::env::temp_dir()),
    )
    .with_provider_label("opencode-go");
    agent.run("which model are you?", None).await.unwrap();
    let system = seen.lock().unwrap().clone();
    assert!(system.starts_with("You are Casper."), "{system}");
    assert!(
        system.contains("running on the model `deepseek-v4.1-flash` via opencode-go"),
        "{system}"
    );
}
