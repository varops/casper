use async_trait::async_trait;
use casper_core::{Completion, CompletionRequest, Delta, DeltaSink, Provider, ProviderError};
use std::sync::Mutex;

/// Scripted provider for tests and for `casper run --dry-run`.
pub struct Mock {
    script: Mutex<Vec<Completion>>,
    name: String,
}

impl Mock {
    pub fn new(script: Vec<Completion>) -> Self {
        Self {
            script: Mutex::new(script),
            name: "mock".to_string(),
        }
    }

    pub fn text_only(text: impl Into<String>) -> Self {
        Self::new(vec![Completion {
            message: casper_core::Message::assistant(text.into(), Vec::new()),
            usage: Default::default(),
            stop: casper_core::StopReason::EndTurn,
        }])
    }

    pub fn calls_remaining(&self) -> usize {
        self.script.lock().unwrap().len()
    }
}

#[async_trait]
impl Provider for Mock {
    fn name(&self) -> &str {
        &self.name
    }

    async fn complete(
        &self,
        _request: CompletionRequest,
        sink: DeltaSink,
    ) -> Result<Completion, ProviderError> {
        let mut script = self.script.lock().unwrap();
        if script.is_empty() {
            return Err(ProviderError::Transport {
                provider: "mock".into(),
                message: "script exhausted".into(),
            });
        }
        let completion = script.remove(0);
        for chunk in completion.message.content.split_inclusive(' ') {
            let _ = sink.send(Delta::Text(chunk.to_string()));
        }
        Ok(completion)
    }
}
