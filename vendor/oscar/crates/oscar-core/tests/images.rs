//! Images and attachments through the turn loop: user images, tool-result
//! images, a blind model, an API that refuses images, produced files.

use async_trait::async_trait;
use oscar_core::{
    Agent, AgentEvent, AlwaysAllow, Attachment, Completion, CompletionRequest, DeltaSink,
    ImagePart, Message, Provider, ProviderError, Role, StopReason, Tool, ToolCall, ToolContext,
    ToolError, ToolOutput, ToolSpec, Usage, Vision,
};
use serde_json::json;
use std::sync::{Arc, Mutex};

/// Answers from a script and keeps every request it was sent.
struct Recording {
    script: Mutex<Vec<Result<Completion, ProviderError>>>,
    seen: Arc<Mutex<Vec<CompletionRequest>>>,
}

impl Recording {
    fn new(
        script: Vec<Result<Completion, ProviderError>>,
    ) -> (Self, Arc<Mutex<Vec<CompletionRequest>>>) {
        let seen = Arc::new(Mutex::new(Vec::new()));
        (
            Self {
                script: Mutex::new(script),
                seen: seen.clone(),
            },
            seen,
        )
    }
}

#[async_trait]
impl Provider for Recording {
    fn name(&self) -> &str {
        "recording"
    }

    async fn complete(
        &self,
        request: CompletionRequest,
        _sink: DeltaSink,
    ) -> Result<Completion, ProviderError> {
        self.seen.lock().unwrap().push(request);
        self.script.lock().unwrap().remove(0)
    }
}

/// Returns a screenshot with its text, and a file for the user.
struct Shot;

#[async_trait]
impl Tool for Shot {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "shot".into(),
            description: "take a screenshot".into(),
            parameters: json!({"type": "object"}),
            needs_approval: false,
        }
    }

    async fn run(
        &self,
        _args: serde_json::Value,
        ctx: &ToolContext,
    ) -> Result<ToolOutput, ToolError> {
        let mut out = ToolOutput::ok(format!("saved shot.png (vision {:?})", ctx.vision))
            .with_attachment(Attachment {
                path: "audio/1.mp3".into(),
                mime: "audio/mpeg".into(),
            });
        if ctx.vision.sends_images() {
            out = out.with_image(png("shot.png"));
        }
        Ok(out)
    }
}

fn png(name: &str) -> ImagePart {
    ImagePart::new("image/png", "iVBORw0KGgo=").with_source(name)
}

fn call_shot() -> Result<Completion, ProviderError> {
    Ok(Completion {
        message: Message::assistant(
            "",
            vec![ToolCall {
                id: "c1".into(),
                name: "shot".into(),
                arguments: json!({}),
            }],
        ),
        usage: Usage::default(),
        stop: StopReason::ToolUse,
    })
}

fn say(text: &str) -> Result<Completion, ProviderError> {
    Ok(Completion {
        message: Message::assistant(text, Vec::new()),
        usage: Usage::default(),
        stop: StopReason::EndTurn,
    })
}

fn agent(
    provider: Recording,
    vision: Vision,
) -> Agent<Recording, oscar_core::tool::Registry, AlwaysAllow> {
    agent_for("m", provider, vision)
}

/// Refusals are remembered per model for the process, so tests that make a
/// model refuse use their own model name.
fn agent_for(
    model: &str,
    provider: Recording,
    vision: Vision,
) -> Agent<Recording, oscar_core::tool::Registry, AlwaysAllow> {
    Agent::new(
        provider,
        oscar_core::tool::Registry::new().with(Shot),
        AlwaysAllow,
        model,
        "system",
        ToolContext::new(std::env::temp_dir()).with_vision(vision),
    )
}

#[tokio::test]
async fn user_and_tool_images_reach_the_provider_and_attachments_are_reported() {
    let (provider, seen) = Recording::new(vec![call_shot(), say("a cat")]);
    let mut agent = agent(provider, Vision::Unknown);
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let outcome = agent
        .run_with("what is this?", vec![png("cat.png")], Some(tx))
        .await
        .unwrap();
    assert_eq!(outcome.text, "a cat");

    let seen = seen.lock().unwrap();
    // First request: the user's image on the user message.
    let user = seen[0]
        .messages
        .iter()
        .find(|m| m.role == Role::User)
        .unwrap();
    assert_eq!(user.images, vec![png("cat.png")]);
    // Second request: the screenshot rides on the tool message.
    let tool = seen[1]
        .messages
        .iter()
        .find(|m| m.role == Role::Tool)
        .unwrap();
    assert_eq!(tool.images, vec![png("shot.png")]);
    // The history keeps both (it is what gets recorded).
    assert_eq!(outcome.messages[0].images.len(), 1);
    assert_eq!(outcome.messages[2].images.len(), 1);

    assert_eq!(
        outcome.attachments,
        vec![Attachment {
            path: "audio/1.mp3".into(),
            mime: "audio/mpeg".into()
        }]
    );
    let mut announced = false;
    while let Ok(event) = rx.try_recv() {
        if let AgentEvent::Attachment { tool, path, mime } = event {
            assert_eq!((tool.as_str(), mime.as_str()), ("shot", "audio/mpeg"));
            assert_eq!(path, std::path::PathBuf::from("audio/1.mp3"));
            announced = true;
        }
    }
    assert!(announced, "an Attachment event was emitted");
}

#[tokio::test]
async fn a_blind_model_gets_notes_instead_of_images() {
    let (provider, seen) = Recording::new(vec![call_shot(), say("ok")]);
    let mut agent = agent(provider, Vision::No);
    agent
        .run_with("what is this?", vec![png("cat.png")], None)
        .await
        .unwrap();
    let seen = seen.lock().unwrap();
    for request in seen.iter() {
        assert!(request.messages.iter().all(|m| m.images.is_empty()));
    }
    let user = seen[0]
        .messages
        .iter()
        .find(|m| m.role == Role::User)
        .unwrap();
    assert!(
        user.content
            .contains("[image cat.png: not shown: the current model cannot see images]"),
        "{}",
        user.content
    );
    // The tool saw the context and left its image out itself.
    let tool = seen[1]
        .messages
        .iter()
        .find(|m| m.role == Role::Tool)
        .unwrap();
    assert!(tool.content.contains("vision No"), "{}", tool.content);
}

#[tokio::test]
async fn an_api_that_refuses_images_gets_the_request_again_without_them() {
    let refusal = ProviderError::http(
        "p",
        400,
        r#"{"error":{"message":"model does not support image input"}}"#,
    );
    let (provider, seen) = Recording::new(vec![Err(refusal), call_shot(), say("no pictures")]);
    let mut agent = agent_for("refuser", provider, Vision::Unknown);
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let outcome = agent
        .run_with("what is this?", vec![png("cat.png")], Some(tx))
        .await
        .unwrap();
    assert_eq!(outcome.text, "no pictures");

    let seen = seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 3);
    assert!(!seen[0].messages.iter().all(|m| m.images.is_empty()));
    // The retry and every later request go without images, and tools are
    // told the model is blind.
    for request in &seen[1..] {
        assert!(request.messages.iter().all(|m| m.images.is_empty()));
    }
    let tool = seen[2]
        .messages
        .iter()
        .find(|m| m.role == Role::Tool)
        .unwrap();
    assert!(tool.content.contains("vision No"), "{}", tool.content);

    let refused: Vec<String> = std::iter::from_fn(|| rx.try_recv().ok())
        .filter_map(|e| match e {
            AgentEvent::ImagesRefused { error } => Some(error),
            _ => None,
        })
        .collect();
    assert_eq!(refused.len(), 1);
    assert!(refused[0].contains("image input"), "{}", refused[0]);

    // A new agent for the same model (a gateway builds one per message)
    // does not try again; one the user vouched for still does.
    let (provider, seen) = Recording::new(vec![say("still none")]);
    let mut fresh = agent_for("refuser", provider, Vision::Unknown);
    fresh
        .run_with("and this?", vec![png("dog.png")], None)
        .await
        .unwrap();
    assert!(
        seen.lock().unwrap()[0]
            .messages
            .iter()
            .all(|m| m.images.is_empty())
    );
    let (provider, seen) = Recording::new(vec![say("looking")]);
    let mut vouched = agent_for("refuser", provider, Vision::Yes);
    vouched
        .run_with("and this?", vec![png("dog.png")], None)
        .await
        .unwrap();
    assert!(
        seen.lock().unwrap()[0]
            .messages
            .iter()
            .any(|m| !m.images.is_empty())
    );
}

#[tokio::test]
async fn other_errors_are_not_retried() {
    let error = ProviderError::http("p", 400, "context length exceeded");
    let (provider, seen) = Recording::new(vec![Err(error)]);
    let mut agent = agent(provider, Vision::Unknown);
    let err = agent
        .run_with("what is this?", vec![png("cat.png")], None)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("context length"), "{err}");
    assert_eq!(seen.lock().unwrap().len(), 1);
}
