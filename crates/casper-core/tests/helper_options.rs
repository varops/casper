//! Helper options: a subset of tools, structured answers, other models,
//! worktrees; and the gate's use of the approver's rules and context.

use async_trait::async_trait;
use casper_core::{
    Agent, ApprovalPrompt, Approver, Completion, CompletionRequest, Decision, DeltaSink,
    HelperPlace, HelperPlaces, HelperRoute, HelperRouter, Message, Provider, ProviderError, Role,
    StopReason, TaskTool, Tool, ToolCall, ToolContext, ToolError, ToolOutput, ToolSpec, Toolbox,
    Usage,
};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

type Script = Box<dyn Fn(&CompletionRequest) -> Message + Send + Sync>;

/// A provider that answers with `script` and records what it was asked:
/// the model, the tools offered and the first user message.
struct Scripted {
    name: &'static str,
    script: Script,
    seen: Mutex<Vec<(String, Vec<String>, String)>>,
}

impl Scripted {
    fn new(name: &'static str, script: Script) -> Arc<Self> {
        Arc::new(Self {
            name,
            script,
            seen: Mutex::default(),
        })
    }

    fn seen(&self) -> Vec<(String, Vec<String>, String)> {
        self.seen.lock().unwrap().clone()
    }
}

fn user_text(request: &CompletionRequest) -> String {
    request
        .messages
        .iter()
        .find(|m| m.role == Role::User)
        .map(|m| m.content.clone())
        .unwrap_or_default()
}

fn last_tool(request: &CompletionRequest) -> Option<String> {
    match request.messages.last() {
        Some(m) if m.role == Role::Tool => Some(m.content.clone()),
        _ => None,
    }
}

fn last_user(request: &CompletionRequest) -> String {
    request
        .messages
        .iter()
        .rev()
        .find(|m| m.role == Role::User)
        .map(|m| m.content.clone())
        .unwrap_or_default()
}

#[async_trait]
impl Provider for Scripted {
    fn name(&self) -> &str {
        self.name
    }

    async fn complete(
        &self,
        request: CompletionRequest,
        _sink: DeltaSink,
    ) -> Result<Completion, ProviderError> {
        self.seen.lock().unwrap().push((
            request.model.clone(),
            request.tools.iter().map(|t| t.name.clone()).collect(),
            user_text(&request),
        ));
        let message = (self.script)(&request);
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

fn call(name: &str, arguments: Value) -> Message {
    Message::assistant(
        "",
        vec![ToolCall {
            id: format!("call-{name}"),
            name: name.into(),
            arguments,
        }],
    )
}

fn say(text: impl Into<String>) -> Message {
    Message::assistant(text, Vec::new())
}

/// A tool that says where it ran.
struct Named {
    name: &'static str,
    approval: bool,
}

#[async_trait]
impl Tool for Named {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: self.name.into(),
            description: self.name.into(),
            parameters: json!({"type": "object"}),
            needs_approval: self.approval,
        }
    }

    async fn run(&self, _args: Value, ctx: &ToolContext) -> Result<ToolOutput, ToolError> {
        Ok(ToolOutput::ok(format!(
            "{} ran in {}",
            self.name,
            ctx.workspace.display()
        )))
    }
}

fn base() -> Arc<dyn Toolbox> {
    Arc::new(
        casper_core::tool::Registry::new()
            .with(Named {
                name: "read_note",
                approval: false,
            })
            .with(Named {
                name: "write_note",
                approval: true,
            })
            .with(Named {
                name: "web_get",
                approval: false,
            }),
    )
}

struct Yes;

#[async_trait]
impl Approver for Yes {
    async fn ask(&self, _prompt: &ApprovalPrompt) -> Decision {
        Decision::Allow
    }
}

fn ctx() -> ToolContext {
    ToolContext::new("/work")
}

fn done() -> Script {
    Box::new(|r| match last_tool(r) {
        Some(result) => say(format!("relayed: {result}")),
        None => say("done"),
    })
}

#[tokio::test]
async fn a_helper_gets_only_the_tools_named_never_more() {
    let provider = Scripted::new("p", done());
    let tool = TaskTool::new(provider.clone(), base(), Arc::new(Yes), "m", "sys").with_tool_groups(
        Arc::new(|name: &str| {
            if name.starts_with("web") {
                "web"
            } else {
                "notes"
            }
            .to_string()
        }),
    );

    tool.run(json!({"task": "a", "tools": ["read_note"]}), &ctx())
        .await
        .unwrap();
    tool.run(json!({"task": "b", "tools": ["read_*"]}), &ctx())
        .await
        .unwrap();
    tool.run(json!({"task": "c", "tools": ["notes"]}), &ctx())
        .await
        .unwrap();
    tool.run(json!({"task": "d"}), &ctx()).await.unwrap();
    let seen = provider.seen();
    let offered = |i: usize| {
        let mut t = seen[i].1.clone();
        t.sort();
        t
    };
    assert_eq!(offered(0), vec!["read_note"]);
    assert_eq!(offered(1), vec!["read_note"]);
    assert_eq!(offered(2), vec!["read_note", "write_note"]);
    assert_eq!(offered(3), vec!["read_note", "web_get", "write_note"]);

    // Something the caller does not have is refused before anything runs.
    let err = tool
        .run(json!({"task": "e", "tools": ["bash"]}), &ctx())
        .await
        .unwrap_err();
    assert!(err.to_string().contains("not one of your tools"), "{err}");
    let err = tool
        .run(json!({"task": "e", "tools": []}), &ctx())
        .await
        .unwrap_err();
    assert!(err.to_string().contains("empty"), "{err}");
}

#[tokio::test]
async fn a_narrowed_helper_cannot_give_its_own_helpers_more() {
    // The helper (asked "delegate") passes work on; the leaf reports the
    // tools it was offered.
    let provider = Scripted::new(
        "p",
        Box::new(|r| {
            if let Some(result) = last_tool(r) {
                return say(format!("relayed: {result}"));
            }
            if user_text(r) == "delegate" {
                return call("task", json!({"task": "leaf"}));
            }
            let mut tools: Vec<String> = r.tools.iter().map(|t| t.name.clone()).collect();
            tools.sort();
            say(format!("leaf tools: {}", tools.join(",")))
        }),
    );
    let tool = TaskTool::new(provider.clone(), base(), Arc::new(Yes), "m", "sys").with_max_depth(2);
    let out = tool
        .run(
            json!({"task": "delegate", "tools": ["read_note", "task"]}),
            &ctx(),
        )
        .await
        .unwrap();
    assert!(
        out.content.contains("leaf tools: read_note"),
        "{}",
        out.content
    );
    // Without `task` in the list the helper cannot delegate at all.
    tool.run(json!({"task": "plain", "tools": ["read_note"]}), &ctx())
        .await
        .unwrap();
    let plain = provider
        .seen()
        .into_iter()
        .find(|(_, _, input)| input == "plain")
        .unwrap();
    assert_eq!(plain.1, vec!["read_note"]);
}

#[tokio::test]
async fn structured_answers_are_checked_retried_once_and_noted() {
    let schema = json!({
        "type": "object",
        "properties": {"ok": {"type": "boolean"}, "files": {"type": "array", "items": {"type": "string"}}},
        "required": ["ok"]
    });
    // First answer is prose; after the retry message, JSON.
    let provider = Scripted::new(
        "p",
        Box::new(|r| {
            if last_user(r).contains("does not match the required JSON schema") {
                say("```json\n{\"ok\": true, \"files\": [\"a.rs\"]}\n```")
            } else {
                say("All good, I checked it.")
            }
        }),
    );
    let tool = TaskTool::new(provider.clone(), base(), Arc::new(Yes), "m", "sys");
    let out = tool
        .run(json!({"task": "check", "output_schema": schema}), &ctx())
        .await
        .unwrap();
    assert!(out.content.contains("\"ok\": true"), "{}", out.content);
    assert!(out.content.contains("(2 turns"), "{}", out.content);
    assert!(!out.content.contains("does not match"), "{}", out.content);
    // The helper was told the schema up front.
    assert_eq!(provider.seen().len(), 2);

    // Wrong twice: handed back as it is, with a note.
    let stubborn = Scripted::new("p", Box::new(|_| say("{\"ok\": \"yes\"}")));
    let tool = TaskTool::new(stubborn, base(), Arc::new(Yes), "m", "sys");
    let out = tool
        .run(json!({"task": "check", "output_schema": schema}), &ctx())
        .await
        .unwrap();
    assert!(
        out.content.contains("still does not match output_schema"),
        "{}",
        out.content
    );
    assert!(out.content.contains("{\"ok\": \"yes\"}"), "{}", out.content);

    // Right the first time: no retry.
    let good = Scripted::new("p", Box::new(|_| say("{\"ok\": false}")));
    let tool = TaskTool::new(good.clone(), base(), Arc::new(Yes), "m", "sys");
    let out = tool
        .run(json!({"task": "check", "output_schema": schema}), &ctx())
        .await
        .unwrap();
    assert!(out.content.contains("\"ok\": false"), "{}", out.content);
    assert_eq!(good.seen().len(), 1);
}

struct Router {
    cheap: Arc<Scripted>,
}

impl HelperRouter for Router {
    fn choices(&self) -> Vec<String> {
        vec!["cheap".into()]
    }

    fn kinds(&self) -> Vec<String> {
        vec!["review".into()]
    }

    fn route(
        &self,
        model: Option<&str>,
        kind: Option<&str>,
    ) -> Result<Option<HelperRoute>, String> {
        if model == Some("cheap") || kind == Some("review") {
            Ok(Some(HelperRoute {
                provider: self.cheap.clone(),
                model: "cheap-model".into(),
                label: "alt:cheap-model".into(),
                call: None,
            }))
        } else {
            Ok(None)
        }
    }
}

#[tokio::test]
async fn helpers_run_on_the_routed_model_and_only_allowed_names_are_accepted() {
    let main = Scripted::new("main", done());
    let cheap = Scripted::new("cheap", done());
    let tool = TaskTool::new(main.clone(), base(), Arc::new(Yes), "big-model", "sys").with_router(
        Arc::new(Router {
            cheap: cheap.clone(),
        }),
    );
    let spec = tool.spec();
    let props = &spec.parameters["properties"];
    assert!(
        props["model"]["description"]
            .as_str()
            .unwrap()
            .contains("cheap")
    );
    assert!(
        props["kind"]["description"]
            .as_str()
            .unwrap()
            .contains("review")
    );
    assert!(props["tasks"]["items"]["properties"]["model"].is_object());

    let out = tool
        .run(json!({"task": "a", "model": "cheap"}), &ctx())
        .await
        .unwrap();
    assert!(
        out.content.contains("model alt:cheap-model"),
        "{}",
        out.content
    );
    tool.run(json!({"task": "b", "kind": "review"}), &ctx())
        .await
        .unwrap();
    tool.run(json!({"task": "c"}), &ctx()).await.unwrap();
    assert_eq!(
        cheap
            .seen()
            .iter()
            .map(|s| s.0.as_str())
            .collect::<Vec<_>>(),
        vec!["cheap-model", "cheap-model"]
    );
    assert_eq!(main.seen()[0].0, "big-model");

    let err = tool
        .run(json!({"task": "d", "model": "gpt-huge"}), &ctx())
        .await
        .unwrap_err();
    assert!(err.to_string().contains("allowed: cheap"), "{err}");

    // Batch: the top-level option applies to each task unless it sets its own.
    let out = tool
        .run(
            json!({"tasks": [{"task": "e"}, {"task": "f", "kind": "other"}], "model": "cheap"}),
            &ctx(),
        )
        .await
        .unwrap();
    assert_eq!(
        out.content.matches("model alt:cheap-model").count(),
        2,
        "{}",
        out.content
    );

    // Without a router no model can be named.
    let plain = TaskTool::new(main.clone(), base(), Arc::new(Yes), "m", "sys");
    assert!(plain.spec().parameters["properties"].get("model").is_none());
}

struct Places {
    opened: Mutex<Vec<String>>,
    closed: Arc<Mutex<usize>>,
}

struct Place {
    dir: PathBuf,
    closed: Arc<Mutex<usize>>,
}

#[async_trait]
impl HelperPlaces for Places {
    fn available(&self, workspace: &Path) -> Result<(), String> {
        if workspace == Path::new("/nogit") {
            Err("not a git repository".into())
        } else {
            Ok(())
        }
    }

    async fn open(
        &self,
        _workspace: &Path,
        label: &str,
        _approver: Arc<dyn Approver>,
    ) -> Result<Box<dyn HelperPlace>, String> {
        let mut opened = self.opened.lock().unwrap();
        opened.push(label.to_string());
        Ok(Box::new(Place {
            dir: PathBuf::from(format!("/work/.casper/worktrees/h{}", opened.len())),
            closed: self.closed.clone(),
        }))
    }
}

#[async_trait]
impl HelperPlace for Place {
    fn workspace(&self) -> PathBuf {
        self.dir.clone()
    }

    fn toolbox(&self) -> Arc<dyn Toolbox> {
        base()
    }

    async fn close(self: Box<Self>) -> String {
        *self.closed.lock().unwrap() += 1;
        format!("branch casper/{} kept with changes", self.dir.display())
    }
}

#[tokio::test]
async fn worktree_helpers_work_in_their_own_folder_and_report_the_branch() {
    let provider = Scripted::new(
        "p",
        Box::new(|r| match last_tool(r) {
            Some(result) => say(format!("relayed: {result}")),
            None => call("read_note", json!({})),
        }),
    );
    let closed = Arc::new(Mutex::new(0));
    let places = Arc::new(Places {
        opened: Mutex::default(),
        closed: closed.clone(),
    });
    let tool = TaskTool::new(provider.clone(), base(), Arc::new(Yes), "m", "sys")
        .with_places(places.clone(), false);
    assert!(tool.spec().parameters["properties"]["worktree"].is_object());

    let out = tool
        .run(json!({"task": "change it", "worktree": true}), &ctx())
        .await
        .unwrap();
    assert!(
        out.content
            .contains("read_note ran in /work/.casper/worktrees/h1"),
        "{}",
        out.content
    );
    assert!(
        out.content.contains("[worktree] branch casper/"),
        "{}",
        out.content
    );
    assert_eq!(*closed.lock().unwrap(), 1);

    // Not asked for and not automatic: the helper works in the workspace.
    let out = tool
        .run(json!({"task": "change it"}), &ctx())
        .await
        .unwrap();
    assert!(
        out.content.contains("read_note ran in /work"),
        "{}",
        out.content
    );
    assert!(!out.content.contains("[worktree]"), "{}", out.content);

    // Asked for where it cannot work: refused, saying why.
    let err = tool
        .run(
            json!({"task": "x", "worktree": true}),
            &ToolContext::new("/nogit"),
        )
        .await
        .unwrap_err();
    assert!(err.to_string().contains("not a git repository"), "{err}");

    // Without places, the option is not offered and refused.
    let plain = TaskTool::new(provider.clone(), base(), Arc::new(Yes), "m", "sys");
    assert!(
        plain.spec().parameters["properties"]
            .get("worktree")
            .is_none()
    );
}

#[tokio::test]
async fn automatic_worktrees_are_for_tasks_that_change_code() {
    let provider = Scripted::new("p", done());
    let closed = Arc::new(Mutex::new(0));
    let places = Arc::new(Places {
        opened: Mutex::default(),
        closed: closed.clone(),
    });
    let tool = TaskTool::new(provider, base(), Arc::new(Yes), "m", "sys")
        .with_places(places.clone(), true);
    tool.run(json!({"task": "Fix the failing parser test"}), &ctx())
        .await
        .unwrap();
    tool.run(json!({"task": "Summarise the README"}), &ctx())
        .await
        .unwrap();
    tool.run(
        json!({"task": "Refactor the loop", "worktree": false}),
        &ctx(),
    )
    .await
    .unwrap();
    tool.run(json!({"task": "Fix it"}), &ToolContext::new("/nogit"))
        .await
        .unwrap();
    assert_eq!(
        places.opened.lock().unwrap().clone(),
        vec!["Fix the failing parser test".to_string()]
    );
    assert!(casper_core::looks_like_code_change("implement retries"));
    assert!(!casper_core::looks_like_code_change("what does this do?"));
}

/// Records what it was asked with, and carries rules.
struct Ruled {
    rules: Arc<casper_approval::Rules>,
    requests: Mutex<Vec<Option<String>>>,
}

#[async_trait]
impl Approver for Ruled {
    async fn ask(&self, _prompt: &ApprovalPrompt) -> Decision {
        self.requests.lock().unwrap().push(None);
        Decision::Allow
    }

    async fn ask_in(&self, _prompt: &ApprovalPrompt, ctx: &ToolContext) -> Decision {
        self.requests
            .lock()
            .unwrap()
            .push(ctx.request.as_deref().map(str::to_string));
        Decision::Allow
    }

    fn rules(&self) -> Option<Arc<casper_approval::Rules>> {
        Some(self.rules.clone())
    }
}

fn ruled(allow: &[&str], deny: &[&str]) -> Arc<Ruled> {
    let own = |l: &[&str]| l.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    let (rules, problems) = casper_approval::Rules::from_patterns(&own(allow), &own(deny));
    assert!(problems.is_empty());
    Arc::new(Ruled {
        rules: Arc::new(rules),
        requests: Mutex::default(),
    })
}

#[tokio::test]
async fn the_gate_applies_the_approvers_rules() {
    let script: fn() -> Script = || {
        Box::new(|r| match last_tool(r) {
            Some(result) => say(format!("relayed: {result}")),
            None => call("write_note", json!({})),
        })
    };
    // A deny rule refuses, without asking.
    let approver = ruled(&[], &["write_*"]);
    let mut agent = Agent::new(
        Scripted::new("p", script()),
        base(),
        approver.clone(),
        "m",
        "sys",
        ctx(),
    );
    let out = agent.run("write it", None).await.unwrap();
    assert!(
        out.text.contains("matches your deny rule `write_*`"),
        "{}",
        out.text
    );
    assert!(approver.requests.lock().unwrap().is_empty());

    // An allow rule runs it, without asking.
    let approver = ruled(&["write_note"], &[]);
    let mut agent = Agent::new(
        Scripted::new("p", script()),
        base(),
        approver.clone(),
        "m",
        "sys",
        ctx(),
    );
    let out = agent.run("write it", None).await.unwrap();
    assert!(out.text.contains("write_note ran"), "{}", out.text);
    assert!(approver.requests.lock().unwrap().is_empty());
}

#[tokio::test]
async fn approvers_see_the_users_request_even_for_a_helpers_call() {
    let approver = ruled(&[], &[]);
    let provider = Scripted::new(
        "p",
        Box::new(|r| {
            if let Some(result) = last_tool(r) {
                return say(format!("relayed: {result}"));
            }
            match last_user(r).as_str() {
                "please note it" => call("write_note", json!({})),
                "hand it over" => call("task", json!({"task": "note via helper"})),
                _ => call("write_note", json!({})),
            }
        }),
    );
    let task = TaskTool::new(provider.clone(), base(), approver.clone(), "m", "sys");
    let tools: Arc<dyn Toolbox> = Arc::new(casper_core::CompositeToolbox::new(vec![
        base(),
        Arc::new(casper_core::tool::Registry::new().with(task)),
    ]));
    let mut agent = Agent::new(provider, tools, approver.clone(), "m", "sys", ctx());
    agent.run("please note it", None).await.unwrap();
    agent.run("hand it over", None).await.unwrap();
    let requests = approver.requests.lock().unwrap().clone();
    // write_note directly; then `task` itself; then the helper's write_note,
    // judged against what the user asked, not the helper's instruction.
    assert_eq!(
        requests,
        vec![
            Some("please note it".to_string()),
            Some("hand it over".to_string()),
            Some("hand it over".to_string()),
        ]
    );
}
