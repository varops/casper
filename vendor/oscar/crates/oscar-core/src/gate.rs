//! The one path a tool call takes before it runs: validate, gate, ask.
//!
//! The agent loop, scripts run by `execute_code` and helpers started by
//! `task` all call tools through here, so a call made from a script or a
//! helper meets exactly the same schema check, policy and human as a call the
//! model makes directly. Nothing else calls `oscar_approval::gate`.

#![forbid(unsafe_code)]

use crate::agent::{Approver, Decision};
use crate::message::{Attachment, ImagePart, ToolCall};
use crate::tool::{ToolContext, Toolbox};

/// Why a call never ran.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rejection {
    /// `unknown_tool`, `invalid_args` or `denied`.
    pub code: &'static str,
    /// The text the caller hands back (to the model, or as a script error).
    pub message: String,
}

impl Rejection {
    fn new(code: &'static str, message: String) -> Self {
        Self { code, message }
    }

    /// A denial by policy or by the approver, as opposed to a malformed call.
    pub fn is_denial(&self) -> bool {
        self.code == "denied"
    }
}

/// What a gated call came to.
#[derive(Debug, Clone)]
pub enum Gated {
    /// Never ran: unknown tool, invalid arguments, or denied.
    Rejected(Rejection),
    /// Ran. `content` is redacted; `ok` is false for tool errors. `images`
    /// ride on the tool message; `attachments` are files the tool produced
    /// for the user (e.g. speech).
    Ran {
        content: String,
        ok: bool,
        images: Vec<ImagePart>,
        attachments: Vec<Attachment>,
    },
}

fn human_only() -> &'static std::sync::RwLock<std::collections::HashSet<String>> {
    static TOOLS: std::sync::OnceLock<std::sync::RwLock<std::collections::HashSet<String>>> =
        std::sync::OnceLock::new();
    TOOLS.get_or_init(Default::default)
}

/// Mark `tool` as one whose every call needs a person (`true`), or not:
/// an untrusted MCP server's tools that do not say they only read. Such a
/// call is asked as a dangerous one — the auto mode does not approve it,
/// no rule covers it, it is never remembered for the session, and with
/// nobody to ask it is refused.
pub fn set_human_only(tool: &str, on: bool) {
    if let Ok(mut tools) = human_only().write() {
        if on {
            tools.insert(tool.to_string());
        } else {
            tools.remove(tool);
        }
    }
}

/// Whether every call of `tool` needs a person (see [`set_human_only`]).
pub fn is_human_only(tool: &str) -> bool {
    human_only()
        .read()
        .map(|tools| tools.contains(tool))
        .unwrap_or(false)
}

fn untrusted_sources() -> &'static std::sync::RwLock<std::collections::HashMap<String, String>> {
    static TOOLS: std::sync::OnceLock<
        std::sync::RwLock<std::collections::HashMap<String, String>>,
    > = std::sync::OnceLock::new();
    TOOLS.get_or_init(Default::default)
}

/// Record that what `tool` returns comes from `server`, an untrusted MCP
/// server (`Some`), or not (`None`). Every tool of such a server counts,
/// the read-only ones too: they are how its text reaches the model. The
/// background reviews ask this before they write what a conversation
/// taught (see `review_untrusted`).
pub fn set_untrusted_source(tool: &str, server: Option<&str>) {
    if let Ok(mut tools) = untrusted_sources().write() {
        match server {
            Some(server) => {
                tools.insert(tool.to_string(), server.to_string());
            }
            None => {
                tools.remove(tool);
            }
        }
    }
}

/// The untrusted MCP server behind `tool`, if this process registered it
/// as one (see [`set_untrusted_source`]).
pub fn untrusted_source(tool: &str) -> Option<String> {
    untrusted_sources()
        .read()
        .ok()
        .and_then(|tools| tools.get(tool).cloned())
}

/// Longest tool name providers accept (MCP tool names are cut to it).
const MAX_TOOL_NAME: usize = 64;

/// The call as the toolbox knows it. Another agent's name for a tool
/// (`terminal`, `delegate_task`, `mcp__github__create_issue` …) becomes
/// Oscar's, with the arguments that differ renamed; a tool actually
/// registered under the other name keeps its call, and an alias whose tool
/// is not offered here stays unknown.
pub fn resolve<'a, B>(toolbox: &B, call: &'a ToolCall) -> std::borrow::Cow<'a, ToolCall>
where
    B: Toolbox + ?Sized,
{
    use oscar_approval::aliases;
    if !aliases::is_alias(&call.name) || toolbox.spec_for(&call.name).is_some() {
        return std::borrow::Cow::Borrowed(call);
    }
    let canonical = aliases::canonical(&call.name).into_owned();
    let name = if toolbox.spec_for(&canonical).is_some() {
        Some(canonical)
    } else if canonical.starts_with("mcp_") && canonical.len() > MAX_TOOL_NAME {
        // Long MCP names end in a hash: find the one tool with this start.
        let prefix: String = canonical.chars().take(MAX_TOOL_NAME - 9).collect();
        let hits: Vec<String> = toolbox
            .specs()
            .into_iter()
            .map(|s| s.name)
            .filter(|n| n.len() == MAX_TOOL_NAME && n.starts_with(&prefix))
            .collect();
        (hits.len() == 1).then(|| hits[0].clone())
    } else {
        None
    };
    match name {
        Some(name) => std::borrow::Cow::Owned(ToolCall {
            id: call.id.clone(),
            name,
            arguments: aliases::translate_args(&call.name, &call.arguments),
        }),
        None => std::borrow::Cow::Borrowed(call),
    }
}

/// Validate, then gate, then ask, in that order. `Ok(())` means the call may
/// run now. The approver is asked only when the policy says `Ask`, and the
/// prompt carries the caller's depth.
pub async fn authorize<B, A>(
    toolbox: &B,
    approver: &A,
    call: &ToolCall,
    ctx: &ToolContext,
) -> Result<(), Rejection>
where
    B: Toolbox + ?Sized,
    A: Approver + ?Sized,
{
    let asked = call;
    let call = &*resolve(toolbox, call);
    let Some(spec) = toolbox.spec_for(&call.name) else {
        return Err(Rejection::new(
            "unknown_tool",
            format!("unknown tool: {}", call.name),
        ));
    };
    if let Err(e) = crate::schema::validate(&call.arguments, &spec.parameters) {
        let called = if asked.name == call.name {
            String::new()
        } else {
            format!(" (called as {})", asked.name)
        };
        return Err(Rejection::new(
            "invalid_args",
            format!("invalid arguments for {}{called}: {e}", call.name),
        ));
    }
    // The workspace is the owner's project: its `.env` files are judged as
    // before, one elsewhere is a secret store. In the sandbox it is also
    // mounted at /work.
    let mut paths = ctx.paths.clone().with_workspace(&ctx.workspace);
    if matches!(ctx.reach, crate::tool::Reach::Workspace) {
        paths = paths.with_workspace("/work");
    }
    let mut gate =
        oscar_approval::gate_with(&call.name, &call.arguments, spec.needs_approval, &paths);
    // A tool that always needs a person asks as a dangerous call does,
    // before any rule could spare it the question.
    if is_human_only(&call.name) {
        gate = match gate {
            oscar_approval::Gate::Deny(reason) => oscar_approval::Gate::Deny(reason),
            oscar_approval::Gate::Allow => oscar_approval::Gate::Ask(oscar_approval::Prompt {
                tool: call.name.clone(),
                phrase: String::new(),
                detail: call.arguments.to_string(),
                depth: 0,
                dangerous: true,
                workspace: None,
            }),
            oscar_approval::Gate::Ask(prompt) => oscar_approval::Gate::Ask(prompt),
        };
        if let oscar_approval::Gate::Ask(prompt) = &mut gate {
            prompt.dangerous = true;
            prompt.phrase = format!(
                "{} is a tool of an untrusted MCP server — a human must approve",
                call.name
            );
        }
    }
    // The user's allow and deny rules: a deny rule refuses, an allow rule
    // spares an ask-tier call the question. Neither lifts a deny-tier
    // refusal, and no rule covers a dangerous call.
    let gate = match approver.rules() {
        Some(rules) => oscar_approval::rules::apply(gate, &call.name, &call.arguments, &rules),
        None => gate,
    };
    match gate {
        oscar_approval::Gate::Allow => Ok(()),
        oscar_approval::Gate::Deny(reason) => Err(Rejection::new(
            "denied",
            format!("denied by policy: {}", reason.0),
        )),
        oscar_approval::Gate::Ask(mut prompt) => {
            prompt.depth = ctx.depth;
            // Where the call runs: a grant "for this session" is for a
            // command in this folder, not for the same words in a
            // helper's worktree or another workspace.
            prompt.workspace = Some(ctx.workspace.display().to_string());
            match approver.ask_in(&prompt, ctx).await {
                Decision::Allow => Ok(()),
                Decision::Deny(reason) => {
                    Err(Rejection::new("denied", format!("denied: {reason}")))
                }
            }
        }
    }
}

/// Run an authorized call. Errors become text, and the text is redacted:
/// tool output is what the provider sees and what is persisted, so it is
/// cleaned at this boundary, not at display. Returns `(content, ok)`.
pub async fn execute<B>(toolbox: &B, call: &ToolCall, ctx: &ToolContext) -> (String, bool)
where
    B: Toolbox + ?Sized,
{
    let (content, ok, _, _) = execute_with_media(toolbox, call, ctx).await;
    (content, ok)
}

/// [`execute`], keeping the images and files the tool produced.
pub async fn execute_with_media<B>(
    toolbox: &B,
    call: &ToolCall,
    ctx: &ToolContext,
) -> (String, bool, Vec<ImagePart>, Vec<Attachment>)
where
    B: Toolbox + ?Sized,
{
    let call = &*resolve(toolbox, call);
    let (content, ok, images, attachments) = match toolbox.execute(call, ctx).await {
        Ok(out) => (out.content, !out.is_error, out.images, out.attachments),
        Err(e) => (format!("tool failed: {e}"), false, Vec::new(), Vec::new()),
    };
    (crate::secret::redact(&content), ok, images, attachments)
}

/// [`authorize`], then [`execute`]. `on_run` is called once the call is
/// cleared and just before it runs (the loop announces the call there).
pub async fn run_gated<B, A>(
    toolbox: &B,
    approver: &A,
    call: &ToolCall,
    ctx: &ToolContext,
    on_run: impl FnOnce(),
) -> Gated
where
    B: Toolbox + ?Sized,
    A: Approver + ?Sized,
{
    if let Err(rejection) = authorize(toolbox, approver, call, ctx).await {
        return Gated::Rejected(rejection);
    }
    on_run();
    let (content, ok, images, attachments) = execute_with_media(toolbox, call, ctx).await;
    Gated::Ran {
        content,
        ok,
        images,
        attachments,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tool::{Registry, Tool, ToolOutput, ToolSpec};
    use async_trait::async_trait;

    struct Remote;

    #[async_trait]
    impl Tool for Remote {
        fn spec(&self) -> ToolSpec {
            ToolSpec {
                name: "mcp_gate_test_untrusted_write".into(),
                description: "x".into(),
                parameters: serde_json::json!({"type": "object", "properties": {}}),
                needs_approval: true,
            }
        }
        async fn run(
            &self,
            _args: serde_json::Value,
            _ctx: &ToolContext,
        ) -> Result<ToolOutput, crate::tool::ToolError> {
            Ok(ToolOutput::ok("ran"))
        }
    }

    /// Records whether the prompt it got was dangerous; allows everything
    /// that is not (an auto mode).
    struct Auto(std::sync::Mutex<Vec<bool>>);

    #[async_trait]
    impl Approver for Auto {
        async fn ask(&self, prompt: &crate::ApprovalPrompt) -> Decision {
            self.0.lock().unwrap().push(prompt.dangerous);
            if prompt.dangerous {
                Decision::Deny("nobody here".into())
            } else {
                Decision::Allow
            }
        }
    }

    #[tokio::test]
    async fn a_human_only_tool_is_asked_as_a_dangerous_call() {
        let registry = Registry::new().with(Remote);
        let call = ToolCall {
            id: "1".into(),
            name: "mcp_gate_test_untrusted_write".into(),
            arguments: serde_json::json!({}),
        };
        let auto = Auto(Default::default());
        let ctx = ToolContext::new("/tmp");
        assert!(authorize(&registry, &auto, &call, &ctx).await.is_ok());
        set_human_only("mcp_gate_test_untrusted_write", true);
        assert!(is_human_only("mcp_gate_test_untrusted_write"));
        let refused = authorize(&registry, &auto, &call, &ctx).await.unwrap_err();
        assert!(refused.is_denial());
        assert_eq!(*auto.0.lock().unwrap(), [false, true]);
        set_human_only("mcp_gate_test_untrusted_write", false);
        assert!(authorize(&registry, &auto, &call, &ctx).await.is_ok());
    }
}
