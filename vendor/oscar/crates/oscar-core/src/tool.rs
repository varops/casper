use crate::message::{Attachment, ImagePart, ToolCall};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolSpec {
    pub name: String,
    pub description: String,
    pub parameters: serde_json::Value,
    #[serde(default)]
    pub needs_approval: bool,
}

#[derive(Debug, Clone)]
pub struct ToolOutput {
    pub content: String,
    pub is_error: bool,
    /// Images for the model to see with this result (a screenshot, an image
    /// file that was read). The loop puts them on the tool message; a model
    /// known to be blind gets a note instead.
    pub images: Vec<ImagePart>,
    /// Files produced for the user (spoken audio). Reported as
    /// [`crate::AgentEvent::Attachment`] and in [`crate::RunOutcome`].
    pub attachments: Vec<Attachment>,
}

impl ToolOutput {
    pub fn ok(content: impl Into<String>) -> Self {
        Self {
            content: content.into(),
            is_error: false,
            images: Vec::new(),
            attachments: Vec::new(),
        }
    }

    pub fn error(content: impl Into<String>) -> Self {
        Self {
            content: content.into(),
            is_error: true,
            images: Vec::new(),
            attachments: Vec::new(),
        }
    }

    pub fn with_image(mut self, image: ImagePart) -> Self {
        self.images.push(image);
        self
    }

    pub fn with_attachment(mut self, attachment: Attachment) -> Self {
        self.attachments.push(attachment);
        self
    }
}

/// Default longest chain of delegation. One level: Oscar may hand work to a
/// helper, and that helper may not hand it on again. Configurable per
/// [`crate::TaskTool`] up to [`MAX_SPAWN_DEPTH_CAP`].
pub const MAX_DELEGATION_DEPTH: u8 = 1;

/// Hard ceiling for a configured delegation depth: each level multiplies
/// cost and the number of agents that can be asking a human at once.
pub const MAX_SPAWN_DEPTH_CAP: u8 = 3;

/// What a path is on a remote machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemoteKind {
    File,
    Dir,
    /// A device, socket, fifo or anything else that is not edited.
    Other,
}

/// A remote path's metadata, and its content checksum when asked for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteStat {
    pub kind: RemoteKind,
    pub len: u64,
    /// Modification time, seconds since the epoch.
    pub mtime: i64,
    /// A checksum of the content (files only, when requested).
    pub checksum: Option<String>,
}

/// Files on another machine (the SSH backend). The file tools use this
/// instead of the local filesystem when the call's reach is
/// [`Reach::Remote`]. Calls block; tools run them off the async runtime.
pub trait RemoteFs: Send + Sync {
    /// Where the files are, for messages (`user@host`).
    fn label(&self) -> String;
    /// The remote workspace: where relative paths start.
    fn root(&self) -> std::path::PathBuf;
    /// `None` when nothing is at `path`. Links are followed.
    fn stat(&self, path: &std::path::Path, checksum: bool) -> std::io::Result<Option<RemoteStat>>;
    /// The whole file; an error when it is larger than `max` bytes.
    fn read(&self, path: &std::path::Path, max: u64) -> std::io::Result<Vec<u8>>;
    /// Create or replace a file (through a temporary file in the same
    /// folder; an existing file keeps its mode).
    fn write(&self, path: &std::path::Path, data: &[u8]) -> std::io::Result<()>;
    fn remove(&self, path: &std::path::Path) -> std::io::Result<()>;
    /// Run `script` with `sh -c` there, starting in the workspace, with
    /// `args` as `$1..`: `(stdout, stderr, exit status)`.
    fn run(
        &self,
        script: &str,
        args: &[String],
        timeout: std::time::Duration,
    ) -> std::io::Result<(Vec<u8>, Vec<u8>, i32)>;
}

/// A shared handle on a [`RemoteFs`]. Two handles are equal when they are
/// the same backend.
#[derive(Clone)]
pub struct Remote(pub std::sync::Arc<dyn RemoteFs>);

impl std::fmt::Debug for Remote {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Remote({})", self.0.label())
    }
}

impl PartialEq for Remote {
    fn eq(&self, other: &Self) -> bool {
        std::sync::Arc::ptr_eq(&self.0, &other.0)
    }
}

impl Eq for Remote {}

/// How far file and shell tools may reach.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum Reach {
    /// Only the workspace exists (the shell runs in a namespace sandbox with
    /// no network; file tools refuse every path outside the workspace).
    #[default]
    Workspace,
    /// The machine, as the user running Oscar: any path, network on. The
    /// approval gate still decides what runs, and `protected` paths (Oscar's
    /// own home: keys, audit log, crypto store) stay out of reach.
    Host {
        /// Oscar's own data: out of reach for tools.
        protected: Vec<std::path::PathBuf>,
        /// Folders inside `protected` that tools may still read and run
        /// from, never write: the skill folders, so a skill's scripts run in
        /// place.
        readable: Vec<std::path::PathBuf>,
    },
    /// Another machine, over the SSH backend: commands run there and file
    /// tools read and write there, as the remote user. Relative paths start
    /// in the remote workspace; nothing on this machine is reachable.
    Remote(Remote),
}

#[derive(Debug, Clone)]
pub struct ToolContext {
    pub workspace: std::path::PathBuf,
    /// 0 = the main agent, 1 = its helper, 2 = a helper's helper. Used to
    /// refuse delegation past the configured depth.
    pub depth: u8,
    pub reach: Reach,
    /// Whether the model sees images. Tools that can return an image
    /// (`read_file` on a picture) return text instead when it is `No`.
    pub vision: crate::vision::Vision,
    /// The user turn this call belongs to: set by the agent at the start of
    /// every run (unique within the process), shared with the helpers and
    /// scripts of that turn. 0 outside a turn. Automatic checkpoints use it
    /// to snapshot a file once per turn, before its first change.
    pub turn: u64,
    /// What the user asked this turn, set by the main agent at the start of
    /// every run and inherited by its helpers and scripts (a helper's own
    /// instruction is the model's words, not the user's). `None` outside a
    /// turn. Smart approvals judge a call against it.
    pub request: Option<std::sync::Arc<str>>,
    /// The running turn's control, for tools that react to the user typing
    /// while they run (a foreground shell command steps aside into the
    /// background on a redirect). Set by the main agent for its own calls;
    /// helpers and scripts run without it.
    pub control: Option<crate::control::TurnControl>,
    /// Credential locations no tool writes and the file tools do not read
    /// (`~/.ssh`, `~/.aws`, project `.env` files, `protected_paths`). The
    /// process's configuration by default.
    pub paths: oscar_approval::PathGuard,
    /// The images attached to the user's message this turn, set by the main
    /// agent at the start of every run and inherited by its helpers: `task`
    /// with `images: true` forwards them to a helper.
    pub images: std::sync::Arc<Vec<crate::message::ImagePart>>,
}

/// A fresh turn id, unique within this process (never 0).
pub fn next_turn() -> u64 {
    static TURNS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    TURNS.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
}

impl ToolContext {
    pub fn new(workspace: impl Into<std::path::PathBuf>) -> Self {
        Self {
            workspace: workspace.into(),
            depth: 0,
            reach: Reach::Workspace,
            vision: crate::vision::Vision::Unknown,
            turn: 0,
            request: None,
            control: None,
            paths: oscar_approval::PathGuard::process_default(),
            images: Default::default(),
        }
    }

    pub fn with_reach(mut self, reach: Reach) -> Self {
        self.reach = reach;
        self
    }

    /// Guard these credential locations instead of the process's.
    pub fn with_paths(mut self, paths: oscar_approval::PathGuard) -> Self {
        self.paths = paths;
        self
    }

    pub fn with_vision(mut self, vision: crate::vision::Vision) -> Self {
        self.vision = vision;
        self
    }

    pub fn child(&self) -> Self {
        Self {
            workspace: self.workspace.clone(),
            depth: self.depth.saturating_add(1),
            reach: self.reach.clone(),
            vision: self.vision,
            turn: self.turn,
            request: self.request.clone(),
            control: None,
            paths: self.paths.clone(),
            images: self.images.clone(),
        }
    }
}

#[derive(Debug, Error)]
pub enum ToolError {
    #[error("invalid arguments for {tool}: {message}")]
    InvalidArgs { tool: String, message: String },
    #[error("approval denied: {0}")]
    Denied(String),
    #[error("capability unavailable: {0}")]
    Unavailable(String),
    #[error("{0}")]
    Failed(String),
    #[error("tool {0} does not exist")]
    NotFound(String),
}

#[async_trait]
pub trait Tool: Send + Sync {
    fn spec(&self) -> ToolSpec;
    async fn run(
        &self,
        args: serde_json::Value,
        ctx: &ToolContext,
    ) -> Result<ToolOutput, ToolError>;

    /// Whether this call may run at the same time as other such calls from
    /// the same reply: it only reads (a file, the web, a search, a memory)
    /// and changes nothing another call could see, and it never asks the
    /// user anything itself. Writes, shell commands, the browser and input
    /// to processes never are. The loop still gates every call in order
    /// before any of them runs. Default: no.
    fn parallel_safe(&self, args: &serde_json::Value) -> bool {
        let _ = args;
        false
    }
}

#[async_trait]
impl<T: Tool + ?Sized> Tool for std::sync::Arc<T> {
    fn spec(&self) -> ToolSpec {
        (**self).spec()
    }

    fn parallel_safe(&self, args: &serde_json::Value) -> bool {
        (**self).parallel_safe(args)
    }

    async fn run(
        &self,
        args: serde_json::Value,
        ctx: &ToolContext,
    ) -> Result<ToolOutput, ToolError> {
        (**self).run(args, ctx).await
    }
}

#[async_trait]
pub trait Toolbox: Send + Sync {
    fn specs(&self) -> Vec<ToolSpec>;
    fn needs_approval(&self, tool: &str) -> bool;

    /// The published schema for a tool. Required: approval and execution must
    /// come from the same specification.
    fn spec_for(&self, tool: &str) -> Option<ToolSpec>;
    async fn execute(&self, call: &ToolCall, ctx: &ToolContext) -> Result<ToolOutput, ToolError>;

    /// A note for the system prompt about how these tools are offered
    /// (tool search says that not every tool is listed). Most have none.
    fn system_note(&self) -> Option<String> {
        None
    }

    /// Whether `call` may run at the same time as other such calls of one
    /// reply (see [`Tool::parallel_safe`]). Wrappers pass it on; one that
    /// does not simply keeps its calls one at a time.
    fn parallel_safe(&self, call: &ToolCall) -> bool {
        let _ = call;
        false
    }
}

#[async_trait]
impl<T: Toolbox + ?Sized> Toolbox for std::sync::Arc<T> {
    fn specs(&self) -> Vec<ToolSpec> {
        (**self).specs()
    }

    fn spec_for(&self, tool: &str) -> Option<ToolSpec> {
        (**self).spec_for(tool)
    }

    fn needs_approval(&self, tool: &str) -> bool {
        (**self).needs_approval(tool)
    }

    async fn execute(&self, call: &ToolCall, ctx: &ToolContext) -> Result<ToolOutput, ToolError> {
        (**self).execute(call, ctx).await
    }

    fn system_note(&self) -> Option<String> {
        (**self).system_note()
    }

    fn parallel_safe(&self, call: &ToolCall) -> bool {
        (**self).parallel_safe(call)
    }
}

/// A plain map-backed toolbox. This is the assembly point used by the CLI; the
/// loop only ever sees the trait.
#[derive(Default)]
pub struct Registry {
    tools: std::collections::BTreeMap<String, Box<dyn Tool>>,
}

impl Registry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with<T: Tool + 'static>(mut self, tool: T) -> Self {
        self.tools.insert(tool.spec().name.clone(), Box::new(tool));
        self
    }

    /// Add an already boxed tool (optional components hand theirs out boxed).
    pub fn with_boxed(mut self, tool: Box<dyn Tool>) -> Self {
        self.tools.insert(tool.spec().name.clone(), tool);
        self
    }

    /// Take a tool out (to wrap it and put it back).
    pub fn take(&mut self, name: &str) -> Option<Box<dyn Tool>> {
        self.tools.remove(name)
    }

    pub fn len(&self) -> usize {
        self.tools.len()
    }

    pub fn is_empty(&self) -> bool {
        self.tools.is_empty()
    }
}

#[async_trait]
impl Toolbox for Registry {
    fn specs(&self) -> Vec<ToolSpec> {
        self.tools.values().map(|t| t.spec()).collect()
    }

    fn needs_approval(&self, tool: &str) -> bool {
        self.spec_for(tool)
            .map(|s| s.needs_approval)
            .unwrap_or(false)
    }

    fn spec_for(&self, tool: &str) -> Option<ToolSpec> {
        self.tools.get(tool).map(|t| t.spec())
    }

    fn parallel_safe(&self, call: &ToolCall) -> bool {
        self.tools
            .get(&call.name)
            .is_some_and(|tool| tool.parallel_safe(&call.arguments))
    }

    async fn execute(&self, call: &ToolCall, ctx: &ToolContext) -> Result<ToolOutput, ToolError> {
        match self.tools.get(&call.name) {
            Some(tool) => {
                let spec = tool.spec();
                crate::schema::validate(&call.arguments, &spec.parameters).map_err(|message| {
                    ToolError::InvalidArgs {
                        tool: call.name.clone(),
                        message,
                    }
                })?;
                tool.run(call.arguments.clone(), ctx).await
            }
            None => Err(ToolError::NotFound(call.name.clone())),
        }
    }
}
