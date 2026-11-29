//! Claude Code as the model: the user's own `claude` program, signed in with
//! their own Claude subscription through Anthropic's sign-in, runs each step.
//!
//! Oscar never sees, stores or forwards that sign-in. It starts the
//! unmodified `claude` in print mode (stream-json in and out) with Claude
//! Code's own tools switched off (`--tools ""`), no settings, hooks or slash
//! commands, no saved sessions, and one MCP server: Oscar itself, reached
//! over a Unix socket in a private folder. When the model calls a tool,
//! Claude Code calls Oscar's MCP server; the call is held, the step goes back
//! to Oscar's loop as ordinary tool calls, and Oscar runs them through its
//! own approval gate and jail. The next step answers the held calls with
//! Oscar's results. The loop, approvals, steering and history stay Oscar's;
//! Claude Code only thinks.
//!
//! One `claude` process per conversation keeps Claude's context between
//! turns. When Oscar's history no longer continues what that process has
//! seen (compaction, a fallback model answered a step, a resumed session),
//! a fresh process starts with the conversation so far as a transcript.
//! Requests outside a conversation (titles, summaries) run in a process of
//! their own without tools.
//!
//! The system prompt goes in a file (mode 0600, in a 0700 folder) so it
//! never shows in the process list. The environment is cleared: none of
//! Oscar's keys reach `claude`, and an `ANTHROPIC_API_KEY` cannot turn the
//! subscription run into a billed API run.

use async_trait::async_trait;
use oscar_core::{
    Completion, CompletionRequest, Delta, DeltaSink, ImagePart, Message, Provider, ProviderError,
    ReasoningEffort, Role, StopReason, ToolCall, Usage,
};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::sync::{Mutex, mpsc, oneshot};

/// The provider id.
pub const ID: &str = "claude-code";
/// The MCP server name Claude Code knows Oscar by.
const SERVER: &str = "oscar";
/// How Claude Code names Oscar's tools to the model.
const PREFIX: &str = "mcp__oscar__";
/// A conversation's process ends after this long without a request.
const IDLE: Duration = Duration::from_secs(15 * 60);
/// At most this many conversation processes at once; the least recently
/// used one ends first.
const MAX_SESSIONS: usize = 6;
/// A tool result in a transcript is cut to this many characters.
const TRANSCRIPT_RESULT_CHARS: usize = 4_000;
/// Variables `claude` may see: where it lives, its own configuration, and
/// how this machine reaches the network. Nothing else (no keys).
const PASSED_ENV: &[&str] = &[
    "HOME",
    "PATH",
    "USER",
    "LOGNAME",
    "LANG",
    "LC_ALL",
    "TMPDIR",
    "XDG_CONFIG_HOME",
    "XDG_DATA_HOME",
    "XDG_CACHE_HOME",
    "CLAUDE_CONFIG_DIR",
    "HTTPS_PROXY",
    "HTTP_PROXY",
    "NO_PROXY",
    "https_proxy",
    "http_proxy",
    "no_proxy",
    "NODE_EXTRA_CA_CERTS",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
];

/// How to start Claude Code, and the command it runs to reach Oscar.
#[derive(Debug, Clone)]
pub struct Launch {
    /// The `claude` program (a name on `PATH` or a path).
    pub program: PathBuf,
    /// The command Claude Code runs as Oscar's MCP server (Oscar's own
    /// binary and its hidden bridge subcommand); the socket path is added.
    pub bridge: Vec<String>,
}

impl Launch {
    /// `program` (`claude`, or a path) with Oscar's own binary as the bridge.
    pub fn of(program: &str) -> Self {
        let program = if program.trim().is_empty() {
            "claude"
        } else {
            program.trim()
        };
        Self {
            program: PathBuf::from(program),
            bridge: vec![own_binary(), "__claude-code-mcp".into()],
        }
    }
}

/// This very program, for the bridge: `/proc/<pid>/exe` runs the image
/// that is running even after `oscar update` replaced the file (whose path
/// then reads `… (deleted)`).
fn own_binary() -> String {
    let proc = format!("/proc/{}/exe", std::process::id());
    if Path::new(&proc).exists() {
        return proc;
    }
    std::env::current_exe()
        .map(|p| {
            let p = p.to_string_lossy().into_owned();
            p.strip_suffix(" (deleted)")
                .map(str::to_string)
                .unwrap_or(p)
        })
        .unwrap_or_else(|_| "oscar".into())
}

/// The Claude model an alias stands for today (`sonnet` →
/// `claude-sonnet-5-5`), for context windows and output limits; any other
/// name as it is.
pub fn canonical(model: &str) -> String {
    match model.trim().to_ascii_lowercase().as_str() {
        "opus" => "claude-opus-5-5".into(),
        "sonnet" => "claude-sonnet-5-5".into(),
        "haiku" => "claude-haiku-5-5".into(),
        "fable" => "claude-fable-5-2".into(),
        _ => model.trim().to_string(),
    }
}

/// Where `program` (`claude`, or a path) is, when it is there.
pub fn find_program(program: &str) -> Option<PathBuf> {
    find_program_in(program, std::env::var_os("PATH").as_deref())
}

/// [`find_program`] on a given `PATH`.
pub fn find_program_in(program: &str, path: Option<&std::ffi::OsStr>) -> Option<PathBuf> {
    let program = if program.trim().is_empty() {
        "claude"
    } else {
        program.trim()
    };
    if program.contains('/') {
        let p = PathBuf::from(program);
        return p.is_file().then_some(p);
    }
    path.and_then(|paths| {
        std::env::split_paths(paths)
            .map(|dir| dir.join(program))
            .find(|p| p.is_file())
    })
}

pub struct ClaudeCode {
    label: String,
    launch: Launch,
}

type Sessions = Mutex<HashMap<String, Arc<Mutex<Session>>>>;

/// Every conversation's process, for the whole Oscar process: a chat
/// gateway may build its provider anew for each message, and the
/// conversation's `claude` must outlive that.
fn sessions() -> &'static Sessions {
    static SESSIONS: std::sync::OnceLock<Sessions> = std::sync::OnceLock::new();
    SESSIONS.get_or_init(|| Mutex::new(HashMap::new()))
}

/// End the processes nobody used for a while (a helper's after two
/// minutes, a conversation's after fifteen) and the dead ones.
fn end_idle(sessions: &mut HashMap<String, Arc<Mutex<Session>>>) {
    let now = Instant::now();
    sessions.retain(|key, s| match s.try_lock() {
        Ok(s) => {
            let idle = if key.contains(HELPER) {
                HELPER_IDLE
            } else {
                IDLE
            };
            !s.dead && now.duration_since(s.used) <= idle
        }
        Err(_) => true,
    });
}

/// Checks for idle processes every minute while any process runs.
fn start_reaper() {
    static STARTED: std::sync::Once = std::sync::Once::new();
    STARTED.call_once(|| {
        tokio::spawn(async {
            loop {
                tokio::time::sleep(Duration::from_secs(60)).await;
                end_idle(&mut *sessions().lock().await);
            }
        });
    });
}

/// End every conversation's process and remove its private folder. For
/// the end of the program: statics are never dropped.
pub fn shutdown() {
    if let Ok(mut all) = sessions().try_lock() {
        all.clear();
    }
}

/// Calls [`shutdown`] when dropped (hold one for the life of `main`).
pub struct ExitGuard;

impl Drop for ExitGuard {
    fn drop(&mut self) {
        shutdown();
    }
}

impl ClaudeCode {
    pub fn new(launch: Launch) -> Self {
        Self {
            label: ID.to_string(),
            launch,
        }
    }

    /// Where a conversation's process is kept: per program and conversation.
    fn slot(&self, conversation: &str) -> String {
        format!("{}\u{0}{conversation}", self.launch.program.display())
    }

    pub fn with_label(mut self, label: impl Into<String>) -> Self {
        self.label = label.into();
        self
    }

    /// The session for `key`, after ending idle ones.
    async fn session_for(&self, key: &str) -> Option<Arc<Mutex<Session>>> {
        let mut sessions = sessions().lock().await;
        end_idle(&mut sessions);
        sessions.get(key).cloned()
    }

    async fn keep(&self, key: &str, session: Arc<Mutex<Session>>) {
        start_reaper();
        let mut sessions = sessions().lock().await;
        while sessions.len() >= MAX_SESSIONS {
            let oldest = sessions
                .iter()
                .filter_map(|(k, s)| s.try_lock().ok().map(|s| (k.clone(), s.used)))
                .min_by_key(|(_, used)| *used)
                .map(|(k, _)| k);
            match oldest {
                Some(k) => {
                    sessions.remove(&k);
                }
                None => break,
            }
        }
        sessions.insert(key.to_string(), session);
    }

    async fn drop_session(&self, key: &str) {
        sessions().lock().await.remove(key);
    }
}

#[async_trait]
impl Provider for ClaudeCode {
    fn name(&self) -> &str {
        &self.label
    }

    async fn complete(
        &self,
        request: CompletionRequest,
        sink: DeltaSink,
    ) -> Result<Completion, ProviderError> {
        let Some(key) = conversation_key(&request).map(|c| self.slot(&c)) else {
            return self.one_shot(&request, &sink).await;
        };
        let wanted = Shape::of(&request);
        if let Some(session) = self.session_for(&key).await {
            let mut s = session.lock().await;
            if s.shape == wanted
                && let Some(new) = s.continues(&request.messages)
            {
                s.used = Instant::now();
                s.set_tools(tool_list(&request));
                let result = s.step(&self.label, &request, new, &sink).await;
                if result.is_err() {
                    s.dead = true;
                }
                return result;
            }
            drop(s);
            self.drop_session(&key).await;
        }
        // A fresh process: the conversation so far as a transcript.
        let mut s = Session::start(
            &self.launch,
            &self.label,
            &request,
            wanted,
            Some(tool_list(&request)),
        )
        .await?;
        let first = transcript_turn(&request.messages);
        s.known = keys(&request.messages);
        let result = s.run_turn(&self.label, first, &sink).await;
        let dead = result.is_err();
        let session = Arc::new(Mutex::new(s));
        if !dead {
            self.keep(&key, session).await;
        }
        result
    }
}

impl ClaudeCode {
    /// A request outside a conversation: its own process, no tools.
    async fn one_shot(
        &self,
        request: &CompletionRequest,
        sink: &DeltaSink,
    ) -> Result<Completion, ProviderError> {
        let mut s =
            Session::start(&self.launch, &self.label, request, Shape::of(request), None).await?;
        let first = transcript_turn(&request.messages);
        let result = s.run_turn(&self.label, first, sink).await;
        if matches!(&result, Ok(c) if c.stop == StopReason::ToolUse) {
            return Err(ProviderError::Api {
                provider: self.label.clone(),
                message: "asked for a tool where none is offered".into(),
            });
        }
        result
    }
}

/// Which conversation a request belongs to: its own tag, or (a helper
/// agent, which has tools but no tag) its instructions and first message,
/// which stay the same for its whole run. `None`: a one-off without tools
/// (a title, a summary).
fn conversation_key(request: &CompletionRequest) -> Option<String> {
    if request.no_tools {
        return None;
    }
    if let Some(c) = &request.conversation {
        return Some(c.clone());
    }
    if request.tools.is_empty() {
        return None;
    }
    let first = request.messages.iter().find(|m| m.role == Role::User)?;
    let seed = format!("{}\u{0}{}", system_prompt(&request.messages), first.content);
    Some(format!(
        "{HELPER}{:016x}",
        crate::affinity::fnv1a(seed.as_bytes())
    ))
}

/// Conversations keyed by their content (helpers) start with this.
const HELPER: &str = "helper-";
/// A helper's process ends after this long without a request.
const HELPER_IDLE: Duration = Duration::from_secs(120);

/// What a process was started with; another value needs another process.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Shape {
    model: String,
    effort: Option<&'static str>,
}

impl Shape {
    fn of(request: &CompletionRequest) -> Self {
        Self {
            model: request.model.clone(),
            effort: request.reasoning.map(effort_level),
        }
    }
}

/// Claude Code's effort levels: low, medium, high, xhigh, max.
pub fn effort_level(e: ReasoningEffort) -> &'static str {
    match e {
        ReasoningEffort::None | ReasoningEffort::Minimal | ReasoningEffort::Low => "low",
        ReasoningEffort::Medium => "medium",
        ReasoningEffort::High => "high",
        ReasoningEffort::Xhigh => "xhigh",
        ReasoningEffort::Max => "max",
    }
}

/// The tools offered to Claude Code, as MCP tool entries.
fn tool_list(request: &CompletionRequest) -> Vec<Value> {
    if request.no_tools {
        return Vec::new();
    }
    request
        .tools
        .iter()
        .map(|t| {
            json!({
                "name": t.name,
                "description": t.description,
                "inputSchema": t.parameters,
            })
        })
        .collect()
}

/// A message's place in the conversation, ignoring wording Oscar may trim
/// later: its role, and the call ids it carries.
fn key(m: &Message) -> String {
    match m.role {
        Role::System => "s".into(),
        Role::User => "u".into(),
        Role::Assistant => {
            let ids: Vec<&str> = m.tool_calls.iter().map(|c| c.id.as_str()).collect();
            format!("a:{}", ids.join(","))
        }
        Role::Tool => format!("t:{}", m.tool_call_id.as_deref().unwrap_or("")),
    }
}

fn keys(messages: &[Message]) -> Vec<String> {
    messages
        .iter()
        .filter(|m| m.role != Role::System)
        .map(key)
        .collect()
}

fn system_prompt(messages: &[Message]) -> String {
    messages
        .iter()
        .filter(|m| m.role == Role::System)
        .map(|m| m.content.as_str())
        .collect::<Vec<_>>()
        .join("\n\n")
}

/// The conversation so far as one user message for a fresh process.
fn transcript_turn(messages: &[Message]) -> Value {
    let talk: Vec<&Message> = messages.iter().filter(|m| m.role != Role::System).collect();
    // A single user message needs no transcript.
    if let [only] = talk.as_slice()
        && only.role == Role::User
    {
        return user_turn(&only.content, &only.images);
    }
    let (last_user, earlier) = match talk.split_last() {
        Some((last, rest)) if last.role == Role::User => (Some(*last), rest),
        _ => (None, talk.as_slice()),
    };
    let mut text = String::from(
        "[The conversation so far, for context. You said the Assistant lines; the Tool \
         lines are results of tools you called.]\n\n",
    );
    for m in earlier {
        match m.role {
            Role::User => text.push_str(&format!("User: {}\n\n", m.content.trim())),
            Role::Assistant => {
                if !m.content.trim().is_empty() {
                    text.push_str(&format!("Assistant: {}\n\n", m.content.trim()));
                }
                for c in &m.tool_calls {
                    text.push_str(&format!("Assistant called {}({})\n\n", c.name, c.arguments));
                }
            }
            Role::Tool => {
                text.push_str(&format!(
                    "Tool result: {}\n\n",
                    cut(m.content.trim(), TRANSCRIPT_RESULT_CHARS)
                ));
            }
            Role::System => {}
        }
    }
    match last_user {
        Some(u) => {
            text.push_str("[The new message:]\n\n");
            text.push_str(&u.content);
            user_turn(&text, &u.images)
        }
        None => {
            text.push_str("[Carry on with the task from here.]");
            user_turn(&text, &[])
        }
    }
}

fn cut(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        return text.to_string();
    }
    let kept: String = text.chars().take(max).collect();
    format!("{kept}… [cut]")
}

/// A stream-json user message.
fn user_turn(text: &str, images: &[ImagePart]) -> Value {
    let content = if images.is_empty() {
        Value::String(text.to_string())
    } else {
        let mut blocks = vec![json!({"type": "text", "text": text})];
        for i in images {
            blocks.push(json!({
                "type": "image",
                "source": {"type": "base64", "media_type": i.mime, "data": i.data},
            }));
        }
        Value::Array(blocks)
    };
    json!({"type": "user", "message": {"role": "user", "content": content}})
}

/// A folder only this user can open, removed when dropped.
struct PrivateDir(PathBuf);

/// Private folders are named `oscar-claude-code-<pid>-<random>`.
const DIR_PREFIX: &str = "oscar-claude-code-";

impl PrivateDir {
    fn new() -> std::io::Result<Self> {
        use std::os::unix::fs::DirBuilderExt;
        sweep_stale(&std::env::temp_dir());
        let mut bytes = [0u8; 8];
        getrandom::fill(&mut bytes).map_err(|e| std::io::Error::other(e.to_string()))?;
        let name: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
        let path = std::env::temp_dir().join(format!("{DIR_PREFIX}{}-{name}", std::process::id()));
        std::fs::DirBuilder::new().mode(0o700).create(&path)?;
        Ok(Self(path))
    }

    /// The system prompt, once Claude Code has read it (it keeps it for the
    /// conversation): nothing of the conversation stays on disk while it
    /// runs. The MCP settings stay (no secrets; Claude Code may reconnect).
    fn forget_files(&self) {
        let _ = std::fs::remove_file(self.0.join("system.md"));
    }
}

/// Folders an Oscar process that is gone left behind (it was killed, or
/// ended with conversations open).
fn sweep_stale(tmp: &Path) {
    let Ok(entries) = std::fs::read_dir(tmp) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(rest) = name.to_str().and_then(|n| n.strip_prefix(DIR_PREFIX)) else {
            continue;
        };
        let Some(pid) = rest.split('-').next().and_then(|p| p.parse::<u32>().ok()) else {
            continue;
        };
        if pid != std::process::id() && !Path::new(&format!("/proc/{pid}")).exists() {
            let _ = std::fs::remove_dir_all(entry.path());
        }
    }
}

impl Drop for PrivateDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

enum Event {
    /// A line Claude Code printed (stream-json).
    Line(Value),
    /// Claude Code called one of Oscar's tools.
    Call(HeldCall),
    /// Claude Code's output ended.
    Closed,
}

struct HeldCall {
    /// Claude's tool-use id, when Claude Code sends it.
    id: Option<String>,
    name: String,
    reply: oneshot::Sender<Value>,
}

enum State {
    /// No turn running.
    Idle,
    /// A turn is running and its output not read to the end (a step was
    /// cancelled midway).
    Running,
    /// The step ended in these tool calls; their results come next.
    Waiting(Vec<ToolCall>),
}

struct Session {
    child: tokio::process::Child,
    stdin: tokio::process::ChildStdin,
    events: mpsc::UnboundedReceiver<Event>,
    /// Events read early (while waiting for an echo), handed out first.
    backlog: std::collections::VecDeque<Event>,
    tools: Arc<std::sync::Mutex<Vec<Value>>>,
    notices: Option<mpsc::UnboundedSender<Value>>,
    stderr: Arc<std::sync::Mutex<String>>,
    shape: Shape,
    /// Keys of the messages this process has seen (no system messages).
    known: Vec<String>,
    state: State,
    /// Calls Claude Code made that Oscar has not answered yet: it runs a
    /// tool as soon as the call has streamed in, before the step ends.
    held: Vec<HeldCall>,
    used: Instant,
    dead: bool,
    dir: PrivateDir,
}

impl Drop for Session {
    fn drop(&mut self) {
        let _ = self.child.start_kill();
    }
}

impl Session {
    async fn start(
        launch: &Launch,
        label: &str,
        request: &CompletionRequest,
        shape: Shape,
        tools: Option<Vec<Value>>,
    ) -> Result<Self, ProviderError> {
        let io = |e: std::io::Error| ProviderError::Transport {
            provider: label.to_string(),
            message: e.to_string(),
        };
        let dir = PrivateDir::new().map_err(io)?;
        let system = dir.0.join("system.md");
        write_private(&system, &system_prompt(&request.messages)).map_err(io)?;

        let (tx, rx) = mpsc::unbounded_channel();
        let tool_table = Arc::new(std::sync::Mutex::new(tools.clone().unwrap_or_default()));
        let mut cmd = tokio::process::Command::new(&launch.program);
        cmd.arg("-p")
            .args(["--input-format", "stream-json"])
            .args(["--output-format", "stream-json"])
            .args(["--verbose", "--include-partial-messages"])
            // Each user message is echoed once read: a steer is known to be
            // in before the tool result it must join is released.
            .arg("--replay-user-messages")
            .args(["--tools", ""])
            .args(["--setting-sources", ""])
            .arg("--disable-slash-commands")
            .arg("--no-session-persistence")
            .args(["--permission-mode", "dontAsk"])
            .arg("--model")
            .arg(&shape.model)
            .arg("--system-prompt-file")
            .arg(&system);
        if let Some(e) = shape.effort {
            cmd.args(["--effort", e]);
        }
        let mut notices = None;
        if tools.is_some() {
            let socket = dir.0.join("mcp.sock");
            let listener = tokio::net::UnixListener::bind(&socket).map_err(io)?;
            let (out_tx, out_rx) = mpsc::unbounded_channel();
            notices = Some(out_tx.clone());
            tokio::spawn(serve_mcp(
                listener,
                tool_table.clone(),
                tx.clone(),
                out_tx,
                out_rx,
            ));
            let mut args: Vec<String> = launch.bridge.iter().skip(1).cloned().collect();
            args.push(socket.to_string_lossy().into_owned());
            let config = json!({"mcpServers": {SERVER: {
                "type": "stdio",
                "command": launch.bridge.first().cloned().unwrap_or_default(),
                "args": args,
            }}});
            let config_path = dir.0.join("mcp.json");
            write_private(&config_path, &config.to_string()).map_err(io)?;
            cmd.arg("--strict-mcp-config")
                .arg("--mcp-config")
                .arg(&config_path)
                .args(["--allowedTools", &format!("mcp__{SERVER}")]);
        } else {
            cmd.arg("--strict-mcp-config");
        }
        cmd.env_clear();
        for name in PASSED_ENV {
            if let Some(v) = std::env::var_os(name) {
                cmd.env(name, v);
            }
        }
        // An approval can take a person a while: the held call must not
        // time out under them.
        cmd.env("MCP_TOOL_TIMEOUT", "86400000")
            .env("MCP_TIMEOUT", "60000")
            .env("TERM", "dumb")
            .current_dir(&dir.0)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true);
        let mut child = cmd.spawn().map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                ProviderError::Api {
                    provider: label.to_string(),
                    message: format!(
                        "Claude Code (`{}`) is not installed: install it from \
                         https://claude.com/claude-code and sign in once by running `claude`",
                        launch.program.display()
                    ),
                }
            } else {
                io(e)
            }
        })?;
        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| io(std::io::Error::other("no stdin")))?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| io(std::io::Error::other("no stdout")))?;
        let stderr_pipe = child.stderr.take();
        let stderr = Arc::new(std::sync::Mutex::new(String::new()));
        tokio::spawn(read_stdout(stdout, tx));
        if let Some(pipe) = stderr_pipe {
            tokio::spawn(read_stderr(pipe, stderr.clone()));
        }
        Ok(Self {
            child,
            stdin,
            events: rx,
            backlog: std::collections::VecDeque::new(),
            tools: tool_table,
            notices,
            stderr,
            shape,
            known: Vec::new(),
            state: State::Idle,
            held: Vec::new(),
            used: Instant::now(),
            dead: false,
            dir,
        })
    }

    /// The messages after what this process has seen, when `messages`
    /// continues it in a way the process can take: new user messages when
    /// idle, the held calls' results (and steers) when waiting.
    fn continues<'a>(&self, messages: &'a [Message]) -> Option<Vec<&'a Message>> {
        let talk: Vec<&Message> = messages.iter().filter(|m| m.role != Role::System).collect();
        if talk.len() <= self.known.len() {
            return None;
        }
        if talk.iter().zip(&self.known).any(|(m, k)| key(m) != *k) {
            return None;
        }
        let new: Vec<&Message> = talk[self.known.len()..].to_vec();
        if new
            .iter()
            .any(|m| m.role == Role::Assistant || m.role == Role::System)
        {
            return None;
        }
        Some(new)
    }

    /// Says which of Oscar's tools Claude Code did not take (a name it
    /// refuses, say), from the list its start reports.
    fn check_tools(&self, reported: &Value, servers: &Value) {
        let Some(reported) = reported.as_array() else {
            return;
        };
        let took: std::collections::HashSet<&str> = reported
            .iter()
            .filter_map(|t| t.as_str()?.strip_prefix(PREFIX))
            .collect();
        let offered = self.tools.lock().map(|t| t.clone()).unwrap_or_default();
        let missing: Vec<&str> = offered
            .iter()
            .filter_map(|t| t["name"].as_str())
            .filter(|n| !took.contains(n))
            .collect();
        if !missing.is_empty() {
            tracing::warn!(
                "Claude Code did not take {} of Oscar's tools ({}): {}",
                missing.len(),
                servers,
                missing.join(", ")
            );
        }
    }

    fn set_tools(&mut self, tools: Vec<Value>) {
        let changed = {
            let mut table = self.tools.lock().unwrap_or_else(|e| e.into_inner());
            if *table == tools {
                false
            } else {
                *table = tools;
                true
            }
        };
        if changed && let Some(n) = &self.notices {
            let _ = n.send(json!({"jsonrpc": "2.0", "method": "notifications/tools/list_changed"}));
        }
    }

    /// One step on a live process.
    async fn step(
        &mut self,
        label: &str,
        request: &CompletionRequest,
        new: Vec<&Message>,
        sink: &DeltaSink,
    ) -> Result<Completion, ProviderError> {
        let state = std::mem::replace(&mut self.state, State::Idle);
        tracing::debug!(
            "claude-code step: {} new message(s) ({}), state {}",
            new.len(),
            new.iter().map(|m| key(m)).collect::<Vec<_>>().join(" "),
            match &state {
                State::Idle => "idle",
                State::Running => "running",
                State::Waiting(_) => "waiting",
            }
        );
        let (results, after): (Vec<&Message>, Vec<&Message>) = {
            let n = new.iter().take_while(|m| m.role == Role::Tool).count();
            (new[..n].to_vec(), new[n..].to_vec())
        };
        match state {
            State::Waiting(calls)
                if !results.is_empty()
                    && results.iter().all(|r| {
                        calls
                            .iter()
                            .any(|c| Some(c.id.as_str()) == r.tool_call_id.as_deref())
                    }) =>
            {
                // The held calls get Oscar's results.
                let mut answers: HashMap<String, Value> = HashMap::new();
                for r in &results {
                    answers.insert(
                        r.tool_call_id.clone().unwrap_or_default(),
                        tool_reply(&r.content, &r.images, false),
                    );
                }
                for c in &calls {
                    answers
                        .entry(c.id.clone())
                        .or_insert_with(|| tool_reply("This call did not run.", &[], true));
                }
                if after
                    .iter()
                    .all(|m| oscar_core::control::joins_running_turn(&m.content))
                {
                    // A steer or a redirect joins the running turn as the
                    // user's own message (never inside a tool result, which
                    // Claude rightly distrusts): Claude Code reads it with
                    // the results.
                    for m in &after {
                        tracing::debug!("claude-code: a steer joins the running turn");
                        self.send(label, &user_turn(&m.content, &m.images)).await?;
                        self.wait_for_echo(&m.content).await;
                    }
                    self.known.extend(new.iter().map(|m| key(m)));
                    self.state = State::Running;
                    let out = self.read_step(label, sink, Some((answers, calls))).await;
                    self.after_step(&out);
                    out
                } else {
                    // A new message after a turn that ended without its
                    // reply (stopped): that turn closes with its results,
                    // then the message starts the next one.
                    self.known.extend(results.iter().map(|m| key(m)));
                    self.finish_old_turn(label, Some((answers, calls))).await?;
                    self.new_turn(label, request, Vec::new(), after, sink).await
                }
            }
            State::Waiting(calls) => {
                // Oscar went on without these calls: end the old turn first.
                let mut answers = HashMap::new();
                for c in &calls {
                    answers.insert(c.id.clone(), tool_reply("Stopped by the user.", &[], true));
                }
                self.finish_old_turn(label, Some((answers, calls))).await?;
                self.new_turn(label, request, results, after, sink).await
            }
            State::Running => {
                self.finish_old_turn(label, None).await?;
                self.new_turn(label, request, results, after, sink).await
            }
            State::Idle => self.new_turn(label, request, results, after, sink).await,
        }
    }

    async fn new_turn(
        &mut self,
        label: &str,
        _request: &CompletionRequest,
        results: Vec<&Message>,
        after: Vec<&Message>,
        sink: &DeltaSink,
    ) -> Result<Completion, ProviderError> {
        if !results.is_empty() || after.is_empty() {
            return Err(ProviderError::Api {
                provider: label.to_string(),
                message: "tool results without the calls they answer".into(),
            });
        }
        let text: Vec<&str> = after.iter().map(|m| m.content.as_str()).collect();
        let images: Vec<ImagePart> = after.iter().flat_map(|m| m.images.clone()).collect();
        self.known.extend(after.iter().map(|m| key(m)));
        self.run_turn(label, user_turn(&text.join("\n\n"), &images), sink)
            .await
    }

    /// Send a user message and read the first step.
    async fn run_turn(
        &mut self,
        label: &str,
        turn: Value,
        sink: &DeltaSink,
    ) -> Result<Completion, ProviderError> {
        self.send(label, &turn).await?;
        self.state = State::Running;
        let out = self.read_step(label, sink, None).await;
        self.after_step(&out);
        out
    }

    fn after_step(&mut self, out: &Result<Completion, ProviderError>) {
        if let Ok(c) = out {
            self.known.push(key(&c.message));
        }
    }

    async fn send(&mut self, label: &str, value: &Value) -> Result<(), ProviderError> {
        let mut line = value.to_string();
        line.push('\n');
        self.stdin
            .write_all(line.as_bytes())
            .await
            .map_err(|e| self.gone(label, &e.to_string()))?;
        self.stdin
            .flush()
            .await
            .map_err(|e| self.gone(label, &e.to_string()))
    }

    fn gone(&self, label: &str, why: &str) -> ProviderError {
        let stderr = self.stderr.lock().map(|s| s.clone()).unwrap_or_default();
        let tail = stderr.trim();
        ProviderError::Transport {
            provider: label.to_string(),
            message: if tail.is_empty() {
                format!("Claude Code stopped ({why})")
            } else {
                format!("Claude Code stopped: {}", cut(tail, 400))
            },
        }
    }

    /// The next event: one read early first, then Claude Code's output.
    async fn next_event(&mut self) -> Option<Event> {
        match self.backlog.pop_front() {
            Some(e) => Some(e),
            None => self.events.recv().await,
        }
    }

    /// Wait (a few seconds at most) until Claude Code echoes the user
    /// message starting like `text`: then it has it, and a tool result
    /// released next cannot overtake it. Anything else read meanwhile is
    /// kept for the step.
    async fn wait_for_echo(&mut self, text: &str) {
        let start: String = text.chars().take(60).collect();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            let Ok(Some(event)) = tokio::time::timeout(left, self.events.recv()).await else {
                return;
            };
            if let Event::Line(v) = &event
                && v["type"] == "user"
                && echoed_text(&v["message"]["content"]).starts_with(&start)
            {
                tracing::debug!("claude-code: the steer was echoed");
                return;
            }
            self.backlog.push_back(event);
        }
    }

    /// End a turn Oscar no longer follows: answer what is held, interrupt,
    /// and read to its end.
    async fn finish_old_turn(
        &mut self,
        label: &str,
        mut held: Option<(HashMap<String, Value>, Vec<ToolCall>)>,
    ) -> Result<(), ProviderError> {
        let request_id = format!("interrupt-{}", self.known.len());
        let interrupt = json!({
            "type": "control_request",
            "request_id": request_id,
            "request": {"subtype": "interrupt"},
        });
        for call in std::mem::take(&mut self.held) {
            let reply = held
                .as_mut()
                .and_then(|(answers, calls)| take_answer(answers, calls, &call))
                .unwrap_or_else(|| tool_reply("Stopped by the user.", &[], true));
            let _ = call.reply.send(reply);
        }
        self.send(label, &interrupt).await?;
        // Both the turn's end and the interrupt's answer, in either order
        // (a turn that ended before the interrupt arrived ends normally;
        // an idle Claude Code only answers): nothing stale is left for the
        // next turn to read as its own.
        let (mut ended, mut acked) = (false, false);
        while !(ended && acked) {
            let event = tokio::time::timeout(Duration::from_secs(120), self.next_event())
                .await
                .map_err(|_| self.gone(label, "no answer to an interrupt"))?;
            match event {
                Some(Event::Line(v)) if v["type"] == "result" => ended = true,
                Some(Event::Line(v))
                    if v["type"] == "control_response"
                        && v["response"]["request_id"] == request_id.as_str() =>
                {
                    acked = true
                }
                Some(Event::Line(_)) => {}
                Some(Event::Call(call)) => {
                    let reply = held
                        .as_mut()
                        .and_then(|(answers, calls)| take_answer(answers, calls, &call))
                        .unwrap_or_else(|| tool_reply("Stopped by the user.", &[], true));
                    let _ = call.reply.send(reply);
                }
                Some(Event::Closed) | None => return Err(self.gone(label, "output ended")),
            }
        }
        self.state = State::Idle;
        Ok(())
    }

    /// Read events until the step ends: tool calls (the turn waits for
    /// their results) or the end of the turn.
    async fn read_step(
        &mut self,
        label: &str,
        sink: &DeltaSink,
        mut held: Option<(HashMap<String, Value>, Vec<ToolCall>)>,
    ) -> Result<Completion, ProviderError> {
        let mut text = String::new();
        let mut calls: Vec<ToolCall> = Vec::new();
        let mut usage = Usage::default();
        let mut stop: Option<String> = None;
        let mut error: Option<(String, String)> = None;
        // Calls that came in before their results: answered now, when this
        // step brings them.
        for call in std::mem::take(&mut self.held) {
            match held
                .as_mut()
                .and_then(|(answers, calls)| take_answer(answers, calls, &call))
            {
                Some(reply) => {
                    let _ = call.reply.send(reply);
                }
                None => self.held.push(call),
            }
        }
        loop {
            let Some(event) = self.next_event().await else {
                return Err(self.gone(label, "output ended"));
            };
            let v = match event {
                Event::Line(v) => v,
                Event::Call(call) => {
                    // A result Oscar has: back at once. Otherwise the call
                    // waits for the step that brings its result.
                    match held
                        .as_mut()
                        .and_then(|(answers, calls)| take_answer(answers, calls, &call))
                    {
                        Some(reply) => {
                            let _ = call.reply.send(reply);
                        }
                        None => self.held.push(call),
                    }
                    continue;
                }
                Event::Closed => return Err(self.gone(label, "output ended")),
            };
            match v["type"].as_str().unwrap_or("") {
                "system" if v["subtype"] == "init" => {
                    self.dir.forget_files();
                    self.check_tools(&v["tools"], &v["mcp_servers"]);
                }
                "stream_event" => {
                    let e = &v["event"];
                    match e["type"].as_str().unwrap_or("") {
                        "message_start" => {
                            text.clear();
                            calls.clear();
                            stop = None;
                        }
                        "content_block_delta" => match e["delta"]["type"].as_str() {
                            Some("text_delta") => {
                                let t = e["delta"]["text"].as_str().unwrap_or("");
                                text.push_str(t);
                                let _ = sink.send(Delta::Text(t.to_string()));
                            }
                            Some("thinking_delta") => {
                                let t = e["delta"]["thinking"].as_str().unwrap_or("");
                                let _ = sink.send(Delta::Reasoning(t.to_string()));
                            }
                            _ => {}
                        },
                        "message_delta" => {
                            stop = e["delta"]["stop_reason"].as_str().map(str::to_string);
                            usage = step_usage(&e["usage"]);
                        }
                        "message_stop" if stop.as_deref() == Some("tool_use") => {
                            if calls.is_empty() {
                                continue;
                            }
                            self.state = State::Waiting(calls.clone());
                            return Ok(Completion {
                                message: Message::assistant(text, calls),
                                usage,
                                stop: StopReason::ToolUse,
                            });
                        }
                        _ => {}
                    }
                }
                "assistant" => {
                    if let Some(kind) = v["error"].as_str() {
                        let said = v["message"]["content"][0]["text"]
                            .as_str()
                            .unwrap_or("")
                            .to_string();
                        error = Some((kind.to_string(), said));
                    }
                    if let Some(blocks) = v["message"]["content"].as_array() {
                        for b in blocks {
                            if b["type"] == "tool_use" {
                                let name = b["name"].as_str().unwrap_or("");
                                calls.push(ToolCall {
                                    id: b["id"].as_str().unwrap_or("").to_string(),
                                    name: name.strip_prefix(PREFIX).unwrap_or(name).to_string(),
                                    arguments: b["input"].clone(),
                                });
                            }
                        }
                    }
                }
                "result" => {
                    self.state = State::Idle;
                    if v["is_error"].as_bool().unwrap_or(false) || error.is_some() {
                        return Err(failure(label, &v, error));
                    }
                    let stop = match stop.as_deref() {
                        Some("max_tokens") => StopReason::MaxTokens,
                        _ => StopReason::EndTurn,
                    };
                    if text.is_empty()
                        && let Some(r) = v["result"].as_str()
                    {
                        text = r.to_string();
                    }
                    return Ok(Completion {
                        message: Message::assistant(text, Vec::new()),
                        usage,
                        stop,
                    });
                }
                _ => {}
            }
        }
    }
}

/// The text of an echoed user message (a string, or text blocks).
fn echoed_text(content: &Value) -> String {
    match content {
        Value::String(s) => s.clone(),
        Value::Array(blocks) => blocks
            .iter()
            .filter_map(|b| b["text"].as_str())
            .collect::<Vec<_>>()
            .join("\n"),
        _ => String::new(),
    }
}

/// The reply for a held call: by Claude's tool-use id, or (without one)
/// the first unanswered call of that name.
fn take_answer(
    answers: &mut HashMap<String, Value>,
    calls: &mut Vec<ToolCall>,
    call: &HeldCall,
) -> Option<Value> {
    let id = match &call.id {
        Some(id) => id.clone(),
        None => calls.iter().find(|c| c.name == call.name)?.id.clone(),
    };
    let answer = answers.remove(&id)?;
    calls.retain(|c| c.id != id);
    Some(answer)
}

/// An MCP `tools/call` result.
fn tool_reply(text: &str, images: &[ImagePart], is_error: bool) -> Value {
    let mut content = vec![json!({"type": "text", "text": text})];
    for i in images {
        content.push(json!({"type": "image", "data": i.data, "mimeType": i.mime}));
    }
    json!({"content": content, "isError": is_error})
}

/// Usage of one model call, the way Oscar counts it: every input token in
/// `prompt_tokens`, cache reads and writes inside it.
fn step_usage(u: &Value) -> Usage {
    let n = |k: &str| u[k].as_u64().unwrap_or(0);
    let read = n("cache_read_input_tokens");
    let written = n("cache_creation_input_tokens");
    Usage {
        prompt_tokens: n("input_tokens") + read + written,
        completion_tokens: n("output_tokens"),
        cached_tokens: read,
        cache_write_tokens: written,
    }
}

/// A failed turn in Oscar's words: not signed in, a plan limit, or what
/// Claude Code said.
fn failure(label: &str, result: &Value, error: Option<(String, String)>) -> ProviderError {
    let (kind, said) = error.unwrap_or_default();
    let said = if said.is_empty() {
        result["result"].as_str().unwrap_or("").to_string()
    } else {
        said
    };
    let lower = said.to_ascii_lowercase();
    if kind == "authentication_failed"
        || lower.contains("not logged in")
        || lower.contains("/login")
    {
        return ProviderError::Api {
            provider: label.to_string(),
            message: "Claude Code is not signed in: run `claude` once and sign in with /login"
                .into(),
        };
    }
    if kind == "rate_limit"
        || lower.contains("limit reached")
        || lower.contains("usage limit")
        || lower.contains("hit your limit")
    {
        // A plan limit resets in hours: a used-up quota (no retries; a
        // fallback model takes over), not a passing rate limit.
        return ProviderError::http(
            label,
            429,
            format!(
                "your Claude plan's usage limit (quota) is reached: {}",
                cut(said.trim(), 200)
            ),
        );
    }
    let message = if said.trim().is_empty() {
        format!(
            "the turn ended with {}",
            result["subtype"].as_str().unwrap_or("an error")
        )
    } else {
        cut(said.trim(), 300)
    };
    ProviderError::Api {
        provider: label.to_string(),
        message,
    }
}

fn write_private(path: &Path, text: &str) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    f.write_all(text.as_bytes())
}

async fn read_stdout(stdout: tokio::process::ChildStdout, tx: mpsc::UnboundedSender<Event>) {
    let mut lines = BufReader::new(stdout).lines();
    while let Ok(Some(line)) = lines.next_line().await {
        if let Ok(v) = serde_json::from_str::<Value>(&line)
            && tx.send(Event::Line(v)).is_err()
        {
            return;
        }
    }
    let _ = tx.send(Event::Closed);
}

async fn read_stderr(stderr: tokio::process::ChildStderr, keep: Arc<std::sync::Mutex<String>>) {
    let mut lines = BufReader::new(stderr).lines();
    while let Ok(Some(line)) = lines.next_line().await {
        if let Ok(mut k) = keep.lock() {
            k.push_str(&line);
            k.push('\n');
            if k.len() > 4_000 {
                let cut = k.len() - 2_000;
                let at = (cut..k.len()).find(|i| k.is_char_boundary(*i)).unwrap_or(0);
                k.drain(..at);
            }
        }
    }
}

/// Oscar's MCP server for one process: tools from `tools`, calls handed to
/// the session as events and answered when the session replies.
async fn serve_mcp(
    listener: tokio::net::UnixListener,
    tools: Arc<std::sync::Mutex<Vec<Value>>>,
    events: mpsc::UnboundedSender<Event>,
    out_tx: mpsc::UnboundedSender<Value>,
    mut out_rx: mpsc::UnboundedReceiver<Value>,
) {
    let Ok((stream, _)) = listener.accept().await else {
        return;
    };
    let (read, mut write) = stream.into_split();
    let mut lines = BufReader::new(read).lines();
    loop {
        tokio::select! {
            line = lines.next_line() => {
                let Ok(Some(line)) = line else { return };
                let Ok(msg) = serde_json::from_str::<Value>(&line) else { continue };
                let id = msg.get("id").cloned();
                let method = msg["method"].as_str().unwrap_or("");
                let Some(id) = id else { continue }; // a notification
                let reply = match method {
                    "initialize" => Some(json!({
                        "protocolVersion": msg["params"]["protocolVersion"]
                            .as_str()
                            .unwrap_or("2025-06-18"),
                        "capabilities": {"tools": {"listChanged": true}},
                        "serverInfo": {"name": SERVER, "version": env!("CARGO_PKG_VERSION")},
                    })),
                    "tools/list" => {
                        let list = tools.lock().map(|t| t.clone()).unwrap_or_default();
                        Some(json!({"tools": list}))
                    }
                    "ping" => Some(json!({})),
                    "tools/call" => {
                        let (reply_tx, reply_rx) = oneshot::channel();
                        let call = HeldCall {
                            id: msg["params"]["_meta"]["claudecode/toolUseId"]
                                .as_str()
                                .map(str::to_string),
                            name: msg["params"]["name"].as_str().unwrap_or("").to_string(),
                            reply: reply_tx,
                        };
                        if events.send(Event::Call(call)).is_err() {
                            return;
                        }
                        let out = out_tx.clone();
                        let id = id.clone();
                        tokio::spawn(async move {
                            let result = reply_rx.await.unwrap_or_else(|_| {
                                tool_reply("Oscar stopped before this call ran.", &[], true)
                            });
                            let _ = out.send(json!({"jsonrpc": "2.0", "id": id, "result": result}));
                        });
                        None
                    }
                    _ => {
                        let error = json!({"code": -32601, "message": "Method not found"});
                        let _ = out_tx.send(json!({"jsonrpc": "2.0", "id": id, "error": error}));
                        None
                    }
                };
                if let Some(result) = reply {
                    let _ = out_tx.send(json!({"jsonrpc": "2.0", "id": id, "result": result}));
                }
            }
            out = out_rx.recv() => {
                let Some(out) = out else { return };
                let mut line = out.to_string();
                line.push('\n');
                if write.write_all(line.as_bytes()).await.is_err() {
                    return;
                }
            }
        }
    }
}

/// The bridge Claude Code runs as Oscar's MCP server: its standard input
/// and output joined to the session's socket.
pub async fn bridge(socket: &Path) -> std::io::Result<()> {
    let stream = tokio::net::UnixStream::connect(socket).await?;
    let (mut read, mut write) = stream.into_split();
    let mut stdin = tokio::io::stdin();
    let mut stdout = tokio::io::stdout();
    let up = async {
        let r = tokio::io::copy(&mut stdin, &mut write).await;
        let _ = write.shutdown().await;
        r
    };
    let down = async {
        let r = tokio::io::copy(&mut read, &mut stdout).await;
        let _ = stdout.flush().await;
        r
    };
    tokio::select! {
        r = up => r.map(|_| ()),
        r = down => r.map(|_| ()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn m(role: Role, text: &str) -> Message {
        Message::text(role, text)
    }

    #[test]
    fn keys_ignore_wording_but_not_calls() {
        let a = Message::assistant(
            "x",
            vec![ToolCall {
                id: "toolu_1".into(),
                name: "read".into(),
                arguments: json!({}),
            }],
        );
        assert_eq!(key(&a), "a:toolu_1");
        assert_eq!(
            key(&Message::tool_result("toolu_1", "long text")),
            "t:toolu_1"
        );
        assert_eq!(key(&m(Role::User, "a")), key(&m(Role::User, "b")));
    }

    #[test]
    fn a_single_message_goes_as_it_is_and_a_history_as_a_transcript() {
        let one = transcript_turn(&[m(Role::System, "sys"), m(Role::User, "hello")]);
        assert_eq!(one["message"]["content"], "hello");
        let many = transcript_turn(&[
            m(Role::System, "sys"),
            m(Role::User, "first"),
            m(Role::Assistant, "answer"),
            m(Role::User, "second"),
        ]);
        let text = many["message"]["content"].as_str().unwrap();
        assert!(text.contains("User: first"));
        assert!(text.contains("Assistant: answer"));
        assert!(text.ends_with("second"));
        assert!(!text.contains("sys"), "the system prompt goes in its file");
    }

    #[test]
    fn efforts_map_to_claude_codes_levels() {
        assert_eq!(effort_level(ReasoningEffort::Minimal), "low");
        assert_eq!(effort_level(ReasoningEffort::Xhigh), "xhigh");
        assert_eq!(effort_level(ReasoningEffort::Max), "max");
    }

    #[test]
    fn failures_say_what_to_do() {
        let r = json!({"type": "result", "is_error": true, "result": "Not logged in · Please run /login"});
        let e = failure("claude-code", &r, None).to_string();
        assert!(e.contains("not signed in") && e.contains("/login"), "{e}");
        let limit = failure(
            "claude-code",
            &json!({}),
            Some(("rate_limit".into(), "You've hit your limit".into())),
        );
        assert!(matches!(limit, ProviderError::Http { status: 429, .. }));
    }

    #[test]
    fn usage_counts_every_input_token() {
        let u = step_usage(&json!({
            "input_tokens": 2, "cache_creation_input_tokens": 100,
            "cache_read_input_tokens": 1000, "output_tokens": 7
        }));
        assert_eq!(u.prompt_tokens, 1102);
        assert_eq!(u.cached_tokens, 1000);
        assert_eq!(u.cache_write_tokens, 100);
        assert_eq!(u.completion_tokens, 7);
    }
}
