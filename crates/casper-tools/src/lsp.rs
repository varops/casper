//! Code diagnostics after edits, from language servers.
//!
//! After `write_file`, `edit_file` or `patch` changes a file whose language
//! has a server (configured, or found on PATH: rust-analyzer, basedpyright
//! or pyright or pylsp, typescript-language-server, gopls, clangd,
//! lua-language-server, bash-language-server, zls), Casper sends the file to
//! that server over stdio and appends the errors and warnings it reports
//! (at most 20) to the tool's result.
//!
//! - One server per workspace and language, started on first use, kept
//!   running, shut down after ten minutes without use and when Casper
//!   exits.
//! - The wait for diagnostics is bounded (`lsp_wait_ms`, 3 s by default); a
//!   server still starting simply reports on a later edit.
//! - Never in the way: the write has happened before any of this, and a
//!   server that is missing, crashes or times out changes nothing in the
//!   result. Failures go to `$CASPER_HOME/logs/lsp.log`, which `casper lsp
//!   status` shows.
//! - Language servers are optional external programs; Casper speaks the
//!   protocol itself (JSON-RPC with `Content-Length` frames).

#![forbid(unsafe_code)]

use crate::auto_checkpoint::ChangesFiles;
use casper_core::{Tool, ToolContext, ToolError, ToolOutput, ToolSpec};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt};

/// Diagnostics shown per file.
const MAX_SHOWN: usize = 20;
/// A message is cut at this many characters.
const MAX_MESSAGE: usize = 240;
/// Files larger than this are not sent to a server.
const MAX_FILE_BYTES: u64 = 4 * 1024 * 1024;
/// An idle server is shut down after this long.
pub const IDLE: Duration = Duration::from_secs(600);
/// A server that failed to start is not tried again for this long.
const RETRY_AFTER: Duration = Duration::from_secs(300);
/// The longest a server may take to answer `initialize`.
const INIT_TIMEOUT: Duration = Duration::from_secs(60);

/// A language Casper knows servers for.
#[derive(Debug, Clone, Copy)]
pub struct Language {
    /// The name in settings (`lsp_<id>`).
    pub id: &'static str,
    extensions: &'static [&'static str],
    /// Servers to look for on PATH, in order.
    candidates: &'static [&'static [&'static str]],
}

pub const LANGUAGES: &[Language] = &[
    Language {
        id: "rust",
        extensions: &["rs"],
        candidates: &[&["rust-analyzer"]],
    },
    Language {
        id: "python",
        extensions: &["py", "pyi"],
        candidates: &[
            &["basedpyright-langserver", "--stdio"],
            &["pyright-langserver", "--stdio"],
            &["pylsp"],
        ],
    },
    Language {
        id: "typescript",
        extensions: &["ts", "tsx", "mts", "cts", "js", "jsx", "mjs", "cjs"],
        candidates: &[&["typescript-language-server", "--stdio"]],
    },
    Language {
        id: "go",
        extensions: &["go"],
        candidates: &[&["gopls"]],
    },
    Language {
        id: "c",
        extensions: &["c", "h", "cc", "cpp", "cxx", "hpp", "hh", "hxx"],
        candidates: &[&["clangd"]],
    },
    Language {
        id: "lua",
        extensions: &["lua"],
        candidates: &[&["lua-language-server"]],
    },
    Language {
        id: "bash",
        extensions: &["sh", "bash"],
        candidates: &[&["bash-language-server", "start"]],
    },
    Language {
        id: "zig",
        extensions: &["zig"],
        candidates: &[&["zls"]],
    },
];

impl Language {
    /// The language of a file, by its extension.
    pub fn of(path: &Path) -> Option<&'static Language> {
        let ext = path.extension()?.to_str()?.to_ascii_lowercase();
        LANGUAGES
            .iter()
            .find(|l| l.extensions.contains(&ext.as_str()))
    }

    pub fn by_id(id: &str) -> Option<&'static Language> {
        LANGUAGES.iter().find(|l| l.id == id)
    }

    /// The protocol's language id for `path`.
    fn language_id(&self, path: &Path) -> &'static str {
        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        match (self.id, ext.as_str()) {
            ("typescript", "tsx") => "typescriptreact",
            ("typescript", "js" | "mjs" | "cjs") => "javascript",
            ("typescript", "jsx") => "javascriptreact",
            ("c", "c" | "h") => "c",
            ("c", _) => "cpp",
            ("bash", _) => "shellscript",
            (id, _) => id,
        }
    }

    /// The programs looked for on PATH, in order.
    pub fn candidate_names(&self) -> Vec<&'static str> {
        self.candidates.iter().map(|c| c[0]).collect()
    }

    /// The first known server installed on PATH.
    pub fn detect(&self) -> Option<Vec<String>> {
        self.candidates
            .iter()
            .find(|c| which(c[0]).is_some())
            .map(|c| c.iter().map(|s| s.to_string()).collect())
    }
}

/// A program on PATH.
pub fn which(program: &str) -> Option<PathBuf> {
    if program.contains('/') {
        let p = PathBuf::from(program);
        return p.is_file().then_some(p);
    }
    std::env::var_os("PATH").and_then(|paths| {
        std::env::split_paths(&paths)
            .map(|d| d.join(program))
            .find(|p| p.is_file())
    })
}

/// Which servers to use and how long to wait for them.
#[derive(Debug, Clone)]
pub struct LspSettings {
    /// Per language: `Some(command)` configured, `None` turned off; absent
    /// languages use what is found on PATH.
    pub servers: HashMap<String, Option<Vec<String>>>,
    pub wait: Duration,
    /// Where failures are written (for `casper lsp status`).
    pub log: Option<PathBuf>,
}

impl Default for LspSettings {
    fn default() -> Self {
        Self {
            servers: HashMap::new(),
            wait: Duration::from_millis(3000),
            log: None,
        }
    }
}

impl LspSettings {
    /// The command for `lang`: configured, or detected; `None` when off or
    /// none is installed.
    pub fn command(&self, lang: &Language) -> Option<Vec<String>> {
        match self.servers.get(lang.id) {
            Some(Some(cmd)) if !cmd.is_empty() => Some(cmd.clone()),
            Some(_) => None,
            None => lang.detect(),
        }
    }

    fn note_failure(&self, lang: &str, command: &[String], why: &str) {
        let Some(path) = &self.log else { return };
        use std::io::Write;
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let line = format!(
            "{} {lang} `{}`: {}\n",
            chrono::Utc::now().format("%Y-%m-%d %H:%M:%S"),
            command.join(" "),
            casper_core::redact(why).replace('\n', " ")
        );
        if let Ok(mut f) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
        {
            let _ = f.write_all(line.as_bytes());
        }
    }
}

/// A `command` split into words (`"pyright-langserver --stdio"`), or
/// `None` for `off`.
pub fn parse_command(text: &str) -> Option<Vec<String>> {
    let t = text.trim();
    if t.is_empty()
        || matches!(
            t.to_ascii_lowercase().as_str(),
            "off" | "none" | "false" | "no"
        )
    {
        return None;
    }
    Some(t.split_whitespace().map(str::to_string).collect())
}

fn uri(path: &Path) -> String {
    let mut out = String::from("file://");
    for b in path.display().to_string().bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'/' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// Diagnostics a server published for one document.
#[derive(Default, Clone)]
struct Published {
    version: Option<i64>,
    items: Vec<Value>,
    /// Bumped on every publish.
    seq: u64,
}

/// One running language server.
struct Server {
    name: String,
    command: Vec<String>,
    root: PathBuf,
    writer: tokio::sync::Mutex<Option<tokio::process::ChildStdin>>,
    child: Mutex<Option<tokio::process::Child>>,
    next_id: AtomicI64,
    pending: Mutex<HashMap<i64, tokio::sync::oneshot::Sender<Value>>>,
    published: Mutex<HashMap<String, Published>>,
    seq: std::sync::atomic::AtomicU64,
    changed: tokio::sync::Notify,
    /// Open documents and their versions.
    docs: Mutex<HashMap<String, i64>>,
    last_used: Mutex<Instant>,
    /// Set once `initialize` was answered.
    ready: tokio::sync::watch::Receiver<Option<Result<(), String>>>,
}

async fn write_frame(
    writer: &tokio::sync::Mutex<Option<tokio::process::ChildStdin>>,
    msg: &Value,
) -> Result<(), String> {
    let body = msg.to_string();
    let mut guard = writer.lock().await;
    let pipe = guard.as_mut().ok_or("the server is gone")?;
    let frame = format!("Content-Length: {}\r\n\r\n{body}", body.len());
    pipe.write_all(frame.as_bytes())
        .await
        .map_err(|e| e.to_string())?;
    pipe.flush().await.map_err(|e| e.to_string())
}

impl Server {
    /// Spawn the server and initialize it in the background.
    fn start(command: Vec<String>, root: &Path) -> Result<Arc<Self>, String> {
        let program =
            which(&command[0]).ok_or_else(|| format!("{} is not installed", command[0]))?;
        let mut child = crate::spawn_retrying(|| {
            tokio::process::Command::new(&program)
                .args(&command[1..])
                .current_dir(root)
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::null())
                .kill_on_drop(true)
                .spawn()
        })
        .map_err(|e| format!("cannot start {}: {e}", command[0]))?;
        let stdin = child.stdin.take();
        let stdout = child.stdout.take().ok_or("no stdout")?;
        let (ready_tx, ready_rx) = tokio::sync::watch::channel(None);
        let server = Arc::new(Server {
            name: command[0]
                .rsplit('/')
                .next()
                .unwrap_or(&command[0])
                .to_string(),
            command,
            root: root.to_path_buf(),
            writer: tokio::sync::Mutex::new(stdin),
            child: Mutex::new(Some(child)),
            next_id: AtomicI64::new(1),
            pending: Mutex::default(),
            published: Mutex::default(),
            seq: Default::default(),
            changed: tokio::sync::Notify::new(),
            docs: Mutex::default(),
            last_used: Mutex::new(Instant::now()),
            ready: ready_rx,
        });
        // Reader: responses, published diagnostics, the server's requests.
        let reader = Arc::downgrade(&server);
        tokio::spawn(async move {
            let mut input = tokio::io::BufReader::new(stdout);
            loop {
                let mut len: Option<usize> = None;
                loop {
                    let mut line = String::new();
                    match input.read_line(&mut line).await {
                        Ok(0) | Err(_) => {
                            if let Some(s) = reader.upgrade() {
                                s.gone();
                            }
                            return;
                        }
                        Ok(_) => {}
                    }
                    let line = line.trim_end();
                    if line.is_empty() {
                        break;
                    }
                    if let Some(v) = line
                        .split_once(':')
                        .filter(|(k, _)| k.eq_ignore_ascii_case("content-length"))
                    {
                        len = v.1.trim().parse().ok();
                    }
                }
                let Some(len) = len.filter(|l| *l <= 64 * 1024 * 1024) else {
                    continue;
                };
                let mut body = vec![0u8; len];
                if input.read_exact(&mut body).await.is_err() {
                    if let Some(s) = reader.upgrade() {
                        s.gone();
                    }
                    return;
                }
                let Ok(msg) = serde_json::from_slice::<Value>(&body) else {
                    continue;
                };
                let Some(server) = reader.upgrade() else {
                    return;
                };
                server.receive(msg).await;
            }
        });
        // Initialize.
        let init = server.clone();
        tokio::spawn(async move {
            let root_uri = uri(&init.root);
            let params = json!({
                "processId": std::process::id(),
                "rootUri": root_uri,
                "rootPath": init.root.display().to_string(),
                "workspaceFolders": [{"uri": root_uri, "name": init.root.file_name().and_then(|n| n.to_str()).unwrap_or("workspace")}],
                "clientInfo": {"name": "Casper-Agent", "version": env!("CARGO_PKG_VERSION")},
                "capabilities": {
                    "textDocument": {
                        "synchronization": {"didSave": true, "dynamicRegistration": false},
                        "publishDiagnostics": {"relatedInformation": false, "versionSupport": true}
                    },
                    "workspace": {"configuration": true, "workspaceFolders": true}
                }
            });
            let outcome = match init.request("initialize", params, INIT_TIMEOUT).await {
                Ok(_) => init.notify("initialized", json!({})).await.map(|_| ()),
                Err(e) => Err(e),
            };
            let _ = ready_tx.send(Some(outcome));
        });
        Ok(server)
    }

    fn gone(&self) {
        if let Ok(mut p) = self.pending.lock() {
            p.clear();
        }
        self.changed.notify_waiters();
    }

    fn alive(&self) -> bool {
        self.child
            .lock()
            .ok()
            .and_then(|mut c| c.as_mut().map(|c| matches!(c.try_wait(), Ok(None))))
            .unwrap_or(false)
    }

    async fn receive(&self, msg: Value) {
        let method = msg.get("method").and_then(Value::as_str);
        let id = msg.get("id").cloned();
        match (method, id) {
            (None, Some(id)) => {
                if let Some(id) = id.as_i64()
                    && let Some(tx) = self.pending.lock().ok().and_then(|mut p| p.remove(&id))
                {
                    let _ = tx.send(msg);
                }
            }
            (Some("textDocument/publishDiagnostics"), _) => {
                let params = &msg["params"];
                let Some(doc) = params["uri"].as_str() else {
                    return;
                };
                let seq = self.seq.fetch_add(1, Ordering::SeqCst) + 1;
                if let Ok(mut p) = self.published.lock() {
                    p.insert(
                        doc.to_string(),
                        Published {
                            version: params["version"].as_i64(),
                            items: params["diagnostics"]
                                .as_array()
                                .cloned()
                                .unwrap_or_default(),
                            seq,
                        },
                    );
                }
                self.changed.notify_waiters();
            }
            // Requests from the server: answer so it does not wait on us.
            (Some(method), Some(id)) => {
                let result = match method {
                    "workspace/configuration" => {
                        let n = msg["params"]["items"]
                            .as_array()
                            .map(|a| a.len())
                            .unwrap_or(0);
                        Value::Array(vec![Value::Null; n])
                    }
                    "workspace/workspaceFolders" => {
                        json!([{"uri": uri(&self.root), "name": "workspace"}])
                    }
                    _ => Value::Null,
                };
                let _ = write_frame(
                    &self.writer,
                    &json!({"jsonrpc": "2.0", "id": id, "result": result}),
                )
                .await;
            }
            _ => {}
        }
    }

    async fn request(&self, method: &str, params: Value, limit: Duration) -> Result<Value, String> {
        let id = self.next_id.fetch_add(1, Ordering::SeqCst);
        let (tx, rx) = tokio::sync::oneshot::channel();
        if let Ok(mut p) = self.pending.lock() {
            p.insert(id, tx);
        }
        write_frame(
            &self.writer,
            &json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}),
        )
        .await?;
        let reply = tokio::time::timeout(limit, rx)
            .await
            .map_err(|_| format!("{method} timed out"))?
            .map_err(|_| "the server stopped".to_string())?;
        if let Some(err) = reply.get("error") {
            return Err(format!("{method}: {err}"));
        }
        Ok(reply.get("result").cloned().unwrap_or(Value::Null))
    }

    async fn notify(&self, method: &str, params: Value) -> Result<(), String> {
        write_frame(
            &self.writer,
            &json!({"jsonrpc": "2.0", "method": method, "params": params}),
        )
        .await
    }

    /// Wait (at most `limit`) for `initialize` to be answered.
    async fn wait_ready(&self, limit: Duration) -> Option<Result<(), String>> {
        let mut rx = self.ready.clone();
        let _ = tokio::time::timeout(limit, rx.wait_for(|r| r.is_some())).await;
        rx.borrow().clone()
    }

    /// Send `path`'s current text and collect what the server says about
    /// it, until `deadline`.
    async fn check(
        &self,
        path: &Path,
        text: String,
        lang: &Language,
        deadline: Instant,
    ) -> Option<Vec<Value>> {
        if let Ok(mut t) = self.last_used.lock() {
            *t = Instant::now();
        }
        let doc = uri(path);
        let before = self
            .published
            .lock()
            .ok()
            .and_then(|p| p.get(&doc).map(|d| d.seq))
            .unwrap_or(0);
        let open = self.docs.lock().ok().and_then(|d| d.get(&doc).copied());
        let version = match open {
            Some(v) => {
                let v = v + 1;
                self.notify(
                    "textDocument/didChange",
                    json!({"textDocument": {"uri": doc, "version": v}, "contentChanges": [{"text": text}]}),
                )
                .await
                .ok()?;
                v
            }
            None => {
                self.notify(
                    "textDocument/didOpen",
                    json!({"textDocument": {"uri": doc, "languageId": lang.language_id(path), "version": 1, "text": text}}),
                )
                .await
                .ok()?;
                1
            }
        };
        if let Ok(mut d) = self.docs.lock() {
            d.insert(doc.clone(), version);
        }
        let _ = self
            .notify(
                "textDocument/didSave",
                json!({"textDocument": {"uri": doc}}),
            )
            .await;
        // The first fresh publish for this version, then a short settle
        // for a follow-up (many servers publish twice).
        let mut got: Option<Vec<Value>> = None;
        let mut settle: Option<Instant> = None;
        loop {
            let notified = self.changed.notified();
            if let Some(p) = self
                .published
                .lock()
                .ok()
                .and_then(|p| p.get(&doc).cloned())
                && p.seq > before
                && p.version.is_none_or(|v| v >= version)
            {
                got = Some(p.items);
                settle.get_or_insert_with(|| Instant::now() + Duration::from_millis(250));
            }
            let until = match settle {
                Some(s) => s.min(deadline),
                None => deadline,
            };
            let now = Instant::now();
            if now >= until || !self.alive() {
                return got;
            }
            let _ = tokio::time::timeout(until - now, notified).await;
        }
    }

    async fn shutdown(&self) {
        let _ = self
            .request("shutdown", Value::Null, Duration::from_secs(2))
            .await;
        let _ = self.notify("exit", Value::Null).await;
        let child = self.child.lock().ok().and_then(|mut c| c.take());
        if let Some(mut child) = child
            && tokio::time::timeout(Duration::from_secs(1), child.wait())
                .await
                .is_err()
        {
            let _ = child.kill().await;
        }
        self.writer.lock().await.take();
    }
}

/// Every language server of this process.
#[derive(Default)]
pub struct LspManager {
    servers: Mutex<HashMap<(PathBuf, String), Arc<Server>>>,
    broken: Mutex<HashMap<(PathBuf, String), Instant>>,
}

static ONE: std::sync::OnceLock<Arc<LspManager>> = std::sync::OnceLock::new();

/// Shut down the process's servers, if any were started (Casper exiting).
pub async fn shutdown_all() {
    if let Some(m) = ONE.get() {
        m.shutdown_all().await;
    }
}

/// The process's manager.
pub fn manager() -> Arc<LspManager> {
    ONE.get_or_init(|| {
        let m: Arc<LspManager> = Arc::default();
        // Shut idle servers down, for as long as a runtime runs.
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            let weak = Arc::downgrade(&m);
            handle.spawn(async move {
                loop {
                    tokio::time::sleep(Duration::from_secs(30)).await;
                    let Some(m) = weak.upgrade() else { return };
                    m.reap(IDLE).await;
                }
            });
        }
        m
    })
    .clone()
}

impl LspManager {
    /// What the configured or detected server for `path`'s language says
    /// about it, ready to append to a tool result; `None` when there is no
    /// server, nothing to report, or no answer in time.
    pub async fn diagnose(
        &self,
        root: &Path,
        path: &Path,
        settings: &LspSettings,
    ) -> Option<String> {
        let lang = Language::of(path)?;
        let command = settings.command(lang)?;
        let started = Instant::now();
        let deadline = started + settings.wait;
        let key = (root.to_path_buf(), lang.id.to_string());
        if self
            .broken
            .lock()
            .ok()
            .and_then(|b| b.get(&key).copied())
            .is_some_and(|t| t.elapsed() < RETRY_AFTER)
        {
            return None;
        }
        let meta = std::fs::metadata(path).ok()?;
        if !meta.is_file() || meta.len() > MAX_FILE_BYTES {
            return None;
        }
        let text = std::fs::read_to_string(path).ok()?;
        let server = {
            let existing = self.servers.lock().ok()?.get(&key).cloned();
            match existing {
                Some(s) if s.alive() && s.command == command => s,
                _ => match Server::start(command.clone(), root) {
                    Ok(s) => {
                        if let Ok(mut m) = self.servers.lock() {
                            m.insert(key.clone(), s.clone());
                        }
                        s
                    }
                    Err(why) => {
                        settings.note_failure(lang.id, &command, &why);
                        self.mark_broken(&key);
                        return None;
                    }
                },
            }
        };
        match server
            .wait_ready(deadline.saturating_duration_since(Instant::now()))
            .await
        {
            Some(Ok(())) => {}
            // Still starting: a later edit gets the diagnostics.
            None => return None,
            Some(Err(why)) => {
                settings.note_failure(lang.id, &command, &why);
                self.mark_broken(&key);
                self.forget(&key).await;
                return None;
            }
        }
        let items = server.check(path, text, lang, deadline).await?;
        let shown = path.strip_prefix(root).unwrap_or(path);
        render(&server.name, shown, &items)
    }

    fn mark_broken(&self, key: &(PathBuf, String)) {
        if let Ok(mut b) = self.broken.lock() {
            b.insert(key.clone(), Instant::now());
        }
    }

    async fn forget(&self, key: &(PathBuf, String)) {
        let server = self.servers.lock().ok().and_then(|mut m| m.remove(key));
        if let Some(s) = server {
            s.shutdown().await;
        }
    }

    /// Shut down servers unused for `idle`.
    pub async fn reap(&self, idle: Duration) -> usize {
        let idle_keys: Vec<(PathBuf, String)> = self
            .servers
            .lock()
            .map(|m| {
                m.iter()
                    .filter(|(_, s)| {
                        !s.alive()
                            || s.last_used
                                .lock()
                                .map(|t| t.elapsed() >= idle)
                                .unwrap_or(true)
                    })
                    .map(|(k, _)| k.clone())
                    .collect()
            })
            .unwrap_or_default();
        for key in &idle_keys {
            self.forget(key).await;
        }
        idle_keys.len()
    }

    /// Shut every server down (Casper exiting).
    pub async fn shutdown_all(&self) {
        let all: Vec<Arc<Server>> = self
            .servers
            .lock()
            .map(|mut m| m.drain().map(|(_, s)| s).collect())
            .unwrap_or_default();
        for s in all {
            s.shutdown().await;
        }
    }

    /// Running servers: (language, root, command).
    pub fn running(&self) -> Vec<(String, PathBuf, String)> {
        self.servers
            .lock()
            .map(|m| {
                m.iter()
                    .filter(|(_, s)| s.alive())
                    .map(|((root, lang), s)| (lang.clone(), root.clone(), s.command.join(" ")))
                    .collect()
            })
            .unwrap_or_default()
    }
}

/// Start `command` in `root`, initialize it and shut it down: its name and
/// version, or why it failed (`casper lsp status --probe`).
pub async fn probe(command: Vec<String>, root: &Path) -> Result<String, String> {
    let server = Server::start(command, root)?;
    let outcome = match server.wait_ready(Duration::from_secs(20)).await {
        Some(Ok(())) => Ok(server.name.clone()),
        Some(Err(e)) => Err(e),
        None => Err("no answer to initialize within 20s".into()),
    };
    server.shutdown().await;
    outcome
}

/// Errors and warnings, worst first, as lines for the model.
fn render(server: &str, shown: &Path, items: &[Value]) -> Option<String> {
    let severity = |d: &Value| d["severity"].as_i64().unwrap_or(1);
    let mut kept: Vec<&Value> = items.iter().filter(|d| severity(d) <= 2).collect();
    if kept.is_empty() {
        return None;
    }
    kept.sort_by_key(|d| {
        (
            severity(d),
            d["range"]["start"]["line"].as_i64().unwrap_or(0),
            d["range"]["start"]["character"].as_i64().unwrap_or(0),
        )
    });
    let errors = kept.iter().filter(|d| severity(d) == 1).count();
    let warnings = kept.len() - errors;
    let mut out = format!(
        "\n\nDiagnostics from {server} for {} ({errors} error(s), {warnings} warning(s)):",
        shown.display()
    );
    for d in kept.iter().take(MAX_SHOWN) {
        let line = d["range"]["start"]["line"].as_i64().unwrap_or(0) + 1;
        let col = d["range"]["start"]["character"].as_i64().unwrap_or(0) + 1;
        let message: String = d["message"]
            .as_str()
            .unwrap_or("")
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
            .chars()
            .take(MAX_MESSAGE)
            .collect();
        let code = match &d["code"] {
            Value::String(s) => format!(" [{s}]"),
            Value::Number(n) => format!(" [{n}]"),
            _ => String::new(),
        };
        out.push_str(&format!(
            "\n  {} {line}:{col} {message}{code}",
            if severity(d) == 1 { "error" } else { "warning" }
        ));
    }
    if kept.len() > MAX_SHOWN {
        out.push_str(&format!("\n  … and {} more", kept.len() - MAX_SHOWN));
    }
    Some(out)
}

/// A tool that changes files, followed by the language server's
/// diagnostics for the files it changed.
pub struct Diagnosed<T> {
    inner: T,
    settings: Arc<LspSettings>,
}

impl<T> Diagnosed<T> {
    pub fn new(inner: T, settings: Arc<LspSettings>) -> Self {
        Self { inner, settings }
    }
}

#[async_trait::async_trait]
impl<T: ChangesFiles> Tool for Diagnosed<T> {
    fn spec(&self) -> ToolSpec {
        self.inner.spec()
    }

    async fn run(
        &self,
        args: serde_json::Value,
        ctx: &ToolContext,
    ) -> Result<ToolOutput, ToolError> {
        let targets = self.inner.targets(&args, ctx);
        let mut out = self.inner.run(args, ctx).await?;
        // Remote files (the SSH backend) are not checked here.
        if out.is_error || matches!(ctx.reach, casper_core::Reach::Remote(_)) {
            return Ok(out);
        }
        let root = ctx
            .workspace
            .canonicalize()
            .unwrap_or_else(|_| ctx.workspace.clone());
        let lsp = manager();
        for path in targets.iter().take(5) {
            if let Some(text) = lsp.diagnose(&root, path, &self.settings).await {
                out.content.push_str(&text);
            }
        }
        Ok(out)
    }
}

impl<T: ChangesFiles> ChangesFiles for Diagnosed<T> {
    fn targets(&self, args: &serde_json::Value, ctx: &ToolContext) -> Vec<PathBuf> {
        self.inner.targets(args, ctx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn languages_by_extension() {
        assert_eq!(Language::of(Path::new("a/b.rs")).unwrap().id, "rust");
        assert_eq!(Language::of(Path::new("x.TSX")).unwrap().id, "typescript");
        assert_eq!(
            Language::of(Path::new("x.tsx"))
                .unwrap()
                .language_id(Path::new("x.tsx")),
            "typescriptreact"
        );
        assert_eq!(
            Language::of(Path::new("m.hpp"))
                .unwrap()
                .language_id(Path::new("m.hpp")),
            "cpp"
        );
        assert!(Language::of(Path::new("README")).is_none());
        assert!(Language::of(Path::new("notes.txt")).is_none());
    }

    #[test]
    fn commands_parse_and_off_turns_a_language_off() {
        assert_eq!(
            parse_command(" pyright-langserver  --stdio "),
            Some(vec!["pyright-langserver".into(), "--stdio".into()])
        );
        assert_eq!(parse_command("off"), None);
        let mut s = LspSettings::default();
        s.servers.insert("rust".into(), None);
        assert!(s.command(Language::by_id("rust").unwrap()).is_none());
    }

    #[test]
    fn rendering_keeps_errors_and_warnings_worst_first_and_caps() {
        let d = |sev: i64, line: i64, msg: &str| json!({"severity": sev, "message": msg, "range": {"start": {"line": line, "character": 0}}});
        let mut items = vec![
            d(2, 1, "unused"),
            d(3, 0, "info"),
            d(1, 5, "broken\n  badly"),
        ];
        let text = render("fake", Path::new("a.rs"), &items).unwrap();
        assert!(text.contains("(1 error(s), 1 warning(s))"), "{text}");
        let err = text.find("error 6:1 broken badly").unwrap();
        let warn = text.find("warning 2:1 unused").unwrap();
        assert!(err < warn);
        assert!(!text.contains("info"));
        for i in 0..30 {
            items.push(d(1, i, "more"));
        }
        assert!(
            render("fake", Path::new("a.rs"), &items)
                .unwrap()
                .contains("… and ")
        );
        assert!(render("fake", Path::new("a.rs"), &[d(4, 0, "hint")]).is_none());
    }

    #[test]
    fn uris_escape_what_they_must() {
        assert_eq!(uri(Path::new("/a b/c#.rs")), "file:///a%20b/c%23.rs");
    }
}
