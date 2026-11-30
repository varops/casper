//! Host execution: commands run on the machine as the user running Casper,
//! in the workspace directory, with network — the same reach a person at a
//! terminal has. The approval gate decides what runs; this module adds three
//! guards of its own:
//! - Casper's own data (`protected`: keys, audit log, crypto store) is refused
//!   when a command names it;
//! - secrets in Casper's environment (API keys, tokens, passphrases) are not
//!   passed to commands;
//! - every command is appended to an audit log with its exit status.
//!
//! The textual check on `protected` is a guard against accidents and naive
//! prompts, not a sandbox: in host mode the approval gate is the boundary.
//! Use the workspace sandbox for work you do not want on the host.

use std::path::{Path, PathBuf};
use std::process::Stdio;
use tokio::process::Command;

#[derive(Debug, Clone)]
pub struct HostShell {
    workspace: PathBuf,
    protected: Vec<PathBuf>,
    /// Folders inside `protected` a command may name (the skill folders).
    readable: Vec<PathBuf>,
    audit: Option<PathBuf>,
    /// The audit log's `event` for its commands (`host_command`, or
    /// `user_command` for what the user typed in shell mode).
    event: &'static str,
    /// Secret variables passed anyway (skills' declared ones, the
    /// configured list).
    env: Option<crate::env_pass::EnvPass>,
}

/// The size of the terminal `pty: true` commands get.
pub(crate) const PTY_ROWS: u16 = 40;
pub(crate) const PTY_COLS: u16 = 120;

/// Environment variables never handed to a command (unless passed on
/// purpose, see `env_pass`).
pub fn is_secret(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    upper.ends_with("_API_KEY")
        || upper.ends_with("_TOKEN")
        || upper.ends_with("_SECRET")
        || upper.ends_with("_PASSWORD")
        || upper.ends_with("_PASSPHRASE")
        || upper.contains("ACCESS_TOKEN")
        || upper == "MATRIX_RECOVERY_KEY"
        // Password-manager sessions (the vault's 1Password/Bitwarden
        // backends): each unlocks every saved password.
        || upper == "BW_SESSION"
        || upper.starts_with("OP_SESSION_")
}

impl HostShell {
    pub fn new(workspace: &Path, protected: Vec<PathBuf>, audit: Option<PathBuf>) -> Self {
        Self {
            workspace: workspace.to_path_buf(),
            protected,
            readable: Vec::new(),
            audit,
            event: "host_command",
            env: None,
        }
    }

    /// Record its commands under `event` in the audit log.
    pub fn with_audit_event(mut self, event: &'static str) -> Self {
        self.event = event;
        self
    }

    /// Pass these secret variables to commands despite their names.
    pub fn with_env(mut self, env: crate::env_pass::EnvPass) -> Self {
        self.env = Some(env);
        self
    }

    /// The environment changes for one command: secrets removed, the
    /// passed ones set.
    fn environment(&self) -> (Vec<std::ffi::OsString>, Vec<(String, String)>) {
        let mut passed = self.env.as_ref().map(|e| e.vars()).unwrap_or_default();
        // Every tool shell says so: the casper binary then refuses the
        // subcommands that change its security posture
        // (`casper_approval::casper_self`).
        passed.push((
            casper_approval::casper_self::TOOL_SHELL_VAR.into(),
            "1".into(),
        ));
        let removed = std::env::vars_os()
            .map(|(name, _)| name)
            .filter(|name| {
                name.to_str()
                    .is_some_and(|n| is_secret(n) && !passed.iter().any(|(p, _)| p == n))
            })
            .collect();
        (removed, passed)
    }

    /// Start `command` on a pseudo-terminal (for interactive programs):
    /// the same guards and environment, its own session. Returns the child
    /// with the terminal as its input and output.
    pub fn spawn_pty(&self, command: &str) -> Result<crate::process::Spawned, String> {
        if let Some(p) = self.names_protected(command) {
            let why = format!(
                "refusing to run: the command names {}, Casper's own data (keys, audit log); \
                 settings are read with `casper config show` or `casper config get <key>`",
                p.display()
            );
            self.record(command, &Err(why.clone()), std::time::Duration::ZERO);
            return Err(why);
        }
        let (pty, pts) = pty_process::open().map_err(|e| format!("open a terminal: {e}"))?;
        let _ = pty.resize(pty_process::Size::new(PTY_ROWS, PTY_COLS));
        let (removed, passed) = self.environment();
        let mut cmd = pty_process::Command::new("bash")
            .arg("-c")
            .arg(command)
            .current_dir(&self.workspace)
            .kill_on_drop(true)
            .env("TERM", "xterm-256color")
            .env("PYTHONDONTWRITEBYTECODE", "1");
        for name in removed {
            cmd = cmd.env_remove(name);
        }
        for (name, value) in passed {
            cmd = cmd.env(name, value);
        }
        let child = cmd.spawn(pts).map_err(|e| format!("spawn bash: {e}"));
        let status: Result<(String, i32), String> = match &child {
            Ok(_) => Err("started on a terminal".into()),
            Err(e) => Err(e.clone()),
        };
        self.record(command, &status, std::time::Duration::ZERO);
        let child = child?;
        let (read, write) = pty.into_split();
        Ok(crate::process::Spawned {
            child,
            input: Some(Box::new(write)),
            outputs: vec![Box::new(read)],
        })
    }

    /// Let commands name these folders inside `protected` (skill folders, so
    /// a skill's scripts run in place). A mention with `..` in it is refused.
    pub fn with_readable(mut self, readable: Vec<PathBuf>) -> Self {
        self.readable = readable;
        self
    }

    /// Whether the text right after a protected path is one of the readable
    /// folders, as a clean path with no `..`.
    fn readable_mention(&self, protected: &Path, rest: &str) -> bool {
        let token: &str = rest
            .split(|c: char| c.is_whitespace() || "'\";|&<>()`".contains(c))
            .next()
            .unwrap_or("");
        if token.split('/').any(|part| part == "..") {
            return false;
        }
        self.readable.iter().any(|r| {
            let Ok(sub) = r.strip_prefix(protected) else {
                return false;
            };
            let suffix = format!("/{}", sub.display());
            token == suffix
                || token
                    .strip_prefix(&suffix)
                    .is_some_and(|after| after.starts_with('/'))
        })
    }

    /// The protected path a command names, if any.
    pub fn names_protected(&self, command: &str) -> Option<PathBuf> {
        let home = std::env::var("HOME").ok().map(PathBuf::from);
        for p in &self.protected {
            let mut forms = vec![p.display().to_string()];
            if let Ok(real) = p.canonicalize() {
                forms.push(real.display().to_string());
            }
            if let Some(home) = &home
                && let Ok(rel) = p.strip_prefix(home)
            {
                forms.push(format!("~/{}", rel.display()));
                forms.push(format!("$HOME/{}", rel.display()));
                forms.push(format!("${{HOME}}/{}", rel.display()));
            }
            if command.contains("$CASPER_HOME") || command.contains("${CASPER_HOME}") {
                return Some(p.clone());
            }
            // Every mention must be of a readable folder (a skill folder).
            for form in &forms {
                let mut from = 0;
                while let Some(at) = command[from..].find(form.as_str()) {
                    let end = from + at + form.len();
                    if !self.readable_mention(p, &command[end..]) {
                        return Some(p.clone());
                    }
                    from = end;
                }
            }
            // Relative to where commands start, when that is above Casper's
            // data (started from the home directory): `.casper/...`,
            // `./.casper`, as a whole path segment.
            if let Ok(rel) = p.strip_prefix(&self.workspace)
                && !rel.as_os_str().is_empty()
            {
                let rel = rel.display().to_string();
                let delimiter = |c: char| c.is_whitespace() || "'\";|&<>()`=:,{".contains(c);
                let mut from = 0;
                while let Some(at) = command[from..].find(rel.as_str()) {
                    let start = from + at;
                    let end = start + rel.len();
                    from = end;
                    let before = &command[..start];
                    let before = before.strip_suffix("./").unwrap_or(before);
                    let starts_segment = before.chars().next_back().is_none_or(delimiter);
                    let ends_segment = command[end..]
                        .chars()
                        .next()
                        .is_none_or(|c| c == '/' || delimiter(c));
                    if starts_segment && ends_segment && !self.readable_mention(p, &command[end..])
                    {
                        return Some(p.clone());
                    }
                }
            }
        }
        None
    }

    pub async fn exec(
        &self,
        command: &str,
        timeout: std::time::Duration,
    ) -> Result<(String, i32), String> {
        self.exec_script(command, command, timeout, None).await
    }

    /// Run `script` for `command` (what was asked, checked and audited; the
    /// script may add a preamble), writing `input` on its standard input
    /// and closing it (the sudo password; see `sudo`).
    pub async fn exec_script(
        &self,
        command: &str,
        script: &str,
        timeout: std::time::Duration,
        input: Option<&casper_core::Secret>,
    ) -> Result<(String, i32), String> {
        if let Some(p) = self.names_protected(command) {
            return Err(format!(
                "refusing to run: the command names {}, Casper's own data (keys, audit log); \
                 settings are read with `casper config show` or `casper config get <key>`",
                p.display()
            ));
        }
        let started = std::time::Instant::now();
        let mut cmd = Command::new("bash");
        cmd.arg("-c")
            .arg(script)
            .current_dir(&self.workspace)
            .stdin(if input.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            // Its own process group, so a timeout can stop everything it started.
            .process_group(0);
        let (removed, passed) = self.environment();
        for name in removed {
            cmd.env_remove(name);
        }
        for (name, value) in passed {
            cmd.env(name, value);
        }
        // Skill scripts run in place from Casper's skill folders; keep Python
        // from writing byte-code caches there.
        cmd.env("PYTHONDONTWRITEBYTECODE", "1");
        let mut child = cmd.spawn().map_err(|e| format!("spawn bash: {e}"))?;
        if let (Some(input), Some(mut stdin)) = (input, child.stdin.take()) {
            use tokio::io::AsyncWriteExt;
            // Then closed: the command reads end of input after it.
            let _ = stdin.write_all(input.expose().as_bytes()).await;
        }
        let pid = child.id();
        let outcome = match tokio::time::timeout(timeout, child.wait_with_output()).await {
            Ok(Ok(output)) => {
                let mut text = String::from_utf8_lossy(&output.stdout).into_owned();
                let stderr = String::from_utf8_lossy(&output.stderr);
                if !stderr.is_empty() {
                    if !text.is_empty() && !text.ends_with('\n') {
                        text.push('\n');
                    }
                    text.push_str(&stderr);
                }
                Ok((text, output.status.code().unwrap_or(-1)))
            }
            Ok(Err(e)) => Err(format!("wait: {e}")),
            Err(_) => {
                if let Some(pid) = pid {
                    crate::signal_group(pid, rustix::process::Signal::KILL);
                }
                Err(format!("timed out after {}s", timeout.as_secs()))
            }
        };
        self.record(command, &outcome, started.elapsed());
        outcome
    }

    /// Start `command` without waiting (a background process): same guards,
    /// same environment, its own process group, input left open.
    pub fn spawn_background(&self, command: &str) -> Result<tokio::process::Child, String> {
        self.spawn_background_script(command, command)
    }

    /// [`Self::spawn_background`] running `script` for `command`.
    pub fn spawn_background_script(
        &self,
        command: &str,
        script: &str,
    ) -> Result<tokio::process::Child, String> {
        let child = self.spawn(command, script);
        let status: Result<(String, i32), String> = match &child {
            Ok(_) => Err("started in the background".into()),
            Err(e) => Err(e.clone()),
        };
        self.record(command, &status, std::time::Duration::ZERO);
        child
    }

    /// Start a foreground command that may later be moved to the
    /// background: the same guards and environment; the caller closes its
    /// input and writes the audit line with [`Self::audit`] once it knows
    /// how the command ended.
    pub fn spawn_attached(&self, command: &str) -> Result<tokio::process::Child, String> {
        self.spawn_attached_script(command, command)
    }

    /// [`Self::spawn_attached`] running `script` for `command`.
    pub fn spawn_attached_script(
        &self,
        command: &str,
        script: &str,
    ) -> Result<tokio::process::Child, String> {
        let child = self.spawn(command, script);
        if let Err(e) = &child {
            self.record(command, &Err(e.clone()), std::time::Duration::ZERO);
        }
        child
    }

    /// The audit line for a command started with [`Self::spawn_attached`]:
    /// its exit status, or what became of it.
    pub fn audit(&self, command: &str, status: Result<i32, String>, took: std::time::Duration) {
        let outcome = status.map(|code| (String::new(), code));
        self.record(command, &outcome, took);
    }

    fn spawn(&self, command: &str, script: &str) -> Result<tokio::process::Child, String> {
        if let Some(p) = self.names_protected(command) {
            return Err(format!(
                "refusing to run: the command names {}, Casper's own data (keys, audit log); \
                 settings are read with `casper config show` or `casper config get <key>`",
                p.display()
            ));
        }
        let mut cmd = Command::new("bash");
        cmd.arg("-c")
            .arg(script)
            .current_dir(&self.workspace)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .process_group(0);
        let (removed, passed) = self.environment();
        for name in removed {
            cmd.env_remove(name);
        }
        for (name, value) in passed {
            cmd.env(name, value);
        }
        cmd.env("PYTHONDONTWRITEBYTECODE", "1");
        cmd.spawn().map_err(|e| format!("spawn bash: {e}"))
    }

    /// Whether `sudo` would ask for a password for a command here (`sudo
    /// -n -k true` fails), with the environment commands get. `None`: there
    /// is no sudo to run.
    pub async fn sudo_needs_password(&self) -> Option<bool> {
        let mut cmd = Command::new("bash");
        cmd.arg("-c")
            .arg("command -v sudo >/dev/null 2>&1 || exit 127; command sudo -n -k true")
            .current_dir(&self.workspace)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .process_group(0);
        let (removed, passed) = self.environment();
        for name in removed {
            cmd.env_remove(name);
        }
        for (name, value) in passed {
            cmd.env(name, value);
        }
        let status = tokio::time::timeout(std::time::Duration::from_secs(15), cmd.status())
            .await
            .ok()?
            .ok()?;
        match status.code() {
            Some(0) => Some(false),
            Some(127) => None,
            _ => Some(true),
        }
    }

    fn record(
        &self,
        command: &str,
        outcome: &Result<(String, i32), String>,
        took: std::time::Duration,
    ) {
        if let Some(path) = &self.audit {
            audit(path, self.event, &self.workspace, command, outcome, took);
        }
    }
}

/// Append one command to the audit log (mode 0600): when, where, the
/// redacted command, its exit status and how long it took.
pub(crate) fn audit(
    path: &Path,
    event: &str,
    cwd: &Path,
    command: &str,
    outcome: &Result<(String, i32), String>,
    took: std::time::Duration,
) {
    {
        use std::io::Write;
        let status = match outcome {
            Ok((_, code)) => serde_json::json!(code),
            Err(e) => serde_json::json!(e),
        };
        let line = serde_json::json!({
            "ts": chrono::Utc::now().to_rfc3339(),
            "event": event,
            "cwd": cwd.display().to_string(),
            "command": casper_core::redact(command),
            "status": status,
            "ms": took.as_millis() as u64,
        });
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let mut options = std::fs::OpenOptions::new();
        options.create(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        if let Ok(mut f) = options.open(path) {
            let _ = writeln!(f, "{line}");
        }
    }
}
