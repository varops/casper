//! The SSH backend (`sandbox = "ssh"`): commands and file tools run on
//! another machine, through the OpenSSH client (`ssh`, optional; Casper
//! links no SSH library).
//!
//! - **One connection.** Every call goes through a ControlMaster socket in
//!   Casper's runtime folder (mode 0700), so only the first call connects;
//!   the master stays up ten minutes after the last call and is closed when
//!   Casper exits.
//! - **Host keys stay checked.** `StrictHostKeyChecking=accept-new` (a new
//!   host is remembered, a changed key is refused) or `yes`; never `no`.
//!   `BatchMode=yes`: no password prompts, keys or an agent only.
//! - **Commands** start in the remote workspace (`ssh_workspace`, or the
//!   login folder), each in its own session so a timeout or `kill` stops
//!   everything it started on the remote host; background processes run
//!   there too, their input and output carried by their own `ssh`.
//! - **File tools** (`read_file`, `write_file`, `edit_file`, `patch`,
//!   `search_files`) act on the remote host through the same connection:
//!   `cat` to read, a temporary file and `mv` to write (an existing file
//!   keeps its mode), `stat` and `cksum` for the stale-file guard, `rg` or
//!   `grep`/`find` to search; the same size caps as locally.
//! - The approval gate, the audit log and redaction work as in host mode;
//!   secrets are removed from the environment `ssh` sees, so none can be
//!   forwarded.

#![forbid(unsafe_code)]

use crate::docker::{KILL_SCRIPT, RUN_SCRIPT, pid_file};
use casper_core::{RemoteKind, RemoteStat};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};

/// How a host's key is checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostKeyCheck {
    /// Remember a new host's key; refuse a changed one (the default).
    AcceptNew,
    /// Only hosts already in `known_hosts`.
    Yes,
}

impl HostKeyCheck {
    pub fn parse(text: &str) -> Result<Self, String> {
        match text.trim().to_ascii_lowercase().as_str() {
            "" | "accept-new" => Ok(Self::AcceptNew),
            "yes" | "strict" => Ok(Self::Yes),
            other => Err(format!(
                "ssh_host_key_check must be accept-new or yes (got `{other}`); host key checking \
                 is never turned off"
            )),
        }
    }

    fn option(self) -> &'static str {
        match self {
            Self::AcceptNew => "StrictHostKeyChecking=accept-new",
            Self::Yes => "StrictHostKeyChecking=yes",
        }
    }
}

#[derive(Debug, Clone)]
pub struct SshConfig {
    /// The `ssh` program (found on PATH by default).
    pub program: PathBuf,
    pub host: String,
    pub user: Option<String>,
    pub port: Option<u16>,
    pub key: Option<PathBuf>,
    /// The remote workspace; `None`: the remote login folder.
    pub workspace: Option<PathBuf>,
    pub host_key_check: HostKeyCheck,
    /// Where the ControlMaster socket lives (mode 0700).
    pub control_dir: PathBuf,
    pub audit: Option<PathBuf>,
}

/// A remote host.
pub struct SshHost {
    config: SshConfig,
    resolved: std::sync::OnceLock<PathBuf>,
}

/// Hosts used by this process, for closing their connections at exit.
fn used() -> &'static std::sync::Mutex<Vec<SshConfig>> {
    static USED: std::sync::OnceLock<std::sync::Mutex<Vec<SshConfig>>> = std::sync::OnceLock::new();
    USED.get_or_init(Default::default)
}

/// Close every connection this process opened (Casper exiting).
pub fn close_all() {
    let list = used().lock().map(|u| u.clone()).unwrap_or_default();
    for config in list {
        let host = SshHost::new(config);
        let mut cmd = std::process::Command::new(&host.config.program);
        cmd.args(host.options())
            .args(["-O", "exit"])
            .arg(host.destination())
            .env_clear()
            .envs(clean_env())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let _ = run_blocking(cmd, None, Duration::from_secs(5));
    }
    if let Ok(mut u) = used().lock() {
        u.clear();
    }
}

fn clean_env() -> Vec<(std::ffi::OsString, std::ffi::OsString)> {
    std::env::vars_os()
        .filter(|(k, _)| !k.to_str().is_some_and(crate::host::is_secret))
        .collect()
}

/// Quote for a POSIX shell.
pub fn quote(text: &str) -> String {
    format!("'{}'", text.replace('\'', "'\\''"))
}

/// The folder for ControlMaster sockets: `$XDG_RUNTIME_DIR/casper`, else
/// `$CASPER_HOME/run`, else (when those paths are too long for a socket)
/// `/tmp/casper-ssh-<uid>`. Created 0700; refused when it belongs to
/// someone else or others may enter it.
pub fn control_dir(home: &Path) -> Result<PathBuf, String> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let uid = current_uid();
    let mut candidates = Vec::new();
    if let Some(xdg) = std::env::var_os("XDG_RUNTIME_DIR").filter(|v| !v.is_empty()) {
        candidates.push(PathBuf::from(xdg).join("casper"));
    }
    candidates.push(home.join("run"));
    candidates.push(PathBuf::from(format!("/tmp/casper-ssh-{uid}")));
    // The socket is `<dir>/` + 40 hex characters; sun_path holds 108.
    for dir in candidates {
        if dir.as_os_str().len() > 60 {
            continue;
        }
        if std::fs::create_dir_all(&dir).is_err() {
            continue;
        }
        let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
        let Ok(meta) = std::fs::symlink_metadata(&dir) else {
            continue;
        };
        let mine = meta.uid() == current_uid();
        if meta.is_dir() && mine && meta.mode() & 0o077 == 0 {
            return Ok(dir);
        }
    }
    Err(
        "no private folder for the SSH connection socket (tried $XDG_RUNTIME_DIR/casper, \
         $CASPER_HOME/run and /tmp/casper-ssh-<uid>)"
            .into(),
    )
}

/// The user running Casper (the owner of `/proc/self`).
fn current_uid() -> u32 {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata("/proc/self")
        .map(|m| m.uid())
        .unwrap_or(u32::MAX)
}

/// Run a blocking command with `input` on its stdin, at most `limit`:
/// `(stdout, stderr, status)`; status -1 when it was killed.
fn run_blocking(
    mut cmd: std::process::Command,
    input: Option<&[u8]>,
    limit: Duration,
) -> std::io::Result<(Vec<u8>, Vec<u8>, i32)> {
    cmd.stdin(if input.is_some() {
        Stdio::piped()
    } else {
        Stdio::null()
    })
    .stdout(Stdio::piped())
    .stderr(Stdio::piped());
    let mut child = cmd.spawn()?;
    let writer = input.map(|data| {
        let data = data.to_vec();
        let mut stdin = child.stdin.take();
        std::thread::spawn(move || {
            if let Some(pipe) = stdin.as_mut() {
                let _ = pipe.write_all(&data);
            }
        })
    });
    let mut stdout = child.stdout.take();
    let mut stderr = child.stderr.take();
    let out_reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(s) = stdout.as_mut() {
            let _ = s.read_to_end(&mut buf);
        }
        buf
    });
    let err_reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(s) = stderr.as_mut() {
            let _ = s.read_to_end(&mut buf);
        }
        buf
    });
    let deadline = Instant::now() + limit;
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status.code().unwrap_or(-1);
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            break -1;
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    if let Some(w) = writer {
        let _ = w.join();
    }
    let out = out_reader.join().unwrap_or_default();
    let err = err_reader.join().unwrap_or_default();
    if status == -1 && Instant::now() >= deadline {
        return Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            format!("timed out after {}s", limit.as_secs()),
        ));
    }
    Ok((out, err, status))
}

const STAT_SCRIPT: &str = r#"f="$1"; want="$2"
[ -e "$f" ] || { echo none; exit 0; }
if [ -d "$f" ]; then k=dir; elif [ -f "$f" ]; then k=file; else k=other; fi
m=$(stat -L -c '%s %Y' -- "$f" 2>/dev/null || stat -L -f '%z %m' -- "$f" 2>/dev/null || echo "0 0")
c=-
if [ "$want" = 1 ] && [ "$k" = file ]; then c=$(cksum < "$f" | awk '{print $1 "-" $2}'); fi
echo "$k $m $c""#;

const READ_SCRIPT: &str = r#"f="$1"; max="$2"
[ -e "$f" ] || { echo "No such file or directory (os error 2)" >&2; exit 2; }
[ -d "$f" ] && { echo "Is a directory (os error 21)" >&2; exit 21; }
s=$(wc -c < "$f" | tr -d ' ') || exit 3
[ "$s" -le "$max" ] || { echo "$s" >&2; exit 4; }
exec cat -- "$f""#;

const WRITE_SCRIPT: &str = r#"f="$1"
t=$(readlink -f -- "$f" 2>/dev/null); [ -n "$t" ] || t="$f"
d=$(dirname -- "$t")
[ -d "$d" ] || { echo "parent directory does not exist: $d" >&2; exit 3; }
tmp=$(mktemp "$d/.casper-write.XXXXXX") || exit 3
cat > "$tmp" || { rm -f "$tmp"; exit 3; }
if [ -e "$t" ]; then
  chmod "$(stat -L -c %a -- "$t" 2>/dev/null || echo 644)" "$tmp" 2>/dev/null
else
  chmod "$(printf '%o' $(( 0666 & ~0$(umask) )))" "$tmp" 2>/dev/null
fi
mv -f -- "$tmp" "$t""#;

const REMOVE_SCRIPT: &str = r#"[ -e "$1" ] || [ -L "$1" ] || { echo "No such file or directory (os error 2)" >&2; exit 2; }
[ -d "$1" ] && { echo "Is a directory (os error 21)" >&2; exit 21; }
rm -f -- "$1""#;

impl SshHost {
    pub fn new(config: SshConfig) -> Self {
        Self {
            config,
            resolved: std::sync::OnceLock::new(),
        }
    }

    pub fn config(&self) -> &SshConfig {
        &self.config
    }

    /// `user@host` (and `:port` when not 22), for people and the model.
    pub fn label(&self) -> String {
        let mut s = match &self.config.user {
            Some(u) => format!("{u}@{}", self.config.host),
            None => self.config.host.clone(),
        };
        if let Some(port) = self.config.port.filter(|p| *p != 22) {
            s.push_str(&format!(":{port}"));
        }
        s
    }

    /// The options every call carries.
    fn options(&self) -> Vec<String> {
        let mut o: Vec<String> = [
            "BatchMode=yes",
            "ControlMaster=auto",
            "ControlPersist=600",
            "ConnectTimeout=10",
            "ServerAliveInterval=30",
            "ServerAliveCountMax=3",
            "LogLevel=ERROR",
            self.config.host_key_check.option(),
        ]
        .iter()
        .flat_map(|opt| ["-o".to_string(), opt.to_string()])
        .collect();
        o.extend([
            "-o".into(),
            format!("ControlPath={}/%C", self.config.control_dir.display()),
        ]);
        if let Some(port) = self.config.port {
            o.extend(["-p".into(), port.to_string()]);
        }
        if let Some(key) = &self.config.key {
            o.extend([
                "-i".into(),
                key.display().to_string(),
                "-o".into(),
                "IdentitiesOnly=yes".into(),
            ]);
        }
        if let Some(user) = &self.config.user {
            o.extend(["-l".into(), user.clone()]);
        }
        o
    }

    fn destination(&self) -> String {
        self.config.host.clone()
    }

    fn remember(&self) {
        if let Ok(mut u) = used().lock()
            && !u.iter().any(|c| {
                c.host == self.config.host
                    && c.user == self.config.user
                    && c.port == self.config.port
                    && c.control_dir == self.config.control_dir
            })
        {
            u.push(self.config.clone());
        }
    }

    /// A blocking `ssh … host -- <remote>`.
    fn blocking(&self, remote: &str) -> std::process::Command {
        self.remember();
        let mut cmd = std::process::Command::new(&self.config.program);
        cmd.args(self.options())
            .arg(self.destination())
            .arg("--")
            .arg(remote)
            .env_clear()
            .envs(clean_env());
        cmd
    }

    /// An async `ssh … host -- <remote>`.
    fn command(&self, remote: &str) -> tokio::process::Command {
        self.remember();
        let mut cmd = tokio::process::Command::new(&self.config.program);
        cmd.args(self.options())
            .arg(self.destination())
            .arg("--")
            .arg(remote)
            .env_clear()
            .envs(clean_env());
        cmd
    }

    /// The remote workspace: as configured, or the login folder (asked
    /// once).
    pub fn workspace(&self) -> PathBuf {
        if let Some(ws) = &self.config.workspace {
            return ws.clone();
        }
        if let Some(ws) = self.resolved.get() {
            return ws.clone();
        }
        match run_blocking(self.blocking("pwd"), None, Duration::from_secs(20)) {
            Ok((out, _, 0)) => {
                let text = String::from_utf8_lossy(&out).trim().to_string();
                if text.starts_with('/') {
                    let _ = self.resolved.set(PathBuf::from(&text));
                    return PathBuf::from(text);
                }
                PathBuf::from("/")
            }
            _ => PathBuf::from("/"),
        }
    }

    /// `sh -c script` on the remote host with `args`, from the workspace.
    fn remote_script(&self, script: &str, args: &[String]) -> String {
        let mut remote = format!(
            "cd -- {} 2>/dev/null; sh -c {} casper",
            quote(&self.workspace().display().to_string()),
            quote(script)
        );
        for a in args {
            remote.push(' ');
            remote.push_str(&quote(a));
        }
        remote
    }

    fn run_command(&self, pid_file: &str, command: &str) -> String {
        format!(
            "sh -c {} casper {} {} {}",
            quote(RUN_SCRIPT),
            quote(pid_file),
            quote(&self.workspace().display().to_string()),
            quote(command)
        )
    }

    fn killer(&self, pid_file: &str) -> Box<dyn Fn() + Send + Sync> {
        let cmd_text = format!("sh -c {} casper {}", quote(KILL_SCRIPT), quote(pid_file));
        let host = SshHost::new(self.config.clone());
        Box::new(move || {
            let _ = run_blocking(host.blocking(&cmd_text), None, Duration::from_secs(15));
        })
    }

    /// Run `command` on the remote host and wait (at most `timeout`; then
    /// it is stopped there too).
    pub async fn exec(&self, command: &str, timeout: Duration) -> Result<(String, i32), String> {
        let started = Instant::now();
        let outcome = self.exec_inner(command, timeout).await;
        if let Some(path) = &self.config.audit {
            crate::host::audit(
                path,
                "ssh_command",
                &PathBuf::from(format!("{}:{}", self.label(), self.workspace().display())),
                command,
                &outcome,
                started.elapsed(),
            );
        }
        outcome
    }

    async fn exec_inner(&self, command: &str, timeout: Duration) -> Result<(String, i32), String> {
        let pid_file = pid_file();
        let mut cmd = self.command(&self.run_command(&pid_file, command));
        cmd.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        let child = cmd.spawn().map_err(|e| {
            format!(
                "sandbox = ssh, but `{}` cannot be run ({e}); install the OpenSSH client or \
                 choose another sandbox",
                self.config.program.display()
            )
        })?;
        match tokio::time::timeout(timeout, child.wait_with_output()).await {
            Ok(Ok(out)) => {
                let code = out.status.code().unwrap_or(-1);
                let mut text = String::from_utf8_lossy(&out.stdout).into_owned();
                let err = String::from_utf8_lossy(&out.stderr);
                if !err.is_empty() {
                    if !text.is_empty() && !text.ends_with('\n') {
                        text.push('\n');
                    }
                    text.push_str(&err);
                }
                // 255 is ssh's own failure (no connection), not the command's.
                if code == 255 && out.stdout.is_empty() {
                    return Err(format!(
                        "could not reach {} over SSH: {}",
                        self.label(),
                        err.trim()
                    ));
                }
                Ok((text, code))
            }
            Ok(Err(e)) => Err(format!("wait: {e}")),
            Err(_) => {
                let kill = self.killer(&pid_file);
                let _ = tokio::task::spawn_blocking(kill).await;
                Err(format!("timed out after {}s", timeout.as_secs()))
            }
        }
    }

    /// Start `command` on the remote host without waiting; its input and
    /// output go through its own `ssh`.
    pub async fn spawn_background(&self, command: &str) -> Result<crate::shell::Started, String> {
        let started = Instant::now();
        let pid_file = pid_file();
        let mut cmd = self.command(&self.run_command(&pid_file, command));
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .process_group(0);
        let result =
            cmd.spawn()
                .map_err(|e| format!("ssh: {e}"))
                .map(|child| crate::shell::Started {
                    child,
                    killer: Some(self.killer(&pid_file)),
                    finish: None,
                });
        if let Some(path) = &self.config.audit {
            let status: Result<(String, i32), String> = match &result {
                Ok(_) => Err("started in the background".into()),
                Err(e) => Err(e.clone()),
            };
            crate::host::audit(
                path,
                "ssh_command",
                &PathBuf::from(format!("{}:{}", self.label(), self.workspace().display())),
                command,
                &status,
                started.elapsed(),
            );
        }
        result
    }

    /// Whether the host answers: its name, or why not.
    pub fn probe(&self) -> Result<String, String> {
        match run_blocking(self.blocking("uname -n"), None, Duration::from_secs(20)) {
            Ok((out, _, 0)) => Ok(String::from_utf8_lossy(&out).trim().to_string()),
            Ok((_, err, code)) => Err(format!(
                "ssh exited with {code}: {}",
                String::from_utf8_lossy(&err).trim()
            )),
            Err(e) => Err(format!("`{}`: {e}", self.config.program.display())),
        }
    }

    fn io_error(&self, what: &str, err: &[u8]) -> std::io::Error {
        let text = String::from_utf8_lossy(err).trim().to_string();
        if text.contains("No such file") {
            return std::io::Error::new(std::io::ErrorKind::NotFound, text);
        }
        std::io::Error::other(if text.is_empty() {
            format!("{what} on {} failed", self.label())
        } else {
            text
        })
    }
}

impl casper_core::RemoteFs for SshHost {
    fn label(&self) -> String {
        SshHost::label(self)
    }

    fn root(&self) -> PathBuf {
        self.workspace()
    }

    fn stat(&self, path: &Path, checksum: bool) -> std::io::Result<Option<RemoteStat>> {
        let args = [
            path.display().to_string(),
            if checksum { "1" } else { "0" }.to_string(),
        ];
        let (out, err, code) = run_blocking(
            self.blocking(&self.remote_script(STAT_SCRIPT, &args)),
            None,
            Duration::from_secs(30),
        )?;
        if code != 0 {
            return Err(self.io_error("stat", &err));
        }
        let text = String::from_utf8_lossy(&out);
        let fields: Vec<&str> = text.split_whitespace().collect();
        match fields.as_slice() {
            ["none"] => Ok(None),
            [kind, len, mtime, sum] => Ok(Some(RemoteStat {
                kind: match *kind {
                    "file" => RemoteKind::File,
                    "dir" => RemoteKind::Dir,
                    _ => RemoteKind::Other,
                },
                len: len.parse().unwrap_or(0),
                mtime: mtime.parse().unwrap_or(0),
                checksum: (*sum != "-").then(|| sum.to_string()),
            })),
            _ => Err(std::io::Error::other(format!(
                "unexpected answer from {}: {}",
                self.label(),
                text.trim()
            ))),
        }
    }

    fn read(&self, path: &Path, max: u64) -> std::io::Result<Vec<u8>> {
        let args = [path.display().to_string(), max.to_string()];
        let (out, err, code) = run_blocking(
            self.blocking(&self.remote_script(READ_SCRIPT, &args)),
            None,
            Duration::from_secs(120),
        )?;
        match code {
            0 => Ok(out),
            4 => {
                let len = String::from_utf8_lossy(&err).trim().parse().unwrap_or(0);
                Err(crate::files::too_large(path, len, max))
            }
            _ => Err(self.io_error("read", &err)),
        }
    }

    fn write(&self, path: &Path, data: &[u8]) -> std::io::Result<()> {
        let args = [path.display().to_string()];
        let (_, err, code) = run_blocking(
            self.blocking(&self.remote_script(WRITE_SCRIPT, &args)),
            Some(data),
            Duration::from_secs(120),
        )?;
        if code == 0 {
            Ok(())
        } else {
            Err(self.io_error("write", &err))
        }
    }

    fn remove(&self, path: &Path) -> std::io::Result<()> {
        let args = [path.display().to_string()];
        let (_, err, code) = run_blocking(
            self.blocking(&self.remote_script(REMOVE_SCRIPT, &args)),
            None,
            Duration::from_secs(30),
        )?;
        if code == 0 {
            Ok(())
        } else {
            Err(self.io_error("remove", &err))
        }
    }

    fn run(
        &self,
        script: &str,
        args: &[String],
        timeout: Duration,
    ) -> std::io::Result<(Vec<u8>, Vec<u8>, i32)> {
        run_blocking(
            self.blocking(&self.remote_script(script, args)),
            None,
            timeout,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_key_checking_is_never_turned_off() {
        assert_eq!(HostKeyCheck::parse("").unwrap(), HostKeyCheck::AcceptNew);
        assert_eq!(HostKeyCheck::parse("YES").unwrap(), HostKeyCheck::Yes);
        assert!(HostKeyCheck::parse("no").is_err());
        assert!(HostKeyCheck::parse("off").is_err());
    }

    #[test]
    fn quoting_survives_single_quotes() {
        assert_eq!(quote("it's"), "'it'\\''s'");
    }

    #[test]
    fn options_multiplex_and_check_keys() {
        let host = SshHost::new(SshConfig {
            program: "ssh".into(),
            host: "build.example".into(),
            user: Some("dev".into()),
            port: Some(2222),
            key: Some("/k/id".into()),
            workspace: Some("/srv/app".into()),
            host_key_check: HostKeyCheck::AcceptNew,
            control_dir: "/run/casper".into(),
            audit: None,
        });
        let o = host.options().join(" ");
        assert!(o.contains("ControlMaster=auto"), "{o}");
        assert!(o.contains("ControlPath=/run/casper/%C"), "{o}");
        assert!(o.contains("StrictHostKeyChecking=accept-new"), "{o}");
        assert!(o.contains("BatchMode=yes"), "{o}");
        assert!(o.contains("-p 2222") && o.contains("-l dev") && o.contains("IdentitiesOnly=yes"));
        assert!(!o.contains("StrictHostKeyChecking=no"));
        assert_eq!(host.label(), "dev@build.example:2222");
    }
}
