//! The Docker backend (`sandbox = "docker"`): commands run in a long-lived
//! container for the workspace, through the `docker` program (optional;
//! Casper itself never links a Docker client).
//!
//! - **One container per workspace and Casper process**, created on first
//!   use, reused for every command after, removed when Casper exits or after
//!   `docker_idle_minutes` without a command (and no background process
//!   running in it). `casper docker clean` removes containers left behind by
//!   an Casper process that died.
//! - **What it sees.** The workspace is bind-mounted at the same path (the
//!   starting directory), so file tools and commands see the same files.
//!   Every `.git` entry is mounted read-only, as in the workspace sandbox,
//!   and a `.git` created during a command is disarmed afterwards; a new
//!   `.git` appearing between commands recreates the container so it is
//!   mounted read-only too. Extra mounts (`docker_mounts`) are opt-in;
//!   Casper's home is never mounted, nor the Docker socket. A private `/tmp`
//!   is the home directory inside.
//! - **Hardening.** All capabilities dropped except the few file ones
//!   (`CHOWN`, `DAC_OVERRIDE`, `FOWNER`; `SETUID`/`SETGID` too when
//!   commands run as root inside), `no-new-privileges`, a process limit,
//!   CPU and memory limits, network on or off.
//! - **Who runs.** By default the user running Casper (`--user uid:gid`),
//!   so files written in the workspace stay theirs; `docker_user = "root"`
//!   allows installing packages in the container.
//! - The approval gate, the audit log, redaction and secret stripping work
//!   exactly as in host mode: secrets are removed from the environment the
//!   `docker` program sees, and nothing else is passed into the container.

#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

/// Runs a command in its own session where it can (`setsid`), writing that
/// session's id to a file so it can be stopped from outside, and waits for
/// it. `$1` pid file, `$2` working directory, `$3` the command. Shared by
/// the Docker and SSH backends.
pub(crate) const RUN_SCRIPT: &str = r#"p="$1"; cd -- "$2" || { echo "casper: no such directory: $2" >&2; exit 97; }
exec 3<&0
if command -v bash >/dev/null 2>&1; then i=bash; else i=sh; fi
if command -v setsid >/dev/null 2>&1; then
  setsid "$i" -c 'echo $$ > "$0"; exec "$1" -c "$2"' "$p" "$i" "$3" <&3 3<&- &
else
  "$i" -c 'echo $$ > "$0"; exec "$1" -c "$2"' "$p" "$i" "$3" <&3 3<&- &
fi
c=$!
exec 3<&-
trap 'kill -TERM -"$c" 2>/dev/null || kill -TERM "$c" 2>/dev/null' TERM HUP INT
wait "$c"; s=$?
rm -f "$p"
exit $s"#;

/// Stops what [`RUN_SCRIPT`] started (`$1` its pid file): the whole
/// session, politely and then not. (`kill -SIG -pgid` without `--`: dash's
/// `kill` refuses `--`.)
pub(crate) const KILL_SCRIPT: &str = r#"p="$1"; [ -f "$p" ] || exit 0; c=$(cat "$p")
[ -n "$c" ] || exit 0
kill -TERM -"$c" 2>/dev/null || kill -TERM "$c" 2>/dev/null
sleep 1
kill -KILL -"$c" 2>/dev/null || kill -KILL "$c" 2>/dev/null
rm -f "$p""#;

/// A fresh pid file name for one command.
pub(crate) fn pid_file() -> String {
    static N: AtomicUsize = AtomicUsize::new(0);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or_default();
    let n = N.fetch_add(1, Ordering::Relaxed);
    format!(
        "/tmp/.casper-run-{:x}-{n}.pid",
        crate::files::fnv1a(format!("{nanos}-{}", std::process::id()).as_bytes())
    )
}

/// The default image: small, with bash and coreutils.
pub const DEFAULT_IMAGE: &str = "debian:stable-slim";

/// Who commands run as inside the container.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DockerUser {
    /// The user running Casper (`uid:gid`): files written stay theirs.
    Host,
    /// Root inside the container (packages can be installed).
    Root,
}

/// An extra bind mount (`docker_mounts`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mount {
    pub host: PathBuf,
    pub container: PathBuf,
    pub read_only: bool,
}

/// `host:container[:ro|:rw]`, comma-separated. A mount of Casper's home
/// (or anything containing it, or inside it) or of the Docker socket is
/// refused.
pub fn parse_mounts(text: &str, protected: &[PathBuf]) -> Result<Vec<Mount>, String> {
    let mut out = Vec::new();
    for item in text.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        let parts: Vec<&str> = item.split(':').collect();
        let (host, container, mode) = match parts.as_slice() {
            [h] => (*h, *h, "rw"),
            [h, c] => (*h, *c, "rw"),
            [h, c, m] => (*h, *c, *m),
            _ => {
                return Err(format!(
                    "docker_mounts: `{item}` is not host:container[:ro]"
                ));
            }
        };
        let read_only = match mode {
            "ro" => true,
            "rw" => false,
            other => {
                return Err(format!(
                    "docker_mounts: `{item}`: mode `{other}` is not ro or rw"
                ));
            }
        };
        let host_path = PathBuf::from(host);
        let container_path = PathBuf::from(container);
        if !host_path.is_absolute() || !container_path.is_absolute() {
            return Err(format!(
                "docker_mounts: `{item}`: both paths must be absolute"
            ));
        }
        let real = host_path
            .canonicalize()
            .map_err(|e| format!("docker_mounts: {host}: {e}"))?;
        for p in protected {
            let p = p.canonicalize().unwrap_or_else(|_| p.clone());
            if real.starts_with(&p) || p.starts_with(&real) {
                return Err(format!(
                    "docker_mounts: {host} is or holds Casper's own data ({}); it is never mounted",
                    p.display()
                ));
            }
        }
        if real.file_name().is_some_and(|n| n == "docker.sock")
            || real == Path::new("/var/run")
            || real == Path::new("/run")
        {
            return Err(format!(
                "docker_mounts: {host} would give the container control of Docker (root on this \
                 machine); it is never mounted"
            ));
        }
        out.push(Mount {
            host: real,
            container: container_path,
            read_only,
        });
    }
    Ok(out)
}

/// The container's settings.
#[derive(Debug, Clone)]
pub struct DockerConfig {
    /// The `docker` program (found on PATH by default).
    pub program: PathBuf,
    pub image: String,
    pub network: bool,
    /// `--cpus` and `--memory`; `None` for no limit.
    pub cpus: Option<String>,
    pub memory: Option<String>,
    pub mounts: Vec<Mount>,
    pub user: DockerUser,
    /// Remove the container after this long without a command (`None`:
    /// only when Casper exits).
    pub idle: Option<Duration>,
    /// The workspace (real path), mounted at the same path.
    pub workspace: PathBuf,
    /// The audit log commands are written to.
    pub audit: Option<PathBuf>,
}

impl DockerConfig {
    pub fn new(workspace: &Path) -> Self {
        Self {
            program: PathBuf::from("docker"),
            image: DEFAULT_IMAGE.into(),
            network: true,
            cpus: Some("2".into()),
            memory: Some("4g".into()),
            mounts: Vec::new(),
            user: DockerUser::Host,
            idle: Some(Duration::from_secs(30 * 60)),
            workspace: workspace
                .canonicalize()
                .unwrap_or_else(|_| workspace.to_path_buf()),
            audit: None,
        }
    }
}

struct State {
    /// The container exists (as far as we know).
    created: bool,
    /// The `.git` entries mounted read-only when it was created.
    git: Vec<PathBuf>,
}

/// The workspace's container.
pub struct DockerBox {
    config: DockerConfig,
    name: String,
    state: tokio::sync::Mutex<State>,
    last_used: std::sync::Mutex<Instant>,
    /// Background processes running in the container.
    background: Arc<AtomicUsize>,
    reaper: AtomicBool,
}

/// Containers made by this process, for removal when it exits.
fn made() -> &'static std::sync::Mutex<Vec<(PathBuf, String)>> {
    static MADE: std::sync::OnceLock<std::sync::Mutex<Vec<(PathBuf, String)>>> =
        std::sync::OnceLock::new();
    MADE.get_or_init(Default::default)
}

/// Remove every container this process made (Casper exiting).
pub fn remove_all() {
    let list = made().lock().map(|m| m.clone()).unwrap_or_default();
    for (program, name) in list {
        let _ = std::process::Command::new(program)
            .args(["rm", "-f", &name])
            .env_clear()
            .envs(clean_env())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    if let Ok(mut m) = made().lock() {
        m.clear();
    }
}

/// The environment the `docker` program gets: Casper's, minus secrets.
fn clean_env() -> Vec<(std::ffi::OsString, std::ffi::OsString)> {
    std::env::vars_os()
        .filter(|(k, _)| !k.to_str().is_some_and(crate::host::is_secret))
        .collect()
}

impl DockerBox {
    pub fn new(config: DockerConfig) -> Self {
        let name = format!(
            "casper-{:08x}-{}",
            crate::files::fnv1a(config.workspace.display().to_string().as_bytes()) & 0xffff_ffff,
            std::process::id()
        );
        Self {
            config,
            name,
            state: tokio::sync::Mutex::new(State {
                created: false,
                git: Vec::new(),
            }),
            last_used: std::sync::Mutex::new(Instant::now()),
            background: Arc::default(),
            reaper: AtomicBool::new(false),
        }
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn config(&self) -> &DockerConfig {
        &self.config
    }

    /// Where commands run, in words (for the model and `casper doctor`).
    pub fn describe(&self) -> String {
        format!(
            "image {}, the workspace mounted at {} (the starting directory; `.git` read-only), \
             network {}{}{}, running as {}",
            self.config.image,
            self.config.workspace.display(),
            if self.config.network { "on" } else { "off" },
            if self.config.mounts.is_empty() {
                String::new()
            } else {
                format!(
                    ", also mounted: {}",
                    self.config
                        .mounts
                        .iter()
                        .map(|m| format!(
                            "{}{}",
                            m.container.display(),
                            if m.read_only { " (read-only)" } else { "" }
                        ))
                        .collect::<Vec<_>>()
                        .join(", ")
                )
            },
            match (&self.config.cpus, &self.config.memory) {
                (Some(c), Some(m)) => format!(", limits {c} CPUs and {m} memory"),
                (Some(c), None) => format!(", limit {c} CPUs"),
                (None, Some(m)) => format!(", limit {m} memory"),
                (None, None) => String::new(),
            },
            match self.config.user {
                DockerUser::Host => "your user (packages cannot be installed)",
                DockerUser::Root => "root inside the container",
            }
        )
    }

    fn docker(&self) -> tokio::process::Command {
        let mut cmd = tokio::process::Command::new(&self.config.program);
        cmd.env_clear().envs(clean_env());
        cmd
    }

    async fn docker_output(&self, args: &[String], limit: Duration) -> Result<String, String> {
        let mut cmd = self.docker();
        cmd.args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        // Under some emulators (qemu-user) a failed exec is not reported to
        // the parent and surfaces only as an exit with no output.
        let program = &self.config.program;
        if program.components().count() > 1 && !program.is_file() {
            return Err(format!(
                "sandbox = docker, but `{}` cannot be run (not found); install Docker or \
                 choose another sandbox",
                program.display()
            ));
        }
        let child = cmd.spawn().map_err(|e| {
            format!(
                "sandbox = docker, but `{}` cannot be run ({e}); install Docker or choose \
                 another sandbox",
                self.config.program.display()
            )
        })?;
        let out = tokio::time::timeout(limit, child.wait_with_output())
            .await
            .map_err(|_| {
                format!(
                    "docker {} timed out",
                    args.first().cloned().unwrap_or_default()
                )
            })?
            .map_err(|e| e.to_string())?;
        if out.status.success() {
            Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
        } else {
            Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
        }
    }

    /// The container is up, its `.git` mounts current. Creates (or
    /// recreates) it when needed.
    async fn ensure(&self) -> Result<(), String> {
        let mut state = self.state.lock().await;
        let git = crate::jail::git_paths(&self.config.workspace);
        if state.created {
            let running = self
                .docker_output(
                    &[
                        "inspect".into(),
                        "-f".into(),
                        "{{.State.Running}}".into(),
                        self.name.clone(),
                    ],
                    Duration::from_secs(30),
                )
                .await
                .is_ok_and(|s| s == "true");
            let mut same = git.clone();
            same.sort();
            let mut before = state.git.clone();
            before.sort();
            if running && same == before {
                return Ok(());
            }
            if running && self.background.load(Ordering::SeqCst) > 0 {
                return Err(
                    "a new .git appeared in the workspace since the container started; it must be \
                     recreated to mount it read-only, which would stop the background processes \
                     running in it. Stop them first (process_manage kill)."
                        .into(),
                );
            }
            let _ = self
                .docker_output(
                    &["rm".into(), "-f".into(), self.name.clone()],
                    Duration::from_secs(60),
                )
                .await;
            state.created = false;
        }
        let args = self.run_args(&git);
        self.docker_output(&args, Duration::from_secs(600))
            .await
            .map_err(|e| format!("could not start the container ({}): {e}", self.config.image))?;
        state.created = true;
        state.git = git;
        if let Ok(mut m) = made().lock()
            && !m.iter().any(|(_, n)| n == &self.name)
        {
            m.push((self.config.program.clone(), self.name.clone()));
        }
        Ok(())
    }

    /// `docker run` for the container.
    fn run_args(&self, git: &[PathBuf]) -> Vec<String> {
        let ws = self.config.workspace.display().to_string();
        let mut a: Vec<String> = vec![
            "run".into(),
            "-d".into(),
            "--name".into(),
            self.name.clone(),
            "--label".into(),
            "casper.agent=1".into(),
            "--label".into(),
            format!("casper.pid={}", std::process::id()),
            "--label".into(),
            format!("casper.workspace={ws}"),
            "--init".into(),
            "--cap-drop".into(),
            "ALL".into(),
        ];
        let mut caps = vec!["CHOWN", "DAC_OVERRIDE", "FOWNER"];
        if self.config.user == DockerUser::Root {
            caps.extend(["SETUID", "SETGID"]);
        }
        for cap in caps {
            a.push("--cap-add".into());
            a.push(cap.into());
        }
        a.extend([
            "--security-opt".into(),
            "no-new-privileges".into(),
            "--pids-limit".into(),
            "1024".into(),
            "--tmpfs".into(),
            "/tmp:rw,nosuid,size=512m".into(),
            "-e".into(),
            "HOME=/tmp".into(),
        ]);
        if !self.config.network {
            a.extend(["--network".into(), "none".into()]);
        }
        if let Some(c) = &self.config.cpus {
            a.extend(["--cpus".into(), c.clone()]);
        }
        if let Some(m) = &self.config.memory {
            a.extend(["--memory".into(), m.clone()]);
        }
        if self.config.user == DockerUser::Host
            && let Some((uid, gid)) = ids()
        {
            a.extend(["--user".into(), format!("{uid}:{gid}")]);
        }
        a.extend(["-v".into(), format!("{ws}:{ws}")]);
        for g in git {
            let g = g.display().to_string();
            a.extend(["-v".into(), format!("{g}:{g}:ro")]);
        }
        for m in &self.config.mounts {
            a.extend([
                "-v".into(),
                format!(
                    "{}:{}{}",
                    m.host.display(),
                    m.container.display(),
                    if m.read_only { ":ro" } else { "" }
                ),
            ]);
        }
        a.extend([
            "-w".into(),
            ws,
            self.config.image.clone(),
            "tail".into(),
            "-f".into(),
            "/dev/null".into(),
        ]);
        a
    }

    fn touch(&self) {
        if let Ok(mut t) = self.last_used.lock() {
            *t = Instant::now();
        }
    }

    /// Remove the container when it has been idle too long (checked every
    /// minute while Casper runs).
    fn start_reaper(self: &Arc<Self>) {
        let Some(idle) = self.config.idle else {
            return;
        };
        if self.reaper.swap(true, Ordering::SeqCst) {
            return;
        }
        let me = Arc::downgrade(self);
        tokio::spawn(async move {
            let every = idle
                .min(Duration::from_secs(60))
                .max(Duration::from_millis(200));
            loop {
                tokio::time::sleep(every).await;
                let Some(me) = me.upgrade() else { return };
                me.reap_if_idle(idle).await;
            }
        });
    }

    /// Remove the container if unused for `idle` with nothing running in
    /// the background. The next command creates it again.
    pub async fn reap_if_idle(&self, idle: Duration) -> bool {
        let quiet = self
            .last_used
            .lock()
            .map(|t| t.elapsed() >= idle)
            .unwrap_or(false);
        if !quiet || self.background.load(Ordering::SeqCst) > 0 {
            return false;
        }
        let mut state = self.state.lock().await;
        if !state.created {
            return false;
        }
        let _ = self
            .docker_output(
                &["rm".into(), "-f".into(), self.name.clone()],
                Duration::from_secs(60),
            )
            .await;
        state.created = false;
        if let Ok(mut m) = made().lock() {
            m.retain(|(_, n)| n != &self.name);
        }
        true
    }

    fn exec_command(
        &self,
        pid_file: &str,
        command: &str,
        interactive: bool,
    ) -> tokio::process::Command {
        let mut cmd = self.docker();
        cmd.arg("exec");
        if interactive {
            cmd.arg("-i");
        }
        // A tool shell (an casper binary inside refuses security changes).
        cmd.args([
            "-e",
            &format!("{}=1", casper_approval::casper_self::TOOL_SHELL_VAR),
        ]);
        cmd.args(["-w", &self.config.workspace.display().to_string()])
            .arg(&self.name)
            .args(["sh", "-c", RUN_SCRIPT, "casper", pid_file])
            .arg(&self.config.workspace)
            .arg(command);
        cmd
    }

    fn killer(&self, pid_file: &str) -> Box<dyn Fn() + Send + Sync> {
        let (program, name, pid_file) = (
            self.config.program.clone(),
            self.name.clone(),
            pid_file.to_string(),
        );
        Box::new(move || {
            let _ = std::process::Command::new(&program)
                .args(["exec", &name, "sh", "-c", KILL_SCRIPT, "casper", &pid_file])
                .env_clear()
                .envs(clean_env())
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        })
    }

    /// Run `command` in the container, in the workspace, and wait (at most
    /// `timeout`; then it is stopped inside the container too).
    pub async fn exec(
        self: &Arc<Self>,
        command: &str,
        timeout: Duration,
    ) -> Result<(String, i32), String> {
        let started = Instant::now();
        let outcome = self.exec_inner(command, timeout).await;
        if let Some(path) = &self.config.audit {
            crate::host::audit(
                path,
                "docker_command",
                &self.config.workspace,
                command,
                &outcome,
                started.elapsed(),
            );
        }
        outcome
    }

    async fn exec_inner(
        self: &Arc<Self>,
        command: &str,
        timeout: Duration,
    ) -> Result<(String, i32), String> {
        self.ensure().await?;
        self.touch();
        self.start_reaper();
        let pid_file = pid_file();
        let git = crate::jail::GitBefore::take(&self.config.workspace);
        let mut cmd = self.exec_command(&pid_file, command, false);
        cmd.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        let child = cmd.spawn().map_err(|e| format!("docker exec: {e}"))?;
        let waited = tokio::time::timeout(timeout, child.wait_with_output()).await;
        let result = match waited {
            Ok(Ok(out)) => {
                let mut text = String::from_utf8_lossy(&out.stdout).into_owned();
                let err = String::from_utf8_lossy(&out.stderr);
                if !err.is_empty() {
                    if !text.is_empty() && !text.ends_with('\n') {
                        text.push('\n');
                    }
                    text.push_str(&err);
                }
                Ok((text, out.status.code().unwrap_or(-1)))
            }
            Ok(Err(e)) => Err(format!("wait: {e}")),
            Err(_) => {
                let kill = self.killer(&pid_file);
                let _ = tokio::task::spawn_blocking(kill).await;
                Err(format!("timed out after {}s", timeout.as_secs()))
            }
        };
        self.touch();
        if let Some(why) = git.check() {
            return Err(format!("refusing to run: {why}"));
        }
        result
    }

    /// Start `command` in the container without waiting.
    pub async fn spawn_background(
        self: &Arc<Self>,
        command: &str,
    ) -> Result<crate::shell::Started, String> {
        let started = Instant::now();
        let result = self.spawn_inner(command).await;
        if let Some(path) = &self.config.audit {
            let status: Result<(String, i32), String> = match &result {
                Ok(_) => Err("started in the background".into()),
                Err(e) => Err(e.clone()),
            };
            crate::host::audit(
                path,
                "docker_command",
                &self.config.workspace,
                command,
                &status,
                started.elapsed(),
            );
        }
        result
    }

    async fn spawn_inner(self: &Arc<Self>, command: &str) -> Result<crate::shell::Started, String> {
        self.ensure().await?;
        self.touch();
        self.start_reaper();
        let pid_file = pid_file();
        let git = crate::jail::GitBefore::take(&self.config.workspace);
        let mut cmd = self.exec_command(&pid_file, command, true);
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .process_group(0);
        let child = cmd.spawn().map_err(|e| format!("docker exec: {e}"))?;
        self.background.fetch_add(1, Ordering::SeqCst);
        let me = self.clone();
        Ok(crate::shell::Started {
            child,
            killer: Some(self.killer(&pid_file)),
            finish: Some(Box::new(move || {
                me.background.fetch_sub(1, Ordering::SeqCst);
                me.touch();
                git.check()
            })),
        })
    }

    /// Whether the `docker` program answers and the daemon is reachable:
    /// the server version, or why not.
    pub async fn probe(&self) -> Result<String, String> {
        self.docker_output(
            &[
                "version".into(),
                "--format".into(),
                "{{.Server.Version}}".into(),
            ],
            Duration::from_secs(15),
        )
        .await
    }
}

/// The user and group running Casper.
fn ids() -> Option<(String, String)> {
    let id = |flag: &str| {
        std::process::Command::new("id")
            .arg(flag)
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
    };
    Some((id("-u")?, id("-g")?))
}

/// Containers Casper made that are left over: their Casper process is gone
/// (or, with `all`, every one). Removes them; returns their names.
pub fn clean(program: &Path, all: bool) -> Result<Vec<String>, String> {
    let out = crate::spawn_retrying(|| {
        std::process::Command::new(program)
            .args([
                "ps",
                "-a",
                "--filter",
                "label=casper.agent=1",
                "--format",
                "{{.Names}}\t{{.Label \"casper.pid\"}}",
            ])
            .env_clear()
            .envs(clean_env())
            .output()
    })
    .map_err(|e| format!("`{}` cannot be run: {e}", program.display()))?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    let mut removed = Vec::new();
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let mut parts = line.split('\t');
        let (Some(name), pid) = (parts.next(), parts.next()) else {
            continue;
        };
        let alive = pid
            .and_then(|p| p.trim().parse::<u32>().ok())
            .is_some_and(|p| Path::new(&format!("/proc/{p}")).exists());
        if alive && !all {
            continue;
        }
        let ok = std::process::Command::new(program)
            .args(["rm", "-f", name])
            .env_clear()
            .envs(clean_env())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success());
        if ok {
            removed.push(name.to_string());
        }
    }
    Ok(removed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mounts_parse_and_caspers_home_and_the_socket_are_refused() {
        let root = casper_testkit::TempDir::new("docker-mounts");
        let data = root.join("data");
        let home = root.join("home");
        std::fs::create_dir_all(&data).unwrap();
        std::fs::create_dir_all(home.join("skills")).unwrap();
        let protected = vec![home.clone()];
        let m = parse_mounts(&format!("{}:/data:ro", data.display()), &protected).unwrap();
        assert_eq!(m.len(), 1);
        assert!(m[0].read_only);
        assert_eq!(m[0].container, Path::new("/data"));
        for bad in [
            format!("{}:/h", home.display()),
            format!("{}:/s", home.join("skills").display()),
            format!("{}:/r", root.display()),
            "relative:/x".to_string(),
            format!("{}:/data:rx", data.display()),
        ] {
            assert!(parse_mounts(&bad, &protected).is_err(), "{bad}");
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn the_container_is_hardened_and_mounts_the_workspace_at_its_path() {
        let ws = std::env::temp_dir();
        let mut config = DockerConfig::new(&ws);
        config.network = false;
        config.user = DockerUser::Root;
        let b = DockerBox::new(config);
        let git = vec![ws.join("repo/.git")];
        let args = b.run_args(&git).join(" ");
        let ws = ws.canonicalize().unwrap().display().to_string();
        assert!(args.contains(&format!("-v {ws}:{ws}")), "{args}");
        assert!(args.contains(":ro"), "{args}");
        assert!(args.contains("--cap-drop ALL"), "{args}");
        assert!(args.contains("--network none"), "{args}");
        assert!(args.contains("no-new-privileges"), "{args}");
        assert!(
            args.contains("--cap-add SETUID"),
            "root may install packages: {args}"
        );
        assert!(!args.contains("--user"), "{args}");
        assert!(b.name().starts_with("casper-"));
    }
}
