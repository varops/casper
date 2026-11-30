//! sudo in host commands, against a stand-in `sudo` first on PATH: the
//! password is asked once in a terminal chat (or taken from SUDO_PASSWORD),
//! reaches sudo on its input only, never a command line, the environment or
//! the output, and nobody is asked where nobody can answer.

use async_trait::async_trait;
use casper_core::{Secret, SecretPrompt, SecretReply, SecretRequest, Tool, ToolContext};
use casper_tools::env_pass::EnvPass;
use casper_tools::host::HostShell;
use casper_tools::process::ProcessRegistry;
use casper_tools::shell::{Bash, Executor};
use casper_tools::sudo::{self, Keep, Memory};
use serde_json::json;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

const PASSWORD: &str = "hunter2-sudo-test";

/// A sudo that keeps a sign-in file once given the right password on
/// `-S -v`, runs `-n` commands while signed in (or always, in nopasswd
/// mode), and logs every command line and environment it gets.
const FAKE_SUDO: &str = r#"#!/bin/bash
dir="$(dirname "$0")"
printf '%s\n' "$*" >> "$dir/argv.log"
env >> "$dir/env.log"
mode="$(cat "$dir/mode")"
case "$1" in
  -n)
    shift
    if [ "$1" = "-k" ]; then
      shift
      [ "$mode" = nopasswd ] && exec "$@"
      echo "sudo: a password is required" >&2; exit 1
    fi
    if [ "$mode" = nopasswd ] || [ -f "$dir/ticket" ]; then exec "$@"; fi
    echo "sudo: a password is required" >&2; exit 1 ;;
  -S)
    IFS= read -r pw
    if [ "$pw" = "$(cat "$dir/expected")" ]; then touch "$dir/ticket"; exit 0; fi
    echo "Sorry, try again." >&2; exit 1 ;;
  -k) rm -f "$dir/ticket"; exit 0 ;;
  *) echo "fake sudo: unexpected $*" >&2; exit 2 ;;
esac
"#;

struct Fake {
    _root: casper_testkit::TempDir,
    ws: PathBuf,
    home: PathBuf,
    bin: PathBuf,
}

fn fake(tag: &str, mode: &str) -> Fake {
    let root = casper_testkit::TempDir::new(&format!("sudo-{tag}"));
    let ws = root.join("ws");
    let home = root.join("home");
    let bin = root.join("bin");
    for d in [&ws, &home, &bin] {
        std::fs::create_dir_all(d).unwrap();
    }
    casper_testkit::write_executable(&bin.join("sudo"), FAKE_SUDO);
    std::fs::write(bin.join("mode"), mode).unwrap();
    std::fs::write(bin.join("expected"), PASSWORD).unwrap();
    Fake {
        _root: root,
        ws,
        home,
        bin,
    }
}

impl Fake {
    /// `bash` on the host with the stand-in first on PATH, in conversation
    /// `conversation`.
    fn bash(&self, conversation: &str) -> Bash {
        let path = format!(
            "{}:{}",
            self.bin.display(),
            std::env::var("PATH").unwrap_or_default()
        );
        let env = EnvPass::new(
            vec!["PATH".into()],
            move |n| (n == "PATH").then(|| path.clone()),
            |_| false,
        );
        Bash::with_executor(Executor::Host(HostShell::new(
            &self.ws,
            vec![self.home.clone()],
            Some(self.home.join("audit").join("commands.jsonl")),
        )))
        .with_processes(Arc::new(ProcessRegistry::default()), conversation)
        .with_env(env)
    }

    fn log(&self, name: &str) -> String {
        std::fs::read_to_string(self.bin.join(name)).unwrap_or_default()
    }

    fn signed_in(&self) -> bool {
        self.bin.join("ticket").exists()
    }

    fn ctx(&self) -> ToolContext {
        ToolContext::new(&self.ws)
    }
}

/// A terminal chat's hidden prompt that answers with the next of `answers`.
struct Typist {
    answers: Mutex<Vec<Option<&'static str>>>,
    asked: AtomicUsize,
    titles: Mutex<Vec<String>>,
}

impl Typist {
    fn new(answers: Vec<Option<&'static str>>) -> Arc<Self> {
        Arc::new(Self {
            answers: Mutex::new(answers),
            asked: AtomicUsize::new(0),
            titles: Mutex::default(),
        })
    }
}

#[async_trait]
impl SecretPrompt for Typist {
    async fn ask_secret(&self, request: &SecretRequest) -> SecretReply {
        self.asked.fetch_add(1, Ordering::SeqCst);
        self.titles.lock().unwrap().push(request.title.clone());
        assert!(request.fields[0].masked, "the password is typed hidden");
        let next = self.answers.lock().unwrap().remove(0);
        match next {
            Some(value) => SecretReply::Submitted(vec![Secret::new(value)]),
            None => SecretReply::Cancelled,
        }
    }
}

async fn run(bash: &Bash, ctx: &ToolContext, command: &str) -> casper_core::ToolOutput {
    bash.run(json!({"command": command}), ctx).await.unwrap()
}

fn assert_never_leaked(fake: &Fake, outputs: &[&casper_core::ToolOutput]) {
    for (name, text) in [("argv", fake.log("argv.log")), ("env", fake.log("env.log"))] {
        assert!(
            !text.contains(PASSWORD),
            "the password is in the {name} log"
        );
    }
    let audit =
        std::fs::read_to_string(fake.home.join("audit").join("commands.jsonl")).unwrap_or_default();
    assert!(
        !audit.contains(PASSWORD),
        "the password is in the audit log"
    );
    for out in outputs {
        assert!(!out.content.contains(PASSWORD), "{}", out.content);
    }
}

#[tokio::test]
async fn the_terminal_chat_is_asked_once_and_the_password_goes_to_sudo_only() {
    let fake = fake("ask", "password");
    let typist = Typist::new(vec![Some(PASSWORD)]);
    let memory = Arc::new(Memory::default());
    sudo::attach("conv-ask", typist.clone(), Keep::Session, memory.clone());
    let bash = fake.bash("conv-ask");
    let ctx = fake.ctx();

    let first = run(&bash, &ctx, "sudo echo granted").await;
    assert!(!first.is_error, "{}", first.content);
    assert!(first.content.contains("granted"), "{}", first.content);
    assert_eq!(typist.asked.load(Ordering::SeqCst), 1);
    assert_eq!(typist.titles.lock().unwrap()[0], "Password for sudo");
    assert!(memory.holds(), "kept for the session");
    // sudo's sign-in ends with the command.
    assert!(!fake.signed_in());

    // Kept: the next command does not ask; a pipe into sudo keeps its input.
    let second = run(&bash, &ctx, "echo piped | sudo cat && sudo echo again").await;
    assert!(!second.is_error, "{}", second.content);
    assert!(second.content.contains("piped"), "{}", second.content);
    assert!(second.content.contains("again"), "{}", second.content);
    assert_eq!(typist.asked.load(Ordering::SeqCst), 1);

    // The command's own input is empty after the password: nothing reads it.
    let stdin = run(&bash, &ctx, "sudo echo x; cat; echo end").await;
    assert!(stdin.content.contains("end"), "{}", stdin.content);

    // Output that would show it is masked.
    let shown = run(
        &bash,
        &ctx,
        &format!(
            "sudo echo ok; echo {PASSWORD}; cat {}/expected",
            fake.bin.display()
        ),
    )
    .await;
    assert!(
        shown.content.contains(casper_core::secret::LITERAL_MARKER),
        "{}",
        shown.content
    );

    // sudo got it through a pipe (`-S -v`), the commands as `sudo -n`.
    let argv = fake.log("argv.log");
    assert!(argv.contains("-S -p  -v"), "{argv}");
    assert!(argv.contains("-n echo granted"), "{argv}");
    assert!(argv.contains("-n cat"), "{argv}");
    assert_never_leaked(&fake, &[&first, &second, &stdin, &shown]);
    sudo::detach("conv-ask");
}

#[tokio::test]
async fn a_refused_password_is_forgotten_and_never_is_asked_each_time() {
    let fake = fake("wrong", "password");
    let typist = Typist::new(vec![
        Some("not-the-password"),
        Some(PASSWORD),
        Some(PASSWORD),
    ]);
    let memory = Arc::new(Memory::default());
    sudo::attach("conv-wrong", typist.clone(), Keep::Session, memory.clone());
    let bash = fake.bash("conv-wrong");
    let ctx = fake.ctx();
    std::fs::write(fake.ws.join("marker"), "").unwrap();

    let refused = run(&bash, &ctx, "sudo rm marker").await;
    assert!(refused.is_error, "{}", refused.content);
    assert!(
        refused.content.contains(sudo::REFUSED),
        "{}",
        refused.content
    );
    assert!(refused.content.contains("forgotten"), "{}", refused.content);
    assert!(
        fake.ws.join("marker").exists(),
        "nothing ran after the refusal"
    );
    assert!(!memory.holds());

    let retried = run(&bash, &ctx, "sudo rm marker").await;
    assert!(!retried.is_error, "{}", retried.content);
    assert!(!fake.ws.join("marker").exists());
    assert_eq!(typist.asked.load(Ordering::SeqCst), 2);

    // `sudo_password_cache = never`: asked for every command.
    sudo::attach("conv-wrong", typist.clone(), Keep::Never, memory.clone());
    assert!(!memory.holds(), "never: what was kept is dropped");
    let again = run(&bash, &ctx, "sudo echo once more").await;
    assert!(!again.is_error, "{}", again.content);
    assert_eq!(typist.asked.load(Ordering::SeqCst), 3);
    assert!(!memory.holds());
    assert_never_leaked(&fake, &[&refused, &retried, &again]);
    sudo::detach("conv-wrong");
}

#[tokio::test]
async fn nobody_is_asked_where_nobody_can_answer() {
    let fake = fake("gateway", "password");
    // A gateway's conversation: no terminal chat attached.
    let bash = fake.bash("telegram:42");
    let ctx = fake.ctx();
    let out = run(&bash, &ctx, "touch ran; sudo echo hi").await;
    assert!(out.is_error);
    assert_eq!(out.content, sudo::NOBODY_TO_ASK);
    assert!(!fake.ws.join("ran").exists(), "refused before it ran");

    // Declining the prompt refuses the command too.
    let typist = Typist::new(vec![None]);
    sudo::attach(
        "conv-cancel",
        typist.clone(),
        Keep::Session,
        Arc::new(Memory::default()),
    );
    let cancelled = run(&fake.bash("conv-cancel"), &ctx, "sudo echo hi").await;
    assert!(cancelled.is_error);
    assert_eq!(cancelled.content, sudo::CANCELLED);
    sudo::detach("conv-cancel");

    // A pty never gets a password.
    let typist = Typist::new(vec![Some(PASSWORD)]);
    sudo::attach(
        "conv-pty",
        typist.clone(),
        Keep::Session,
        Arc::new(Memory::default()),
    );
    let pty = fake
        .bash("conv-pty")
        .run(json!({"command": "sudo id", "pty": true}), &ctx)
        .await
        .unwrap();
    assert!(pty.is_error);
    assert!(pty.content.contains("pty"), "{}", pty.content);
    assert_eq!(typist.asked.load(Ordering::SeqCst), 0);
    sudo::detach("conv-pty");
}

#[tokio::test]
async fn sudo_password_is_used_in_terminal_chats_and_unattended_only_when_allowed() {
    let fake = fake("configured", "password");
    let ctx = fake.ctx();

    // A gateway or scheduled job with SUDO_PASSWORD set still refuses
    // (approvals are `auto` by default: nobody would be involved).
    std::fs::write(fake.ws.join("marker"), "").unwrap();
    for conversation in ["telegram:42", "cron:job-0"] {
        let unattended = fake
            .bash(conversation)
            .with_sudo_password(Some(Secret::new(PASSWORD)));
        let refused = run(&unattended, &ctx, "rm marker; sudo echo root").await;
        assert!(refused.is_error, "{conversation}");
        assert_eq!(refused.content, sudo::NOBODY_TO_ASK, "{conversation}");
        assert!(fake.ws.join("marker").exists(), "refused before it ran");
    }
    assert!(
        !fake.log("argv.log").contains("-S"),
        "no password reached sudo"
    );

    // A terminal chat uses it without asking.
    let typist = Typist::new(vec![]);
    let memory = Arc::new(Memory::default());
    sudo::attach(
        "conv-configured",
        typist.clone(),
        Keep::Session,
        memory.clone(),
    );
    let chat = fake
        .bash("conv-configured")
        .with_sudo_password(Some(Secret::new(PASSWORD)));
    let out = run(&chat, &ctx, "sudo echo from-config").await;
    assert!(!out.is_error, "{}", out.content);
    assert!(out.content.contains("from-config"), "{}", out.content);
    assert_eq!(typist.asked.load(Ordering::SeqCst), 0, "not asked");
    assert!(!memory.holds(), "a configured password is not kept again");
    sudo::detach("conv-configured");

    // `sudo_unattended = on`: unattended runs use it too.
    let allowed = fake
        .bash("cron:job-1")
        .with_sudo_password(Some(Secret::new(PASSWORD)))
        .with_sudo_unattended(true);
    let ran = run(&allowed, &ctx, "sudo echo unattended-root").await;
    assert!(!ran.is_error, "{}", ran.content);
    assert!(ran.content.contains("unattended-root"), "{}", ran.content);
    // Without a password configured it still refuses.
    let none = fake.bash("cron:job-3").with_sudo_unattended(true);
    let refused_none = run(&none, &ctx, "sudo echo x").await;
    assert_eq!(refused_none.content, sudo::NOBODY_TO_ASK);

    // A wrong one is reported as such.
    let wrong = fake
        .bash("cron:job-2")
        .with_sudo_password(Some(Secret::new("wrong-one")))
        .with_sudo_unattended(true);
    let refused = run(&wrong, &ctx, "sudo echo no").await;
    assert!(refused.is_error);
    assert!(
        refused.content.contains("SUDO_PASSWORD"),
        "{}",
        refused.content
    );
    assert_never_leaked(&fake, &[&out, &ran, &refused]);
}

#[tokio::test]
async fn sudo_that_asks_no_password_runs_without_one() {
    let fake = fake("nopasswd", "nopasswd");
    let typist = Typist::new(vec![]);
    sudo::attach(
        "conv-nopasswd",
        typist.clone(),
        Keep::Session,
        Arc::new(Memory::default()),
    );
    let out = run(&fake.bash("conv-nopasswd"), &fake.ctx(), "sudo echo free").await;
    assert!(!out.is_error, "{}", out.content);
    assert!(out.content.contains("free"));
    assert_eq!(typist.asked.load(Ordering::SeqCst), 0);
    let argv = fake.log("argv.log");
    assert!(argv.contains("-n -k true"), "the probe: {argv}");
    assert!(argv.contains("-n echo free"), "{argv}");
    assert!(!argv.contains("-S"), "{argv}");
    // A gateway's command runs too: nothing needs asking.
    let gateway = run(&fake.bash("matrix:!room"), &fake.ctx(), "sudo echo gw").await;
    assert!(!gateway.is_error, "{}", gateway.content);
    sudo::detach("conv-nopasswd");
}
