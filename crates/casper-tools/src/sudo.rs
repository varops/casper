//! `sudo` in commands run on this machine (host mode).
//!
//! A command that runs `sudo` needs the user's password unless sudo is set
//! up not to ask (NOPASSWD). Casper handles it like this, after the approval
//! gate allowed the command as written (the gate sees no rewrite):
//!
//! - every `sudo` the shell runs as a command (at the start, after `;`,
//!   `&&`, `|`, a newline, `$(`, `then` …) becomes `sudo -n`: it never asks
//!   on a terminal (where it would fight the full-screen chat) and never
//!   reads the command's input;
//! - when a password is needed, a short preamble runs first: it reads one
//!   line from the command's standard input (the password, written there by
//!   Casper and nowhere else), hands it to `sudo -S -v` through a pipe,
//!   forgets it, and drops sudo's cached sign-in when the command ends.
//!   The later `sudo -n` calls use that sign-in. The password is never in
//!   a command line, the environment, a file, a log, the audit log, the
//!   session or the model's context, and it is masked if it ever shows in
//!   output;
//! - where it comes from, only in a terminal chat (where a person is
//!   present, see [`attach`]): `SUDO_PASSWORD` (environment or
//!   credentials.env), if the user put it there; else the one typed earlier
//!   in this chat (kept in this process's memory with `sudo_password_cache
//!   = session`, the default); else a hidden prompt. Chat gateways,
//!   scheduled jobs and other unattended runs never ask and never use a
//!   password: the command is refused with a note — unless the owner set
//!   `sudo_unattended = on`, which lets them use `SUDO_PASSWORD`.

use crate::host::HostShell;
use casper_core::{Secret, SecretField, SecretPrompt, SecretReply, SecretRequest};
use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};

/// Whether a password typed in a terminal chat is kept for the session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Keep {
    /// In the chat's memory until it ends (the default).
    #[default]
    Session,
    /// Asked again for every command that needs it.
    Never,
}

impl Keep {
    /// `sudo_password_cache`: `session` or `never` (anything else: session).
    pub fn parse(raw: Option<&str>) -> Self {
        match raw.map(|v| v.trim().to_ascii_lowercase()).as_deref() {
            Some("never" | "off" | "no" | "false" | "0") => Self::Never,
            _ => Self::Session,
        }
    }
}

/// Where a terminal chat keeps the password typed in it, in this process's
/// memory only (wiped when dropped or forgotten). Reachable only through
/// the conversations that chat attached: nothing unattended in the same
/// process can use it.
#[derive(Default)]
pub struct Memory {
    slot: Mutex<Option<Secret>>,
}

impl Memory {
    /// Drop the password kept here.
    pub fn forget(&self) {
        if let Ok(mut slot) = self.slot.lock() {
            *slot = None;
        }
    }

    /// Whether a password is kept here now.
    pub fn holds(&self) -> bool {
        self.slot.lock().map(|s| s.is_some()).unwrap_or(false)
    }

    fn get(&self) -> Option<Secret> {
        self.slot.lock().ok()?.clone()
    }

    fn set(&self, password: &Secret) {
        if let Ok(mut slot) = self.slot.lock() {
            *slot = Some(password.clone());
        }
    }
}

impl std::fmt::Debug for Memory {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Memory(holds: {})", self.holds())
    }
}

/// Who may be asked for the password: the terminal chats register their
/// hidden prompt for the conversations they run.
struct Asker {
    prompt: Arc<dyn SecretPrompt>,
    keep: Keep,
    memory: Arc<Memory>,
}

fn askers() -> &'static Mutex<HashMap<String, Arc<Asker>>> {
    static ASKERS: OnceLock<Mutex<HashMap<String, Arc<Asker>>>> = OnceLock::new();
    ASKERS.get_or_init(Default::default)
}

/// Let commands of `conversation` ask its human for the sudo password
/// through `prompt` (a terminal chat's hidden input), keeping it in
/// `memory` (shared by the conversations of one chat) unless `keep` is
/// [`Keep::Never`]. Only surfaces with a person at a terminal call this.
pub fn attach(conversation: &str, prompt: Arc<dyn SecretPrompt>, keep: Keep, memory: Arc<Memory>) {
    if keep == Keep::Never {
        memory.forget();
    }
    if let Ok(mut map) = askers().lock() {
        map.insert(
            conversation.to_string(),
            Arc::new(Asker {
                prompt,
                keep,
                memory,
            }),
        );
    }
}

/// Nobody is asked for `conversation` any more.
pub fn detach(conversation: &str) {
    if let Ok(mut map) = askers().lock() {
        map.remove(conversation);
    }
}

/// Whether someone can be asked for `conversation`.
pub fn can_ask(conversation: &str) -> bool {
    asker(conversation).is_some_and(|a| a.prompt.available())
}

fn asker(conversation: &str) -> Option<Arc<Asker>> {
    askers().lock().ok()?.get(conversation).cloned()
}

/// Words that keep the shell at the start of a command.
const KEYWORDS: &[&str] = &[
    "if", "then", "else", "elif", "do", "while", "until", "time", "!", "{", "exec", "command",
    "nohup",
];

/// A shell word starting at `start`: quotes and escapes kept, up to
/// unquoted whitespace or an operator. Returns its end.
fn word_end(text: &str, start: usize) -> usize {
    let bytes = text.as_bytes();
    let mut i = start;
    while i < bytes.len() {
        match bytes[i] {
            b' ' | b'\t' | b'\n' | b';' | b'&' | b'|' | b'(' | b')' | b'<' | b'>' | b'`' => break,
            b'\\' => i += 2,
            b'\'' => {
                i += 1;
                while i < bytes.len() && bytes[i] != b'\'' {
                    i += 1;
                }
                i += 1;
            }
            b'"' => {
                i += 1;
                while i < bytes.len() && bytes[i] != b'"' {
                    if bytes[i] == b'\\' {
                        i += 1;
                    }
                    i += 1;
                }
                i += 1;
            }
            // A command substitution starts a command of its own.
            b'$' if bytes.get(i + 1) == Some(&b'(') => break,
            _ => i += 1,
        }
    }
    i.min(bytes.len())
}

/// `NAME=value` before a command.
fn is_assignment(word: &str) -> bool {
    let Some((name, _)) = word.split_once('=') else {
        return false;
    };
    !name.is_empty()
        && !name.starts_with(|c: char| c.is_ascii_digit())
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// Where each `sudo` the shell would run as a command ends (byte offsets
/// just after the word), in order.
pub fn sudo_words(command: &str) -> Vec<usize> {
    let bytes = command.as_bytes();
    let mut out = Vec::new();
    let mut at_start = true;
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b' ' | b'\t' | b'\r' => i += 1,
            b'\n' => {
                at_start = true;
                i += 1;
            }
            b'#' => {
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
            }
            b';' | b'|' | b'(' | b'`' => {
                at_start = true;
                i += 1;
            }
            b'$' if bytes.get(i + 1) == Some(&b'(') => {
                at_start = true;
                i += 2;
            }
            b'&' => {
                // `&>file` redirects; `&`, `&&` end a command.
                if bytes.get(i + 1) == Some(&b'>') {
                    i += 2;
                    i = skip_target(command, i);
                } else {
                    at_start = true;
                    i += 1;
                }
            }
            b')' => {
                at_start = false;
                i += 1;
            }
            b'<' | b'>' => {
                while i < bytes.len() && matches!(bytes[i], b'<' | b'>' | b'&' | b'|') {
                    i += 1;
                }
                i = skip_target(command, i);
            }
            _ => {
                let end = word_end(command, i).max(i + 1);
                let word = &command[i..end];
                // `2>file`: a descriptor number and a redirection.
                let redirect = word.bytes().all(|b| b.is_ascii_digit())
                    && matches!(bytes.get(end), Some(b'<' | b'>'));
                if at_start && !redirect {
                    if word == "sudo" || (word.ends_with("/sudo") && word.starts_with('/')) {
                        out.push(end);
                        at_start = false;
                    } else if !(is_assignment(word) || KEYWORDS.contains(&word)) {
                        at_start = false;
                    }
                }
                i = end;
            }
        }
    }
    out
}

/// Past the whitespace and the word a redirection points at.
fn skip_target(command: &str, mut i: usize) -> usize {
    let bytes = command.as_bytes();
    while i < bytes.len() && matches!(bytes[i], b' ' | b'\t') {
        i += 1;
    }
    if i < bytes.len() && !matches!(bytes[i], b'\n' | b';' | b'|' | b'&' | b'(' | b')') {
        i = word_end(command, i).max(i + 1);
    }
    i
}

/// `command` with `-n` after each sudo it runs, and how many there are.
pub fn non_interactive(command: &str) -> (String, usize) {
    let ends = sudo_words(command);
    let mut out = String::with_capacity(command.len() + ends.len() * 3);
    let mut from = 0;
    for &end in &ends {
        out.push_str(&command[from..end]);
        out.push_str(" -n");
        from = end;
    }
    out.push_str(&command[from..]);
    (out, ends.len())
}

/// What the preamble prints when sudo refused the password.
pub const REFUSED: &str = "casper: sudo did not accept the password";

/// What the shell runs before a command that needs the password: read the
/// line Casper wrote on standard input, sign in to sudo with it (through a
/// pipe, never a command line), forget it, and sign out of sudo when the
/// command ends. Builtins only, tracing off.
pub fn preamble() -> String {
    format!(
        "{{ set +x; }} 2>/dev/null; IFS= builtin read -r __casper_sudo_pw; \
         builtin printf '%s\\n' \"$__casper_sudo_pw\" | command sudo -S -p '' -v >/dev/null 2>&1; \
         __casper_sudo_ok=$?; unset __casper_sudo_pw; \
         builtin trap 'command sudo -k >/dev/null 2>&1' EXIT; \
         if [ \"$__casper_sudo_ok\" != 0 ]; then builtin echo '{REFUSED}' >&2; exit 1; fi; \
         unset __casper_sudo_ok\n"
    )
}

/// What `sudo -n` says when it would have had to ask.
const NEEDS_PASSWORD: &str = "a password is required";

/// A command ready to run: the script the shell runs and the line for its
/// standard input (the password), if any.
pub struct Prepared {
    pub script: String,
    pub input: Option<Secret>,
    /// The password in use, to mask in output, and the chat memory it came
    /// from (forgotten when sudo refuses it); `None` for `SUDO_PASSWORD`.
    password: Option<(Secret, Option<Arc<Memory>>)>,
}

impl std::fmt::Debug for Prepared {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Prepared")
            .field("script", &self.script)
            .field("input", &self.input.as_ref().map(|_| "***"))
            .finish()
    }
}

impl Prepared {
    pub fn unchanged(command: &str) -> Self {
        Self {
            script: command.to_string(),
            input: None,
            password: None,
        }
    }

    /// The command's output with the password masked; when sudo refused a
    /// password typed earlier, it is forgotten (the next command asks).
    pub fn finish(&self, output: String) -> String {
        let Some((password, memory)) = &self.password else {
            return output;
        };
        let mut output = output;
        let value = password.expose();
        if !value.is_empty() && output.contains(value) {
            output = output.replace(value, casper_core::secret::LITERAL_MARKER);
        }
        if output.contains(REFUSED) {
            match memory {
                Some(memory) => {
                    memory.forget();
                    output.push_str(
                        "\n[sudo refused the password; it is forgotten and asked again next time]",
                    );
                }
                None => output.push_str(
                    "\n[sudo refused SUDO_PASSWORD from the environment or credentials.env]",
                ),
            }
        } else if output.contains(NEEDS_PASSWORD) {
            output.push_str(
                "\n[sudo still wanted a password: a sudo in a subshell or in quotes cannot use \
                 the sign-in (run sudo directly in the command), nor can sudo set to ask every \
                 time (timestamp_timeout=0)]",
            );
        }
        output
    }
}

/// Where a command runs, for [`prepare`].
pub struct Context<'a> {
    /// The conversation (whose terminal chat may be asked), if any.
    pub conversation: Option<&'a str>,
    /// `SUDO_PASSWORD`, when the user configured one. Used only where a
    /// terminal chat runs the conversation, unless `unattended`.
    pub configured: Option<&'a Secret>,
    /// `sudo_unattended = on`: the configured password is used where nobody
    /// is present too (gateways, scheduled jobs, `casper run` …), after the
    /// approval check as always.
    pub unattended: bool,
    /// Whether the command runs on a terminal (`pty: true`).
    pub pty: bool,
}

/// Get `command` ready to run on `host`: unchanged when it runs no sudo;
/// `sudo -n` when sudo needs no password; with the preamble and the
/// password when it does; or refused (the text says why and what to do).
pub async fn prepare(
    command: &str,
    host: &HostShell,
    ctx: Context<'_>,
) -> Result<Prepared, String> {
    let (rewritten, count) = non_interactive(command);
    if count == 0 {
        return Ok(Prepared::unchanged(command));
    }
    let asker = ctx.conversation.and_then(asker);
    // A password at hand: no question, no probe.
    if let Some((password, memory)) = known(ctx.configured, asker.as_deref(), ctx.unattended) {
        if ctx.pty {
            return Err(PTY_REFUSAL.into());
        }
        return Ok(with_password(&rewritten, password, memory));
    }
    // sudo set up not to ask (or not installed: the command says so).
    match host.sudo_needs_password().await {
        Some(true) => {}
        Some(false) => {
            return Ok(Prepared {
                script: rewritten,
                input: None,
                password: None,
            });
        }
        None => return Ok(Prepared::unchanged(command)),
    }
    if ctx.pty {
        return Err(PTY_REFUSAL.into());
    }
    let Some(asker) = asker else {
        return Err(NOBODY_TO_ASK.into());
    };
    let request = SecretRequest {
        title: "Password for sudo".into(),
        detail: "A shell command Casper is about to run uses sudo. The password goes only to \
                 sudo, on its input; it is never saved, logged or shown to the model."
            .into(),
        fields: vec![SecretField::masked("Password")],
    };
    match asker.prompt.ask_secret(&request).await {
        SecretReply::Submitted(mut values) if !values.is_empty() => {
            let password = values.swap_remove(0);
            if password.is_empty() {
                return Err(CANCELLED.into());
            }
            casper_core::secret::register_secret(password.expose());
            if asker.keep == Keep::Session {
                asker.memory.set(&password);
            }
            Ok(with_password(
                &rewritten,
                password,
                Some(asker.memory.clone()),
            ))
        }
        SecretReply::Submitted(_) | SecretReply::Cancelled => Err(CANCELLED.into()),
        SecretReply::Unavailable(why) => Err(format!(
            "not run: this command needs the sudo password and it cannot be asked here ({why}). \
             {HOW_TO_ALLOW}"
        )),
    }
}

const HOW_TO_ALLOW: &str = "Run it yourself, or run it from the terminal chat (casper chat).";

/// Why a command that needs the password is refused where nobody can be
/// asked (a chat gateway, a scheduled job, `casper run`).
pub const NOBODY_TO_ASK: &str = "not run: this command needs the sudo password, and Casper uses \
     it only in a terminal chat (casper chat), where a person is present, never in a chat gateway \
     or an unattended run. Run it yourself, or from the terminal chat. (The owner can let \
     unattended runs use SUDO_PASSWORD with sudo_unattended = on.)";

/// Why a command is refused when the human declined to type the password.
pub const CANCELLED: &str = "not run: the sudo password was not given";

const PTY_REFUSAL: &str = "not run: a sudo that needs a password cannot run with pty: true (the \
     terminal would show the password); run it without pty";

/// The configured password (where a terminal chat runs the conversation,
/// or anywhere with `unattended`), else the one the asking chat keeps:
/// (password, the memory it came from).
fn known(
    configured: Option<&Secret>,
    asker: Option<&Asker>,
    unattended: bool,
) -> Option<(Secret, Option<Arc<Memory>>)> {
    if let Some(password) = configured
        .filter(|p| !p.is_empty())
        .filter(|_| asker.is_some() || unattended)
    {
        casper_core::secret::register_secret(password.expose());
        return Some((password.clone(), None));
    }
    let asker = asker.filter(|a| a.keep == Keep::Session)?;
    asker
        .memory
        .get()
        .map(|password| (password, Some(asker.memory.clone())))
}

fn with_password(rewritten: &str, password: Secret, memory: Option<Arc<Memory>>) -> Prepared {
    let line = Secret::new(format!("{}\n", password.expose()));
    Prepared {
        script: format!("{}{rewritten}", preamble()),
        input: Some(line),
        password: Some((password, memory)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rewritten(command: &str) -> String {
        non_interactive(command).0
    }

    #[test]
    fn sudo_run_as_a_command_gets_n() {
        assert_eq!(rewritten("sudo apt update"), "sudo -n apt update");
        assert_eq!(
            rewritten("sudo apt update && sudo apt install -y jq"),
            "sudo -n apt update && sudo -n apt install -y jq"
        );
        assert_eq!(
            rewritten("echo 1 | sudo tee /proc/sys/x"),
            "echo 1 | sudo -n tee /proc/sys/x"
        );
        assert_eq!(rewritten("cd /tmp; sudo ls"), "cd /tmp; sudo -n ls");
        assert_eq!(rewritten("a\nsudo b"), "a\nsudo -n b");
        assert_eq!(rewritten("X=1 sudo env"), "X=1 sudo -n env");
        assert_eq!(rewritten("/usr/bin/sudo id"), "/usr/bin/sudo -n id");
        assert_eq!(
            rewritten("if true; then sudo id; fi"),
            "if true; then sudo -n id; fi"
        );
        assert_eq!(rewritten("x=$(sudo cat f)"), "x=$(sudo -n cat f)");
        assert_eq!(rewritten("(sudo id)"), "(sudo -n id)");
        assert_eq!(
            rewritten("for f in a b; do sudo rm $f; done"),
            "for f in a b; do sudo -n rm $f; done"
        );
        assert_eq!(rewritten("make 2>&1 && sudo id"), "make 2>&1 && sudo -n id");
        assert_eq!(rewritten("ls &> out; sudo id"), "ls &> out; sudo -n id");
    }

    #[test]
    fn other_sudos_are_left_alone() {
        for command in [
            "echo sudo",
            "echo 'sudo rm -rf /'",
            "grep sudo /etc/group",
            "ls # sudo later",
            "echo \"$(sudo id)\"",
            "mysudo x",
            "sudoedit f",
            "cat > sudo",
            "./sudo x",
        ] {
            assert_eq!(
                non_interactive(command),
                (command.to_string(), 0),
                "{command}"
            );
        }
    }

    #[test]
    fn keep_reads_the_setting() {
        assert_eq!(Keep::parse(None), Keep::Session);
        assert_eq!(Keep::parse(Some("session")), Keep::Session);
        assert_eq!(Keep::parse(Some("never")), Keep::Never);
        assert_eq!(Keep::parse(Some("NEVER")), Keep::Never);
    }

    #[test]
    fn the_preamble_reads_one_line_and_names_no_password() {
        let p = with_password("sudo -n id", Secret::new("hunter2-test"), None);
        assert!(!p.script.contains("hunter2"), "{}", p.script);
        assert!(p.script.ends_with("sudo -n id"));
        assert!(p.script.contains(REFUSED));
        assert_eq!(p.input.as_ref().unwrap().expose(), "hunter2-test\n");
        assert!(!format!("{p:?}").contains("hunter2"));
        let out = p.finish("echo hunter2-test leaked".into());
        assert!(!out.contains("hunter2"), "{out}");
    }
}
