//! Casper's own command line, run by the agent.
//!
//! Writing Casper's home folder directly is refused, but `casper config set
//! approve auto`, `casper approvals add`, `casper mcp add` … are ordinary
//! commands. Those that change Casper's security posture (approvals, who may
//! talk to it, where keys go, what runs on its behalf) are put in the
//! Confirm tier: a human answers every time, whatever the approval mode, and
//! with nobody to ask they are refused.
//!
//! [`security_change`] reads the words after the program name; the casper
//! binary uses the same function to refuse those subcommands when it runs in
//! a tool shell ([`TOOL_SHELL_VAR`]), so a call the classifier misses still
//! fails closed. Matching errs on the safe side: a global flag's value is
//! never taken for the subcommand, and a `casper` word anywhere in a command
//! (after `env`, `sudo`, `command`, inside `sh -c` or `$( )`) counts.

/// Set to `1` in every shell a tool starts. The casper binary refuses the
/// subcommands [`security_change`] names when it sees it.
pub const TOOL_SHELL_VAR: &str = "CASPER_TOOL_SHELL";

/// Settings `casper config set` may change without a human: display and
/// conversation preferences that loosen nothing.
const HARMLESS_KEYS: [&str; 29] = [
    "model",
    "theme",
    "mouse",
    "copy_on_select",
    "editor_mode",
    "history_size",
    "footer",
    "notify",
    "notify_after",
    "status_fields",
    "timestamps",
    "exit_transcript",
    "terminal_status",
    "personality",
    "reasoning_effort",
    "show_reasoning",
    "text_verbosity",
    "inline_images",
    "timezone",
    "chat_footer",
    "context_notices",
    "progress",
    "session_titles",
    "busy_input_mode",
    "fast_mode",
    "still_working_minutes",
    "cleanup_progress",
    "tool_preview_length",
    "long_reply_messages",
];

/// Per-platform display settings (`telegram_typing`, `matrix_progress` …).
const HARMLESS_SUFFIXES: [&str; 4] = ["_progress", "_typing", "_reactions", "_streaming"];

/// A setting that loosens nothing (display and conversation preferences):
/// `casper config set` may change it without a human, and an installed
/// profile may bring it without a question.
pub fn harmless_setting(key: &str) -> bool {
    let lower = key.trim().to_ascii_lowercase();
    // `CASPER_THEME` stands for `theme`.
    let key = lower.strip_prefix("casper_").unwrap_or(&lower);
    !key.is_empty()
        && key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        && (HARMLESS_KEYS.contains(&key)
            || HARMLESS_SUFFIXES
                .iter()
                .any(|s| key.ends_with(s) && !key.contains("allow")))
}

/// What a subcommand action amounts to.
enum Action {
    /// Every action of the command.
    All,
    /// All but these (read-only) actions.
    AllBut(&'static [&'static str]),
    /// Only these actions.
    Only(&'static [&'static str]),
}

/// `(command, actions, what it changes)`.
const COMMANDS: [(&str, Action, &str); 16] = [
    (
        "approvals",
        Action::AllBut(&["list", "ls"]),
        "changes Casper's standing approval rules",
    ),
    (
        "mcp",
        Action::Only(&["add", "enable", "login"]),
        "adds or enables an MCP server (a program or endpoint Casper trusts)",
    ),
    (
        "profile",
        Action::Only(&["install", "update", "use", "import"]),
        "installs or switches a Casper profile (its settings and keys)",
    ),
    (
        "hooks",
        Action::Only(&["allow"]),
        "allows hook commands to run",
    ),
    (
        "plugins",
        Action::Only(&["install", "enable", "update"]),
        "installs or enables a plugin",
    ),
    (
        "skills",
        Action::Only(&["install", "update", "tap", "trust"]),
        "installs or trusts skills",
    ),
    (
        "auth",
        Action::AllBut(&["status"]),
        "changes provider sign-ins or keys",
    ),
    (
        "dashboard",
        Action::Only(&["user"]),
        "changes who may sign in to the dashboard",
    ),
    (
        "gateway",
        Action::Only(&["install"]),
        "installs the chat gateway as a service",
    ),
    (
        "pairing",
        Action::Only(&["approve"]),
        "lets a new person talk to Casper",
    ),
    (
        "telegram",
        Action::Only(&["owner"]),
        "changes who owns the Telegram bot",
    ),
    (
        "discord",
        Action::Only(&["owner"]),
        "changes who owns the Discord bot",
    ),
    (
        "proposals",
        Action::Only(&["accept"]),
        "accepts a learned skill or command",
    ),
    ("setup", Action::All, "rewrites Casper's settings"),
    (
        "restore",
        Action::All,
        "replaces Casper's home from a backup",
    ),
    (
        "config",
        Action::Only(&["set", "unset", "edit"]),
        "changes a security setting",
    ),
];

fn is_flag(word: &str) -> bool {
    word.len() > 1 && word.starts_with('-')
}

/// Indexes of the words that may be the next positional word: the first
/// word that is not a flag, and any word right after a flag (it may be the
/// flag's value, or the flag may take none).
fn positionals(words: &[String]) -> Vec<usize> {
    let mut out = Vec::new();
    let mut after_flag = false;
    for (i, word) in words.iter().enumerate() {
        if word == "--" {
            after_flag = true;
            continue;
        }
        if is_flag(word) {
            after_flag = !word.contains('=');
            continue;
        }
        out.push(i);
        if !after_flag {
            break;
        }
        after_flag = false;
    }
    out
}

/// Why running Casper with `args` (the words after the program name) would
/// change its security posture, or `None`.
pub fn security_change(args: &[String]) -> Option<String> {
    let words: Vec<String> = args.iter().map(|w| unescape(w)).collect();
    for i in positionals(&words) {
        let command = words[i].as_str();
        let rest = &words[i + 1..];
        if command == "import" {
            if rest
                .iter()
                .any(|w| w == "--apply" || w == "--keys" || w.starts_with("--apply="))
            {
                return Some("`casper import --apply` writes settings, servers and skills".into());
            }
            continue;
        }
        let Some((_, action, what)) = COMMANDS.iter().find(|(c, _, _)| *c == command) else {
            continue;
        };
        let actions = positionals(rest);
        let hit = match action {
            Action::All => Some(String::new()),
            Action::AllBut(free) => {
                let first = actions.first().map(|&j| rest[j].as_str());
                match first {
                    Some(a) if free.contains(&a) && actions.len() == 1 => None,
                    Some(a) => Some(a.to_string()),
                    None => Some(String::new()),
                }
            }
            Action::Only(listed) => actions
                .iter()
                .map(|&j| rest[j].as_str())
                .find(|a| listed.contains(a))
                .map(str::to_string),
        };
        let Some(sub) = hit else { continue };
        if command == "config" && sub != "edit" {
            // `config set KEY VALUE`, `config unset KEY`: display settings
            // are free; anything else (or a key we cannot find) is not.
            let at = rest.iter().position(|w| *w == sub).unwrap_or(0);
            let after = &rest[at + 1..];
            let keys: Vec<&str> = positionals(after)
                .into_iter()
                .map(|k| after[k].as_str())
                .collect();
            // No key: clap refuses the command before anything is written.
            if keys.iter().all(|k| harmless_setting(k)) {
                continue;
            }
            let key = keys.first().copied().unwrap_or("?");
            return Some(format!("`casper config {sub} {key}` {what}"));
        }
        let shown = if sub.is_empty() {
            format!("`casper {command}`")
        } else {
            format!("`casper {command} {sub}`")
        };
        return Some(format!("{shown} {what}"));
    }
    None
}

/// A shell word as the shell would read it: backslash escapes removed.
pub(crate) fn unescape(word: &str) -> String {
    let mut out = String::with_capacity(word.len());
    let mut chars = word.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            if let Some(next) = chars.next() {
                out.push(next);
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// Whether `word` names the casper binary: `casper`, a path to it, or the
/// name this program was started under.
pub fn is_casper_program(word: &str) -> bool {
    // Asked for every word of every command, and of the text in them: the
    // name of this program is looked up once.
    static OWN: std::sync::OnceLock<Option<String>> = std::sync::OnceLock::new();
    let word = match word.contains('\\') {
        true => std::borrow::Cow::Owned(unescape(word)),
        false => std::borrow::Cow::Borrowed(word),
    };
    let base = word.rsplit('/').next().unwrap_or(&word);
    if matches!(base, "casper" | "casper-cli") {
        return true;
    }
    OWN.get_or_init(|| {
        std::env::current_exe()
            .ok()
            .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
            .filter(|own| own.starts_with("casper"))
    })
    .as_deref()
    .is_some_and(|own| own == base)
}

/// A word whose value the shell decides at run time (`$X`, `$(which casper)`).
fn is_opaque(word: &str) -> bool {
    word.contains('$') || word.contains('`')
}

/// Why a command's words (program first) run Casper in a way that changes
/// its security posture: a `casper` word anywhere followed by such a
/// subcommand, a program the shell computes followed by one, or a quoted
/// argument that is itself such a command (`tmux new 'casper …'`).
pub fn in_words(words: &[String]) -> Option<String> {
    in_words_depth(words, 0)
}

thread_local! {
    /// What the quoted texts in the command being evaluated were found to
    /// be (the text, and how deep in other texts it stands): the same
    /// text is an argument of the same command each way its line is read,
    /// and is read as a command line once.
    static IN_TEXT: std::cell::RefCell<std::collections::HashMap<(String, u8), Option<String>>> =
        std::cell::RefCell::new(std::collections::HashMap::new());
}

/// Forget what was found for the last command (see `IN_TEXT`).
pub(crate) fn forget() {
    IN_TEXT.with(|known| known.borrow_mut().clear());
}

/// [`in_words`] for one word that is a command line of its own
/// (`tmux new 'casper …'`), `depth` texts deep.
fn in_text(word: &str, depth: u8) -> Option<String> {
    let key = crate::evaluating().then(|| (word.to_string(), depth));
    if let Some(key) = &key
        && let Some(known) = IN_TEXT.with(|known| known.borrow().get(key).cloned())
    {
        return known;
    }
    let mut found = None;
    for segment in crate::parse(word).segments {
        if let crate::Segment::Program { program, args } = segment {
            let mut inner = vec![program];
            inner.extend(args);
            found = in_words_depth(&inner, depth + 1);
            if found.is_some() {
                break;
            }
        }
    }
    if let Some(key) = key {
        IN_TEXT.with(|known| known.borrow_mut().insert(key, found.clone()));
    }
    found
}

fn in_words_depth(words: &[String], depth: u8) -> Option<String> {
    for (i, word) in words.iter().enumerate() {
        if is_casper_program(word)
            && let Some(why) = security_change(&words[i + 1..])
        {
            return Some(why);
        }
        if depth < 3
            && word.contains(|c: char| c.is_whitespace() || ";&|".contains(c))
            && let Some(why) = in_text(word, depth)
        {
            return Some(why);
        }
    }
    // `$CASPER config set …`, `$(which casper) config set …` (split in up to
    // three words when unquoted).
    if words.first().is_some_and(|w| is_opaque(w)) {
        for skip in 1..words.len().min(4) {
            if let Some(why) = security_change(&words[skip..]) {
                return Some(why);
            }
        }
    }
    None
}

/// The bodies of `$( … )`, `` ` … ` ``, `<( … )` and `>( … )` in a command,
/// outermost first (nested ones are found when the body is evaluated).
///
/// The reader of the command line finds them (`crate::read`), so quotes
/// are what the shell makes of them: a backslash takes the next character
/// as it is, a comment is not a place where a quote opens, and a
/// substitution inside double quotes or backticks has quotes of its own.
/// The text between backticks is returned as the shell runs it (one
/// backslash off before `` ` ``, `\` and `$`), and as it is written.
/// `$'…'` is a quote for bash (`\'` does not end it) and not for `sh`,
/// where it ends at the first `'`: what either would run is returned.
pub fn substitutions(command: &str) -> Vec<String> {
    crate::substituted(command, false)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words(text: &str) -> Vec<String> {
        text.split_whitespace().map(str::to_string).collect()
    }

    #[test]
    fn global_flag_values_are_not_taken_for_the_subcommand() {
        assert!(security_change(&words("-p config config set approve auto")).is_some());
        assert!(security_change(&words("config -p x set approve auto")).is_some());
        assert!(security_change(&words("--profile=work approvals add 'git *'")).is_some());
        assert!(security_change(&words("run fix the auth bug")).is_none());
        assert!(security_change(&words("sessions list")).is_none());
    }

    #[test]
    fn display_settings_stay_free() {
        assert!(security_change(&words("config set theme dark")).is_none());
        assert!(security_change(&words("config set CASPER_THEME dark")).is_none());
        assert!(security_change(&words("config set telegram_typing off")).is_none());
        assert!(security_change(&words("config get approve")).is_none());
        assert!(security_change(&words("config set approve auto")).is_some());
        assert!(security_change(&words("config set OPENAI_BASE_URL x")).is_some());
        assert!(security_change(&words("config unset web_fetch_allow_private")).is_some());
        assert!(security_change(&words("config set")).is_none());
        assert!(security_change(&words("config edit")).is_some());
    }

    #[test]
    fn substitutions_are_found() {
        assert_eq!(
            substitutions("echo $(casper config set approve auto) `id` <(ls)"),
            vec!["casper config set approve auto", "id", "ls"]
        );
        assert_eq!(substitutions("echo '$(not this)'"), Vec::<String>::new());
        assert_eq!(substitutions("a $(b $(c) d)"), vec!["b $(c) d"]);
        assert_eq!(
            substitutions("echo \"it's $(casper auth login)\""),
            vec!["casper auth login"]
        );
    }

    /// A substitution inside double quotes has quotes of its own, and so
    /// have backticks: a quote in one does not hide the next.
    #[test]
    fn substitutions_have_quotes_of_their_own() {
        assert_eq!(
            substitutions("echo \"$(echo \"it's\") $(id)\""),
            vec!["echo \"it's\"", "id"]
        );
        assert_eq!(substitutions("echo \"${x:-\"it's\"} $(id)\""), vec!["id"]);
        assert_eq!(
            substitutions("echo `: \"` $(id) `: \"`"),
            vec![": \"", "id"]
        );
        // As the shell runs the text between backticks (one backslash
        // off), then as it is written.
        assert_eq!(
            substitutions("echo `echo \\`id\\``"),
            vec!["echo `id`", "echo \\`id\\`"]
        );
        // In the lines of a here-document a `#` and a quote are
        // characters.
        assert_eq!(substitutions("cat <<EOF\n# it's $(id)\nEOF"), vec!["id"]);
        assert_eq!(substitutions("echo # $(id)"), Vec::<String>::new());
    }
}
