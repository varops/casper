//! Standing rules the user writes: `allow` and `deny` patterns.
//!
//! A pattern is either a tool name (`web_fetch`, `mcp_github_*`) or, when it
//! has more than one word, a shell command pattern (`git status`,
//! `cargo *`). Command patterns match word by word from the start of a
//! command: `git status` covers `git status --short`; a word may hold `*`
//! (any characters), a lone `*` stands for one word, and a trailing `*` for
//! whatever follows.
//!
//! How rules combine with the tiers (see [`apply`]):
//! - a deny-tier refusal stays a refusal: no rule turns it into a run;
//! - a deny rule refuses a call whatever its tier, before anything else;
//! - an allow rule lets an ask-tier call run without asking. It never covers
//!   a confirm-tier (dangerous) call, and a compound command runs only when
//!   every part of it is covered (by a rule or by being read-only).
//!
//! Matching is conservative in the safe direction: an allow rule applies
//! only to commands it can read completely (no `$`, backticks or
//! substitutions), while a deny rule matches its words anywhere in a command,
//! including inside quotes, `sh -c` strings and wrappers such as `sudo` or
//! `env`, so it can refuse more than its words suggest, never less.

use crate::{Gate, Policy, Prompt, Reason, Segment, Tier, parse};

/// Tools judged by their command or input, never as a whole: an allow rule
/// naming one of them does nothing (write a command pattern instead).
pub const JUDGED_BY_CONTENT: [&str; 3] = ["bash", "process_manage", "browser_vault"];

/// Tools for which "allow always" is never offered: what they do depends on
/// arguments a tool-wide rule would not show (who a message reaches, what a
/// job runs later, which file is written — in host mode any file on the
/// machine). A rule can still be written for them by hand.
const NOT_OFFERED: [&str; 6] = [
    "send_message",
    "cronjob",
    "write_file",
    "edit_file",
    "patch",
    "skill_manage",
];

/// Characters a pattern may not contain: patterns are plain words.
const META: [char; 13] = [
    '"', '\'', '`', '$', ';', '|', '&', '>', '<', '(', ')', '\\', '#',
];

/// Text that makes a command unreadable to an allow rule.
const OPAQUE: [&str; 5] = ["$", "`", "<(", ">(", "\\\n"];

#[derive(Debug, Clone, PartialEq, Eq)]
enum Kind {
    Tool(String),
    Command(Vec<String>),
}

/// One allow or deny pattern.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    text: String,
    kind: Kind,
}

impl Rule {
    /// Read a pattern, or say why it cannot be one.
    pub fn parse(text: &str) -> Result<Self, String> {
        if text.chars().any(|c| c.is_control() && c != ' ') {
            return Err("a pattern is one line of plain text".into());
        }
        let words: Vec<String> = text.split_whitespace().map(str::to_string).collect();
        if words.is_empty() {
            return Err("the pattern is empty".into());
        }
        if let Some(c) = text.chars().find(|c| META.contains(c)) {
            return Err(format!(
                "`{c}` is not allowed in a pattern: patterns are plain words (no quotes, `$`, \
                 `;`, `|`, `&`, redirects or parentheses)"
            ));
        }
        let joined = words.join(" ");
        if joined.chars().count() > 300 {
            return Err("the pattern is longer than 300 characters".into());
        }
        if words.len() == 1 {
            let name = &words[0];
            if !name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '*' | ':'))
            {
                return Err(format!(
                    "`{name}` is not a tool name; a command pattern has a space, like `{name} *`"
                ));
            }
            // Another agent's name for a tool (`terminal`, `mcp__a__b`)
            // means Casper's tool; the rule keeps the text as written.
            return Ok(Self {
                text: joined,
                kind: Kind::Tool(crate::aliases::canonical(name).into_owned()),
            });
        }
        Ok(Self {
            text: joined,
            kind: Kind::Command(words),
        })
    }

    pub fn as_str(&self) -> &str {
        &self.text
    }

    /// A shell command pattern (as opposed to a tool name).
    pub fn is_command(&self) -> bool {
        matches!(self.kind, Kind::Command(_))
    }

    /// Matches every tool or every command: too broad to allow anything.
    pub fn is_catch_all(&self) -> bool {
        let words: Vec<&str> = match &self.kind {
            Kind::Tool(name) => vec![name.as_str()],
            Kind::Command(words) => words.iter().map(String::as_str).collect(),
        };
        words[0].chars().all(|c| c == '*')
    }

    fn matches_tool(&self, tool: &str) -> bool {
        match &self.kind {
            Kind::Tool(pattern) => glob(pattern, tool),
            Kind::Command(_) => false,
        }
    }

    /// From the first word of `words`.
    fn matches_start(&self, words: &[String]) -> bool {
        match &self.kind {
            Kind::Command(pattern) => words_match(pattern, words, true),
            Kind::Tool(_) => false,
        }
    }

    /// Anywhere in `words`.
    fn matches_anywhere(&self, words: &[String]) -> bool {
        match &self.kind {
            Kind::Command(pattern) => (0..words.len()).any(|i| {
                words_match(pattern, &words[i..], true)
                    || words_match(pattern, &with_basename(&words[i..]), true)
            }),
            Kind::Tool(_) => false,
        }
    }
}

impl std::fmt::Display for Rule {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.text)
    }
}

/// `*` matches any run of characters (including none); everything else is
/// literal.
pub fn glob(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star: Option<(usize, usize)> = None;
    while ti < t.len() {
        if pi < p.len() && p[pi] == '*' {
            star = Some((pi, ti));
            pi += 1;
        } else if pi < p.len() && p[pi] == t[ti] {
            pi += 1;
            ti += 1;
        } else if let Some((sp, st)) = star {
            pi = sp + 1;
            ti = st + 1;
            star = Some((sp, st + 1));
        } else {
            return false;
        }
    }
    p[pi..].iter().all(|c| *c == '*')
}

/// Pattern words against command words, from the start. Without a trailing
/// `*`, extra command words are fine (`prefix`).
fn words_match(pattern: &[String], words: &[String], prefix: bool) -> bool {
    match pattern.split_first() {
        None => prefix || words.is_empty(),
        Some((first, rest)) => {
            if first == "*" && rest.is_empty() {
                return true;
            }
            match words.split_first() {
                Some((word, more)) => glob(first, word) && words_match(rest, more, prefix),
                None => false,
            }
        }
    }
}

/// The same words with the first one reduced to its file name
/// (`/usr/bin/git` → `git`).
fn with_basename(words: &[String]) -> Vec<String> {
    let mut out = words.to_vec();
    if let Some(first) = out.first_mut()
        && let Some(base) = first.rsplit('/').next()
    {
        *first = base.to_string();
    }
    out
}

/// Every word of a command, split on whitespace and on shell punctuation,
/// so words inside quotes, substitutions and `sh -c` strings are seen too.
fn loose_words(command: &str) -> Vec<String> {
    command
        .split(|c: char| {
            c.is_whitespace()
                || matches!(
                    c,
                    ';' | '|' | '&' | '(' | ')' | '$' | '`' | '\'' | '"' | '<' | '>' | '{' | '}'
                )
        })
        .filter(|w| !w.is_empty())
        .map(str::to_string)
        .collect()
}

/// The user's rules, as read from the configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Rules {
    pub allow: Vec<Rule>,
    pub deny: Vec<Rule>,
}

impl Rules {
    /// Read both lists. Patterns that cannot be used are left out and each
    /// is described in the second value.
    pub fn from_patterns(allow: &[String], deny: &[String]) -> (Self, Vec<String>) {
        let mut problems = Vec::new();
        let mut rules = Self::default();
        for (is_allow, list, out) in [
            (true, allow, &mut rules.allow),
            (false, deny, &mut rules.deny),
        ] {
            for text in list {
                match Rule::parse(text) {
                    Ok(rule) if is_allow && rule.is_catch_all() => problems.push(format!(
                        "allow `{text}` left out: it would allow everything (use approve = \
                         \"auto\" for that)"
                    )),
                    Ok(rule)
                        if is_allow
                            && matches!(&rule.kind, Kind::Tool(t) if JUDGED_BY_CONTENT.contains(&t.as_str())) =>
                    {
                        problems.push(format!(
                            "allow `{text}` left out: {text} is judged by what it runs; write a \
                             command pattern such as `cargo *` instead"
                        ))
                    }
                    Ok(rule) => {
                        if !out.contains(&rule) {
                            out.push(rule);
                        }
                    }
                    Err(why) => problems.push(format!(
                        "{} `{text}` left out: {why}",
                        if is_allow { "allow" } else { "deny" }
                    )),
                }
            }
        }
        (rules, problems)
    }

    pub fn is_empty(&self) -> bool {
        self.allow.is_empty() && self.deny.is_empty()
    }

    /// The deny rule this call matches, if any: by tool name, or for shell
    /// commands and input to a background process by the words of the
    /// command, anywhere in it.
    pub fn denying(&self, tool: &str, args: &serde_json::Value) -> Option<&Rule> {
        let tool = &*crate::aliases::canonical(tool);
        if let Some(rule) = self.deny.iter().find(|r| r.matches_tool(tool)) {
            return Some(rule);
        }
        let command = command_of(tool, args)?;
        let words = loose_words(command);
        self.deny.iter().find(|r| r.matches_anywhere(&words))
    }

    /// The allow rule that lets this call run without asking, if any. Only
    /// meaningful for a call the gate would ask about and that is not
    /// dangerous; [`apply`] checks that.
    pub fn allowing(&self, tool: &str, args: &serde_json::Value) -> Option<&Rule> {
        let tool = &*crate::aliases::canonical(tool);
        if tool == "bash" {
            let command = args.get("command").and_then(|v| v.as_str())?;
            return self.covering(command);
        }
        if JUDGED_BY_CONTENT.contains(&tool) {
            return None;
        }
        self.allow.iter().find(|r| r.matches_tool(tool))
    }

    /// The first allow rule needed to cover `command`, when every part of
    /// it is covered: each program is read-only or matched by an allow rule,
    /// and output goes nowhere but `/dev/null` or another descriptor.
    /// `None` when any part is not covered, or the command cannot be read
    /// completely.
    fn covering(&self, command: &str) -> Option<&Rule> {
        if OPAQUE.iter().any(|needle| command.contains(needle))
            || command.contains("eval ")
            || command.trim().is_empty()
        {
            return None;
        }
        let parsed = parse(command);
        if parsed.segments.is_empty() || parsed.unsure {
            return None;
        }
        let policy = Policy::default();
        let mut used: Option<&Rule> = None;
        for segment in &parsed.segments {
            match segment {
                Segment::Redirect { target, .. } => {
                    let t = target.trim();
                    if t != "/dev/null" && !crate::is_fd_dup(t) {
                        return None;
                    }
                }
                Segment::Program { program, args } => {
                    match policy.classify_program(program, args).tier {
                        Tier::Allow => {}
                        Tier::Ask => {
                            let mut words = vec![program.clone()];
                            words.extend(args.iter().cloned());
                            let rule = self.allow.iter().find(|r| r.matches_start(&words))?;
                            used.get_or_insert(rule);
                        }
                        Tier::Confirm | Tier::Deny => return None,
                    }
                }
            }
        }
        used
    }
}

/// The command a deny rule reads: a shell command, or the input sent to a
/// background process.
fn command_of<'a>(tool: &str, args: &'a serde_json::Value) -> Option<&'a str> {
    match tool {
        "bash" => args.get("command").and_then(|v| v.as_str()),
        "process_manage" => match args.get("action").and_then(|v| v.as_str()) {
            Some("write" | "submit") => args.get("data").and_then(|v| v.as_str()),
            _ => None,
        },
        _ => None,
    }
}

/// The gate's answer with the user's rules applied (see the module notes).
pub fn apply(gate: Gate, tool: &str, args: &serde_json::Value, rules: &Rules) -> Gate {
    if matches!(gate, Gate::Deny(_)) || rules.is_empty() {
        return gate;
    }
    if let Some(rule) = rules.denying(tool, args) {
        return Gate::Deny(Reason(format!("matches your deny rule `{rule}`")));
    }
    match gate {
        Gate::Ask(prompt) if !prompt.dangerous => match rules.allowing(tool, args) {
            Some(_) => Gate::Allow,
            None => Gate::Ask(prompt),
        },
        other => other,
    }
}

/// Programs that run other programs or a script: never the subject of an
/// "allow always" rule.
const RUNNERS: [&str; 19] = [
    "sh", "bash", "dash", "zsh", "fish", "env", "nice", "nohup", "timeout", "xargs", "stdbuf",
    "setsid", "exec", "sudo", "su", "doas", "eval", "source", ".",
];

/// Tools with subcommands: the rule offered names the subcommand
/// (`cargo test`), not the whole program.
const SUBCOMMANDS: [&str; 27] = [
    "git",
    "cargo",
    "npm",
    "pnpm",
    "yarn",
    "bun",
    "deno",
    "go",
    "docker",
    "podman",
    "kubectl",
    "helm",
    "make",
    "just",
    "pip",
    "pip3",
    "uv",
    "poetry",
    "rustup",
    "systemctl",
    "brew",
    "apt",
    "gh",
    "dotnet",
    "mvn",
    "gradle",
    "terraform",
];

/// Subcommands whose next word picks what actually runs (`npm run build`,
/// `systemctl restart nginx`): the offered rule names that too.
fn names_target(program: &str, sub: &str) -> bool {
    matches!(
        (program, sub),
        (
            "npm" | "pnpm" | "yarn" | "bun" | "deno",
            "run" | "exec" | "x" | "dlx" | "task"
        ) | ("systemctl", _)
            | ("docker" | "podman", "exec" | "run" | "rm" | "kill" | "stop")
            | (
                "kubectl" | "helm",
                "delete" | "apply" | "exec" | "uninstall"
            )
    )
}

fn plain_word(word: &str) -> bool {
    !word.is_empty()
        && !word.starts_with('-')
        && word
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | ':' | '.' | '@' | '/'))
}

/// The rule "allow always" would add for this prompt, or `None` when it is
/// not offered: dangerous calls, input to processes, the vault, commands
/// that are compound, wrapped, or cannot be read completely.
pub fn proposed(prompt: &Prompt) -> Option<String> {
    if prompt.dangerous || NOT_OFFERED.contains(&prompt.tool.as_str()) {
        return None;
    }
    if prompt.tool != "bash" {
        if JUDGED_BY_CONTENT.contains(&prompt.tool.as_str()) {
            return None;
        }
        return Rule::parse(&prompt.tool)
            .ok()
            .filter(|r| !r.is_command() && !r.is_catch_all())
            .map(|r| r.as_str().to_string());
    }
    let command = prompt.detail.as_str();
    if OPAQUE.iter().any(|needle| command.contains(needle)) || command.contains('*') {
        return None;
    }
    let parsed = parse(command);
    if parsed.has_pipe || parsed.unsure || parsed.segments.len() != 1 {
        return None;
    }
    let Segment::Program { program, args } = &parsed.segments[0] else {
        return None;
    };
    let base = program.rsplit('/').next().unwrap_or(program);
    if RUNNERS.contains(&base) || program.contains('=') {
        return None;
    }
    let mut words = vec![program.clone()];
    match args.first() {
        Some(sub) if SUBCOMMANDS.contains(&base) && plain_word(sub) => {
            words.push(sub.clone());
            if names_target(base, sub)
                && let Some(target) = args.get(1).filter(|t| plain_word(t))
            {
                words.push(target.clone());
            }
        }
        _ => words.extend(args.iter().cloned()),
    }
    if words.len() < 2
        || words
            .iter()
            .any(|w| w.is_empty() || w.contains(char::is_whitespace))
    {
        return None;
    }
    let rule = Rule::parse(&words.join(" ")).ok()?;
    (!rule.is_catch_all()).then(|| rule.as_str().to_string())
}
