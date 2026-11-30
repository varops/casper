//! What the activity message shows of each tool call: in `all` and `new` a
//! short preview (a command in a code block, else the call's main argument),
//! in `verbose` all of it.
//!
//! Every preview is redacted before it is cut (a secret is never shown half
//! masked), control and direction-changing characters are dropped, nothing
//! in a command can close the code block it sits in, and nothing in a
//! one-line preview turns into formatting.

use crate::tool_icon;
use serde_json::Value;
use std::time::{Duration, Instant};

/// Characters of a preview in `all` and `new` unless configured
/// (`tool_preview_length`).
pub const DEFAULT_PREVIEW_LENGTH: usize = 40;

/// A call as the activity message shows it, made once when it starts
/// (already redacted and cleaned).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Shown {
    /// A command, shown in a code block: its first line (capped) for
    /// `all`/`new`, all of it for `verbose`.
    Command { short: String, full: String },
    /// The main argument (capped; `None`: nothing worth showing) and all
    /// the arguments (`None`: there are none).
    Line {
        short: Option<String>,
        full: Option<String>,
    },
}

pub(crate) struct Step {
    pub name: String,
    pub shown: Shown,
    pub started: Instant,
    pub outcome: StepOutcome,
    /// Calls this line stands for (`progress = new` folds repeats).
    pub count: u32,
}

impl Step {
    pub fn new(name: &str, shown: Shown, outcome: StepOutcome) -> Self {
        Self {
            name: name.to_string(),
            shown,
            started: Instant::now(),
            outcome,
            count: 1,
        }
    }
}

pub(crate) enum StepOutcome {
    Running,
    Finished {
        ok: bool,
        took: Duration,
    },
    Refused,
    /// Not a tool call: a line of its own, e.g. a memory recall.
    Note(String),
}

/// How `name` called with `arguments` is shown. `summary` (the loop's
/// one-line summary) stands in when the arguments are not known. `cap`:
/// characters of a preview (0: the default); `verbose_cap`: characters of
/// the full form (0: no cap).
pub(crate) fn shown(
    name: &str,
    summary: &str,
    arguments: &Value,
    cap: usize,
    verbose_cap: usize,
) -> Shown {
    let cap = if cap == 0 {
        DEFAULT_PREVIEW_LENGTH
    } else {
        cap
    };
    let capped = |text: String| {
        if verbose_cap == 0 {
            text
        } else {
            cut(&text, verbose_cap)
        }
    };
    if let Some(command) = command_of(name, arguments) {
        let (short, full) = command_forms(command, cap);
        return Shown::Command {
            short,
            full: capped(full),
        };
    }
    if !arguments.is_object() {
        // Only the summary is known: the shell's is its command.
        let summary = summary.trim();
        if summary.is_empty() || summary == name {
            return Shown::Line {
                short: None,
                full: None,
            };
        }
        if name == "bash" {
            let (short, full) = command_forms(summary, cap);
            return Shown::Command {
                short,
                full: capped(full),
            };
        }
        let line = one_line(summary);
        return Shown::Line {
            short: Some(cut(&line, cap)),
            full: Some(capped(line)),
        };
    }
    let short = main_argument(name, arguments)
        .map(|value| one_line(&value))
        .filter(|value| !value.is_empty())
        .map(|value| cut(&value, cap));
    Shown::Line {
        short,
        full: all_arguments(arguments).map(capped),
    }
}

/// The command a call runs, when it runs one: `command` (bash, and any
/// tool that takes a command), or the code of `execute_code`.
fn command_of<'a>(name: &str, arguments: &'a Value) -> Option<&'a str> {
    let key = if name == "execute_code" {
        "code"
    } else {
        "command"
    };
    arguments
        .get(key)
        .and_then(Value::as_str)
        .filter(|c| !c.trim().is_empty())
}

/// A command's preview (its first line, capped, "..." when cut or when
/// more lines follow) and all of it.
fn command_forms(command: &str, cap: usize) -> (String, String) {
    let full = block_text(&casper_core::redact(command));
    let mut lines = full.lines();
    let first = lines.next().unwrap_or("").trim_end();
    let more = lines.any(|l| !l.trim().is_empty());
    let short = if first.chars().count() > cap {
        cut(first, cap)
    } else if more {
        format!("{first} ...")
    } else {
        first.to_string()
    };
    (short, full)
}

/// The argument that says what a call is about: a path, a URL, a query, a
/// pattern, a skill's name, a memory action.
fn main_argument(name: &str, arguments: &Value) -> Option<String> {
    let text = |key: &str| arguments.get(key).and_then(scalar);
    let joined = |keys: &[&str]| {
        let parts: Vec<String> = keys.iter().filter_map(|k| text(k)).collect();
        (!parts.is_empty()).then(|| parts.join(" "))
    };
    let special = match name {
        // What it does, never the text it writes or types (a memory entry,
        // a process's input, a form field: it can be a password).
        "memory" => return joined(&["action", "scope"]),
        "process_manage" => return joined(&["action", "process_id"]),
        "browser" => return joined(&["action", "url", "ref", "selector"]),
        "skill_manage" => joined(&["action", "name"]),
        "mcp_call" => joined(&["server", "tool"]),
        "source_query" => joined(&["source", "path"]),
        "search_files" => text("pattern"),
        "web_search" | "x_search" => text("query"),
        "web_fetch" => text("url").or_else(|| first_of(arguments.get("urls"))),
        "send_message" => joined(&["action", "target"]),
        // The question is posted right under it, with its choices.
        "clarify" => return None,
        "patch" => text("path").or_else(|| patched_files(arguments)),
        _ => None,
    };
    special.or_else(|| {
        [
            "path", "file", "url", "query", "pattern", "name", "action", "target", "question",
            "prompt", "goal", "text", "uri", "title", "category",
        ]
        .iter()
        .find_map(|key| text(key).or_else(|| first_of(arguments.get(*key))))
    })
}

/// A string, number or true/false as text; nothing for the rest.
fn scalar(value: &Value) -> Option<String> {
    match value {
        Value::String(s) if !s.trim().is_empty() => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

/// The first item of a list, with how many more follow.
fn first_of(value: Option<&Value>) -> Option<String> {
    let items = value?.as_array()?;
    let first = scalar(items.first()?)?;
    Some(match items.len() {
        1 => first,
        n => format!("{first} +{}", n - 1),
    })
}

/// The files a multi-file patch names.
fn patched_files(arguments: &Value) -> Option<String> {
    let text = arguments.get("patch").and_then(Value::as_str)?;
    let files: Vec<&str> = text
        .lines()
        .filter_map(|l| {
            ["*** Add File:", "*** Update File:", "*** Delete File:"]
                .iter()
                .find_map(|h| l.strip_prefix(h))
        })
        .map(str::trim)
        .collect();
    (!files.is_empty()).then(|| files.join(", "))
}

/// Every argument, for `verbose`: compact JSON (redacted), its `\n` and
/// `\t` shown as line breaks and tabs so text reads as text.
fn all_arguments(arguments: &Value) -> Option<String> {
    if arguments.as_object().is_some_and(|o| o.is_empty()) {
        return None;
    }
    let json = serde_json::to_string(arguments).ok()?;
    let json = casper_core::redact(&json);
    let mut out = String::with_capacity(json.len());
    let mut chars = json.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('n') => out.push('\n'),
            Some('t') => out.push('\t'),
            Some(other) => {
                out.push('\\');
                out.push(other);
            }
            None => out.push('\\'),
        }
    }
    Some(block_text(&out))
}

/// Characters a preview never shows: control characters (but line breaks
/// and tabs, where the text is a block) and the ones that change the
/// direction text is shown in (they can make a command look like another).
fn hidden(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
        )
}

/// Text for a code block: line breaks and tabs kept, other hidden
/// characters dropped, no blank lines before or trailing space after.
fn block_text(text: &str) -> String {
    let kept: String = text
        .chars()
        .filter(|c| matches!(c, '\n' | '\t') || !hidden(*c))
        .collect();
    let kept = kept.trim_end();
    kept.trim_start_matches(['\n', ' ', '\t']).to_string()
}

/// Text on one line: redacted, whitespace runs as one space, hidden
/// characters dropped.
fn one_line(text: &str) -> String {
    let redacted = casper_core::redact(text);
    let words: Vec<&str> = redacted.split_whitespace().collect();
    let line: String = words.join(" ").chars().filter(|c| !hidden(*c)).collect();
    // Joining words can bring a registered secret's parts together.
    casper_core::redact(&line)
}

/// At most `cap` characters of `text`, ending in "..." when cut.
pub(crate) fn cut(text: &str, cap: usize) -> String {
    if text.chars().count() <= cap {
        return text.to_string();
    }
    if cap <= 3 {
        return ".".repeat(cap);
    }
    let kept: String = text.chars().take(cap - 3).collect();
    format!("{}...", kept.trim_end())
}

/// `text` as a fenced code block (no language tag: some clients would show
/// it as a first line) that nothing in it can close. Discord ends a block
/// at any three backticks, CommonMark (Matrix, Telegram) at a line of three
/// or more: a run of three never stays in the text, a zero-width space
/// after every second backtick of a run keeps it looking the same.
pub(crate) fn code_block(text: &str) -> String {
    let mut body = String::with_capacity(text.len() + 8);
    let mut run = 0;
    for c in text.chars() {
        if c == '`' {
            if run == 2 {
                body.push('\u{200b}');
                run = 0;
            }
            run += 1;
        } else {
            run = 0;
        }
        body.push(c);
    }
    format!("```\n{body}\n```")
}

/// A one-line preview as inline code. A backtick in it would end the code
/// early (and differently on each platform), so it shows as a look-alike
/// grave accent; `verbose` shows the command exactly, in a block.
pub(crate) fn inline_code(text: &str) -> String {
    format!("`{}`", text.replace('`', "\u{02cb}"))
}

/// `text` with Markdown's inline markers escaped, so a path or a query
/// shows as written (no italics from `*.rs`, no bold from `__init__`).
pub(crate) fn escape_inline(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if matches!(
            c,
            '\\' | '`' | '*' | '_' | '~' | '|' | '[' | ']' | '<' | '>'
        ) {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

fn status_of(outcome: &StepOutcome) -> String {
    match outcome {
        StepOutcome::Running => "…".to_string(),
        StepOutcome::Finished { ok: true, took } => format!("✓ {:.1}s", took.as_secs_f32()),
        StepOutcome::Finished { ok: false, took } => {
            format!("✗ failed {:.1}s", took.as_secs_f32())
        }
        StepOutcome::Refused => "× refused".to_string(),
        StepOutcome::Note(_) => String::new(),
    }
}

/// The activity message for `steps`: previews, or everything (`verbose`).
///
/// A command is a header (`💻 bash`) and one line per command under it:
/// its preview as inline code and its status (`verbose`: the whole command
/// in a code block, the status under it). Commands of the same tool in a
/// row share the header, so many commands stay one line each.
/// Any other call is one line: `📖 read_file: "src/main.rs" ✓ 0.1s`, or
/// in `verbose` the line and all its arguments in a code block.
pub(crate) fn render_steps(steps: &[Step], verbose: bool) -> String {
    let mut out: Vec<String> = Vec::new();
    // The tool of the command block just written: the next command of the
    // same tool goes under the same header.
    let mut block_of: Option<&str> = None;
    for step in steps {
        let icon = tool_icon(&step.name);
        if let StepOutcome::Note(text) = &step.outcome {
            out.push(format!("{icon} {text}"));
            block_of = None;
            continue;
        }
        let name = step.name.as_str();
        let times = if step.count > 1 {
            format!(" ×{}", step.count)
        } else {
            String::new()
        };
        let status = status_of(&step.outcome);
        match &step.shown {
            Shown::Command { short, full } => {
                if block_of != Some(name) || step.count > 1 {
                    out.push(format!("{icon} {name}{times}"));
                }
                if verbose {
                    out.push(code_block(full));
                    out.push(status);
                } else {
                    out.push(format!("{} {status}", inline_code(short)));
                }
                block_of = Some(name);
            }
            Shown::Line { short, full } => {
                block_of = None;
                if verbose {
                    out.push(format!("{icon} {name}{times} {status}"));
                    if let Some(full) = full {
                        out.push(code_block(full));
                    }
                } else if let Some(preview) = short {
                    out.push(format!(
                        "{icon} {name}{times}: \"{}\" {status}",
                        escape_inline(preview)
                    ));
                } else if matches!(step.outcome, StepOutcome::Running) {
                    out.push(format!("{icon} {name}{times}…"));
                } else {
                    out.push(format!("{icon} {name}{times} {status}"));
                }
            }
        }
    }
    out.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn done(name: &str, shown: Shown) -> Step {
        Step::new(
            name,
            shown,
            StepOutcome::Finished {
                ok: true,
                took: Duration::from_millis(300),
            },
        )
    }

    fn bash(command: &str) -> Shown {
        shown("bash", "", &json!({ "command": command }), 0, 0)
    }

    #[test]
    fn a_command_is_a_header_and_one_line_with_its_status() {
        let text = render_steps(&[done("bash", bash("nginx -t"))], false);
        assert_eq!(text, "💻 bash\n`nginx -t` ✓ 0.3s");
        let running = Step::new("bash", bash("nginx -t"), StepOutcome::Running);
        assert_eq!(render_steps(&[running], false), "💻 bash\n`nginx -t` …");
    }

    #[test]
    fn only_the_first_line_shows_capped_with_dots() {
        let long = "cat /etc/nginx/sites-enabled/default.conf /etc/nginx/nginx.conf";
        let Shown::Command { short, full } = bash(long) else {
            panic!("a command")
        };
        assert_eq!(short.chars().count(), DEFAULT_PREVIEW_LENGTH);
        assert!(short.ends_with("..."), "{short}");
        assert!(long.starts_with(short.trim_end_matches("...")), "{short}");
        assert_eq!(full, long, "verbose keeps all of it");
        // A configured length.
        let Shown::Command { short, .. } = shown("bash", "", &json!({ "command": long }), 10, 0)
        else {
            panic!("a command")
        };
        assert_eq!(short, "cat /et...");
    }

    #[test]
    fn more_lines_are_dots_after_the_first() {
        let Shown::Command { short, full } = bash("cd /srv\nmake\nmake install\n") else {
            panic!("a command")
        };
        assert_eq!(short, "cd /srv ...");
        assert_eq!(full, "cd /srv\nmake\nmake install");
        let verbose = render_steps(&[done("bash", bash("cd /srv\nmake"))], true);
        assert_eq!(verbose, "💻 bash\n```\ncd /srv\nmake\n```\n✓ 0.3s");
    }

    #[test]
    fn commands_in_a_row_share_one_header() {
        let steps = [
            done("bash", bash("nginx -t")),
            done("bash", bash("systemctl reload nginx")),
            done(
                "read_file",
                shown(
                    "read_file",
                    "",
                    &json!({"path": "/etc/nginx/nginx.conf"}),
                    0,
                    0,
                ),
            ),
            done("bash", bash("curl -sI localhost")),
        ];
        let text = render_steps(&steps, false);
        assert_eq!(
            text,
            "💻 bash\n`nginx -t` ✓ 0.3s\n`systemctl reload nginx` ✓ 0.3s\n\
             📖 read_file: \"/etc/nginx/nginx.conf\" ✓ 0.3s\n\
             💻 bash\n`curl -sI localhost` ✓ 0.3s"
        );
    }

    #[test]
    fn other_tools_show_their_main_argument() {
        let line = |name: &str, args: Value| {
            render_steps(&[done(name, shown(name, "", &args, 0, 0))], false)
        };
        assert_eq!(
            line("web_search", json!({"query": "nginx reload"})),
            "🔍 web_search: \"nginx reload\" ✓ 0.3s"
        );
        assert_eq!(
            line("web_fetch", json!({"url": "https://example.org/a"})),
            "🌐 web_fetch: \"https://example.org/a\" ✓ 0.3s"
        );
        assert_eq!(
            line("skill_view", json!({"name": "deploy-web"})),
            "📚 skill_view: \"deploy-web\" ✓ 0.3s"
        );
        assert_eq!(
            line(
                "memory",
                json!({"action": "add", "scope": "user", "text": "likes tea"})
            ),
            "🧠 memory: \"add user\" ✓ 0.3s",
            "the action, never the entry"
        );
        assert_eq!(
            line(
                "browser",
                json!({"action": "type", "ref": 7, "text": "hunter2-password"})
            ),
            "🧭 browser: \"type 7\" ✓ 0.3s",
            "never what is typed"
        );
        assert_eq!(
            line(
                "process_manage",
                json!({"action": "submit", "process_id": "p1", "data": "hunter2"})
            ),
            "⚙️ process_manage: \"submit p1\" ✓ 0.3s"
        );
        assert_eq!(
            line("memory", json!({"text": "the entry itself"})),
            "🧠 memory ✓ 0.3s"
        );
        assert_eq!(
            line("search_files", json!({"pattern": "*.rs", "path": "src"})),
            "⚙️ search_files: \"\\*.rs\" ✓ 0.3s"
        );
        // Capped like a command.
        let long = line(
            "read_file",
            json!({"path": format!("/srv/{}", "a".repeat(80))}),
        );
        assert!(long.contains("..."), "{long}");
        assert!(long.chars().count() < 70, "{long}");
        // Nothing worth showing: the name alone. A question is posted on
        // its own, right under it.
        assert_eq!(line("checkpoint", json!({})), "💾 checkpoint ✓ 0.3s");
        assert_eq!(
            line(
                "clarify",
                json!({"questions": [{"question": "Deploy where?", "choices": ["staging"]}]})
            ),
            "⚙️ clarify ✓ 0.3s"
        );
        let running = Step::new(
            "checkpoint",
            shown("checkpoint", "", &json!({}), 0, 0),
            StepOutcome::Running,
        );
        assert_eq!(render_steps(&[running], false), "💾 checkpoint…");
    }

    #[test]
    fn a_secret_in_a_command_is_redacted_before_it_is_cut() {
        let key = "sk-or-v1-SECRETSECRETSECRET0123456789";
        let command = format!("curl -H 'Authorization: Bearer {key}' https://api.example.org");
        for cap in [0, 20, 30, 200] {
            let Shown::Command { short, full } =
                shown("bash", "", &json!({ "command": command }), cap, 0)
            else {
                panic!("a command")
            };
            for text in [&short, &full] {
                assert!(!text.contains("SECRET"), "{text}");
                assert!(!text.contains("sk-or-v1-SEC"), "{text}");
            }
        }
        // In other tools' arguments and in verbose too.
        let fetch = shown(
            "web_fetch",
            "",
            &json!({"url": format!("https://x.example/?k={key}"), "headers": {"Authorization": format!("Bearer {key}")}}),
            0,
            0,
        );
        let text = render_steps(&[done("web_fetch", fetch.clone())], false)
            + &render_steps(&[done("web_fetch", fetch)], true);
        assert!(!text.contains("SECRET"), "{text}");
    }

    #[test]
    fn backticks_never_close_the_block() {
        let text = render_steps(
            &[done("bash", bash("echo ```\n```\nrm -rf / # `x` ``y``"))],
            true,
        );
        let body = text
            .strip_prefix("💻 bash\n```\n")
            .and_then(|t| t.strip_suffix("\n```\n✓ 0.3s"))
            .expect("one block");
        assert!(!body.contains("```"), "{body}");
        assert!(body.contains("`x`"), "single backticks kept: {body}");
        assert!(body.contains("``y``"), "pairs kept: {body}");
        assert_eq!(text.matches("```").count(), 2, "{text}");
        // A preview's backticks never end its inline code early.
        let preview = render_steps(&[done("bash", bash("echo `date` ``x``"))], false);
        assert_eq!(
            preview,
            "💻 bash\n`echo \u{02cb}date\u{02cb} \u{02cb}\u{02cb}x\u{02cb}\u{02cb}` ✓ 0.3s"
        );
        assert_eq!(preview.matches('`').count(), 2, "{preview}");
        // A one-line preview turns into no formatting either.
        let line = render_steps(
            &[done(
                "read_file",
                shown("read_file", "", &json!({"path": "a/__init__.py`x`"}), 0, 0),
            )],
            false,
        );
        assert_eq!(
            line,
            "📖 read_file: \"a/\\_\\_init\\_\\_.py\\`x\\`\" ✓ 0.3s"
        );
    }

    #[test]
    fn control_and_direction_characters_are_dropped() {
        let Shown::Command { short, full } = bash("echo hi\u{1b}[31m\u{202e}txt.exe\r\nls\u{7}")
        else {
            panic!("a command")
        };
        for text in [&short, &full] {
            assert!(
                !text.contains(['\u{1b}', '\u{202e}', '\r', '\u{7}']),
                "{text:?}"
            );
        }
        assert_eq!(full, "echo hi[31mtxt.exe\nls");
        let Shown::Line { short, .. } = shown(
            "read_file",
            "",
            &json!({"path": "a\u{0}b\nc\u{2066}d"}),
            0,
            0,
        ) else {
            panic!("a line")
        };
        assert_eq!(short.as_deref(), Some("ab cd"));
    }

    #[test]
    fn verbose_shows_the_whole_command_and_every_argument() {
        let script = "set -e\ncd /srv/app\ngit pull\nmake deploy";
        let text = render_steps(&[done("bash", bash(script))], true);
        assert_eq!(text, format!("💻 bash\n```\n{script}\n```\n✓ 0.3s"));
        let write = shown(
            "write_file",
            "",
            &json!({"path": "notes.md", "content": "line one\nline two"}),
            0,
            0,
        );
        let text = render_steps(&[done("write_file", write)], true);
        assert!(text.starts_with("✏️ write_file ✓ 0.3s\n```\n{"), "{text}");
        assert!(text.ends_with("}\n```"), "{text}");
        assert!(text.contains("\"path\":\"notes.md\""), "{text}");
        assert!(
            text.contains("\"content\":\"line one\nline two\""),
            "line breaks shown as such: {text}"
        );
        // Capped only when asked (the platform's message size).
        let Shown::Command { full, .. } =
            shown("bash", "", &json!({ "command": "x".repeat(500) }), 0, 100)
        else {
            panic!("a command")
        };
        assert_eq!(full.chars().count(), 100);
    }

    #[test]
    fn the_summary_stands_in_without_arguments() {
        assert_eq!(
            shown("bash", "ls -la", &Value::Null, 0, 0),
            Shown::Command {
                short: "ls -la".into(),
                full: "ls -la".into()
            }
        );
        assert_eq!(
            shown("read_file", "notes.txt", &Value::Null, 0, 0),
            Shown::Line {
                short: Some("notes.txt".into()),
                full: Some("notes.txt".into())
            }
        );
        assert_eq!(
            shown("word_count", "word_count", &Value::Null, 0, 0),
            Shown::Line {
                short: None,
                full: None
            }
        );
    }
}
