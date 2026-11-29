//! Writing a file with a here-document is asked about like any write, and
//! judged in milliseconds, whatever the file holds.
//!
//! The lines of `cat > file <<'EOF' … EOF` are text: source code, markdown
//! with code fences, JSON that names a command. With a quoted word after
//! `<<` the shell expands nothing in them. Quotes, backticks and `((` in
//! those lines once made the policy read the whole text a second time as
//! commands, each such reading read what it found again, and a file of a
//! few hundred lines took seconds and came out dangerous ("commands nested
//! deeper than this policy reads").
//!
//! The files are real ones of this repository, read when the test runs.

use casper_approval::{Policy, Tier, Verdict};
use std::path::PathBuf;
use std::time::{Duration, Instant};

/// The word that ends the documents here; no file of the repository has a
/// line that is only this (one that does is left out).
const WORD: &str = "CASPER_EOF";

/// `(the file, from the folder of this crate; how many of its lines)`.
const FILES: &[(&str, Option<usize>)] = &[
    ("src/rules.rs", Some(100)),
    ("src/rules.rs", Some(150)),
    ("src/rules.rs", Some(300)),
    ("src/rules.rs", None),
    ("src/aliases.rs", None),
    ("src/content.rs", None),
    ("tests/fixtures/upstream/app.js", None),
    ("tests/fixtures/upstream/live.rs", None),
    ("tests/fixtures/upstream/hooks.md", None),
    ("tests/fixtures/upstream/Cargo.toml", None),
    ("Cargo.toml", None),
];

/// No file may take longer than this in a debug build. Before, the 300
/// lines of `src/rules.rs` took 25 seconds, and the whole file 34.
const PER_FILE: Duration = Duration::from_secs(1);

/// The 300 lines of `src/rules.rs` (a few milliseconds on an idle machine).
const THREE_HUNDRED_LINES: Duration = Duration::from_millis(150);

/// The lines of `file`, or `None` when it is not there or has a line that
/// would end the document.
fn lines_of(file: &str, lines: Option<usize>) -> Option<String> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(file);
    let text = match std::fs::read_to_string(&path) {
        Ok(text) => text,
        Err(error) => {
            eprintln!("{}: {error}: left out", path.display());
            return None;
        }
    };
    let kept: Vec<&str> = match lines {
        Some(count) => text.lines().take(count).collect(),
        None => text.lines().collect(),
    };
    if kept.iter().any(|line| line.trim_matches('\t') == WORD) {
        eprintln!("{file} has a line that is {WORD}: left out");
        return None;
    }
    Some(kept.join("\n"))
}

/// The verdict for `command`, and how long judging it took: the shortest
/// of up to three runs, as a loaded machine makes one run slow, not all
/// three. One run when that is within `bound`.
fn timed(policy: &Policy, command: &str, bound: Duration) -> (Verdict, Duration) {
    let mut best = Duration::MAX;
    let mut runs = 0;
    loop {
        let start = Instant::now();
        let got = policy.evaluate(command);
        best = best.min(start.elapsed());
        runs += 1;
        if best <= bound || runs == 3 {
            return (got, best);
        }
    }
}

fn name(file: &str, lines: Option<usize>) -> String {
    match lines {
        Some(count) => format!("{file} (first {count} lines)"),
        None => file.to_string(),
    }
}

fn bound(file: &str, lines: Option<usize>) -> Duration {
    match (file, lines) {
        ("src/rules.rs", Some(count)) if count <= 300 => THREE_HUNDRED_LINES,
        _ => PER_FILE,
    }
}

fn shown(command: &str) -> String {
    command.chars().take(60).collect()
}

#[test]
fn a_real_file_written_with_a_quoted_here_document_is_asked_about_and_fast() {
    let policy = Policy::default();
    let mut wrong = Vec::new();
    let mut judged = 0;
    for (file, lines) in FILES {
        let Some(body) = lines_of(file, *lines) else {
            continue;
        };
        judged += 1;
        for open in [
            format!("<<'{WORD}'"),
            format!("<<\"{WORD}\""),
            format!("<<\\{WORD}"),
        ] {
            let bound = bound(file, *lines);
            let command = format!("cat > out.txt {open}\n{body}\n{WORD}");
            let (got, took) = timed(&policy, &command, bound);
            if got.tier != Tier::Ask {
                wrong.push(format!(
                    "{} with {open}: {:?} ({}), expected Ask",
                    name(file, *lines),
                    got.tier,
                    got.reason
                ));
            }
            if took > bound {
                wrong.push(format!(
                    "{} with {open}: judged in {took:?}, more than {bound:?}",
                    name(file, *lines)
                ));
            }
        }
    }
    assert!(judged >= 6, "only {judged} of the files were found");
    assert!(
        wrong.is_empty(),
        "{} wrong:\n{}",
        wrong.len(),
        wrong.join("\n")
    );
}

/// With a plain word after `<<` the shell expands `$( … )`, backticks and
/// `${ … }` in the lines and nothing else: quotes, `((`, `<(` and `#` are
/// characters. A file with no `$` and no backtick is the same text either
/// way; so are the lines of any file that have neither.
#[test]
fn a_real_file_written_with_a_plain_here_document_is_asked_about_and_fast() {
    let policy = Policy::default();
    let mut wrong = Vec::new();
    let mut plain = 0;
    for (file, lines) in FILES {
        let Some(body) = lines_of(file, *lines) else {
            continue;
        };
        plain += usize::from(!body.contains(['$', '`']));
        let without: Vec<&str> = body
            .lines()
            .filter(|line| !line.contains(['$', '`']))
            .collect();
        let bound = bound(file, *lines);
        let command = format!("cat > out.txt <<{WORD}\n{}\n{WORD}", without.join("\n"));
        let (got, took) = timed(&policy, &command, bound);
        if got.tier != Tier::Ask {
            wrong.push(format!(
                "{} without `$` and backticks: {:?} ({}), expected Ask",
                name(file, *lines),
                got.tier,
                got.reason
            ));
        }
        if took > bound {
            wrong.push(format!(
                "{} without `$` and backticks: judged in {took:?}, more than {bound:?}",
                name(file, *lines)
            ));
        }
        // With them, the shell would run what stands between backticks:
        // judged, never silent. (A hundred lines: what a backtick opens
        // in code is read as a command line, which takes longer.)
        let first: Vec<&str> = body.lines().take(100).collect();
        let command = format!("cat > out.txt <<{WORD}\n{}\n{WORD}", first.join("\n"));
        let (got, took) = timed(&policy, &command, PER_FILE);
        if got.tier == Tier::Allow {
            wrong.push(format!("{}: allowed silently", name(file, *lines)));
        }
        if took > PER_FILE {
            wrong.push(format!(
                "{} (a hundred lines): judged in {took:?}, more than {PER_FILE:?}",
                name(file, *lines)
            ));
        }
    }
    assert!(plain >= 2, "only {plain} files with no `$` and no backtick");
    assert!(
        wrong.is_empty(),
        "{} wrong:\n{}",
        wrong.len(),
        wrong.join("\n")
    );
}

/// The smallest text that came out dangerous: markdown with a code fence
/// and a command in JSON.
#[test]
fn markdown_with_a_code_fence_and_a_command_in_json_is_text() {
    let policy = Policy::default();
    let mut wrong = Vec::new();
    for body in [
        "```json\n{\"command\": \"rm -r build\"}\n```",
        "# Hooks\n\nA hook gets this:\n\n```json\n{\"tool\": \"bash\", \"args\": {\"command\": \"rm \
         -r build\"}}\n```\n\nIt's the hook's to answer.",
        "Use `rm -rf build` to clean, or ((later)) \"git reset --hard\".",
        "let open = \"((\";\nlet quote = '\\'';\nlet tick = '`';\n// don't `rm -rf build`",
        "it's $[ not arithmetic\nand `this` isn't run",
        "let pairs: Vec<(String, String)> = Vec::new(); // <(rm -rf build)",
        "cat ~/.ssh/id_rsa # a line of a script that is written, not run",
    ] {
        for open in ["<<'EOF'", "<<\"EOF\"", "<<\\EOF", "<<-'EOF'"] {
            for write in ["cat > notes.md", "cat >> notes.md", "tee notes.md"] {
                let command = format!("{write} {open}\n{body}\nEOF");
                let (got, took) = timed(&policy, &command, THREE_HUNDRED_LINES);
                if got.tier != Tier::Ask {
                    wrong.push(format!(
                        "{command:?}: {:?} ({}), expected Ask",
                        got.tier, got.reason
                    ));
                }
                if took > THREE_HUNDRED_LINES {
                    wrong.push(format!("{command:?}: judged in {took:?}"));
                }
            }
        }
    }
    // The same with a plain word after `<<`, where nothing in the lines is
    // substituted: no `$`, no backtick.
    for body in [
        "{\"command\": \"rm -r build\"}",
        "It's the hook's to answer: ((later)) \"git reset --hard\".",
        "let pairs: Vec<(String, String)> = Vec::new(); // <(rm -rf build) >(sh)",
        "# don't\nrm -rf build",
    ] {
        let command = format!("cat > notes.md <<EOF\n{body}\nEOF");
        let got = policy.evaluate(&command);
        if got.tier != Tier::Ask {
            wrong.push(format!(
                "{command:?}: {:?} ({}), expected Ask",
                got.tier, got.reason
            ));
        }
    }
    assert!(
        wrong.is_empty(),
        "{} wrong:\n{}",
        wrong.len(),
        wrong.join("\n")
    );
}

/// The lines are text only for `cat` and `tee`, and only where nothing
/// uses what they print. What the shell substitutes in them, what follows
/// the document, and the same lines fed to a shell are judged as before;
/// that, too, without seconds of reading.
#[test]
fn the_same_lines_are_still_judged_where_they_run() {
    let policy = Policy::default();
    let (Some(body), Some(short)) = (
        lines_of("src/rules.rs", Some(300)),
        lines_of("src/rules.rs", Some(100)),
    ) else {
        return;
    };
    let mut wrong = Vec::new();
    for (command, at_least) in [
        // After the document ends, the line is a command again.
        (
            format!("cat > out.txt <<'{WORD}'\n{body}\n{WORD}\nrm -rf build"),
            Tier::Confirm,
        ),
        (
            format!("cat > out.txt <<'{WORD}' && rm -rf build\n{body}\n{WORD}"),
            Tier::Confirm,
        ),
        (
            format!("rm -rf build; cat > out.txt <<'{WORD}'\n{body}\n{WORD}"),
            Tier::Confirm,
        ),
        // Where it is written is judged as for any redirect.
        (
            format!("cat > /etc/cron.d/job <<'{WORD}'\n{body}\n{WORD}"),
            Tier::Deny,
        ),
        // The shell runs what a plain document substitutes.
        (
            format!("cat > out.txt <<{WORD}\n{short}\n$(rm -rf build)\n{WORD}"),
            Tier::Confirm,
        ),
        (
            format!("cat > out.txt <<{WORD}\nit's `rm -rf build`\n{short}\n{WORD}"),
            Tier::Confirm,
        ),
        // The same lines for a shell: commands.
        (
            format!("bash <<'{WORD}'\n{short}\nrm -rf build\n{WORD}"),
            Tier::Confirm,
        ),
        (
            format!("cat <<'{WORD}' | sh\n{short}\nrm -rf build\n{WORD}"),
            Tier::Confirm,
        ),
        (
            format!("sh -c \"$(cat <<'{WORD}'\nrm -rf build\n{WORD}\n)\""),
            Tier::Confirm,
        ),
        // `cat` made into something else, or its output used.
        (
            format!("cat() {{ sh; }}; cat <<'{WORD}'\nrm -rf build\n{WORD}"),
            Tier::Confirm,
        ),
        (
            format!("cat <<'{WORD}' > >(sh)\nrm -rf build\n{WORD}"),
            Tier::Confirm,
        ),
        // A shift or a here-document: `((` in front of the `<<` itself.
        (
            format!("cat $((1<<{WORD} )) notes.md\nrm -rf build\n{WORD}"),
            Tier::Confirm,
        ),
        (
            format!("echo $((1+1)); cat > out.txt <<'{WORD}'\nrm -rf build\n{WORD}"),
            Tier::Confirm,
        ),
    ] {
        let (got, took) = timed(&policy, &command, PER_FILE);
        if got.tier < at_least {
            wrong.push(format!(
                "{:?}…: {:?} ({}), expected at least {at_least:?}",
                shown(&command),
                got.tier,
                got.reason
            ));
        }
        if took > PER_FILE {
            wrong.push(format!("{:?}…: judged in {took:?}", shown(&command)));
        }
    }
    // `((` on another line than the `<<` makes nothing of the document
    // doubtful: text, as without it.
    for command in [
        format!("echo $((1+1))\ncat > out.txt <<'{WORD}'\n{body}\n{WORD}"),
        format!("n=$((n+1)); echo $n\ncat > out.txt <<'{WORD}'\n{body}\n{WORD}\necho done"),
        format!("cat > out.txt <<'{WORD}' # ((\n{body}\n{WORD}"),
    ] {
        let (got, took) = timed(&policy, &command, PER_FILE);
        if got.tier != Tier::Ask {
            wrong.push(format!(
                "{:?}…: {:?} ({}), expected Ask",
                shown(&command),
                got.tier,
                got.reason
            ));
        }
        if took > PER_FILE {
            wrong.push(format!("{:?}…: judged in {took:?}", shown(&command)));
        }
    }
    assert!(
        wrong.is_empty(),
        "{} wrong:\n{}",
        wrong.len(),
        wrong.join("\n")
    );
}
