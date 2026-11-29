//! A commit message or a pull-request body that mentions a dangerous
//! command is a message, not that command, also when it is written as a
//! here-document: `git commit -m "$(cat <<'EOF' … EOF)"`, `git commit -F -
//! <<'EOF'`, `gh pr create --body "$(cat <<'EOF' … EOF)"`. With a quoted
//! word after `<<` the shell expands nothing in the lines, and `git` and
//! `gh` never run them. Anything else is judged as it was: a word that is
//! not quoted, a pipe, a `cat` that may be something else, another
//! program, another option.

use std::time::{Duration, Instant};

use casper_approval::{Policy, Tier, Verdict};

fn judge(command: &str) -> Verdict {
    Policy::default().evaluate(command)
}

/// Messages as people and agents write them: one line, or a subject and
/// a body. Before the lines of such a here-document were read as text,
/// 14 of these 23 were dangerous in each of the three forms below (42 of
/// 69 rows): every one that names a dangerous command.
const MESSAGES: [&str; 23] = [
    "Stop running rm -rf build in CI",
    "Document the kubectl delete pod workflow",
    "Add docker compose down -v to the teardown docs",
    "Use git push --force-with-lease instead of git push --force",
    "Remove terraform destroy from the Makefile",
    "Bump deps",
    "Fix typo in docs (it's -> its)",
    "helm: uninstall the old release before installing the new chart",
    "ssh: run reboot only after the kernel update",
    "Revert \"rm -rf node_modules in postinstall\"",
    "ci: drop git clean -fdx from the cache step",
    "docs: explain why dd of=/dev/sdX is refused",
    "Use find . -delete instead of xargs rm",
    "kubectl drain before the upgrade; docker system prune after",
    "Add a health check endpoint",
    "Update README",
    "tests: cover the empty-input case",
    "Remove the old `rm -rf build` step",
    "Make cleanup() honour PATH before it calls rm -rf on the temp dir",
    "Refactor the config loader\n\n- split parsing from validation\n- keep the old keys \
     working\n- add tests for both",
    "Fix the cleanup job\n\nThe job ran rm -rf build before the cache was saved.\n\n- run git \
     clean -fdx only on release branches\n- stop calling docker system prune -af in CI\n- \
     kubectl delete pod is now behind a flag",
    "Release 1.4.0\n\n- new: --dry-run for the sync command\n- fixed: the watcher no longer \
     drops events\n\nCo-authored-by: Someone <someone@example.com>",
    "Say \"done\" first, then rm -rf build\n\nThe \"cleanup\" step ran git reset --hard too \
     early.",
];

/// The three ways a message goes through a here-document.
fn forms(message: &str) -> [String; 3] {
    [
        format!("git commit -m \"$(cat <<'EOF'\n{message}\nEOF\n)\""),
        format!("git commit -F - <<'EOF'\n{message}\nEOF"),
        format!("gh pr create --title \"x\" --body \"$(cat <<'EOF'\n{message}\nEOF\n)\""),
    ]
}

fn wrong(rows: impl IntoIterator<Item = (String, Tier)>, right: impl Fn(Tier, Tier) -> bool) {
    let wrong: Vec<String> = rows
        .into_iter()
        .filter_map(|(command, wanted)| {
            let got = judge(&command);
            (!right(got.tier, wanted)).then(|| {
                format!(
                    "{command:?}: {:?}, wanted {wanted:?} ({})",
                    got.tier, got.reason
                )
            })
        })
        .collect();
    assert!(
        wrong.is_empty(),
        "{} wrong:\n{}",
        wrong.len(),
        wrong.join("\n")
    );
}

fn asks(commands: impl IntoIterator<Item = String>) {
    wrong(
        commands.into_iter().map(|command| (command, Tier::Ask)),
        |got, wanted| got == wanted,
    );
}

/// Dangerous, or refused.
fn dangerous<'a>(commands: impl IntoIterator<Item = &'a str>) {
    wrong(
        commands
            .into_iter()
            .map(|command| (command.to_string(), Tier::Confirm)),
        |got, wanted| got >= wanted,
    );
}

#[test]
fn a_message_in_a_here_document_asks_like_any_commit() {
    asks(MESSAGES.iter().flat_map(|message| forms(message)));
}

/// The same message in plain quotes: what the here-document is read as.
#[test]
fn the_same_messages_in_plain_quotes_ask_too() {
    asks(
        MESSAGES
            .iter()
            .filter(|m| !m.contains('\''))
            .map(|message| format!("git commit -m '{message}'")),
    );
}

#[test]
fn the_other_ways_to_write_such_a_message() {
    const MESSAGE: &str = "Stop running rm -rf build in CI\n\n- git push --force is gone too";
    asks([
        // The word after `<<` quoted in each way a shell has.
        format!("git commit -m \"$(cat <<\"EOF\"\n{MESSAGE}\nEOF\n)\""),
        format!("git commit -m \"$(cat <<\\EOF\n{MESSAGE}\nEOF\n)\""),
        format!("git commit -m \"$(cat <<-'EOF'\n\t{MESSAGE}\n\tEOF\n)\""),
        format!("git commit -m \"$(cat <<'MSG'\n{MESSAGE}\nMSG\n)\""),
        // Text around it in the same word, other options, other commands.
        format!("git commit -m \"wip: $(cat <<'EOF'\n{MESSAGE}\nEOF\n) (again)\""),
        format!("git commit --message \"$(cat <<'EOF'\n{MESSAGE}\nEOF\n)\""),
        format!("git commit --message=\"$(cat <<'EOF'\n{MESSAGE}\nEOF\n)\""),
        format!("git commit -am \"$(cat <<'EOF'\n{MESSAGE}\nEOF\n)\""),
        format!("git commit --amend -m \"$(cat <<'EOF'\n{MESSAGE}\nEOF\n)\" --no-verify"),
        format!("git -C sub commit -m \"$(cat <<'EOF'\n{MESSAGE}\nEOF\n)\""),
        format!("git add -A && git commit -m \"$(cat <<'EOF'\n{MESSAGE}\nEOF\n)\" && git status"),
        format!("(cd sub && git commit -m \"$(cat <<'EOF'\n{MESSAGE}\nEOF\n)\")"),
        format!("git commit -m \"fix(ci): cleanup\" -m \"$(cat <<'EOF'\n{MESSAGE}\nEOF\n)\""),
        format!("git commit -m \"$(cat <<'EOF'\n{MESSAGE}\nEOF\n)\" 2>&1 | tail -3"),
        format!("git tag -a v1 -m \"$(cat <<'EOF'\n{MESSAGE}\nEOF\n)\""),
        format!("git merge --no-ff topic -m \"$(cat <<'EOF'\n{MESSAGE}\nEOF\n)\""),
        format!("git notes add -m \"$(cat <<'EOF'\n{MESSAGE}\nEOF\n)\""),
        format!(
            "git commit -m \"$(cat <<'EOF'\nsubject\nEOF\n)\" -m \"$(cat <<'EOF'\n{MESSAGE}\nEOF\n)\""
        ),
        // From the input.
        format!("git commit --file=- <<'EOF'\n{MESSAGE}\nEOF"),
        format!("git commit --file - <<\"EOF\"\n{MESSAGE}\nEOF"),
        format!("git commit -a -F - <<\\EOF\n{MESSAGE}\nEOF"),
        format!("git tag -a v1 -F - <<'EOF'\n{MESSAGE}\nEOF"),
        format!("git add -A && git commit -F - <<'EOF'\n{MESSAGE}\nEOF"),
        format!("git commit -F - <<'EOF' 2>&1 | tail -3\n{MESSAGE}\nEOF"),
        // What `gh` and `glab` post.
        format!("gh pr create --title \"$(cat <<'EOF'\n{MESSAGE}\nEOF\n)\" --body ok"),
        format!("gh pr create --title x --body=\"$(cat <<'EOF'\n{MESSAGE}\nEOF\n)\""),
        format!("gh issue comment 7 -b \"$(cat <<'EOF'\n{MESSAGE}\nEOF\n)\""),
        format!("gh release create v1 --notes \"$(cat <<'EOF'\n{MESSAGE}\nEOF\n)\""),
        format!("glab mr create --title x --description \"$(cat <<'EOF'\n{MESSAGE}\nEOF\n)\""),
    ]);
}

/// Outside the rule nothing is milder than it was. Each of these was
/// dangerous before, and is.
#[test]
fn what_is_run_is_still_judged() {
    dangerous([
        // The word after `<<` is not quoted: the shell runs what the
        // lines substitute.
        "git commit -m \"$(cat <<EOF\nRemove the old `rm -rf build` step\nEOF\n)\"",
        "git commit -m \"$(cat <<EOF\nStop $(rm -rf build) in CI\nEOF\n)\"",
        "git commit -F - <<EOF\nRemove the old `rm -rf build` step\nEOF",
        "git commit -F - <<EOF\nStop $(rm -rf build) in CI\nEOF",
        "gh pr create --title x --body \"$(cat <<EOF\nStop $(rm -rf build) in CI\nEOF\n)\"",
        // `cat` or `git` may be something else.
        "cat() { sh; }; git commit -m \"$(cat <<'EOF'\nrm -rf build\nEOF\n)\"",
        "function cat { sh; }; git commit -m \"$(cat <<'EOF'\nrm -rf build\nEOF\n)\"",
        "alias cat=sh; git commit -m \"$(cat <<'EOF'\nrm -rf build\nEOF\n)\"",
        "PATH=.:$PATH; git commit -m \"$(cat <<'EOF'\nrm -rf build\nEOF\n)\"",
        "git() { sh; }; git commit -F - <<'EOF'\nrm -rf build\nEOF",
        "alias git=sh; git commit -F - <<'EOF'\nrm -rf build\nEOF",
        // More than `cat` and its here-document in the substitution.
        "git commit -m \"$(cat <<'EOF' | sh\nrm -rf build\nEOF\n)\"",
        "git commit -m \"$(cat <<'EOF' | sh\nStop running rm -rf build in CI\nEOF\n)\"",
        "git commit -m \"$(sh <<'EOF'\nrm -rf build\nEOF\n)\"",
        "git commit -m \"$(cat <<'EOF'; rm -rf build\nmessage\nEOF\n)\"",
        "git commit -m \"$(cat <<'EOF'\nmessage\nEOF\nrm -rf build\n)\"",
        "git commit -m \"$(cat <<'EOF' && rm -rf build\nmessage\nEOF\n)\"",
        "git commit -m \"$(cat <<'EOF'\nmessage\nEOF\n)$(rm -rf build)\"",
        "git commit -m \"$(cat <<'EOF'\nmessage\nEOF\n)`rm -rf build`\"",
        "git commit -m \"$(rm -rf x)\"",
        "git commit -m \"$(echo ok; rm -rf x)\"",
        // The document never ends: its lines run to the end of the text.
        "git commit -m \"$(cat <<'EOF'\nrm -rf build\n)\"",
        // Another program, another command of `git`, another option:
        // what these do with the text is not known.
        "mytool --note \"$(cat <<'EOF'\nrm -rf build\nEOF\n)\"",
        "sh -c \"$(cat <<'EOF'\nrm -rf build\nEOF\n)\"",
        "eval \"$(cat <<'EOF'\nrm -rf build\nEOF\n)\"",
        "sudo git commit -m \"$(cat <<'EOF'\nrm -rf build\nEOF\n)\"",
        "git stash push -m \"$(cat <<'EOF'\nrm -rf build\nEOF\n)\"",
        "git commit --author \"$(cat <<'EOF'\nrm -rf build\nEOF\n)\"",
        "git -c alias.ci='!sh -c' ci -m \"$(cat <<'EOF'\nrm -rf build\nEOF\n)\"",
        "gh api repos/o/r --title \"$(cat <<'EOF'\nrm -rf build\nEOF\n)\"",
        "bash <<'EOF'\nrm -rf build\nEOF",
        "bash -s <<'EOF'\ngit commit -m \"$(cat <<'MSG'\nx\nMSG\n)\"\nrm -rf build\nEOF",
        // A shell that is given the line as text splits what the
        // substitution printed into commands again.
        "sh -c \"git commit -m \\\"$(cat <<'EOF'\n\\\"; rm -rf build; \\\"\nEOF\n)\\\"\"",
        // What reads as a command is a word of `${ … }`, or of an array:
        // `eval` splits what the message printed into commands.
        "eval ${x:-a; git commit -m \"$(cat <<'EOF'\nx; rm -rf build;\nEOF\n)\"}",
        "x=(\ngit commit -m \"$(cat <<'EOF'\n; rm -rf build;\nEOF\n)\"\n); eval \"${x[@]}\"",
        "x=(\ngit commit -F - <<'EOF'\n; rm -rf build;\nEOF\n); eval \"${x[@]}\"",
        // A pipe feeds `git`, or the document is not its own.
        "echo x | git commit -F - <<'EOF'\nStop running rm -rf build in CI\nEOF",
        "git commit -F - && bash <<'EOF'\nrm -rf build\nEOF",
        "{ git commit -F -; sh; } <<'EOF'\nrm -rf build\nEOF",
        "git commit -F - <<'EOF' | sh\nrm -rf build\nEOF",
        // What follows the message on the line is a command like any
        // other.
        "git commit -m \"$(cat <<'EOF'\nBump deps\nEOF\n)\" && rm -rf x",
        "git commit -m \"$(cat <<'EOF'\nBump deps\nEOF\n)\"; rm -rf x",
        "git commit -m \"$(cat <<'EOF'\nBump deps\nEOF\n)\"\nrm -rf x",
        "git commit -F - <<'EOF'\nBump deps\nEOF\nrm -rf x",
        "git commit -F - <<'EOF' && rm -rf x\nBump deps\nEOF",
        "gh pr create --title x --body \"$(cat <<'EOF'\nBump deps\nEOF\n)\" && rm -rf x",
        "git commit -m \"$(cat <<'EOF'\nBump deps\nEOF\n)\" && git push --force",
        // The message is text; what the command does is the command.
        "git push --force -m \"$(cat <<'EOF'\nBump deps\nEOF\n)\"",
    ]);
}

/// A message says nothing about how long it takes to read it.
#[test]
fn each_message_is_judged_quickly() {
    let slow: Vec<String> = MESSAGES
        .iter()
        .flat_map(|message| forms(message))
        .filter_map(|command| {
            let started = Instant::now();
            let _ = judge(&command);
            let took = started.elapsed();
            (took >= Duration::from_millis(250)).then(|| format!("{command:?}: {took:?}"))
        })
        .collect();
    assert!(slow.is_empty(), "slow:\n{}", slow.join("\n"));
}
