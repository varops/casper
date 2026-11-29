//! Command policy.
//!
//! Approval decides *whether* a command runs. It is not a sandbox; confinement
//! is a separate mechanism (`oscar-tools::jail`). This module only answers:
//! allow silently, ask the human, or refuse.
//!
//! Parsing is deliberately conservative and conservative in one direction: an
//! unparseable or unrecognised command becomes `Ask`, never `Allow`.

#![forbid(unsafe_code)]

pub mod aliases;
pub mod content;
pub mod oscar_self;
pub mod paths;
mod reads;
pub mod rules;

pub use paths::{PathGuard, StoreHit};
pub use rules::{Rule, Rules};

use std::collections::BTreeSet;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Tier {
    Allow,
    Ask,
    /// Dangerous but recoverable (recursive deletes, `git reset --hard`,
    /// force pushes, recursive permission changes): always needs a human.
    /// `--approve auto` does not approve it, and with nobody to ask it is
    /// refused. Ordered between Ask and Deny so the worst segment wins.
    Confirm,
    Deny,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verdict {
    pub tier: Tier,
    pub reason: String,
    /// For a dangerous ([`Tier::Confirm`]) command: a human may allow this
    /// exact command for the rest of a session. Only when every danger in
    /// it is one of [`SESSION_DANGERS`]; anything else asks every time.
    pub session: bool,
}

impl Verdict {
    fn new(tier: Tier, reason: impl Into<String>) -> Self {
        Self {
            tier,
            reason: reason.into(),
            session: false,
        }
    }

    /// Mark it as one a human may allow for a session (`yes`), when it is
    /// dangerous at all.
    fn for_a_session(mut self, yes: bool) -> Self {
        self.session = yes && self.tier == Tier::Confirm;
        self
    }
}

/// The dangers a human may allow "for this session", for the exact command
/// they were shown: work in a folder or a repository that is deleted,
/// rewritten or re-owned, the kind of step a task repeats (cleaning a
/// build folder, resetting a checkout, pushing a rebased branch).
///
/// Everything else that is dangerous keeps asking every time: reading
/// credential stores, Oscar's own settings, overwriting or shredding data
/// in place (`dd`, `shred`, `wipefs`), a danger behind `sudo`, `eval` or a
/// substitution, anything behind `xargs` (its targets come from a list
/// that can change), a command on another machine or in a container,
/// dangerous input to a background process, and whatever is added later
/// without being listed here.
pub const SESSION_DANGERS: &[&str] = &[
    "recursive delete",
    "find deletes files",
    "fd runs rm on every result",
    "recursive permission or ownership change",
    "truncate discards file contents",
    "git reset --hard discards uncommitted work",
    "git clean deletes untracked files",
    "force push rewrites remote history",
    "git branch -D deletes an unmerged branch",
    "git stash drop/clear discards work",
    "discards local changes to every file",
];

/// How the reason of a dangerous command ends when it asks every time
/// (see [`SESSION_DANGERS`]); one that may be allowed for a session ends
/// in [`MUST_APPROVE`] alone.
pub const EVERY_TIME: &str = ", every time";

/// How the reason of every dangerous command reads after the danger.
pub const MUST_APPROVE: &str = " — a human must approve";

/// What "allow for this session" covers for a dangerous command run in
/// `folder`, as the prompt says it: this command there, not its kind and
/// not the same words elsewhere.
pub fn dangerous_scope(folder: &str) -> String {
    format!(
        "this exact dangerous command in {folder} for the rest of the session: it then runs \
         again without asking"
    )
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Segment {
    Program { program: String, args: Vec<String> },
    Redirect { operator: String, target: String },
}

#[derive(Debug, Clone, Default)]
pub struct ParsedCommand {
    pub segments: Vec<Segment>,
    pub has_pipe: bool,
    /// The line cannot be read for sure: a quote that never closes, a
    /// backslash at the very end, or a here-document (its lines are among
    /// the segments, read as commands). Never a line to allow silently.
    pub unsure: bool,
}

pub struct Policy {
    allow: BTreeSet<&'static str>,
    ask: BTreeSet<&'static str>,
    deny: BTreeSet<&'static str>,
    /// Credential locations a command may not write.
    guard: PathGuard,
}

impl Default for Policy {
    fn default() -> Self {
        let allow: BTreeSet<&'static str> = [
            "ls",
            "cat",
            "head",
            "tail",
            "wc",
            "pwd",
            "echo",
            "printf",
            "true",
            "test",
            "date",
            "whoami",
            "basename",
            "dirname",
            "realpath",
            "stat",
            "file",
            "du",
            "df",
            "grep",
            "diff",
            "cmp",
            "md5sum",
            "sha256sum",
            "cut",
            "tr",
            "jq",
        ]
        .into_iter()
        .collect();

        let ask: BTreeSet<&'static str> = [
            "uniq",
            "hexdump",
            "xxd",
            "fd",
            "rg",
            "tree",
            "sort",
            "find",
            "awk",
            "sed",
            "rm",
            "rmdir",
            "mv",
            "cp",
            "mkdir",
            "touch",
            "ln",
            "chmod",
            "chown",
            "chgrp",
            "truncate",
            "tee",
            "dd",
            "install",
            "patch",
            "tar",
            "zip",
            "unzip",
            "gzip",
            "gunzip",
            "git",
            "cargo",
            "rustc",
            "make",
            "cmake",
            "npm",
            "pnpm",
            "yarn",
            "bun",
            "pip",
            "uv",
            "poetry",
            "go",
            "rustup",
            "curl",
            "wget",
            "ssh",
            "scp",
            "rsync",
            "kill",
            "pkill",
            "systemctl",
            "service",
            "docker",
            "podman",
            "kubectl",
            "mount",
            "umount",
            "crontab",
            "useradd",
            "usermod",
            "passwd",
            "sudo",
            "su",
            "doas",
        ]
        .into_iter()
        .collect();

        let deny: BTreeSet<&'static str> = [
            "mkfs",
            "mkfs.ext4",
            "mkfs.xfs",
            "fdisk",
            "parted",
            "wipefs",
            "shred",
            "shutdown",
            "reboot",
            "halt",
            "poweroff",
            "init",
            "telinit",
        ]
        .into_iter()
        .collect();

        Self {
            allow,
            ask,
            deny,
            guard: PathGuard::process_default(),
        }
    }
}

/// Programs that change the files named in their arguments.
const WRITERS: [&str; 16] = [
    "tee",
    "mv",
    "rm",
    "rmdir",
    "unlink",
    "shred",
    "truncate",
    "touch",
    "chmod",
    "chown",
    "chgrp",
    "mkdir",
    "sed",
    "perl",
    "ssh-keygen",
    "chattr",
];

/// Programs whose last argument (or `-t` folder, or `of=`) is where they
/// write.
const COPIERS: [&str; 6] = ["cp", "install", "ln", "rsync", "scp", "dd"];

impl Policy {
    /// The same policy, guarding these credential locations.
    pub fn with_guard(mut self, guard: PathGuard) -> Self {
        self.guard = guard;
        self
    }

    /// The credential location `program args` writes, if any.
    fn credential_write(&self, base: &str, args: &[String]) -> Option<String> {
        let named = |word: &str| self.guard.word_credential(word);
        let short = |c: char| {
            args.iter()
                .any(|a| a.starts_with('-') && !a.starts_with("--") && a[1..].contains(c))
        };
        // Only some modes of these write: in-place edits, generating a key.
        let writes = match base {
            "sed" | "perl" => short('i') || args.iter().any(|a| a.starts_with("--in-place")),
            "ssh-keygen" => !(short('l') || short('y') || short('F') || short('L')),
            _ => true,
        };
        if WRITERS.contains(&base) && writes {
            for arg in args {
                let value = arg
                    .split_once('=')
                    .filter(|(k, _)| k.starts_with("--"))
                    .map_or(arg.as_str(), |(_, v)| v);
                if value.starts_with('-') {
                    continue;
                }
                if let Some(kind) = named(value) {
                    return Some(format!("{base} writes {value}, {kind}"));
                }
            }
        }
        if COPIERS.contains(&base) {
            for (i, arg) in args.iter().enumerate() {
                let target = if let Some(of) = arg.strip_prefix("of=") {
                    Some(of)
                } else if let Some(t) = arg.strip_prefix("--target-directory=") {
                    Some(t)
                } else if arg == "-t" || arg == "--target-directory" {
                    args.get(i + 1).map(String::as_str)
                } else {
                    None
                };
                if let Some(target) = target
                    && let Some(kind) = named(target)
                {
                    return Some(format!("{base} writes {target}, {kind}"));
                }
            }
            if base != "dd"
                && let Some(last) = args.iter().rev().find(|a| !a.starts_with('-'))
                && let Some(kind) = named(last)
            {
                return Some(format!("{base} writes {last}, {kind}"));
            }
        }
        None
    }

    pub fn evaluate(&self, command: &str) -> Verdict {
        self.evaluate_from(command, None)
    }

    /// [`evaluate`](Self::evaluate) for a command that starts in `workdir`
    /// (relative to the workspace, or absolute) instead of the workspace.
    ///
    /// A command that reads a secret store (another agent's key file, an
    /// SSH private key, a `.env` file outside the workspace; see `reads`)
    /// is dangerous: a human answers every time. Oscar's own keys are out
    /// of reach for tools, like the rest of its home: refused.
    pub fn evaluate_from(&self, command: &str, workdir: Option<&str>) -> Verdict {
        budget(Some(command.len()));
        let verdict = self.judge(command, workdir, Reading::FULL);
        budget(None);
        verdict
    }

    /// [`evaluate_from`](Self::evaluate_from), read as `how` says (see
    /// [`Reading`]).
    ///
    /// A line with commands nested deeper than [`MAX_DEPTH`], or in so
    /// many ways that reading them takes more than the command's budget
    /// (see `LIMIT`), is not read to its end: it is dangerous as it
    /// stands, and a human answers every time.
    ///
    /// The same text inside a command is judged once (see `JUDGED`),
    /// however many ways the line around it is read.
    fn judge(&self, command: &str, workdir: Option<&str>, how: Reading) -> Verdict {
        // Only for the command being evaluated, and only text that is
        // judged where the command runs.
        let counted = LIMIT.with(std::cell::Cell::get) != u64::MAX;
        let key = (counted && workdir.is_none()).then(|| (command.to_string(), how));
        if let Some(key) = &key
            && let Some(known) = JUDGED.with(|judged| judged.borrow().get(key).cloned())
        {
            return known;
        }
        let verdict = self.judge_text(command, workdir, how);
        if let Some(key) = key {
            JUDGED.with(|judged| judged.borrow_mut().insert(key, verdict.clone()));
        }
        verdict
    }

    /// Why `command` reads a secret store (see `reads::store_read`). The
    /// same text is looked through once for the command being evaluated,
    /// however it is read otherwise (see `STORE_READS`).
    fn store_read(
        &self,
        command: &str,
        workdir: Option<&str>,
        captured: bool,
    ) -> Option<reads::StoreRead> {
        let counted = LIMIT.with(std::cell::Cell::get) != u64::MAX;
        if !counted || workdir.is_some() {
            return reads::store_read(&self.guard, command, workdir, captured);
        }
        let key = (command.to_string(), captured);
        if let Some(known) = STORE_READS.with(|known| known.borrow().get(&key).cloned()) {
            return known;
        }
        let read = reads::store_read(&self.guard, command, None, captured);
        STORE_READS.with(|known| known.borrow_mut().insert(key, read.clone()));
        read
    }

    /// [`judge`](Self::judge), for a text not judged before.
    fn judge_text(&self, command: &str, workdir: Option<&str>, how: Reading) -> Verdict {
        spend(command.len());
        let Some(how) = how.deeper().filter(|_| !overspent()) else {
            return Verdict::new(Tier::Confirm, TOO_DEEP);
        };
        // Text of its own: whoever scans the words around it reads it as
        // one word, not as these.
        let how = Reading {
            covered: false,
            ..how
        };
        let verdict = self.evaluate_command(command, how);
        if verdict.tier == Tier::Deny {
            return verdict;
        }
        let Some(read) = self.store_read(command, workdir, how.captured) else {
            return verdict;
        };
        if read.oscars_own {
            return Verdict::new(
                Tier::Deny,
                format!(
                    "{}: Oscar's own data is out of reach for tools, in every approval mode",
                    read.reason
                ),
            );
        }
        let read = read.reason;
        // The same read seen again inside a substitution or `sh -c` is not
        // repeated; other dangers are.
        let mut reasons = vec![read.clone()];
        if verdict.tier == Tier::Confirm {
            reasons.extend(
                verdict
                    .reason
                    .split("; ")
                    .filter(|r| !r.contains(&read))
                    .map(str::to_string),
            );
        }
        Verdict::new(Tier::Confirm, reasons.join("; "))
    }

    fn evaluate_command(&self, command: &str, how: Reading) -> Verdict {
        // What a human reads must be what runs.
        if let Some(what) = content::invisible(command) {
            return Verdict::new(
                Tier::Deny,
                format!(
                    "the command contains an invisible or direction-changing character {what}; \
                     what you would approve is not what would run"
                ),
            );
        }
        let (verdict, sh_differs) = self.evaluate_as(command, Shell::Bash, how);
        // `sh` has no `$'…'` and ends that quote elsewhere: what it would
        // run counts as well, and the stricter reading decides.
        if sh_differs && verdict.tier < Tier::Deny {
            return stricter(verdict, self.evaluate_as(command, Shell::Sh, how).0);
        }
        verdict
    }

    /// The verdict for `command` as `shell` reads it, and whether the
    /// other shell reads it otherwise.
    ///
    /// The line is judged as the shell reads it ([`Way::Exact`]), and the
    /// strictest of up to three readings decides, so that a place where
    /// this reading is wrong hides no command:
    ///
    /// - `<<` is a shift inside arithmetic and a here-document elsewhere,
    ///   and the two are not read alike: the lines after a here-document
    ///   are its text, where a quote is a character. A line with a shift
    ///   and lines after it is also judged with every `<<` a
    ///   here-document ([`Way::HereDocuments`]): `sh` has no `(( … ))`
    ///   and no `$[ … ]`, and text may only look like arithmetic.
    /// - Where quotes, comments or `<<` are read otherwise than this
    ///   policy read them before, the line is also judged as it was then
    ///   ([`Way::AsBefore`]): nothing that was dangerous or refused is
    ///   less than that now. A `<<` is read otherwise only where it may
    ///   be a shift: with `((` or `$[` in front of it on its line.
    ///
    /// What stands in the lines of a here-document that are only text
    /// (`cat > file <<'EOF'`, see `Heredoc::text`) asks for no other
    /// reading: a quote, a backtick or `((` in a file that is written is a
    /// character of that file.
    fn evaluate_as(&self, command: &str, shell: Shell, how: Reading) -> (Verdict, bool) {
        // What a substitution prints is used by the command around it:
        // no here-document in it is only text.
        let texts = !how.captured;
        let exact = read(command, shell, Way::Exact, texts);
        let mut sh_differs = exact.sh_differs;
        let mut verdict = self.evaluate_read(command, &exact, how);
        let mut also = |way: Way, verdict: Verdict| {
            if verdict.tier == Tier::Deny {
                return verdict;
            }
            let other = read(command, shell, way, texts);
            sh_differs |= other.sh_differs;
            stricter(verdict, self.evaluate_read(command, &other, how))
        };
        if exact.shift {
            verdict = also(Way::HereDocuments, verdict);
        }
        if exact.renewed || exact.doubt {
            verdict = also(Way::AsBefore, verdict);
        }
        (verdict, sh_differs)
    }

    /// The verdict for `command`, read as `read` has it.
    fn evaluate_read(&self, command: &str, read: &Read, how: Reading) -> Verdict {
        let parsed = &read.parsed;
        // No words at all: asked about, unless what it substitutes is
        // worse than that.
        if parsed.segments.is_empty() && read.bodies.is_empty() && !read.too_deep {
            return Verdict::new(Tier::Ask, "could not parse the command");
        }

        let mut worst = Tier::Allow;
        let mut reasons: Vec<String> = Vec::new();
        // Whether every danger found is one a human may allow for a
        // session (see `SESSION_DANGERS`).
        let mut session = true;

        // Substitutions nested deeper than the reader follows them: what
        // such a line runs is not known.
        if read.too_deep {
            session = false;
            worst = Tier::Confirm;
            reasons.push(TOO_DEEP.to_string());
        }

        // The marker that makes the oscar binary refuse security changes
        // in a tool shell: changing or removing it is for a human.
        if command.contains(oscar_self::TOOL_SHELL_VAR) {
            session = false;
            worst = Tier::Confirm;
            reasons.push(format!(
                "the command touches {}, the marker that keeps Oscar's own settings out of \
                 the agent's reach",
                oscar_self::TOOL_SHELL_VAR
            ));
        }

        // What runs inside `$( )`, backticks and `<( )` is judged too: a
        // refusal or a dangerous command there counts for the whole line.
        // The reader found them, quotes read as the shell reads them; in
        // the lines of a here-document a quote is a character, and the
        // shell runs a substitution after an apostrophe there too.
        // Its output goes to whatever uses it (`sh -c "$(cat <<EOF …)"`).
        let captured = Reading {
            captured: true,
            ..how
        };
        for body in &read.bodies {
            if body.trim().is_empty() || body.len() >= command.len() {
                continue;
            }
            let inner = self.judge(body, None, captured);
            if inner.tier >= Tier::Confirm {
                session = false;
                worst = worst.max(inner.tier);
                reasons.push(format!("inside a substitution: {}", inner.reason));
            }
        }
        if worst == Tier::Deny {
            return Verdict::new(Tier::Deny, reasons.join("; "));
        }

        // Command substitution, process substitution and eval are execution
        // sites in their own right. They start at Ask; parsing may still find a
        // Deny inside.
        for (needle, reason) in [
            ("$(", "command substitution"),
            ("`", "backtick substitution"),
            ("<(", "process substitution"),
            (">(", "process substitution"),
            ("eval ", "eval"),
            ("$IFS", "IFS expansion"),
        ] {
            if command.contains(needle) && worst < Tier::Ask {
                worst = Tier::Ask;
                reasons.push(reason.to_string());
            }
        }
        // One the text spells across two lines (`$`, backslash, newline,
        // `(`) is one all the same.
        if !read.bodies.is_empty() && worst < Tier::Ask {
            worst = Tier::Ask;
            reasons.push("command substitution".to_string());
        }

        // A line that cannot be read for sure is never allowed silently.
        if parsed.unsure && worst < Tier::Ask {
            worst = Tier::Ask;
            reasons.push(
                "a here-document, or a quote or backslash that does not end: not read for sure"
                    .to_string(),
            );
        }

        // A here-document is input, decided outside the words of the
        // command: never for a session. One that `cat` or `tee` only
        // prints or writes to a file is text: its lines are not commands,
        // and the reader left them out (see `Heredoc::text`; not when the
        // line may make `cat` something else, or uses what it prints).
        // So is the message `git` reads from one (`git commit -F -
        // <<'EOF'`, see `Heredoc::message`), and the one `cat` prints
        // into the value of `git commit -m` or `gh … --body` (`"$(cat
        // <<'EOF' … EOF)"`, see `posts_text`): that one stands in the
        // word like the same message in plain quotes, and is no
        // substitution to judge.
        // Anything else may run them (`bash <<EOF`, `ssh host <<EOF`, `cat
        // <<EOF | sh`), so they are judged as the commands they read as.
        for heredoc in &read.heredocs {
            session = false;
            if heredoc.text {
                continue;
            }
            let fed = heredoc.program.and_then(|at| match &parsed.segments[at] {
                Segment::Program { program, args } => Some((program, args)),
                Segment::Redirect { .. } => None,
            });
            // Code for an interpreter (`python3 <<EOF`).
            let interpreter = fed.and_then(|(program, args)| {
                std::iter::once(program)
                    .chain(args)
                    .map(|word| word.rsplit('/').next().unwrap_or(word))
                    .find(|base| interpreter_options(base).is_some())
            });
            if let Some(base) = interpreter
                && let Some(why) = self.code_danger(&heredoc.body)
            {
                worst = worst.max(Tier::Confirm);
                reasons.push(format!("{base} is given code that {why}"));
            }
        }

        // What the line itself assigned to a variable, written out.
        let mut assigned: Vec<(String, String)> = Vec::new();
        for (at, segment) in parsed.segments.iter().enumerate() {
            let verdict = match segment {
                Segment::Redirect { operator, target } => {
                    if target.trim().is_empty() {
                        Verdict::new(Tier::Ask, format!("redirect {operator} has no target"))
                    } else if target.trim() == "/dev/null" || is_fd_dup(target) {
                        Verdict::new(Tier::Allow, "discarded or duplicated output")
                    } else if let Some(kind) = self.guard.word_credential(target) {
                        Verdict::new(
                            Tier::Deny,
                            format!("redirect {operator} writes {}, {kind}", target.trim()),
                        )
                    } else if let Some(system) = system_path(target) {
                        Verdict::new(
                            Tier::Deny,
                            format!("redirect {operator} writes to protected path {system}"),
                        )
                    } else if target.starts_with(".git/") || target.contains("/.git/") {
                        Verdict::new(
                            Tier::Ask,
                            format!("redirect {operator} writes into .git/ (hooks are executable)"),
                        )
                    } else if is_outside_or_absolute(target) {
                        Verdict::new(
                            Tier::Ask,
                            format!("redirect {operator} writes to an absolute or outside path"),
                        )
                    } else {
                        // Writing a file is a mutation even inside the
                        // workspace; `write_file` asks for the same thing.
                        Verdict::new(Tier::Ask, "redirect writes a file")
                    }
                }
                Segment::Program { program, args } => {
                    // Whatever the reading of the words below makes of it:
                    // nothing next to sudo or su is for a session. What
                    // `rm` and the like are given are names of files, a
                    // folder called `su` among them.
                    let names_files = matches!(
                        program.as_str(),
                        "rm" | "chmod" | "chown" | "chgrp" | "truncate"
                    );
                    if escalates(program) || (!names_files && args.iter().any(|w| escalates(w))) {
                        session = false;
                    }
                    let mut verdict = self.classify(program, args, how);
                    // `curl … | sh`, `… | ssh host`: what the shell runs is
                    // whatever comes down the pipe, not in the words of
                    // the command. Never for a session.
                    // A co-process is fed by a pipe as well.
                    if (read.fed.binary_search(&at).is_ok() || program == "coproc")
                        && verdict.tier < Tier::Deny
                        && runs_its_input(program, args, 0)
                    {
                        const FED: &str = "a shell runs whatever the pipe feeds it";
                        verdict = match verdict.tier {
                            Tier::Confirm => {
                                Verdict::new(Tier::Confirm, format!("{FED}; {}", verdict.reason))
                            }
                            _ => Verdict::new(Tier::Confirm, FED),
                        };
                    }
                    // `l\s`: a name written with an escape inside was not
                    // a program this policy knew, and is still asked about.
                    if read.escaped.contains(&at) && verdict.tier < Tier::Ask {
                        verdict =
                            Verdict::new(Tier::Ask, "the program name is written with an escape");
                    }
                    // `a=rm; $a -rf x`: also read with what the line
                    // assigned in place of the variable. Never for a
                    // session, and never milder than the words as written.
                    if verdict.tier < Tier::Deny
                        && let Some(words) = with_assigned(program, args, &assigned)
                        && let Some((program, args)) = words.split_first()
                    {
                        let read = self.classify(program, args, how).for_a_session(false);
                        verdict = stricter(verdict, read);
                    }
                    for (name, value) in assignments(program, args) {
                        assigned.retain(|(known, _)| *known != name);
                        assigned.extend(value.map(|value| (name, value)));
                    }
                    verdict
                }
            };
            if verdict.tier > worst {
                worst = verdict.tier;
            }
            if verdict.tier == Tier::Confirm && !verdict.session {
                session = false;
            }
            if verdict.tier != Tier::Allow {
                reasons.push(verdict.reason);
            }
            if worst == Tier::Deny {
                break;
            }
        }

        if parsed.segments.is_empty() && worst < Tier::Ask {
            return Verdict::new(Tier::Ask, "could not parse the command");
        }
        if parsed.has_pipe && worst < Tier::Ask {
            return Verdict::new(Tier::Ask, "pipeline: output feeds another command");
        }

        let reason = if reasons.is_empty() {
            "read-only command".to_string()
        } else {
            reasons.join("; ")
        };
        // A grant for a session is for the exact text. Text that leaves
        // what is deleted or rewritten to a variable or a substitution is
        // another command the next time it runs.
        Verdict::new(worst, reason).for_a_session(session && !decided_elsewhere(command))
    }

    /// One simple command of a line: its program and arguments.
    fn classify_program(&self, program: &str, args: &[String]) -> Verdict {
        self.classify(program, args, Reading::FULL)
    }

    /// [`classify_program`](Self::classify_program), read twice when the
    /// words may not be what the shell makes of them (a backslash that
    /// came out of quotes, the `)` that ends a subshell): as they are,
    /// and as [`as_the_shell_reads`] has them. The stricter reading
    /// decides, so an escape never hides a program or an option, and never
    /// makes a command milder than it was. Once for a simple command: what
    /// it wraps is read from the same words.
    ///
    /// The same words are judged once for the command being evaluated
    /// (see `CLASSIFIED`): each way its line is read finds them again.
    fn classify(&self, program: &str, args: &[String], how: Reading) -> Verdict {
        if LIMIT.with(std::cell::Cell::get) == u64::MAX {
            return self.classify_readings(program, args, how);
        }
        let key = (program.to_string(), args.to_vec(), how);
        if let Some(known) = CLASSIFIED.with(|known| known.borrow().get(&key).cloned()) {
            return known;
        }
        let verdict = self.classify_readings(program, args, how);
        CLASSIFIED.with(|known| known.borrow_mut().insert(key, verdict.clone()));
        verdict
    }

    /// [`classify`](Self::classify), for words not judged before.
    fn classify_readings(&self, program: &str, args: &[String], how: Reading) -> Verdict {
        let mut verdict = self.classify_words(program, args, how);
        let read = as_the_shell_reads(program, args);
        if verdict.tier < Tier::Deny
            && let Some((program, args)) = read.as_deref().and_then(<[String]>::split_first)
        {
            verdict = stricter(verdict, self.classify_words(program, args, how));
        }
        // Where this policy took the command of `sudo` to start before it
        // knew every option still counts: nothing refused then is merely
        // asked now.
        if verdict.tier < Tier::Deny
            && !how.sudo_as_before
            && sudo_was_read_otherwise(program, args)
        {
            let how = Reading {
                sudo_as_before: true,
                ..how
            };
            verdict = stricter(verdict, self.classify_words(program, args, how));
        }
        verdict
    }

    /// The words of one simple command, as they are.
    fn classify_words(&self, program: &str, args: &[String], how: Reading) -> Verdict {
        // `env env env …`: a command inside a command, one level each.
        let Some(how) = how.deeper() else {
            return Verdict::new(Tier::Confirm, TOO_DEEP);
        };
        if let Some(verdict) = self.shell_syntax(program, args, how) {
            return verdict;
        }
        let verdict = self.classify_as_written(program, args, how);
        if verdict.tier == Tier::Deny {
            return verdict;
        }
        // What the words run without naming it as their program: a command
        // for another machine or a container, a program the shell names, a
        // one-liner for an interpreter. Never milder than the words alone.
        match self.unseen_danger(program, args, how) {
            Some(unseen) => stricter(verdict, unseen),
            None => verdict,
        }
    }

    /// The words of one simple command, for what they name themselves.
    fn classify_as_written(&self, program: &str, args: &[String], how: Reading) -> Verdict {
        let verdict = self.classify_program_inner(program, args, how);
        if verdict.tier == Tier::Deny {
            return verdict;
        }
        let base = program
            .rsplit('/')
            .next()
            .unwrap_or(program)
            .trim_start_matches('\\');
        if let Some(why) = dangerous(base, args) {
            // What the program runs may ask every time on its own (`xargs
            // sudo rm`, `xargs sh -c 'dd …' rm`): naming the outer danger
            // does not make it one for a session.
            let inner_asks = verdict.tier == Tier::Confirm && !verdict.session;
            let from_file = base == "xargs" && xargs_reads_a_file(args);
            let reason = if from_file {
                format!("{why}; its input is read from a file")
            } else if inner_asks {
                format!("{why}; {}", verdict.reason)
            } else {
                why.to_string()
            };
            // What `xargs` deletes is its input, a file or the output of
            // another command: not in the text a grant would be for.
            return Verdict::new(Tier::Confirm, reason)
                .for_a_session(SESSION_DANGERS.contains(&why) && !inner_asks && base != "xargs");
        }
        // Oscar's own command line, changing its security posture.
        let mut words = Vec::with_capacity(args.len() + 1);
        words.push(program.to_string());
        words.extend(args.iter().cloned());
        if let Some(why) = oscar_self::in_words(&words) {
            return Verdict::new(Tier::Confirm, why);
        }
        // A program the tables do not know may run what follows it. The
        // text `gh` and `glab` post for people to read is not run.
        if how.scans()
            && verdict.tier == Tier::Ask
            && !self.allow.contains(base)
            && !self.ask.contains(base)
            && let Some(why) = self.hidden_danger(&without_posted_text(base, words))
        {
            return Verdict::new(
                Tier::Confirm,
                format!("{base} may run a dangerous command: {why}"),
            );
        }
        verdict
    }

    /// Shell syntax in front of a command: variable assignments, a subshell
    /// or group, the keywords of `if`, `while`, `for` and `case`, a case
    /// arm, a function body. The command is judged as it is alone; with
    /// nothing dangerous in it the line asks, as it did before.
    fn shell_syntax<'a>(
        &self,
        program: &'a str,
        args: &'a [String],
        how: Reading,
    ) -> Option<Verdict> {
        // The command that follows the syntax: its program and arguments.
        let command = |words: &'a [String]| words.split_first().map(|(p, rest)| (p.as_str(), rest));
        let inner = if let Some(open) = program.strip_prefix('(') {
            // `(cmd`, `( cmd`, `((cmd`.
            match open.trim_start_matches('(') {
                "" => command(args),
                open => Some((open, args)),
            }
        } else if is_assignment(program) {
            // `A=1 B=2 cmd`; assignments alone are not a command.
            let at = args.iter().position(|a| !is_assignment(a))?;
            command(&args[at..])
        } else if KEYWORDS.contains(&program) {
            command(args)
        } else if program == "case" {
            // `case WORD in PATTERN) cmd`.
            let at = args.iter().position(|a| a.ends_with(')'))?;
            command(&args[at + 1..])
        } else if program.ends_with(')') && !program.contains(['$', '`']) && !args.is_empty() {
            // A case arm (`pattern) cmd`) or a function (`name() { cmd`).
            command(args)
        } else {
            return None;
        };
        let Some((inner_program, inner_args)) = inner else {
            return Some(Verdict::new(
                Tier::Ask,
                format!("{program} is shell syntax with no command"),
            ));
        };
        let mut inner = self.classify_words(inner_program, inner_args, how);
        // `case $(x) in a) cmd`: the word of the `case` has a `)` of its
        // own, and the arm starts after the pattern that follows `in`.
        if program == "case"
            && inner.tier < Tier::Deny
            && let Some(word) = args.iter().position(|a| a == "in")
            && args[..word].iter().any(|a| a.ends_with(')'))
            && let Some(pattern) = args[word + 1..].iter().position(|a| a.ends_with(')'))
            && let Some((arm, rest)) = args[word + pattern + 2..].split_first()
        {
            inner = stricter(inner, self.classify_words(arm, rest, how));
        }
        Some(match inner.tier {
            Tier::Allow => Verdict::new(
                Tier::Ask,
                format!("{program} is shell syntax around a program"),
            ),
            _ => inner,
        })
    }

    /// Why words that follow a program the policy does not know read like
    /// a dangerous command: some word starts one (`mytool rm -rf x`,
    /// `$SUDO rm -rf x`, an option value taken for the program), or one
    /// word is a whole command (`tmux new 'rm -rf x'`, `su root -c '…'`).
    /// Such a line asks a human every time.
    fn hidden_danger(&self, words: &[String]) -> Option<String> {
        for (i, word) in words.iter().enumerate() {
            let base = word.rsplit('/').next().unwrap_or(word);
            if let Some(why) = dangerous(base, &words[i + 1..]) {
                return Some(why.to_string());
            }
            // A subshell where a command starts (`f () { (rm -rf x); }`,
            // `function f { (rm -rf x); }`, an arm of a `case`): the
            // command in it, without the parentheses around it.
            let inside = word.trim_start_matches('(');
            if inside.is_empty() || inside.len() == word.len() {
                continue;
            }
            let rest: Vec<String> = words[i + 1..]
                .iter()
                .map(|arg| {
                    let open = arg.matches('(').count();
                    let mut arg = arg.as_str();
                    while arg.ends_with(')') && arg.matches(')').count() > open {
                        arg = &arg[..arg.len() - 1];
                    }
                    arg.to_string()
                })
                .collect();
            let base = inside.rsplit('/').next().unwrap_or(inside);
            if let Some(why) = dangerous(base, &rest) {
                return Some(why.to_string());
            }
        }
        for word in words {
            if !word.contains(|c: char| c.is_whitespace() || ";&|".contains(c)) {
                continue;
            }
            // Prose that mentions a command is not that command: only
            // what the text is known to run counts. `!command` is how an
            // alias of `git` or `gh` names a shell command.
            let text = word.strip_prefix('!').unwrap_or(word);
            let inner = self.judge(text, None, Reading::KNOWN);
            if inner.tier >= Tier::Confirm {
                return Some(inner.reason);
            }
        }
        None
    }

    /// A danger the words of a simple command do not name as their program:
    /// a list in braces that forms the command (`{rm,-rf,x}`), a program
    /// the shell names (`$RM -rf x`, `/bin/r? -rf x`), a `git` alias that
    /// is a shell command, a one-liner for an interpreter that deletes a
    /// tree, a command for another machine or a container (see
    /// [`runs_elsewhere`](Self::runs_elsewhere)). A human answers for each
    /// of these every time.
    fn unseen_danger(&self, program: &str, args: &[String], how: Reading) -> Option<Verdict> {
        let every_time = |reason: String| Some(Verdict::new(Tier::Confirm, reason));
        // The body of a function whose header is more than one word
        // (`f () { cmd`, `f ( ) { cmd`, `function f { cmd`): judged as the
        // command it is, like the body after `f()`.
        let parentheses = |words: &[String]| match words {
            [both, ..] if both == "()" => 1,
            [open, close, ..] if open == "(" && close == ")" => 2,
            _ => 0,
        };
        let body = match program {
            "function" => args.get(1..).map(|rest| &rest[parentheses(rest)..]),
            _ => Some(&args[parentheses(args)..]).filter(|body| body.len() < args.len()),
        };
        if let Some((inner, rest)) = body.and_then(<[String]>::split_first) {
            let verdict = self.classify_words(inner, rest, how);
            if verdict.tier >= Tier::Confirm {
                return Some(verdict.for_a_session(false));
            }
        }
        if let Some(words) = brace_expanded(program, args)
            && let Some((expanded, rest)) = words.split_first()
        {
            let verdict = self.classify_words(expanded, rest, how);
            if verdict.tier >= Tier::Confirm {
                // Only the arguments were a list: the command it always
                // was, with the session grant it has.
                if expanded == program {
                    return Some(verdict);
                }
                return Some(Verdict::new(
                    verdict.tier,
                    format!("brace expansion forms a command: {}", verdict.reason),
                ));
            }
        }
        let base = program
            .rsplit('/')
            .next()
            .unwrap_or(program)
            .trim_start_matches('\\');
        if is_computed(base)
            && let Some(why) = looks_destructive(args)
        {
            return every_time(format!(
                "the shell works out which program this runs, and its arguments read like a \
                 destructive command: {why}"
            ));
        }
        // `git -c alias.x='!rm -rf y' x`: the alias is a shell command. Other
        // settings name commands too (`core.pager`, `core.sshCommand`):
        // a value that is a dangerous command counts, as text that may
        // be prose.
        if base == "git" {
            for pair in args.windows(2) {
                let Some((_, value)) = pair[1].split_once('=').filter(|_| pair[0] == "-c") else {
                    continue;
                };
                let inner = match value.strip_prefix('!') {
                    Some(command) => self.judge(command, None, how),
                    None => self.judge(value, None, Reading::KNOWN),
                };
                if inner.tier >= Tier::Confirm {
                    return Some(Verdict::new(
                        inner.tier,
                        format!("git is set to run a dangerous command: {}", inner.reason),
                    ));
                }
            }
        }
        for code in one_liners(base, args) {
            if let Some(why) = self.code_danger(code) {
                return every_time(format!("{base} one-liner {why}"));
            }
        }
        self.runs_elsewhere(base, args, how)
    }

    /// Why code for an interpreter is dangerous: it calls what deletes a
    /// folder and everything in it, or a string in it is a dangerous shell
    /// command (`os.system("rm -rf x")`, backticks), or its strings spell
    /// one out word by word (`subprocess.run(["rm", "-rf", "x"])`).
    fn code_danger(&self, code: &str) -> Option<String> {
        const DELETES_A_TREE: [&str; 14] = [
            "shutil.rmtree",
            "rmtree(",
            "os.removedirs",
            "FileUtils.rm_rf",
            "FileUtils.rm_r",
            "rm_rf(",
            "fs.rmSync",
            "fs.rmdirSync",
            "fs.rm(",
            "rmSync(",
            "rmdirSync(",
            "rimraf",
            "remove_tree",
            "File::Path::rmtree",
        ];
        if let Some(call) = DELETES_A_TREE.iter().find(|call| code.contains(**call)) {
            return Some(format!(
                "deletes a folder and everything in it ({})",
                call.trim_end_matches('(')
            ));
        }
        let quoted = quoted_strings(code);
        for (i, text) in quoted.iter().enumerate() {
            let base = text.rsplit('/').next().unwrap_or(text);
            if let Some(why) = dangerous(base, &quoted[i + 1..]) {
                return Some(format!("runs a dangerous command: {why}"));
            }
            // A string with arguments in it: only what it is known to
            // run counts, as for any text that may be prose.
            if text.contains(char::is_whitespace) {
                let inner = self.judge(text, None, Reading::KNOWN);
                if inner.tier >= Tier::Confirm {
                    return Some(format!("runs a dangerous command: {}", inner.reason));
                }
            }
        }
        None
    }

    /// A program that runs a command on another machine, in a container,
    /// under another root, later or under a lock: judged by that command,
    /// with the same policy.
    ///
    /// `Some` when that command is dangerous or refused: a human answers
    /// every time. What is refused here (writing under `/etc`, `rm -rf /`)
    /// is for a human to decide when it happens somewhere else, so it is
    /// asked, not refused. `None` for a command that is neither: the
    /// runner keeps the tier it has without this. When where the command
    /// starts is not known for sure (an option this policy does not know,
    /// the image of `docker run`), any later word that starts a dangerous
    /// command counts (see [`hidden_danger`](Self::hidden_danger)).
    fn runs_elsewhere(&self, base: &str, args: &[String], how: Reading) -> Option<Verdict> {
        // `ansible -m file -a "… state=absent"` deletes what it names,
        // folders with everything in them.
        if base == "ansible" {
            let call = ansible_call(args);
            let absent = call.args.iter().any(|text| {
                let plain: String = text
                    .chars()
                    .filter(|c| !matches!(c, '\'' | '"') && !c.is_whitespace())
                    .collect();
                plain.contains("state=absent") || plain.contains("state:absent")
            });
            if call.runs(&["file"]) && absent {
                return Some(Verdict::new(
                    Tier::Confirm,
                    "ansible file state=absent deletes it",
                ));
            }
        }
        let carried = carried(base, args)?;
        let found = |how_sure: &str, why: &str| {
            Some(Verdict::new(
                Tier::Confirm,
                format!("{} {how_sure}{}: {why}", carried.runner, carried.place),
            ))
        };
        for given in &carried.given {
            let inner = match given {
                Given::Text(text) => self.judge(text, None, how),
                Given::Words(words) => match words.split_first() {
                    Some((program, rest)) => self.classify_words(program, rest, how),
                    None => continue,
                },
            };
            if inner.tier >= Tier::Confirm {
                return found("runs a dangerous command", &inner.reason);
            }
        }
        if !carried.sure
            && let Some(why) = self.hidden_danger(carried.scan)
        {
            return found("may run a dangerous command", &why);
        }
        None
    }

    /// `what` in front of the command `words`: judged by that command.
    fn wrapped(&self, what: &str, words: &[String], how: Reading) -> Verdict {
        let Some((program, args)) = words.split_first() else {
            return Verdict::new(Tier::Ask, format!("{what} with no command"));
        };
        // The wrapper looks for a hidden danger in all its words when it
        // comes out as ask-tier. `xargs` with `rm` among its words does
        // not come out so, so what it wraps is scanned on its own.
        let nested_how = if what == "xargs" { how } else { how.covered() };
        let nested = self.classify_words(program, args, nested_how);
        match nested.tier {
            Tier::Deny => Verdict::new(
                Tier::Deny,
                format!("{what} wraps a denied command: {}", nested.reason),
            ),
            // What `xargs` runs the command on is its input: never the
            // same command twice, so never for a session.
            Tier::Confirm => Verdict::new(
                Tier::Confirm,
                format!("{what} wraps a dangerous command: {}", nested.reason),
            )
            .for_a_session(nested.session && what != "xargs"),
            _ => Verdict::new(Tier::Ask, format!("{what} wraps another program")),
        }
    }

    fn classify_program_inner(&self, program: &str, args: &[String], how: Reading) -> Verdict {
        let base = program.rsplit('/').next().unwrap_or(program);

        if self.deny.contains(base) {
            return Verdict::new(
                Tier::Deny,
                format!("{base} is destructive at the system level"),
            );
        }

        // Hard denies regardless of the program table.
        // A leading backslash only changes shell lookup, not intent.
        let base = base.trim_start_matches('\\');

        // Credentials: never written, never sent away.
        if let Some(why) = self.credential_write(base, args) {
            return Verdict::new(Tier::Deny, why);
        }
        if let Some(why) = content::exfiltration(base, args, &self.guard) {
            return Verdict::new(
                Tier::Deny,
                format!("{why}: refused as exfiltration of a secret"),
            );
        }

        // Programs that run the command after their options. An option
        // whose value is taken for the program is caught by `hidden_danger`.
        if WRAPPERS.contains(&base) {
            return self.wrapped(base, &args[wrapped_start(args)..], how);
        }

        // `find -exec` and `fd -x` run a command on every result: judged
        // by that command (`find . -exec sudo rm -rf {} +`).
        let runs_per_result: &[&str] = match base {
            "find" => &["-exec", "-execdir", "-ok", "-okdir"],
            "fd" | "fdfind" => &["-x", "-X", "--exec", "--exec-batch"],
            _ => &[],
        };
        let mut at = 0usize;
        while let Some(found) = args[at..]
            .iter()
            .position(|a| runs_per_result.contains(&a.as_str()))
        {
            let rest = &args[at + found + 1..];
            // Up to `;` (written `\;` or `';'`, which the tokenizer reads
            // as the word `;`) or `+`. The next `-exec` is looked for after
            // it, so each word is read as part of one command only.
            let end = rest
                .iter()
                .position(|a| matches!(a.as_str(), ";" | "\\" | "\\;" | "+"))
                .unwrap_or(rest.len());
            at += found + 1 + end;
            let mut words = rest[..end].to_vec();
            // `fd -x rm -rf` runs `rm -rf <result>`.
            if base != "find" && !words.iter().any(|w| w.contains('{')) {
                words.push("{}".to_string());
            }
            let Some((inner_program, inner_args)) = words.split_first() else {
                continue;
            };
            let nested = self.classify_words(inner_program, inner_args, how);
            if nested.tier == Tier::Deny {
                return Verdict::new(
                    Tier::Deny,
                    format!(
                        "{base} runs a denied command on every result: {}",
                        nested.reason
                    ),
                );
            }
            if nested.tier == Tier::Confirm {
                return Verdict::new(
                    Tier::Confirm,
                    format!(
                        "{base} runs a dangerous command on every result: {}",
                        nested.reason
                    ),
                )
                .for_a_session(nested.session);
            }
        }

        if matches!(base, "sh" | "bash" | "dash" | "zsh")
            && let Some(pos) = args.iter().position(|a| {
                a == "-c" || (!a.starts_with("--") && a.starts_with('-') && a.contains('c'))
            })
            && let Some(inner) = args.get(pos + 1)
        {
            let verdict = self.judge(inner, None, how);
            if verdict.tier == Tier::Deny {
                return Verdict::new(
                    Tier::Deny,
                    format!("shell -c runs a denied command: {}", verdict.reason),
                );
            }
            if verdict.tier == Tier::Confirm {
                return Verdict::new(
                    Tier::Confirm,
                    format!("shell -c runs a dangerous command: {}", verdict.reason),
                )
                .for_a_session(verdict.session);
            }
            return Verdict::new(Tier::Ask, "shell -c runs a program string");
        }
        if base == "eval" && !args.is_empty() {
            let verdict = self.judge(&args.join(" "), None, how);
            if verdict.tier >= Tier::Confirm {
                return Verdict::new(verdict.tier, format!("eval runs: {}", verdict.reason));
            }
            return Verdict::new(Tier::Ask, "eval runs a program string");
        }

        if base == "sed" && sed_script_executes(args) {
            return Verdict::new(
                Tier::Ask,
                "sed script has an e/w command (executes or writes)",
            );
        }
        if base == "awk"
            && args
                .iter()
                .any(|a| a == "-f" || a.starts_with("-f") && !a.starts_with("--"))
        {
            return Verdict::new(Tier::Ask, "awk runs a script file");
        }
        if base == "sort"
            && args.iter().any(|a| {
                a == "-o"
                    || a.starts_with("-o")
                    || a == "--output"
                    || a.starts_with("--output=")
                    || a.starts_with("--compress-program")
            })
        {
            return Verdict::new(Tier::Ask, "sort can write or execute a program");
        }
        if base == "find"
            && args.iter().any(|a| {
                a.starts_with("-fprint") || a.starts_with("-fls") || a.starts_with("-fprintf")
            })
        {
            return Verdict::new(Tier::Ask, "find writes files");
        }
        const GIT_WRITERS: [&str; 8] = ["find", "awk", "sort", "sed", "tee", "cp", "mv", "ln"];
        if GIT_WRITERS.contains(&base) && args.iter().any(|a| a.contains(".git/")) {
            return Verdict::new(Tier::Ask, format!("{base} writes into .git/"));
        }

        if base == "rg" && args.iter().any(|a| a.starts_with("--pre")) {
            return Verdict::new(Tier::Ask, "rg --pre executes a command per file");
        }
        if base == "fd"
            && args
                .iter()
                .any(|a| a == "-x" || a == "-X" || a.starts_with("--exec"))
        {
            return Verdict::new(Tier::Ask, "fd executes a command per result");
        }
        if base == "awk"
            && args
                .iter()
                .any(|a| a.contains("system(") || a.contains("|"))
        {
            return Verdict::new(Tier::Ask, "awk can execute a command");
        }

        if base == "rm"
            && let Some(v) = catastrophic_rm(args)
        {
            return Verdict::new(Tier::Deny, v);
        }
        if base == "dd" && args.iter().any(|a| a.starts_with("of=/dev/")) {
            return Verdict::new(Tier::Deny, "dd writes directly to a block device");
        }
        if base == "chmod" && args.iter().any(|a| a == "777") && args.iter().any(|a| a == "/") {
            return Verdict::new(Tier::Deny, "chmod 777 /");
        }
        if base == "sudo" || base == "su" || base == "doas" {
            // Classify the wrapped program too: `sudo rm -rf /` is a deny,
            // not merely an ask. Options, their values and the variables
            // sudo sets for the command are skipped; `su -c` names the
            // command as one word. The stricter of the two decides.
            let mut nested: Option<Verdict> = None;
            let mut consider = |verdict: Verdict| {
                nested = Some(match nested.take() {
                    Some(worst) => stricter(worst, verdict),
                    None => verdict,
                });
            };
            if base == "su" {
                for command in su_commands(args) {
                    consider(self.judge(command, None, how));
                }
            }
            // The words are scanned for a hidden danger once, below.
            let scans = how.scans();
            let how = how.covered();
            if let Some(start) = escalated_command_start(args, how.sudo_as_before) {
                consider(self.classify_words(&args[start], &args[start + 1..], how));
            }
            // Never for a session: what runs as another user asks every
            // time.
            match nested {
                Some(nested) if nested.tier == Tier::Deny => {
                    return Verdict::new(
                        Tier::Deny,
                        format!(
                            "privilege escalation wrapping a denied command: {}",
                            nested.reason
                        ),
                    );
                }
                Some(nested) if nested.tier == Tier::Confirm => {
                    return Verdict::new(
                        Tier::Confirm,
                        format!(
                            "privilege escalation wrapping a dangerous command: {}",
                            nested.reason
                        ),
                    );
                }
                _ => {}
            }
            if scans && let Some(why) = self.hidden_danger(args) {
                return Verdict::new(
                    Tier::Confirm,
                    format!("privilege escalation wrapping a dangerous command: {why}"),
                );
            }
            return Verdict::new(Tier::Ask, "privilege escalation");
        }
        if (base == "curl" || base == "wget")
            && args.iter().any(|a| a == "|" || a == "sh" || a == "bash")
        {
            return Verdict::new(Tier::Ask, "download piped into a shell");
        }
        if base == "sed"
            && args.iter().any(|a| {
                a.starts_with("-i")
                    || a.starts_with("--in-place")
                    || (!a.starts_with("--") && a.starts_with('-') && a.contains('i'))
            })
        {
            return Verdict::new(Tier::Ask, "sed edits files in place");
        }
        if base == "find"
            && args
                .iter()
                .any(|a| a == "-delete" || a.starts_with("-exec"))
        {
            return Verdict::new(Tier::Ask, "find can delete or execute");
        }
        if base == "git" && args.iter().any(|a| a == "push") {
            if args.iter().any(|a| a == "--force" || a == "-f") {
                return Verdict::new(Tier::Ask, "force push");
            }
            return Verdict::new(Tier::Ask, "git push");
        }
        if base == "cargo" {
            return Verdict::new(Tier::Ask, "build tool writes to disk");
        }
        if self.allow.contains(base) {
            return Verdict::new(Tier::Allow, format!("{base} is read-only"));
        }
        if self.ask.contains(base) {
            return Verdict::new(Tier::Ask, format!("{base} can modify state"));
        }
        Verdict::new(Tier::Ask, format!("unrecognised program '{base}'"))
    }
}

/// Programs that run the command after their options.
const WRAPPERS: [&str; 14] = [
    "env", "nice", "nohup", "timeout", "xargs", "stdbuf", "setsid", "exec", "time", "command",
    "builtin", "ionice", "chronic", "unbuffer",
];

/// Where the command of one of the [`WRAPPERS`] starts in its arguments:
/// after its options, the variables it sets and a duration.
fn wrapped_start(args: &[String]) -> usize {
    args.iter()
        .position(|arg| {
            !(arg.starts_with('-')
                || (arg.contains('=') && !arg.starts_with('/'))
                || is_duration(arg))
        })
        .unwrap_or(args.len())
}

/// The shells that read their commands from their input when they are
/// given no script.
const SHELLS: [&str; 8] = [
    "sh", "bash", "dash", "zsh", "ksh", "ash", "$SHELL", "${SHELL}",
];

/// The input of a command, named as a file.
const INPUT_FILES: [&str; 3] = ["/dev/stdin", "/dev/fd/0", "/proc/self/fd/0"];

/// Whether a shell with these arguments reads its commands from its input:
/// it is given no script and no `-c` string, or `-s`, or its input as the
/// script (`sh /dev/stdin`).
fn reads_commands(args: &[String]) -> bool {
    let mut from_input = false;
    let mut i = 0usize;
    while let Some(arg) = args.get(i) {
        i += 1;
        match arg.as_str() {
            // What follows is the script and its arguments.
            "-" | "--" => {
                let script = args.get(i).map(String::as_str);
                return from_input || script.is_none_or(|script| INPUT_FILES.contains(&script));
            }
            "-o" | "+o" | "-O" | "+O" | "--rcfile" | "--init-file" => i += 1,
            _ if arg.starts_with("--") => {}
            _ if arg.starts_with(['-', '+']) => {
                if arg[1..].contains('c') {
                    return false;
                }
                from_input |= arg.starts_with('-') && arg[1..].contains('s');
            }
            _ => return from_input || INPUT_FILES.contains(&arg.as_str()),
        }
    }
    true
}

/// Whether a command that a pipe feeds runs what it is fed: a shell with
/// no script (`sh`, `bash -s`; also behind `sudo`, `env`, `nohup` and the
/// like, or in a group), `ssh host` with no command (the shell on the
/// other side reads the pipe), a runner whose command is such a shell
/// (`ssh host bash`, `docker exec -i c sh`), and `xargs sh -c` (each line
/// of the input is the script).
fn runs_its_input(program: &str, args: &[String], depth: u8) -> bool {
    if depth > 4 {
        return false;
    }
    let command = |words: &[String]| {
        words
            .split_first()
            .is_some_and(|(program, args)| runs_its_input(program, args, depth + 1))
    };
    let text = |text: &str| {
        parse(text).segments.iter().any(|segment| match segment {
            Segment::Program { program, args } => runs_its_input(program, args, depth + 1),
            Segment::Redirect { .. } => false,
        })
    };
    let rest = |from: usize| args.get(from..).unwrap_or_default();
    // Shell syntax in front of the command: `(sh)`, `{ sh; }`, `A=1 sh`.
    if let Some(open) = program.strip_prefix('(') {
        let mut words = vec![open.trim_start_matches('(').to_string()];
        words.extend(args.iter().cloned());
        // The `)` that closes the group is no word of the command.
        while let Some(last) = words.last_mut() {
            let closed = last.trim_end_matches(')').len();
            last.truncate(closed);
            if closed > 0 {
                break;
            }
            words.pop();
        }
        words.retain(|word| !word.is_empty());
        return command(&words);
    }
    if KEYWORDS.contains(&program) || is_assignment(program) {
        return command(args);
    }
    // `coproc sh`, `coproc NAME { sh; }`.
    if program == "coproc" {
        return command(args) || command(rest(1));
    }
    // `case x in a) sh`, and a later arm of it: `b) sh`.
    if program == "case" {
        let arm = args.iter().position(|arg| arg.ends_with(')'));
        return arm.is_some_and(|arm| command(rest(arm + 1)));
    }
    // The `)` that closes a group opened earlier (`(cat; sh)`).
    if program.ends_with(')') && !program.contains(['$', '`', '(']) {
        let closed = program.trim_end_matches(')');
        return (!closed.is_empty() && runs_its_input(closed, args, depth + 1)) || command(args);
    }
    let base = program
        .rsplit('/')
        .next()
        .unwrap_or(program)
        .trim_start_matches('\\');
    let is_shell = |word: &String| SHELLS.contains(&word.rsplit('/').next().unwrap_or(word));
    match base {
        _ if SHELLS.contains(&base) => reads_commands(args),
        "busybox" => args.split_first().is_some_and(|(applet, args)| {
            matches!(applet.as_str(), "sh" | "ash") && reads_commands(args)
        }),
        // `. /dev/stdin`: the shell itself runs its input.
        "." | "source" => args
            .first()
            .is_some_and(|file| INPUT_FILES.contains(&file.as_str())),
        "sudo" | "doas" => {
            escalated_command_start(args, false).is_some_and(|start| command(rest(start)))
        }
        "xargs" => {
            let words = rest(wrapped_start(args));
            let string_from_input = |last: &String| {
                last.starts_with('-') && !last.starts_with("--") && last.ends_with('c')
            };
            words.len() > 1 && is_shell(&words[0]) && words.last().is_some_and(string_from_input)
        }
        _ if WRAPPERS.contains(&base) => command(rest(wrapped_start(args))),
        _ => {
            if base == "ssh" {
                let mut sure = true;
                let host = after_options(args, 0, &SSH, &mut sure);
                let start = after_options(args, host + 1, &SSH, &mut sure);
                if host < args.len() && start >= args.len() {
                    return true;
                }
            }
            carried(base, args).is_some_and(|carried| {
                carried.given.iter().any(|given| match given {
                    Given::Text(given) => text(given),
                    Given::Words(words) => command(words),
                })
            })
        }
    }
}

fn catastrophic_rm(args: &[String]) -> Option<String> {
    let flags: String = args
        .iter()
        .filter(|a| a.starts_with('-'))
        .cloned()
        .collect();
    let targets: Vec<&String> = args.iter().filter(|a| !a.starts_with('-')).collect();
    let recursive =
        flags.contains('r') || flags.contains('R') || args.iter().any(|a| a == "--recursive");
    for t in &targets {
        let t = t.trim_end_matches('/');
        if t == "/" || t.is_empty() {
            return Some("recursive delete of the filesystem root".into());
        }
        if t == "~"
            || t == "$HOME"
            || t == "${HOME}"
            || t.starts_with('~')
            || t.starts_with("$HOME/")
            || t.starts_with("${HOME}")
        {
            return Some("recursive delete of a home directory".into());
        }
        if t == "/usr" || t == "/etc" || t == "/var" || t == "/boot" || t == "/bin" {
            return Some(format!("recursive delete of system path {t}"));
        }
    }
    if recursive && targets.is_empty() {
        return Some("recursive delete with no explicit target".into());
    }
    None
}

fn is_outside_or_absolute(target: &str) -> bool {
    let t = target.trim();
    t.starts_with('/') || t.starts_with('~') || t == "/dev/null"
}

fn system_path(target: &str) -> Option<String> {
    let t = target.trim();
    const PROTECTED: [&str; 9] = [
        "/etc", "/usr", "/bin", "/sbin", "/boot", "/lib", "/var", "/dev", "/proc",
    ];
    for p in PROTECTED {
        if t == p || t.starts_with(&format!("{p}/")) {
            return Some(p.to_string());
        }
    }
    None
}

/// The rest of a `$'…'` word after its opening quote, added to `buf` as
/// the shell reads it: `\n`, `\x72`, `\162` and the like decoded, up to
/// the closing quote (`\'` is not one). `false` when the quote never
/// closes.
fn ansi_c_quoted(chars: &mut Cursor<'_>, buf: &mut String) -> bool {
    // Up to `max` digits in `radix`; `None` when there is none.
    fn number(chars: &mut Cursor<'_>, radix: u32, max: usize) -> Option<u32> {
        let mut value = 0u32;
        let mut digits = 0usize;
        while digits < max
            && let Some(digit) = chars.peek().and_then(|c| c.to_digit(radix))
        {
            value = value.saturating_mul(radix).saturating_add(digit);
            chars.next();
            digits += 1;
        }
        (digits > 0).then_some(value)
    }
    // A NUL ends the word for the shell: what follows it inside the quotes
    // is dropped (`$'rm\0x'` is `rm`).
    let mut ended = false;
    while let Some(c) = chars.next() {
        let decoded = match c {
            '\'' => return true,
            '\\' => match chars.peek().copied() {
                None => return false,
                Some('0'..='7') => number(chars, 8, 3),
                Some(escape) => {
                    chars.next();
                    match escape {
                        'n' => Some(0x0a),
                        't' => Some(0x09),
                        'r' => Some(0x0d),
                        'a' => Some(0x07),
                        'b' => Some(0x08),
                        'e' | 'E' => Some(0x1b),
                        'f' => Some(0x0c),
                        'v' => Some(0x0b),
                        'x' => number(chars, 16, 2),
                        'u' => number(chars, 16, 4),
                        'U' => number(chars, 16, 8),
                        // `\cX`: a control character.
                        'c' => chars.next().map(|x| x as u32 & 0x1f),
                        // `\\`, `\'`, `\"`, `\?`.
                        other => Some(other as u32),
                    }
                }
            },
            _ => Some(c as u32),
        };
        match decoded {
            Some(0) => ended = true,
            Some(code) if !ended => buf.extend(char::from_u32(code)),
            _ => {}
        }
    }
    false
}

/// Which shell reads a line. They differ in one quote: bash decodes
/// `$'…'`, and `sh` (dash, where commands sent to a container or another
/// machine often run) has no such thing: there the `$` is a character and
/// an ordinary `'…'` follows, which ends at the first `'`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Shell {
    Bash,
    Sh,
}

/// The way a line is read (see `Policy::evaluate_as`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Way {
    /// As the shell reads it. A substitution inside double quotes and one
    /// in backticks has quotes of its own; `<<` is a here-document, and a
    /// shift inside arithmetic (`$(( … ))`, `(( … ))`, `$[ … ]`) and
    /// `${ … }`.
    Exact,
    /// The same, with `<<` a here-document wherever it stands: `sh` has
    /// no `(( … ))` and no `$[ … ]`, and where arithmetic ends is not
    /// always what it looks.
    HereDocuments,
    /// As this policy read lines before it read them as the shell does: a
    /// `"` ends at the next `"` whatever stands between them, a backtick
    /// is a character, a `#` starts a comment wherever a word starts, and
    /// a `<<` with `((` or `$[` in front of it on its line is no
    /// here-document. (Then, a `((` or `$[` anywhere in the text meant no
    /// here-document at all; one that stands in the lines of a document,
    /// or on another line, says nothing about a `<<`.) Wrong in places,
    /// and kept as a second reading: what it found dangerous stays so.
    AsBefore,
}

/// The characters of a line, and how far the reader has come.
#[derive(Clone)]
struct Cursor<'a> {
    all: &'a [char],
    at: usize,
    /// How often the end of something was looked for in vain, to the end
    /// of the text. After [`DOUBTS`] of those such an opening is read as
    /// the characters it is, so a text of nothing but openings is not
    /// read once for each of them.
    doubts: usize,
    /// How many substitutions and `${…}` inside double quotes the reader
    /// is in, one inside the other.
    depth: usize,
    /// The lines of a here-document that `cat` or `tee` only prints may
    /// be left as the text they are (see [`Heredoc::text`]). Off for a
    /// text whose output is used as a command, and for one where `cat`
    /// may be something else.
    texts: bool,
    /// Up to where the text was searched for `((` and `$[`, and whether
    /// one stands on the line that place is in (see
    /// [`arithmetic_before`](Self::arithmetic_before)).
    opener: (usize, bool),
}

/// How many openings that never close are followed to the end of the text.
const DOUBTS: usize = 32;

/// How deep substitutions inside double quotes are read, one inside the
/// other. Deeper than a person writes: such a line is dangerous as it
/// stands (see [`Read::too_deep`]).
const NESTING: usize = 48;

impl Iterator for Cursor<'_> {
    type Item = char;

    fn next(&mut self) -> Option<char> {
        let c = self.all.get(self.at).copied()?;
        self.at += 1;
        Some(c)
    }
}

impl<'a> Cursor<'a> {
    fn new(all: &'a [char]) -> Self {
        Self {
            all,
            at: 0,
            doubts: 0,
            depth: 0,
            texts: false,
            opener: (0, false),
        }
    }

    /// Whether `((` or `$[` stands in front of `at` on its line: a `<<`
    /// there may be a shift, whatever this reader took it for. Asked for
    /// places further and further on, the text is searched once.
    fn arithmetic_before(&mut self, at: usize) -> bool {
        let at = at.min(self.all.len());
        let (mut upto, mut found) = self.opener;
        if upto > at {
            // The reader went back: from where the line starts.
            upto = self.all[..at]
                .iter()
                .rposition(|c| *c == '\n')
                .map_or(0, |line| line + 1);
            found = false;
        }
        for i in upto..at {
            match (i.checked_sub(1).map(|prev| self.all[prev]), self.all[i]) {
                (_, '\n') => found = false,
                (Some('('), '(') | (Some('$'), '[') => found = true,
                _ => {}
            }
        }
        self.opener = (at, found);
        found
    }

    fn peek(&self) -> Option<&char> {
        self.all.get(self.at)
    }

    fn next_if(&mut self, wanted: impl FnOnce(&char) -> bool) -> Option<char> {
        let c = self.peek().copied().filter(wanted)?;
        self.at += 1;
        Some(c)
    }

    fn next_if_eq(&mut self, wanted: &char) -> Option<char> {
        self.next_if(|c| c == wanted)
    }

    /// Step over a backslash at the end of a line, and the end of that
    /// line: outside single quotes and comments the shell takes both
    /// away before it reads anything else, so what follows a character is
    /// what follows it on the next line (`$`, backslash, newline, `(` is
    /// `$(`).
    fn join_lines(&mut self) {
        while self.all.get(self.at) == Some(&'\\') && self.all.get(self.at + 1) == Some(&'\n') {
            self.at += 2;
        }
    }

    /// The text from `from` up to `to`.
    fn text(&self, from: usize, to: usize) -> String {
        let to = to.min(self.all.len());
        self.all[from.min(to)..to].iter().collect()
    }

    /// [`matching`] in this text, as long as there is doubt to spare.
    fn matching(&mut self, from: usize, open: char, close: char) -> Option<usize> {
        if self.doubts >= DOUBTS {
            return None;
        }
        let found = matching(self.all, from, open, close);
        self.doubts += usize::from(found.is_none());
        found
    }

    /// Go back to `to`, to read on from there what was taken for the
    /// inside of something that never closes. Not when that happened too
    /// often: the reader then stays at the end of the text.
    fn rewind(&mut self, to: usize) {
        if self.doubts < DOUBTS {
            self.doubts += 1;
            self.at = to;
        }
    }
}

/// Where the `open` in front of `from` closes: the place of its `close`,
/// with pairs inside it counted and quotes, backticks and backslashes read
/// as the shell reads them. `None` when it never closes.
fn matching(all: &[char], from: usize, open: char, close: char) -> Option<usize> {
    let mut depth = 1usize;
    let mut i = from;
    while i < all.len() {
        let c = all[i];
        match c {
            '\\' => i += 1,
            '\'' | '"' | '`' => {
                // Up to the same character again; inside `"…"` and
                // backticks a backslash takes the next one.
                i += 1;
                loop {
                    match all.get(i) {
                        None => return None,
                        Some(d) if *d == c => break,
                        Some('\\') if c != '\'' => i += 2,
                        Some(_) => i += 1,
                    }
                }
            }
            // A `${…}` ends at the first `}`: only another `${` opens one
            // inside it.
            _ if c == open && (open != '{' || (i > 0 && all[i - 1] == '$')) => depth += 1,
            _ if c == close => {
                depth -= 1;
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

/// Whether the `(` at `at` opens a substitution: `$(`, `<(` or `>(`, the
/// character in front of it not taken by a backslash.
fn substitution_opens(all: &[char], at: usize) -> bool {
    at.checked_sub(1)
        .is_some_and(|prev| matches!(all[prev], '$' | '<' | '>'))
        && !at.checked_sub(2).is_some_and(|prev| all[prev] == '\\')
}

/// How many `)` after the end of a substitution with `case` in it are
/// tried as its end (see [`case_ends`]).
const CASE_ENDS: usize = 8;

/// A net under the reader of `case … esac`: the `)` after a pattern closes
/// nothing, and where a `case` is one is not always certain (it is read as
/// none where that is in doubt). So a substitution with the word `case` in
/// it, taken to end at `end`, is also read as ending at each of the next
/// `)` of the text, and at the end of the line the last of them stands in:
/// what it would run then is judged as well, and the strictest counts.
/// Nothing for a substitution without that word.
fn case_ends(chars: &Cursor<'_>, start: usize, end: usize) -> Vec<String> {
    let all = chars.all;
    let end = end.min(all.len());
    let body = &all[start.min(end)..end];
    let letter = |c: &char| c.is_alphanumeric() || *c == '_';
    let named = body.windows(4).enumerate().any(|(at, word)| {
        word == ['c', 'a', 's', 'e']
            && at.checked_sub(1).is_none_or(|prev| !letter(&body[prev]))
            && body.get(at + 4).is_none_or(|next| !letter(next))
    });
    if !named {
        return Vec::new();
    }
    let mut ends: Vec<usize> = all
        .iter()
        .enumerate()
        .skip(end + 1)
        .filter(|(_, c)| **c == ')')
        .map(|(at, _)| at)
        .take(CASE_ENDS)
        .collect();
    let last = ends.last().copied().unwrap_or(end);
    let line = all
        .iter()
        .enumerate()
        .skip(last + 1)
        .find(|(_, c)| **c == '\n')
        .map_or(all.len(), |(at, _)| at);
    if line > last + 1 {
        ends.push(line);
    }
    ends.into_iter().map(|to| chars.text(start, to)).collect()
}

/// The text between backticks as the shell runs it: one backslash comes
/// off in front of `` ` ``, `\` and `$` (and of `"`, for backticks inside
/// double quotes), so backticks nested with `` \` `` are read too.
fn backtick_body(raw: &str, in_double: bool) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    while let Some(c) = chars.next() {
        let escapes = |next: &char| matches!(next, '`' | '\\' | '$') || (in_double && *next == '"');
        match c {
            '\\' => match chars.next_if(escapes) {
                Some(next) => out.push(next),
                None => out.push(c),
            },
            _ => out.push(c),
        }
    }
    out
}

/// A here-document: `<<EOF` and the lines up to `EOF`.
#[derive(Debug, Clone)]
struct Heredoc {
    /// The segment of the program it is the input of.
    program: Option<usize>,
    /// The segments its lines make, read as commands.
    lines: std::ops::Range<usize>,
    body: String,
    /// The word after `<<` was quoted: the shell expands nothing in the
    /// lines.
    literal: bool,
    /// That word is written plainly: where the document ends is certain.
    plain: bool,
    /// The line that ends it was found.
    ended: bool,
    /// `((` or `$[` stands in front of the `<<` on its line, or the reader
    /// no longer looks for where arithmetic ends: this may be a shift, and
    /// its lines commands.
    doubtful: bool,
    /// Its lines are text and nothing else: `cat` or `tee` prints them or
    /// writes them to a file, where it ends is certain, and nothing in the
    /// command makes `cat` another program or runs what it prints. They
    /// are not read as commands; with a quoted word after `<<` nothing in
    /// them is read at all, with a plain one only what the shell
    /// substitutes (`$( … )`, backticks). Or `git` reads them as a
    /// message ([`message`](Self::message)).
    text: bool,
    /// Its lines are text because `git` reads them as a message (`git
    /// commit -F - <<'EOF'`, see [`message_from_input`]): the word after
    /// `<<` is quoted, and no pipe feeds `git`. Where what `git` prints
    /// goes makes no command of them.
    message: bool,
    /// Where its lines stand in the command, in characters.
    at: std::ops::Range<usize>,
}

/// A command line as a shell reads it.
#[derive(Debug, Clone, Default)]
struct Read {
    parsed: ParsedCommand,
    /// A `$'…'` was read, or a `'` inside `"${…}"`: `sh` reads the line
    /// otherwise (see [`Shell`]).
    sh_differs: bool,
    /// A pipe outside every here-document.
    pipe: bool,
    /// The program segments a pipe feeds (`… | sh`).
    fed: Vec<usize>,
    heredocs: Vec<Heredoc>,
    /// The program segments whose name has a backslash inside (`l\s`).
    escaped: Vec<usize>,
    /// What runs inside `$( … )`, backticks, `<( … )` and `>( … )`: each a
    /// command line of its own, outermost only (the ones inside are found
    /// when it is read).
    bodies: Vec<String>,
    /// Where those stand in the line, in characters.
    spans: Vec<std::ops::Range<usize>>,
    /// A `<<` inside arithmetic was read as a shift, with lines after it:
    /// were it a here-document, they would be its text.
    shift: bool,
    /// Reading a substitution to its end: the `)` that closes it was found.
    closed: bool,
    /// Substitutions inside double quotes are nested deeper than the
    /// reader follows them ([`NESTING`]): not a line this policy reads.
    too_deep: bool,
    /// Something in the line is read otherwise than before
    /// ([`Way::AsBefore`]): a substitution inside double quotes, backticks,
    /// a `#` that is or is not a comment, a shift, the end of a
    /// here-document. Not for what stands in the lines of a here-document
    /// that are text ([`Heredoc::text`]).
    renewed: bool,
    /// A `<<` read as a here-document may be a shift
    /// ([`Heredoc::doubtful`]).
    doubt: bool,
    /// The words that hold a message read as the text it is (`git commit
    /// -m "$(cat <<'EOF' … EOF)"`, see [`posts_text`]): the program
    /// segment, and which of its words, the program counted.
    posted: Vec<(usize, usize)>,
    /// A parenthesis opens inside a word, outside quotes: an array
    /// (`x=(`), a pattern (`@(a|b)`), a function (`f()`). The words up to
    /// where it closes are a list, whatever commands they read as, and
    /// what is made of a list is not known (`eval "${x[@]}"`): no message
    /// in such a line is read as text.
    listed: bool,
}

impl Read {
    /// Whether the command may run the lines of a here-document that
    /// `cat` or `tee` prints, so that none of them is only text: it makes
    /// `cat` something else (a function, an alias, another place to look
    /// programs up), or the output goes into a pipe or a process
    /// substitution. Looked for outside the lines that are text.
    fn runs_what_it_prints(&self, all: &[char]) -> bool {
        if self.pipe || self.renames() {
            return true;
        }
        let process = |text: &[char]| text.windows(2).any(|pair| matches!(pair, ['<' | '>', '(']));
        let mut from = 0;
        for heredoc in self.heredocs.iter().filter(|heredoc| heredoc.text) {
            let lines = heredoc.at.start.min(all.len())..heredoc.at.end.min(all.len());
            if lines.start > from && process(&all[from..lines.start]) {
                return true;
            }
            from = from.max(lines.end);
        }
        process(&all[from.min(all.len())..])
    }

    /// Whether the command may make a program something else than its
    /// name says: a function, an alias, another place to look programs up
    /// (`cat() { sh; }`, `alias git=sh`, `PATH=. cat`). Looked for outside
    /// the lines of here-documents, and not in a message that is read as
    /// text ([`Read::posted`]): `fix cleanup()` is no function there.
    fn renames(&self) -> bool {
        self.parsed
            .segments
            .iter()
            .enumerate()
            .any(|(at, segment)| {
                let in_a_document = self.heredocs.iter().any(|h| h.lines.contains(&at));
                match segment {
                    Segment::Program { program, args } if !in_a_document => {
                        std::iter::once(program)
                            .chain(args)
                            .enumerate()
                            .any(|(word_at, word)| {
                                !self.posted.contains(&(at, word_at))
                                    && (word.contains("()")
                                        || word.contains("PATH")
                                        || matches!(
                                            word.as_str(),
                                            "function" | "alias" | "hash" | "enable"
                                        ))
                            })
                    }
                    _ => false,
                }
            })
    }

    /// For the inside of a `$( … )` read to its end: the text it prints,
    /// when it is nothing but a plain `cat` with one here-document whose
    /// word is quoted (`cat <<'EOF'`, `<<"EOF"`, `<<\EOF`) and whose end
    /// was found. No other word, no redirect, no second command, no pipe:
    /// the shell expands nothing in those lines, and `cat` prints them as
    /// they are, less the line ends a substitution drops. `None` for
    /// anything else.
    fn printed_text(&self) -> Option<&str> {
        let [Segment::Program { program, args }] = self.parsed.segments.as_slice() else {
            return None;
        };
        let [heredoc] = self.heredocs.as_slice() else {
            return None;
        };
        let sure = heredoc.literal && heredoc.plain && heredoc.ended && !heredoc.doubtful;
        (program == "cat" && args.is_empty() && !self.parsed.has_pipe && !self.too_deep && sure)
            .then(|| heredoc.body.trim_end_matches('\n'))
    }
}

/// What is open inside a substitution that is read to its end.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Open {
    /// `(`: a subshell, a list, the parentheses of a function.
    Paren,
    /// `$(`, `<(`, `>(`: a command line of its own. The words of the
    /// command it stands in wait here, with where its own command starts
    /// in them and the redirect it is the target of.
    Substitution(Vec<String>, usize, Option<&'static str>),
    /// `case … esac`, and how far it is read.
    Case(Case),
}

/// The part of a `case WORD in PATTERN) LIST ;; … esac` the reader is in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Case {
    /// The word after `case` is next.
    Word,
    /// `in` is next.
    In,
    /// A pattern, up to its `)`, which closes nothing; whether it has
    /// begun (`esac` in front of it ends the `case`).
    Pattern(bool),
    /// The commands of an arm, up to `;;`, `;&` or `esac`.
    Arm,
}

/// What [`read`] keeps while it reads one simple command.
struct Reader {
    shell: Shell,
    way: Way,
    /// Reading a substitution to the `)` that closes it: only where it
    /// ends is wanted.
    nested: bool,
    /// Note what the line substitutes. Off inside a substitution that is
    /// noted already.
    record: bool,
    /// Only what a text substitutes is looked for, quotes or not (see
    /// [`heredoc_expansions`](Self::heredoc_expansions)).
    scanning: bool,
    /// Of those, only the substitutions that close are noted.
    closed_only: bool,
    /// What is open in the substitution being read to its end.
    opens: Vec<Open>,
    /// Where in [`words`](Self::words) the command being read starts:
    /// after the pattern of a `case` arm, which is no word of it.
    prefix: usize,
    /// The character being read.
    here: usize,
    /// Up to where the text is arithmetic or the inside of a `${…}`: `<<`
    /// is a shift there, not a here-document, and `#` starts no comment.
    arithmetic: usize,
    /// Up to where it is the inside of a `${…}`, for `sh` as well.
    braces: usize,
    /// How much was open ([`opens`](Self::opens)) where that `${…}`
    /// started.
    braces_opens: usize,
    /// Up to where the text is a substitution that is noted already.
    noted: usize,
    /// The pattern after `=~` in `[[ … ]]` is being read: how many of its
    /// parentheses are open, and whether it has begun. It ends at a blank
    /// outside them, and nothing in it is a comment.
    regex: Option<(i32, bool)>,
    /// A `|` was read: the next command is fed by the one before it.
    piped: bool,
    /// How many compound commands (`if`, `while`, `{`, `(`) are open in
    /// what a pipe feeds.
    fed_depth: i32,
    out: Read,
    /// The words of the command so far, its program first.
    words: Vec<String>,
    word: String,
    /// A word has begun (an empty quote begins one too).
    in_word: bool,
    /// The word so far has no quote and no escape in it.
    plain: bool,
    /// A backslash after the first character of the word.
    escaped: bool,
    /// That, for the program of the command.
    program_escaped: bool,
    /// A redirect whose target is the next word.
    redirect: Option<&'static str>,
    /// The here-documents of the command.
    heredocs: Vec<usize>,
    /// The words of the command that hold a message read as text (see
    /// [`posts_text`]): where each stands in [`words`](Self::words).
    posting: Vec<usize>,
    /// The text the substitution that was just read stands for, when it
    /// is such a message: it goes into the word in place of the
    /// substitution, as the shell would put it there.
    text: Option<String>,
}

/// A here-document a line announced: its lines start after the line ends.
struct Awaited {
    /// Which of [`Read::heredocs`] it is.
    heredoc: usize,
    delimiter: String,
    strip_tabs: bool,
    /// It was announced inside a substitution that ends here.
    inside: Option<usize>,
}

impl Reader {
    fn new(shell: Shell, way: Way, nested: bool, record: bool) -> Self {
        Self {
            shell,
            way,
            nested,
            record,
            scanning: false,
            closed_only: false,
            opens: Vec::new(),
            prefix: 0,
            here: 0,
            arithmetic: 0,
            braces: 0,
            braces_opens: 0,
            noted: 0,
            regex: None,
            piped: false,
            fed_depth: 0,
            out: Read::default(),
            words: Vec::new(),
            word: String::new(),
            in_word: false,
            plain: true,
            escaped: false,
            program_escaped: false,
            redirect: None,
            heredocs: Vec::new(),
            posting: Vec::new(),
            text: None,
        }
    }

    /// Whether the word being read may be where a command starts, as far
    /// as `(( … ))` goes: shell syntax stands in front of it (`if`, `!`,
    /// `{`, `for`, an opening parenthesis, the pattern of a `case` arm,
    /// the `()` of a function). Generous: a line with a `<<` in what is
    /// taken for arithmetic is also judged with it as a here-document.
    fn at_command_start(&self) -> bool {
        self.redirect.is_none()
            && self.plain
            && self.words.last().is_none_or(|word| {
                KEYWORDS.contains(&word.as_str())
                    || matches!(word.as_str(), "for" | "time")
                    || word.ends_with(['(', ')'])
            })
    }

    /// Whether the word being read is where a command starts for sure, in
    /// a substitution that is read to its end: nothing stands in front of
    /// it in its command but words after which the shell starts one (`{`,
    /// `(`, `!`, `time`, `if`, `then`, `else`, `elif`, `while`, `until`,
    /// `do`, `coproc`) and the header of a function (`f()`, `f ()`,
    /// `function f`). Anywhere else `case` is an argument (`echo case`,
    /// `a=1 case`), and so it is after one of those words in quotes
    /// (`"if" case`).
    fn starts_command(&self) -> bool {
        // A name a function may have, written plainly. Not one that ends
        // in `@`, `+`, `?`, `*` or `!`: with `()` after it that is a
        // pattern where bash has `extglob` on, and no function.
        fn name(word: &str) -> bool {
            !word.is_empty()
                && word
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || "_-.:,%^@+".contains(c))
                && !word.ends_with(['@', '+'])
                && !matches!(
                    word,
                    "if" | "then"
                        | "else"
                        | "elif"
                        | "fi"
                        | "do"
                        | "done"
                        | "while"
                        | "until"
                        | "for"
                        | "select"
                        | "case"
                        | "esac"
                        | "in"
                        | "time"
                        | "function"
                        | "coproc"
                )
        }
        /// How many words the parentheses of a function header take:
        /// `()`, or `(` and `)`.
        fn parentheses(words: &[String]) -> usize {
            match words {
                [both, ..] if both == "()" => 1,
                [open, close, ..] if open == "(" && close == ")" => 2,
                _ => 0,
            }
        }
        if self.redirect.is_some() || !self.plain {
            return false;
        }
        let mut words = &self.words[self.prefix.min(self.words.len())..];
        while let Some((word, rest)) = words.split_first() {
            words = match word.as_str() {
                "{" | "(" | "!" | "if" | "then" | "else" | "elif" | "while" | "until" | "do" => {
                    rest
                }
                "time" => match rest.split_first() {
                    Some((option, rest)) if option == "-p" || option == "--" => rest,
                    _ => rest,
                },
                // `coproc NAME` is followed by a compound command too.
                "coproc" => match rest.split_first() {
                    Some((given, rest)) if name(given) => rest,
                    _ => rest,
                },
                "function" => match rest.split_first() {
                    Some((given, rest)) if name(given) => &rest[parentheses(rest)..],
                    Some((given, rest)) if given.strip_suffix("()").is_some_and(name) => rest,
                    _ => return false,
                },
                _ if word.strip_suffix("()").is_some_and(name) => rest,
                _ if name(word) && parentheses(rest) > 0 => &rest[parentheses(rest)..],
                _ => return false,
            };
        }
        true
    }

    /// `case` and `esac` in a substitution that is read to its end, and
    /// how far a `case` that is open has been read: the `)` after one of
    /// its patterns closes nothing. Called where a word ends.
    ///
    /// `case` is one only where a command starts for sure (see
    /// [`starts_command`](Self::starts_command)): taken for one where the
    /// shell has an argument, the substitution would be read on past its
    /// end, and what follows it would be taken for its text.
    fn keyword(&mut self) {
        if !self.nested || !(self.in_word || !self.word.is_empty()) {
            return;
        }
        let plain = self.plain && self.redirect.is_none();
        match self.opens.last_mut() {
            // The word after `case`, whatever it is.
            Some(Open::Case(part @ Case::Word)) => {
                *part = Case::In;
                return;
            }
            Some(Open::Case(Case::In)) => {
                match plain && self.word == "in" {
                    true => {
                        *self.opens.last_mut().expect("a case") = Open::Case(Case::Pattern(false))
                    }
                    // No `case` the shell reads to its end.
                    false => {
                        self.opens.pop();
                    }
                }
                return;
            }
            Some(Open::Case(Case::Pattern(begun))) => {
                match plain && !*begun && self.word == "esac" {
                    true => {
                        self.opens.pop();
                    }
                    false => *begun = true,
                }
                return;
            }
            _ => {}
        }
        // Not inside arithmetic (`((case))`), and only where a command
        // starts.
        if self.here < self.arithmetic || !self.starts_command() {
            return;
        }
        match self.word.trim_start_matches('(') {
            "case" => self.opens.push(Open::Case(Case::Word)),
            "esac" if self.opens.last() == Some(&Open::Case(Case::Arm)) => {
                self.opens.pop();
            }
            _ => {}
        }
    }

    /// The `)` that ends the pattern of a `case` arm was read: the
    /// commands of the arm follow.
    fn arm(&mut self) {
        self.word.push(')');
        self.in_word = true;
        self.end_word();
        if let Some(Open::Case(part)) = self.opens.last_mut() {
            *part = Case::Arm;
        }
        self.prefix = self.words.len();
    }

    /// Whether a `#` at `at` may start a comment: where a word starts, and
    /// right after a parenthesis that opens a subshell, a substitution or
    /// a list (`(# …`, `$(# …`, `x=(# …`), not one inside a word
    /// (`a(#b)`).
    fn comment_may_start(&self) -> bool {
        !self.in_word
            || (self.way != Way::AsBefore
                && self.plain
                && (self.only_parentheses()
                    || ["$(", "<(", "=("]
                        .iter()
                        .any(|open| self.word.ends_with(open))))
    }

    /// The word so far is nothing but opening parentheses (or nothing),
    /// no more of them than a person writes.
    fn only_parentheses(&self) -> bool {
        self.word.len() <= 64 && self.word.bytes().all(|b| b == b'(')
    }

    /// Whether the `#` at `at`, where a comment may start, starts one.
    /// Not for bash inside arithmetic or in the pattern after `=~`; `sh`
    /// has neither, so there it does.
    fn comment_starts(&mut self, at: usize) -> bool {
        if self.way == Way::AsBefore {
            return true;
        }
        // Inside `${…}` no shell has comments.
        if at < self.braces {
            self.out.renewed = true;
            return false;
        }
        if at >= self.arithmetic && self.regex.is_none() {
            // Before, one started only where a word starts.
            self.out.renewed |= self.in_word;
            return true;
        }
        self.out.renewed = true;
        self.out.sh_differs = true;
        self.shell == Shell::Sh
    }

    /// Follow the pattern after `=~` to its end: a blank outside its
    /// parentheses.
    fn follow_regex(&mut self, c: char) {
        let Some((depth, begun)) = self.regex.as_mut() else {
            return;
        };
        match c {
            ' ' | '\t' | '\n' if *begun && *depth <= 0 => self.regex = None,
            ' ' | '\t' | '\n' => {}
            '(' => {
                *depth += 1;
                *begun = true;
            }
            ')' => {
                *depth -= 1;
                *begun = true;
            }
            _ => *begun = true,
        }
    }

    /// Whether a substitution that starts at `from` is noted: not inside
    /// one that is noted already, and not where only an end is looked for.
    fn notes(&self, from: usize) -> bool {
        self.record && from >= self.noted
    }

    /// Note what a substitution runs, and where it stands in the line.
    fn note(&mut self, span: std::ops::Range<usize>, bodies: impl IntoIterator<Item = String>) {
        if !self.notes(span.start) {
            return;
        }
        self.out.spans.push(span);
        for body in bodies {
            if !body.trim().is_empty() && !self.out.bodies.contains(&body) {
                self.out.bodies.push(body);
            }
        }
    }

    /// The rest of a `'…'` after its opening quote, added to the word.
    /// `false` when it never closes.
    fn single_quoted(&mut self, chars: &mut Cursor<'_>) -> bool {
        for c in chars.by_ref() {
            if c == '\'' {
                return true;
            }
            self.word.push(c);
        }
        false
    }

    /// The rest of a `"…"` after its opening quote, added to the word. A
    /// substitution or a `${…}` inside it has quotes of its own: a `"` in
    /// there does not end this one. `false` when it never closes.
    ///
    /// `posted`: the word is a message its command shows to people (see
    /// [`posts_text`]), so a `$(cat <<'EOF' … EOF)` in it is read as the
    /// text it prints.
    fn double_quoted(&mut self, chars: &mut Cursor<'_>, posted: bool) -> bool {
        while let Some(c) = chars.next() {
            match c {
                '"' => return true,
                '\\' if matches!(chars.peek(), Some('"' | '\\' | '$' | '`' | '\n')) => {
                    // The character as it is; backslash-newline is nothing.
                    self.word.extend(chars.next().filter(|next| *next != '\n'));
                }
                _ if self.way != Way::AsBefore && self.expansion(c, chars, posted) => {}
                // Characters here; a substitution as lines were read
                // before.
                '<' | '>' if self.way != Way::AsBefore && chars.peek() == Some(&'(') => {
                    self.out.renewed = true;
                    self.word.push(c);
                }
                _ => {
                    // Read as before, the quote goes on, and what a
                    // substitution written in it runs is noted from
                    // where it starts (`<( … )` too, as it was then).
                    let from = chars.at - 1;
                    if matches!(c, '$' | '<' | '>') {
                        chars.join_lines();
                    }
                    if self.way == Way::AsBefore && self.notes(from) {
                        if matches!(c, '$' | '<' | '>') && chars.peek() == Some(&'(') {
                            let end = self.note_ahead(chars, from, posted && c == '$');
                            // A message that is text: read to its end as
                            // the shell reads it, so a `"` in its lines
                            // ends no quote of the line around it.
                            if let Some(text) = self.text.take() {
                                self.word.push_str(&text);
                                chars.at = end;
                                continue;
                            }
                        } else if c == '`' {
                            let unsure = self.out.parsed.unsure;
                            let mut ahead = chars.clone();
                            self.backticked(&mut ahead, true);
                            self.out.parsed.unsure = unsure;
                            self.noted = self.noted.max(ahead.at);
                        }
                    }
                    self.word.push(c);
                }
            }
        }
        false
    }

    /// What starts at `c` inside double quotes when it is an expansion
    /// with an end of its own (a substitution, `${…}`, `$[…]`): read to
    /// that end, added to the word as it is written, and what it runs
    /// noted. `false` when `c` starts none. `posted` as for
    /// [`double_quoted`](Self::double_quoted).
    fn expansion(&mut self, c: char, chars: &mut Cursor<'_>, posted: bool) -> bool {
        let starts = match c {
            '`' => true,
            '$' => {
                // `$`, backslash, newline, `(`: the shell joins the lines
                // first.
                chars.join_lines();
                matches!(chars.peek(), Some('(' | '{' | '['))
            }
            _ => false,
        };
        if !starts {
            return false;
        }
        if chars.depth >= NESTING {
            self.out.too_deep = true;
            return false;
        }
        chars.depth += 1;
        self.expand(c, chars, posted);
        chars.depth -= 1;
        self.out.renewed = true;
        true
    }

    /// [`expansion`](Self::expansion), for a `c` that starts one.
    fn expand(&mut self, c: char, chars: &mut Cursor<'_>, posted: bool) {
        let from = chars.at - 1;
        let kept = self.word.len();
        // One that never closes is not read for sure: what follows its
        // opening is read on as the text it stands in, as if it were none,
        // so the commands after it are still seen.
        match c {
            '`' => {
                if !self.backticked(chars, true) {
                    chars.rewind(from + 1);
                }
            }
            '$' if chars.peek() == Some(&'(') => {
                chars.next();
                if !self.substituted(chars, from, posted) {
                    chars.rewind(from + 2);
                }
            }
            '$' if chars.peek() == Some(&'{') => {
                chars.next();
                if !self.braced(chars) {
                    self.out.parsed.unsure = true;
                    chars.rewind(from + 2);
                }
            }
            // Arithmetic for bash; two characters for `sh`.
            '$' if chars.peek() == Some(&'[') => {
                self.out.sh_differs = true;
                if self.shell == Shell::Bash
                    && let Some(close) = chars.matching(chars.at + 1, '[', ']')
                {
                    chars.at = close + 1;
                }
            }
            _ => {}
        }
        self.word.truncate(kept);
        // A message that is text stands in the word as the shell puts it
        // there. Where only the end of a substitution is looked for, its
        // words are not kept.
        match (self.text.take(), self.nested) {
            (Some(text), _) => self.word.push_str(&text),
            (None, true) => self.word.push(c),
            (None, false) => self.word.extend(&chars.all[from..chars.at]),
        }
    }

    /// The rest of a `${…}` inside double quotes, after `${`. `false` when
    /// it never closes.
    fn braced(&mut self, chars: &mut Cursor<'_>) -> bool {
        while let Some(c) = chars.next() {
            match c {
                '}' => return true,
                '\\' => {
                    chars.next();
                }
                '"' => {
                    if !self.double_quoted(chars, false) {
                        return false;
                    }
                }
                // A quote for bash, which wants it closed; a character
                // for `sh`.
                '\'' => {
                    self.out.sh_differs = true;
                    if self.shell == Shell::Bash && !chars.by_ref().any(|c| c == '\'') {
                        return false;
                    }
                }
                _ => {
                    self.expansion(c, chars, false);
                }
            }
        }
        false
    }

    /// The rest of a `$( … )`, `<( … )` or `>( … )` that starts at `from`,
    /// after its `(`: a command line of its own, read to the `)` that
    /// closes it and noted. One that never closes is not read for sure:
    /// `false`, with the rest of the text noted as what it runs.
    ///
    /// `posted`: it stands in a message its command shows to people (see
    /// [`posts_text`]). When it is nothing but `cat` printing a
    /// here-document with a quoted word ([`Read::printed_text`]), those
    /// lines are the message and no commands: nothing is noted, and the
    /// text is left in [`text`](Self::text) for the word it belongs to.
    /// Not where no here-document is only text (`Cursor::texts`).
    fn substituted(&mut self, chars: &mut Cursor<'_>, from: usize, posted: bool) -> bool {
        // Where what it runs starts: after the `(`, which a line joined
        // with a backslash may have put on another line than the `$`.
        let start = chars.at;
        // `$(( … ))` is arithmetic as far as its parentheses match.
        let arithmetic = (chars.all[from] == '$' && chars.peek() == Some(&'('))
            .then(|| chars.matching(chars.at, '(', ')'))
            .flatten();
        let (end, closed) = match arithmetic {
            Some(close) => {
                chars.at = close + 1;
                (close, true)
            }
            None => {
                let inner = read_lines(chars, self.shell, self.way, true, false);
                self.out.sh_differs |= inner.sh_differs;
                self.out.too_deep |= inner.too_deep;
                self.out.renewed |= inner.renewed;
                self.out.doubt |= inner.doubt;
                if inner.closed {
                    if posted && chars.texts && self.notes(from) {
                        // An empty one leaves no word to count.
                        self.text = inner
                            .printed_text()
                            .filter(|text| !text.is_empty())
                            .map(str::to_string);
                    }
                    (chars.at - 1, true)
                } else {
                    self.out.parsed.unsure = true;
                    (chars.at, false)
                }
            }
        };
        if self.text.is_some() {
            self.posting.push(self.words.len());
            return true;
        }
        if self.notes(from) && (closed || !self.closed_only) {
            let mut bodies = vec![chars.text(start, end)];
            if closed && arithmetic.is_none() {
                bodies.extend(case_ends(chars, start, end));
            }
            self.note(from..chars.at, bodies);
            // One that never closes because a quote in it never does:
            // inside `$(( … ))` a quote is a character for `sh`, and what
            // is substituted after it runs. Every substitution in the
            // rest of the text that closes counts, quoted here or not.
            if !closed && !self.scanning {
                self.expansions(&chars.text(start, chars.all.len()), false, true);
            }
        }
        if !closed {
            // The rest of the text is noted with it.
            self.noted = chars.all.len();
        }
        closed
    }

    /// At the command level the words of a substitution are read on as
    /// words of the line. What it runs is noted here, to its end; the
    /// substitutions inside it are found when that is read. Returns where
    /// it ends; `posted` as for [`substituted`](Self::substituted).
    fn note_ahead(&mut self, chars: &mut Cursor<'_>, from: usize, posted: bool) -> usize {
        let mut ahead = chars.clone();
        ahead.next();
        let unsure = self.out.parsed.unsure;
        self.substituted(&mut ahead, from, posted);
        // Whether it closes is for the line as it is read on to say.
        self.out.parsed.unsure = unsure;
        self.noted = self.noted.max(ahead.at);
        chars.doubts = ahead.doubts;
        ahead.at
    }

    /// The rest of a backtick substitution after its opening backtick: up
    /// to the next backtick with no backslash in front of it. It is a
    /// command line of its own, so no quote in it is one for the line
    /// around it. One that never closes is not read for sure: `false`,
    /// with the rest of the text noted as what it runs.
    fn backticked(&mut self, chars: &mut Cursor<'_>, in_double: bool) -> bool {
        let from = chars.at - 1;
        let mut end = None;
        while let Some(c) = chars.next() {
            match c {
                '\\' => {
                    chars.next();
                }
                '`' => {
                    end = Some(chars.at - 1);
                    break;
                }
                _ => {}
            }
        }
        if end.is_none() {
            self.out.parsed.unsure = true;
        }
        if self.notes(from) && (end.is_some() || !self.closed_only) {
            let raw = chars.text(from + 1, end.unwrap_or(chars.at));
            // As the shell runs it, and as it is written: the stricter
            // counts.
            let mut bodies = vec![backtick_body(&raw, false)];
            if in_double {
                bodies.push(backtick_body(&raw, true));
            }
            bodies.push(raw);
            self.note(from..chars.at, bodies);
        }
        if end.is_none() {
            // The rest of the text is noted with it.
            self.noted = chars.all.len();
        }
        end.is_some()
    }

    /// What the lines of a here-document substitute. The shell expands
    /// them like the inside of double quotes, where a quote or a `#` is a
    /// character: every `$( … )` and backtick with no backslash in front
    /// of it runs. No shell runs a process substitution there (`<( … )`,
    /// `>( … )`); one counts all the same when `process` says so, as it
    /// did before, for lines that are also read as commands.
    fn heredoc_expansions(&mut self, body: &str, process: bool) {
        self.expansions(body, process, false);
    }

    /// [`heredoc_expansions`](Self::heredoc_expansions) for any text
    /// where a quote is a character. `closed_only`: only substitutions
    /// that close are noted, and one that does not is read on as text, a
    /// few times at most (the rest of the text is noted already).
    fn expansions(&mut self, body: &str, process: bool, closed_only: bool) {
        let all: Vec<char> = body.chars().collect();
        let mut chars = Cursor::new(&all);
        let mut scan = Reader::new(self.shell, self.way, false, true);
        scan.scanning = true;
        scan.closed_only = closed_only;
        while let Some(c) = chars.next() {
            let from = chars.at - 1;
            // The lines of a here-document are joined at a backslash too.
            if c == '$' {
                chars.join_lines();
            }
            match c {
                '\\' => {
                    chars.next();
                }
                // One that never closes takes the rest of the lines.
                '`' => {
                    if !scan.backticked(&mut chars, false) && closed_only {
                        scan.noted = 0;
                        chars.rewind(from + 1);
                    }
                }
                '$' | '<' | '>' if (process || c == '$') && chars.peek() == Some(&'(') => {
                    chars.next();
                    let after = chars.at;
                    if !scan.substituted(&mut chars, from, false) && closed_only {
                        scan.noted = 0;
                        chars.rewind(after);
                    }
                }
                _ => {}
            }
        }
        self.out.sh_differs |= scan.out.sh_differs;
        self.out.too_deep |= scan.out.too_deep;
        for body in scan.out.bodies {
            if !self.out.bodies.contains(&body) {
                self.out.bodies.push(body);
            }
        }
    }

    /// The lines of the here-documents the line that just ended announced,
    /// up to the line that ends each.
    fn here_documents(&mut self, chars: &mut Cursor<'_>, awaited: &mut Vec<Awaited>) {
        let line_end = chars.at.saturating_sub(1);
        for awaited in awaited.drain(..) {
            let start = chars.at;
            let mut body = String::new();
            let mut ended = false;
            // Announced inside a substitution.
            let substituted = self.nested || awaited.inside.is_some();
            loop {
                let line_start = chars.at;
                let mut line = String::new();
                let mut more = false;
                for c in chars.by_ref() {
                    if c == '\n' {
                        more = true;
                        break;
                    }
                    line.push(c);
                }
                let text = match awaited.strip_tabs {
                    true => line.trim_start_matches('\t'),
                    false => line.as_str(),
                };
                if text == awaited.delimiter {
                    ended = true;
                    break;
                }
                // `$(cat <<EOF … EOF)`: for bash the word also ends such a
                // document when a `)` follows it on the line, and what
                // follows the word is read on as commands. For `sh` the
                // line is text like the others.
                if substituted
                    && self.way != Way::AsBefore
                    && !awaited.delimiter.is_empty()
                    && text
                        .strip_prefix(awaited.delimiter.as_str())
                        .is_some_and(|after| after.contains(')'))
                {
                    self.out.renewed = true;
                    self.out.sh_differs = true;
                    if self.shell == Shell::Bash {
                        let tabs = line.chars().count() - text.chars().count();
                        chars.at = line_start + tabs + awaited.delimiter.chars().count();
                        ended = true;
                        break;
                    }
                }
                body.push_str(&line);
                body.push('\n');
                if !more {
                    break;
                }
            }
            // Only where the substitution ends is wanted, and what it
            // would print (see [`Read::printed_text`]).
            if self.nested {
                let known = &mut self.out.heredocs[awaited.heredoc];
                known.ended = ended;
                known.body = body;
                continue;
            }
            let record = self.record && start >= self.noted;
            // `cat $(cat <<EOF)`: the substitution ended before its lines
            // came. Shells differ on whose lines they are then.
            let known = &mut self.out.heredocs[awaited.heredoc];
            if awaited.inside.is_some_and(|end| end <= line_end) {
                known.plain = false;
            }
            known.ended = ended;
            known.at = start..chars.at;
            // Text that `cat` or `tee` prints or writes to a file, where
            // it ends certain: its lines are no commands, and are not
            // read as such. Whether something else in the command runs
            // them after all is known when all of it is read (see
            // [`read_text`]). So are the lines `git` reads as a message
            // (`git commit -F - <<'EOF'`), with a quoted word after `<<`
            // and no pipe that feeds `git`.
            let (printed, message) = match known
                .program
                .and_then(|at| Some((at, self.out.parsed.segments.get(at)?)))
            {
                Some((at, Segment::Program { program, args })) => (
                    matches!(program.as_str(), "cat" | "tee"),
                    known.literal
                        && !self.out.fed.contains(&at)
                        && message_from_input(program, args),
                ),
                _ => (false, false),
            };
            let known = &mut self.out.heredocs[awaited.heredoc];
            if chars.texts && ended && known.plain && !known.doubtful && (printed || message) {
                known.text = true;
                known.message = message;
                known.lines = self.out.parsed.segments.len()..self.out.parsed.segments.len();
                // With a plain word after `<<` the shell still runs what
                // the lines substitute: `$( … )` and backticks.
                let expands = record && !known.literal;
                if expands {
                    self.heredoc_expansions(&body, false);
                }
                self.out.heredocs[awaited.heredoc].body = body;
                continue;
            }
            // Its lines, read as commands: what they are when the program
            // it feeds runs them. A here-document in the lines of another
            // is one level deeper, and never only text.
            if chars.depth >= NESTING {
                self.out.too_deep = true;
                continue;
            }
            let lines = read_text(&body, self.shell, self.way, record, chars.depth + 1, false);
            let first = self.out.parsed.segments.len();
            self.out.parsed.segments.extend(lines.parsed.segments);
            self.out.fed.extend(lines.fed.iter().map(|at| at + first));
            self.out.parsed.has_pipe |= lines.parsed.has_pipe;
            self.out.sh_differs |= lines.sh_differs;
            self.out.too_deep |= lines.too_deep;
            self.out.renewed |= lines.renewed;
            self.out.doubt |= lines.doubt;
            self.out.shift |= lines.shift;
            let limit = chars.all.len();
            self.out.spans.extend(
                lines
                    .spans
                    .into_iter()
                    .map(|span| (span.start + start).min(limit)..(span.end + start).min(limit)),
            );
            for body in lines.bodies {
                if !self.out.bodies.contains(&body) {
                    self.out.bodies.push(body);
                }
            }
            if record && !self.out.heredocs[awaited.heredoc].literal {
                self.heredoc_expansions(&body, true);
            }
            let heredoc = &mut self.out.heredocs[awaited.heredoc];
            heredoc.lines = first..self.out.parsed.segments.len();
            heredoc.body = body;
        }
    }

    fn end_word(&mut self) {
        self.keyword();
        if self.plain
            && self.word == "=~"
            && self.way != Way::AsBefore
            && self.words.iter().any(|word| word == "[[")
        {
            self.regex = Some((0, false));
        }
        if self.in_word
            && let Some(operator) = self.redirect.take()
        {
            self.out.parsed.segments.push(Segment::Redirect {
                operator: operator.to_string(),
                target: std::mem::take(&mut self.word),
            });
        } else if !self.word.is_empty() || (self.nested && self.in_word) {
            if self.words.is_empty() {
                self.program_escaped = self.escaped;
            }
            // Where only the end of a substitution is looked for, the
            // words are kept to tell where a command starts: one with a
            // quote or an escape in it is none of the shell's own
            // (`"if"`, `\{`, `""`), and is kept so that it reads as none.
            if self.nested && !self.plain {
                self.word.insert(0, '"');
            }
            self.words.push(std::mem::take(&mut self.word));
        }
        self.in_word = false;
        self.plain = true;
        self.escaped = false;
    }

    fn end_command(&mut self) {
        self.end_word();
        if let Some(operator) = self.redirect.take() {
            self.out.parsed.segments.push(Segment::Redirect {
                operator: operator.to_string(),
                target: String::new(),
            });
        }
        if !self.words.is_empty() {
            let at = self.out.parsed.segments.len();
            for heredoc in &self.heredocs {
                self.out.heredocs[*heredoc].program = Some(at);
            }
            for word in &self.posting {
                self.out.posted.push((at, *word));
            }
            if self.program_escaped {
                self.out.escaped.push(at);
            }
            // What a pipe feeds, and every command of it when it is a
            // compound one (`… | while read x; do sh; done`).
            if std::mem::take(&mut self.piped) || self.fed_depth > 0 {
                self.out.fed.push(at);
                self.fed_depth = (self.fed_depth + compound_depth(&self.words)).max(0);
            }
            let program = self.words.remove(0);
            self.out.parsed.segments.push(Segment::Program {
                program,
                args: std::mem::take(&mut self.words),
            });
        }
        self.heredocs.clear();
        self.posting.clear();
        self.program_escaped = false;
        self.prefix = 0;
    }
}

/// How many compound commands the words of a simple command leave open
/// (`if`, `while`, `case`, `{`, a `(` in front), less those they close
/// (`fi`, `done`, `esac`, `}`, a `)` at the end).
fn compound_depth(words: &[String]) -> i32 {
    let (Some(first), Some(last)) = (words.first(), words.last()) else {
        return 0;
    };
    let bare = first.trim_start_matches('(');
    let mut depth = (first.len() - bare.len()) as i32;
    if matches!(
        bare,
        "if" | "while" | "until" | "for" | "case" | "select" | "{"
    ) {
        depth += 1;
    }
    if matches!(first.as_str(), "fi" | "done" | "esac" | "}") {
        depth -= 1;
    }
    // The `)` at the end that close no `(` of the word itself (`$(date)`).
    let inner = last.trim_start_matches('(');
    let closing = inner.len() - inner.trim_end_matches(')').len();
    depth - closing.saturating_sub(inner.matches('(').count()) as i32
}

/// The word after `<<`, whether any of it is quoted, and whether it is
/// written so plainly (letters, digits, `_`, `-`, `.`, plain quotes) that
/// every shell ends the document at the same line.
fn heredoc_delimiter(chars: &mut Cursor<'_>) -> (String, bool, bool) {
    let mut word = String::new();
    let mut literal = false;
    let mut plain = true;
    let mut quote: Option<char> = None;
    while let Some(&c) = chars.peek() {
        plain &= c.is_ascii_alphanumeric() || "_-.'\"\\ \t\n;|&<>()".contains(c);
        match quote {
            Some(q) if c == q => quote = None,
            Some(_) => word.push(c),
            None => match c {
                ' ' | '\t' | '\n' | ';' | '|' | '&' | '<' | '>' | '(' | ')' => break,
                '\'' | '"' => {
                    quote = Some(c);
                    literal = true;
                }
                '\\' => {
                    literal = true;
                    chars.next();
                    match chars.peek() {
                        Some(&next) => word.push(next),
                        None => break,
                    }
                }
                _ => word.push(c),
            },
        }
        chars.next();
    }
    let plain = plain && quote.is_none() && !word.is_empty();
    (word, literal, plain)
}

/// Shell tokenizer: splits on `;`, `&&`, `||`, `|` and newlines, and
/// extracts `>`/`>>` redirects. Words are what the shell makes of them:
/// quotes removed, a backslash outside quotes taking the next character as
/// it is (`\'` opens no quote, `\;` ends no command, backslash-newline is
/// nothing), `\"`, `\\`, `` \` `` and `\$` read so inside double quotes,
/// a `#` that starts a word starting a comment. A substitution inside
/// double quotes (`"$( … )"`, `"${ … }"`) and one in backticks has quotes
/// of its own: none of them opens or closes one of the line around it. It
/// is not a full POSIX parser and does not pretend to be; what it cannot
/// read for sure (a quote, a backtick or a `"$(` that never closes, a
/// backslash at the very end, a here-document) sets
/// [`ParsedCommand::unsure`].
///
/// The lines of a here-document are read as the commands they are for
/// whatever runs them. Those that `cat` or `tee` only prints or writes to
/// a file are text, and no words of the command (see `Heredoc::text`); so
/// are those `git commit -F -` reads as its message. A message written as
/// `-m "$(cat <<'EOF' … EOF)"` for `git commit` and the like, or as the
/// body or title `gh` and `glab` post, is one word, the lines themselves
/// (see `posts_text`).
pub fn parse(command: &str) -> ParsedCommand {
    parse_lines(command, false)
}

/// [`parse`]; `captured`: the text is the body of a substitution, so what
/// it prints is used by the command around it, and the lines of every
/// here-document in it are read as commands.
pub(crate) fn parse_lines(command: &str, captured: bool) -> ParsedCommand {
    read(command, Shell::Bash, Way::Exact, !captured).parsed
}

/// What runs inside the substitutions of `command` (`$( … )`, backticks,
/// `<( … )`, `>( … )`), outermost only, as bash reads the line and, where
/// `sh` reads it otherwise, as `sh` does. `captured` as for
/// [`parse_lines`].
pub(crate) fn substituted(command: &str, captured: bool) -> Vec<String> {
    let bash = read(command, Shell::Bash, Way::Exact, !captured);
    let mut out = bash.bodies;
    if bash.sh_differs {
        for body in read(command, Shell::Sh, Way::Exact, !captured).bodies {
            if !out.contains(&body) {
                out.push(body);
            }
        }
    }
    out
}

/// Where the substitutions of `command` stand, in characters, in the
/// order they are written. `captured` as for [`parse_lines`].
pub(crate) fn substitution_spans(command: &str, captured: bool) -> Vec<std::ops::Range<usize>> {
    let mut spans = read(command, Shell::Bash, Way::Exact, !captured).spans;
    spans.sort_by_key(|span| span.start);
    spans
}

/// [`parse`] as `shell` reads the line, with what the policy needs to know
/// besides the words. `texts`: the lines of a here-document that `cat` or
/// `tee` only prints are text (see [`Heredoc::text`]).
fn read(command: &str, shell: Shell, way: Way, texts: bool) -> Read {
    read_text(command, shell, way, true, 0, texts)
}

/// [`read`], noting what the line substitutes when `record` says so;
/// `depth`: how many here-documents and substitutions the text is in.
///
/// Whether the lines of a here-document are only text is known when the
/// whole command is read: a pipe, a process substitution or a new meaning
/// for `cat` anywhere in it may run them. They are left unread at first;
/// a command that turns out to have one of those is read once more, with
/// every here-document as commands.
fn read_text(
    command: &str,
    shell: Shell,
    way: Way,
    record: bool,
    depth: usize,
    texts: bool,
) -> Read {
    let all: Vec<char> = command.chars().collect();
    let mut texts = texts;
    loop {
        let mut chars = Cursor::new(&all);
        chars.depth = depth;
        chars.texts = texts;
        let out = read_lines(&mut chars, shell, way, false, record);
        // Each opening that never closed was followed to the end of the
        // text.
        spend(all.len().saturating_mul(1 + chars.doubts));
        // What `cat` or `tee` prints, and what `git` or `gh` is given as
        // a message: the first is run by a pipe as well, the second only
        // where a program is not what its name says, or the words of the
        // line may be a list and no command ([`Read::listed`]).
        let text = |message: bool| {
            out.heredocs
                .iter()
                .any(|heredoc| heredoc.text && heredoc.message == message)
        };
        if texts
            && ((text(false) && out.runs_what_it_prints(&all))
                || ((text(true) || !out.posted.is_empty()) && (out.renames() || out.listed)))
        {
            texts = false;
            continue;
        }
        return out;
    }
}

/// Read from where `chars` stands: to the end of the text, or, for a
/// substitution (`nested`), to the `)` that closes it.
fn read_lines(chars: &mut Cursor<'_>, shell: Shell, way: Way, nested: bool, record: bool) -> Read {
    let mut r = Reader::new(shell, way, nested, record);
    // The here-documents of the line being read: their lines start after
    // its end.
    let mut awaited: Vec<Awaited> = Vec::new();
    // Where the last line of the text starts, once it is asked for: a
    // `<<` before it has lines after it.
    let mut last_line: Option<Option<usize>> = None;
    let before = way == Way::AsBefore;

    while let Some(c) = chars.next() {
        let at = chars.at - 1;
        r.here = at;
        // A backslash at the end of a line joins the next line to it: what
        // follows this character is what follows it there (`$`, backslash,
        // newline, `(` is a substitution). Looked for after the characters
        // an operator may start with, and nowhere else: not after a
        // newline, where the lines of a here-document may begin.
        if matches!(c, '$' | '<' | '>' | '(' | '|' | ';') {
            chars.join_lines();
        }
        // Where the character after this one stands.
        let next = chars.at;
        // Arithmetic, up to where it ends: `$(( … ))`, `$[ … ]`, and
        // `(( … ))` where a command starts. `<<` is a shift in there, and
        // no here-document inside `${ … }` either.
        if at >= r.arithmetic && !before {
            let end = match c {
                '$' if chars.peek() == Some(&'(') && chars.all.get(next + 1) == Some(&'(') => {
                    chars.matching(next + 1, '(', ')')
                }
                '$' if chars.peek() == Some(&'[') => chars.matching(next + 1, '[', ']'),
                '$' if chars.peek() == Some(&'{') => chars.matching(next + 1, '{', '}'),
                '(' if chars.peek() == Some(&'(')
                    && chars.doubts < DOUBTS
                    && r.only_parentheses()
                    && r.at_command_start() =>
                {
                    // An arithmetic command only when both close together.
                    let close = chars.matching(next + 1, '(', ')');
                    let both = close.filter(|close| chars.all.get(close + 1) == Some(&')'));
                    chars.doubts += usize::from(close.is_some() && both.is_none());
                    both.map(|close| close + 1)
                }
                _ => None,
            };
            if let Some(end) = end {
                r.arithmetic = end + 1;
                if chars.peek() == Some(&'{') {
                    r.braces = end + 1;
                    r.braces_opens = r.opens.len();
                }
            }
        }
        // A `<<` with `((` or `$[` in front of it on its line may be a
        // shift, whatever it is taken for here.
        let after_arithmetic =
            c == '<' && chars.peek() == Some(&'<') && chars.arithmetic_before(at);
        // What a substitution runs is noted where it starts; its words are
        // read on as words of the line.
        if r.record && at >= r.noted && matches!(c, '$' | '<' | '>') && chars.peek() == Some(&'(') {
            r.note_ahead(chars, at, false);
        }
        r.follow_regex(c);
        match c {
            '\\' => match chars.next() {
                // Nothing to take: not a line the shell runs as it stands.
                None => r.out.parsed.unsure = true,
                Some('\n') => {}
                Some(next) => {
                    r.escaped |= !r.word.is_empty();
                    r.word.push(next);
                    r.in_word = true;
                    r.plain = false;
                }
            },
            '\'' => {
                r.in_word = true;
                r.plain = false;
                if !r.single_quoted(chars) {
                    r.out.parsed.unsure = true;
                }
            }
            '"' => {
                // The value of `git commit -m` and the like: a message,
                // which the program shows to people and does not run.
                // Only where this is a command for sure: not inside
                // `${ … }` or arithmetic, where a `;` ends none (`eval
                // ${x:-a; git commit -m "…"}`), and not after an opening
                // that never closed.
                let posted = !nested
                    && r.redirect.is_none()
                    && at >= r.arithmetic
                    && chars.doubts == 0
                    && posts_text(&r.words, &r.word);
                r.in_word = true;
                r.plain = false;
                if !r.double_quoted(chars, posted) {
                    r.out.parsed.unsure = true;
                }
            }
            // A command line of its own, whatever stands in it. One that
            // never closes is not read for sure: the text after the
            // backtick is read on as part of the line.
            '`' if !before => {
                r.in_word = true;
                r.out.renewed = true;
                if !r.backticked(chars, false) {
                    chars.rewind(at + 1);
                }
                match nested {
                    true => r.word.push(c),
                    false => r.word.extend(&chars.all[at..chars.at]),
                }
            }
            // `$"rm"` is a quoted word like any other; `$'rm'` is one whose
            // escapes bash decodes (`$'\x72m'` is `rm` too).
            '$' if chars.peek() == Some(&'"') => {
                r.in_word = true;
                r.plain = false;
            }
            '$' if chars.peek() == Some(&'\'') => {
                r.in_word = true;
                r.plain = false;
                r.out.sh_differs = true;
                match shell {
                    Shell::Bash => {
                        chars.next();
                        if !ansi_c_quoted(chars, &mut r.word) {
                            r.out.parsed.unsure = true;
                        }
                    }
                    // The quote that follows is an ordinary one.
                    Shell::Sh => r.word.push('$'),
                }
            }
            // A comment, up to the end of the line.
            '#' if r.comment_may_start() => {
                if r.comment_starts(at) {
                    // Read as before, a substitution written after `>#`
                    // counted, comment or not: it still does.
                    let after_operator = at
                        .checked_sub(1)
                        .is_some_and(|prev| matches!(chars.all[prev], '<' | '>'));
                    if before && after_operator && r.notes(at) {
                        r.heredoc_expansions(&chars.text(at, chars.all.len()), true);
                    }
                    r.out.renewed |= after_operator;
                    while chars.next_if(|next| *next != '\n').is_some() {}
                } else {
                    r.word.push(c);
                    r.in_word = true;
                }
            }
            // In a substitution read to its end: what is open, and the `)`
            // that closes it. A parenthesis of the text inside `${ … }`
            // opens and closes nothing (`${x:-)}`); a substitution in
            // there does.
            '(' | ')'
                if r.nested
                    && at < r.braces
                    && r.opens.len() <= r.braces_opens
                    && !(c == '(' && substitution_opens(chars.all, at)) =>
            {
                r.word.push(c);
                r.in_word = true;
            }
            '(' if r.nested => {
                if substitution_opens(chars.all, at) {
                    // A command line of its own: the words of the command
                    // around it wait until it closes.
                    let words = std::mem::take(&mut r.words);
                    r.opens
                        .push(Open::Substitution(words, r.prefix, r.redirect.take()));
                    r.prefix = 0;
                    r.word.clear();
                    r.in_word = false;
                    r.plain = true;
                } else {
                    // The pattern of a `case` arm may stand in parentheses.
                    if let Some(Open::Case(Case::Pattern(begun))) = r.opens.last_mut() {
                        *begun = true;
                    }
                    r.opens.push(Open::Paren);
                    r.word.push(c);
                    r.in_word = true;
                }
            }
            ')' if r.nested => {
                r.keyword();
                // A `case` with no word or no `in` after it is none.
                while matches!(r.opens.last(), Some(Open::Case(Case::Word | Case::In))) {
                    r.opens.pop();
                }
                match r.opens.last() {
                    None => {
                        r.out.closed = true;
                        break;
                    }
                    // The `)` after a pattern closes nothing.
                    Some(Open::Case(Case::Pattern(_))) => {
                        r.arm();
                        continue;
                    }
                    Some(Open::Case(_)) => {}
                    Some(Open::Paren) => {
                        r.opens.pop();
                        // `(pattern)`.
                        if matches!(r.opens.last(), Some(Open::Case(Case::Pattern(_)))) {
                            r.arm();
                            continue;
                        }
                    }
                    Some(Open::Substitution(..)) => {
                        if let Some(Open::Substitution(words, prefix, redirect)) = r.opens.pop() {
                            r.words = words;
                            r.prefix = prefix;
                            r.redirect = redirect;
                        }
                        // The word it stands in goes on, and is no word
                        // of the shell's own.
                        r.word.clear();
                        r.word.push_str("$(");
                        r.plain = true;
                        r.escaped = false;
                    }
                }
                r.word.push(c);
                r.in_word = true;
            }
            ' ' | '\t' => r.end_word(),
            ';' | '|' | '&' | '\n' => {
                r.end_command();
                // `;;`, `;&` and `;;&` end an arm of a `case`: a pattern,
                // or `esac`, is next.
                if c == ';'
                    && r.nested
                    && r.opens.last() == Some(&Open::Case(Case::Arm))
                    && matches!(chars.peek(), Some(';' | '&'))
                {
                    if chars.next_if_eq(&';').is_some() {
                        let _ = chars.next_if_eq(&'&');
                    } else {
                        chars.next();
                    }
                    r.opens.pop();
                    r.opens.push(Open::Case(Case::Pattern(false)));
                }
                if c == '|' {
                    r.out.parsed.has_pipe = true;
                    r.out.pipe = true;
                    // `|` and `|&` feed the next command; `||` runs it
                    // instead.
                    r.piped = chars.next_if_eq(&'|').is_none();
                }
                if c == '\n' {
                    r.here_documents(chars, &mut awaited);
                }
            }
            '>' => {
                // A number right in front of it is the descriptor.
                if r.plain && r.in_word && r.word.chars().all(|c| c.is_ascii_digit()) {
                    r.word.clear();
                    r.in_word = false;
                }
                r.end_word();
                if let Some(operator) = r.redirect.take() {
                    r.out.parsed.segments.push(Segment::Redirect {
                        operator: operator.to_string(),
                        target: String::new(),
                    });
                }
                r.redirect = Some(match chars.next_if_eq(&'>') {
                    Some(_) => ">>",
                    None => ">",
                });
                // `>|` writes like `>`; `>&2` names a descriptor.
                let _ = chars.next_if_eq(&'|');
                if chars.next_if_eq(&'&').is_some() {
                    r.word.push('&');
                    r.in_word = true;
                    r.plain = false;
                }
            }
            // A shift, with lines after it that a here-document would take.
            '<' if way == Way::Exact && at < r.arithmetic && chars.peek() == Some(&'<') => {
                let last_line =
                    *last_line.get_or_insert_with(|| chars.all.iter().rposition(|c| *c == '\n'));
                r.out.shift |= last_line.is_some_and(|line| line > at);
                r.out.renewed = true;
                r.word.push(c);
                r.in_word = true;
            }
            // A here-document. Read as before, one with `((` or `$[` in
            // front of it on its line is none.
            '<' if !(before && after_arithmetic) && chars.peek() == Some(&'<') => {
                chars.next();
                if chars.next_if_eq(&'<').is_some() {
                    // A here-string: its word is an argument like any other.
                    r.word.push_str("<<<");
                    r.in_word = true;
                    r.plain = false;
                    // `<<<(…)` is no line a shell runs; what stands in
                    // the parentheses counted before, and still does.
                    if r.notes(chars.at - 1) && chars.peek() == Some(&'(') {
                        r.note_ahead(chars, chars.at - 1, false);
                    }
                    continue;
                }
                if r.plain && r.word.chars().all(|c| c.is_ascii_digit()) {
                    r.word.clear();
                }
                r.end_word();
                let strip_tabs = chars.next_if_eq(&'-').is_some();
                while chars.next_if(|next| matches!(next, ' ' | '\t')).is_some() {}
                let word = chars.at;
                let (delimiter, literal, plain) = heredoc_delimiter(chars);
                // The word is text for the shell. A substitution written
                // in it counted before, with what follows it, and still
                // does.
                let written = chars.text(word, chars.at + 1);
                if r.notes(word) && (written.contains('`') || written.contains("$(")) {
                    r.heredoc_expansions(&chars.text(word, chars.all.len()), true);
                }
                r.out.parsed.unsure = true;
                // It may be a shift after all: its lines are read as
                // commands, and the line as it was read before.
                let doubtful = after_arithmetic || chars.doubts >= DOUBTS;
                r.out.doubt |= doubtful;
                r.heredocs.push(r.out.heredocs.len());
                awaited.push(Awaited {
                    heredoc: r.out.heredocs.len(),
                    delimiter,
                    strip_tabs,
                    inside: (at < r.noted && !before).then_some(r.noted),
                });
                r.out.heredocs.push(Heredoc {
                    program: None,
                    lines: 0..0,
                    body: String::new(),
                    literal,
                    plain,
                    ended: false,
                    doubtful,
                    text: false,
                    message: false,
                    at: 0..0,
                });
            }
            _ => {
                // A parenthesis that opens inside a word is no subshell
                // and no substitution: an array (`x=(`), a pattern
                // (`@(a|b)`), a function. Words in it are no commands.
                r.out.listed |= c == '('
                    && at >= r.arithmetic
                    && !r.word.is_empty()
                    && !r.word.ends_with(['$', '<', '>', '(']);
                r.word.push(c);
                r.in_word = true;
            }
        }
    }
    // More that never closes than is followed to the end: not read for
    // sure.
    if chars.doubts >= DOUBTS {
        r.out.parsed.unsure = true;
    }
    r.end_command();
    r.out
}

/// `>&2`, `2>&1`, `>&-` duplicate a descriptor. `>& file` writes a file and
/// must not share this exception.
/// Commands that destroy work in ways a human should see first, even when
/// ask-tier commands are auto-approved. `None` for everything else.
fn dangerous(base: &str, args: &[String]) -> Option<&'static str> {
    let has = |flag: &str| args.iter().any(|a| a == flag);
    let short = |c: char| {
        args.iter()
            .any(|a| a.starts_with('-') && !a.starts_with("--") && a[1..].contains(c))
    };
    match base {
        "rm" if short('r') || short('R') || has("--recursive") => Some("recursive delete"),
        "find"
            if has("-delete")
                || args.windows(2).any(|w| {
                    (w[0] == "-exec" || w[0] == "-execdir") && w[1].rsplit('/').next() == Some("rm")
                }) =>
        {
            Some("find deletes files")
        }
        "fd" | "fdfind"
            if args.windows(2).any(|w| {
                matches!(w[0].as_str(), "-x" | "-X" | "--exec" | "--exec-batch")
                    && w[1].rsplit('/').next() == Some("rm")
            }) =>
        {
            Some("fd runs rm on every result")
        }
        "xargs" if args.iter().any(|a| a.rsplit('/').next() == Some("rm")) => {
            Some("xargs runs rm on every input")
        }
        "chmod" | "chown" | "chgrp" if short('R') || has("--recursive") => {
            Some("recursive permission or ownership change")
        }
        "shred" | "wipefs" => Some("destroys file contents"),
        "truncate"
            if args.iter().any(|a| {
                a.starts_with("-s")
                    || a.starts_with("--size")
                    || a.starts_with("-r")
                    || a.starts_with("--reference")
            }) =>
        {
            Some("truncate discards file contents")
        }
        "dd" if args.iter().any(|a| a.starts_with("of=")) => Some("dd overwrites data in place"),
        "git" => {
            // The subcommand comes after git's own options and their
            // values (`git -C repo -c k=v reset --hard`); its options and
            // arguments are what follows it.
            let (sub, args) = match git_subcommand(args).split_first() {
                Some((sub, rest)) => (Some(sub.as_str()), rest),
                None => (None, args),
            };
            let has = |flag: &str| args.iter().any(|a| a == flag);
            let short = |c: char| {
                args.iter()
                    .any(|a| a.starts_with('-') && !a.starts_with("--") && a[1..].contains(c))
            };
            match sub {
                Some("reset") if has("--hard") => {
                    Some("git reset --hard discards uncommitted work")
                }
                Some("clean") if short('f') || has("--force") => {
                    Some("git clean deletes untracked files")
                }
                Some("push")
                    if short('f')
                        || has("--force")
                        || args.iter().any(|a| a.starts_with("--force-with-lease"))
                        || args.iter().any(|a| a.starts_with('+')) =>
                {
                    Some("force push rewrites remote history")
                }
                Some("branch") if has("-D") => Some("git branch -D deletes an unmerged branch"),
                Some("stash") if has("drop") || has("clear") => {
                    Some("git stash drop/clear discards work")
                }
                Some("checkout") | Some("restore") if has(".") => {
                    Some("discards local changes to every file")
                }
                _ => None,
            }
        }
        // What these delete is not in the workspace and does not come
        // back: containers, volumes, cluster resources, releases, whole
        // infrastructures. Never for a session.
        "docker" | "podman" | "nerdctl" => after_global_options(args).find_map(containers),
        "docker-compose" | "podman-compose" => after_global_options(args).find_map(compose),
        "kubectl" | "oc" => after_global_options(args).find_map(|words| {
            let force = || words.iter().any(|a| a == "--force" || a == "--force=true");
            match words.first().map(String::as_str) {
                Some("delete") => Some("delete removes resources from the cluster"),
                Some("drain") => Some("drain evicts every pod from a node"),
                Some("adm") if words.get(1).is_some_and(|a| a == "drain") => {
                    Some("drain evicts every pod from a node")
                }
                Some("replace") if force() => {
                    Some("replace --force deletes the resource and creates it again")
                }
                _ => None,
            }
        }),
        "helm" => after_global_options(args).find_map(|words| {
            matches!(
                words.first().map(String::as_str),
                Some("uninstall" | "delete" | "del" | "un")
            )
            .then_some("uninstall removes a release and everything it deployed")
        }),
        "terraform" | "tofu" => after_global_options(args).find_map(|words| {
            let destroy = || words.iter().any(|a| a == "-destroy" || a == "--destroy");
            match words.first().map(String::as_str) {
                Some("destroy") => Some("destroy deletes the infrastructure it manages"),
                Some("apply") if destroy() => {
                    Some("apply -destroy deletes the infrastructure it manages")
                }
                _ => None,
            }
        }),
        _ => None,
    }
}

/// The words of a call from where its subcommand may start: the first word
/// that is no option, and each word right after an option (the value of
/// the option, or the subcommand when it takes none). Which options of a
/// tool take a value is not known here, so an option in front of the
/// subcommand (`docker --context x system prune`, `kubectl -n ns delete`)
/// never hides it.
fn after_global_options(args: &[String]) -> impl Iterator<Item = &[String]> {
    let mut starts = Vec::new();
    let mut after_option = false;
    for (i, arg) in args.iter().enumerate() {
        if arg.len() > 1 && arg.starts_with('-') {
            after_option = !arg.contains('=');
            continue;
        }
        starts.push(i);
        if !std::mem::take(&mut after_option) {
            break;
        }
    }
    starts.into_iter().map(|start| &args[start..])
}

/// Whether one of these options is among `args`: a long one (also as
/// `--name=value`), or one of the letters in `short` (also in a group,
/// `-fv`).
fn has_option(args: &[String], long: &[&str], short: &str) -> bool {
    args.iter().any(|arg| match arg.strip_prefix("--") {
        Some(name) => long.contains(&name.split('=').next().unwrap_or(name)),
        None => arg.starts_with('-') && arg[1..].contains(|c| short.contains(c)),
    })
}

/// Why a `docker`, `podman` or `nerdctl` call, read from its subcommand
/// on, deletes containers, volumes or images for good.
fn containers(words: &[String]) -> Option<&'static str> {
    let (command, rest) = words.split_first()?;
    let next = rest.first().map(String::as_str);
    let removes = |words: &[String]| {
        has_option(words, &["force", "volumes"], "fv")
            .then_some("removes a container that may be running, or its volumes")
    };
    match (command.as_str(), next) {
        ("system", Some("prune")) => {
            Some("system prune deletes every unused container, network and image")
        }
        ("volume", Some("rm" | "remove" | "prune")) => Some("deletes volumes and the data in them"),
        ("container", Some("prune")) => Some("container prune deletes every stopped container"),
        ("container", Some("rm" | "remove")) => removes(rest),
        ("image", Some("prune")) if has_option(rest, &["all"], "a") => {
            Some("image prune --all deletes every image no container uses")
        }
        ("rm", _) => removes(rest),
        ("compose", _) => after_global_options(rest).find_map(compose),
        _ => None,
    }
}

/// Why a `docker compose` call, read from its subcommand on, deletes the
/// volumes, images or containers of a project.
fn compose(words: &[String]) -> Option<&'static str> {
    let (command, rest) = words.split_first()?;
    match command.as_str() {
        "down" if has_option(rest, &["volumes", "rmi"], "v") => {
            Some("compose down deletes the volumes or images of the project")
        }
        "rm" if has_option(rest, &["force", "volumes"], "fv") => {
            Some("compose rm deletes the containers of the project and their volumes")
        }
        _ => None,
    }
}

/// The words of a `git` call from its subcommand on: after git's own
/// options and the values of those that take one.
fn git_subcommand(args: &[String]) -> &[String] {
    const TAKES_VALUE: [&str; 8] = [
        "-C",
        "-c",
        "--git-dir",
        "--work-tree",
        "--namespace",
        "--super-prefix",
        "--config-env",
        "--attr-source",
    ];
    let mut i = 0usize;
    while i < args.len() && args[i].starts_with('-') {
        i += if TAKES_VALUE.contains(&args[i].as_str()) {
            2
        } else {
            1
        };
    }
    args.get(i..).unwrap_or_default()
}

/// What a runner is given to run.
enum Given<'a> {
    /// A string a shell reads where it runs (`ssh host '…'`, `watch …`).
    Text(String),
    /// A program and its arguments, run as they are.
    Words(&'a [String]),
}

/// The command a program carries to where it runs (see
/// `Policy::runs_elsewhere`).
struct Carried<'a> {
    /// The runner, for the reason: `ssh`, `docker exec`.
    runner: String,
    /// Where the command runs, for the reason.
    place: &'static str,
    given: Vec<Given<'a>>,
    /// Where the command starts is known.
    sure: bool,
    /// The words to look through when it is not.
    scan: &'a [String],
}

/// The options of a runner that stand in front of what it runs: the
/// letters that stand alone, the letters whose value follows, and the long
/// options whose value is the next word (`--name=value` is one word).
struct Options {
    flags: &'static str,
    values: &'static str,
    long_values: &'static [&'static str],
}

const SSH: Options = Options {
    flags: "46AaCfGgKkMNnqsTtVvXxYy",
    values: "BbcDEeFIiJLlmOopQRSWw",
    long_values: &[],
};
const MOSH: Options = Options {
    flags: "an46",
    values: "p",
    long_values: &[],
};
const SSHPASS: Options = Options {
    flags: "evhV",
    values: "pfdP",
    long_values: &[],
};
const DOCKER_EXEC: Options = Options {
    flags: "ditT",
    values: "euw",
    long_values: &[
        "--env",
        "--env-file",
        "--user",
        "--workdir",
        "--detach-keys",
        "--index",
    ],
};
const KUBE_EXEC: Options = Options {
    flags: "itqT",
    values: "cnfs",
    long_values: &[
        "--container",
        "--namespace",
        "--filename",
        "--pod-running-timeout",
        "--context",
        "--kubeconfig",
        "--cluster",
        "--user",
        "--server",
        "--token",
        "--as",
        "--request-timeout",
        "--cwd",
        "--env",
        "--group",
        "--mode",
        "--project",
        "--target",
    ],
};
const NSENTER: Options = Options {
    flags: "amuinpUCTrwFZe",
    values: "tSG",
    long_values: &["--target", "--setuid", "--setgid"],
};
const UNSHARE: Options = Options {
    flags: "muinpUCTfrc",
    values: "SGRw",
    long_values: &[
        "--setuid",
        "--setgid",
        "--root",
        "--wd",
        "--map-user",
        "--map-group",
        "--map-users",
        "--map-groups",
        "--propagation",
        "--setgroups",
    ],
};
const SYSTEMD_RUN: Options = Options {
    flags: "tqGdrSP",
    values: "upEMH",
    long_values: &[
        "--unit",
        "--property",
        "--setenv",
        "--machine",
        "--host",
        "--description",
        "--slice",
        "--uid",
        "--gid",
        "--nice",
        "--working-directory",
        "--on-active",
        "--on-boot",
        "--on-startup",
        "--on-unit-active",
        "--on-unit-inactive",
        "--on-calendar",
        "--timer-property",
        "--path-property",
        "--socket-property",
        "--service-type",
    ],
};
const CHROOT: Options = Options {
    flags: "",
    values: "",
    long_values: &["--userspec", "--groups"],
};
const WATCH: Options = Options {
    flags: "bcCdegprtwx",
    values: "nq",
    long_values: &["--interval", "--equexit"],
};
const FLOCK: Options = Options {
    flags: "sxenuoF",
    values: "wEc",
    long_values: &["--wait", "--timeout", "--conflict-exit-code", "--command"],
};
const RUNUSER: Options = Options {
    flags: "lmpPfh",
    values: "ugGswc",
    long_values: &[
        "--user",
        "--group",
        "--supp-group",
        "--shell",
        "--whitelist-environment",
        "--command",
        "--session-command",
    ],
};

/// Where the words after a runner's options start, looking from `from`:
/// the first word that is not an option or the value of one, or the word
/// after `--`. `sure` is cleared for an option that is not known: it may
/// take the next word as its value.
fn after_options(args: &[String], from: usize, options: &Options, sure: &mut bool) -> usize {
    let mut i = from;
    while let Some(arg) = args.get(i) {
        if arg == "--" {
            return i + 1;
        }
        if !arg.starts_with('-') || arg == "-" {
            break;
        }
        i += 1;
        if arg.starts_with("--") {
            if arg.contains('=') {
                // The value is in the word.
            } else if options.long_values.contains(&arg.as_str()) {
                i += 1;
            } else {
                *sure = false;
            }
            continue;
        }
        for (at, letter) in arg.char_indices().skip(1) {
            if options.values.contains(letter) {
                // The value is the rest of the word, or the next word.
                if at + letter.len_utf8() == arg.len() {
                    i += 1;
                }
                break;
            }
            if !options.flags.contains(letter) {
                *sure = false;
            }
        }
    }
    i.min(args.len())
}

/// What `base` with these arguments carries to another machine, a
/// container, another root, a later time or a lock; `None` for a program
/// that carries nothing, and for a call of one that names no command.
fn carried<'a>(base: &str, args: &'a [String]) -> Option<Carried<'a>> {
    const OTHER_SIDE: &str = " on the other side";
    const CONTAINER: &str = " in the container";
    let rest = |from: usize| args.get(from..).unwrap_or_default();
    let mut out = Carried {
        runner: base.to_string(),
        place: "",
        given: Vec::new(),
        sure: true,
        scan: args,
    };
    match base {
        "ssh" | "mosh" => {
            let options = if base == "ssh" { &SSH } else { &MOSH };
            let host = after_options(args, 0, options, &mut out.sure);
            // Options may follow the host as well.
            let start = after_options(args, host + 1, options, &mut out.sure);
            out.place = OTHER_SIDE;
            if start < args.len() {
                out.given.push(if base == "ssh" {
                    // ssh hands its words to the remote shell as one string.
                    Given::Text(args[start..].join(" "))
                } else {
                    Given::Words(&args[start..])
                });
            }
        }
        "sshpass" => {
            let start = after_options(args, 0, &SSHPASS, &mut out.sure);
            out.given.push(Given::Words(rest(start)));
        }
        "ansible" => {
            let call = ansible_call(args);
            if !call.runs(&["shell", "command", "raw"]) {
                return None;
            }
            out.place = if call.as_root {
                " on the other side as root"
            } else {
                OTHER_SIDE
            };
            for text in call.args {
                // Leading `chdir=/srv`, `creates=…` are for the module; the
                // policy reads them as variables set for the command.
                out.given.push(Given::Text(text.to_string()));
                // `cmd='…'` names the command as a parameter.
                if let Some((_, command)) = text.split_once("cmd=") {
                    let command = command.trim().trim_matches(['\'', '"']);
                    out.given.push(Given::Text(command.to_string()));
                }
            }
        }
        "docker" | "podman" | "nerdctl" | "docker-compose" | "podman-compose" => {
            let at = args.iter().position(|a| a == "exec" || a == "run")?;
            out.runner = format!("{base} {}", args[at]);
            out.place = CONTAINER;
            out.scan = rest(at + 1);
            // Options of the program itself in front of it: whether one
            // of them took `exec` for its value is not known.
            out.sure = args[..at]
                .iter()
                .all(|a| a == "compose" || a == "container");
            if args[at] == "run" {
                // Where the image ends and its command starts is not known.
                out.sure = false;
            } else {
                let container = after_options(args, at + 1, &DOCKER_EXEC, &mut out.sure);
                out.given.push(Given::Words(rest(container + 1)));
            }
        }
        "kubectl" | "oc" | "lxc" | "incus" => {
            let at = args.iter().position(|a| a == "exec")?;
            let after = rest(at + 1);
            out.runner = format!("{base} exec");
            out.place = CONTAINER;
            out.scan = after;
            match after.iter().position(|a| a == "--") {
                Some(dashes) => out.given.push(Given::Words(&after[dashes + 1..])),
                None => {
                    // Without `--`: after the pod and the options around it.
                    let pod = after_options(args, at + 1, &KUBE_EXEC, &mut out.sure);
                    let start = after_options(args, pod + 1, &KUBE_EXEC, &mut out.sure);
                    out.given.push(Given::Words(rest(start)));
                    out.sure = false;
                }
            }
        }
        "nsenter" | "unshare" | "systemd-run" => {
            let options = match base {
                "nsenter" => &NSENTER,
                "unshare" => &UNSHARE,
                _ => &SYSTEMD_RUN,
            };
            let start = after_options(args, 0, options, &mut out.sure);
            out.given.push(Given::Words(rest(start)));
        }
        "chroot" => {
            let root = after_options(args, 0, &CHROOT, &mut out.sure);
            out.given.push(Given::Words(rest(root + 1)));
        }
        "watch" => {
            // One string for `sh -c`, or with `-x` the words as they are.
            let words = rest(after_options(args, 0, &WATCH, &mut out.sure));
            if !words.is_empty() {
                out.given.push(Given::Text(words.join(" ")));
                out.given.push(Given::Words(words));
            }
        }
        "flock" | "script" | "runuser" => {
            // `-c '…'`: a string for a shell.
            for command in su_commands(args) {
                out.given.push(Given::Text(command.to_string()));
            }
            if base == "flock" {
                let file = after_options(args, 0, &FLOCK, &mut out.sure);
                let words = rest(file + 1);
                if words.first().is_some_and(|w| !w.starts_with('-')) {
                    out.given.push(Given::Words(words));
                }
            } else if base == "runuser" && args.iter().any(|a| a == "-u" || a.starts_with("--user"))
            {
                let start = after_options(args, 0, &RUNUSER, &mut out.sure);
                out.given.push(Given::Words(rest(start)));
            }
        }
        // Package and project runners: what follows `run` or `exec` is a
        // command, somewhere after options that are not all known.
        "uv" | "uvx" | "poetry" | "pipx" | "npm" | "npx" | "pnpm" | "yarn" | "bun" | "bunx"
        | "cargo" => {
            let at = if matches!(base, "uvx" | "npx" | "bunx") {
                0
            } else {
                let runs = |a: &String| matches!(a.as_str(), "run" | "exec" | "x" | "dlx");
                let at = args.iter().position(runs)?;
                out.runner = format!("{base} {}", args[at]);
                at + 1
            };
            out.sure = false;
            out.scan = rest(at);
        }
        _ => return None,
    }
    Some(out)
}

/// An `ansible` call: the modules it names (the last part of a dotted
/// name), the arguments for them, and whether it runs as another user
/// (`-b`, `--become` …).
struct AnsibleCall<'a> {
    modules: Vec<&'a str>,
    args: Vec<&'a str>,
    as_root: bool,
}

impl AnsibleCall<'_> {
    /// Whether it runs one of these modules; `command` is the one it runs
    /// when none is named.
    fn runs(&self, names: &[&str]) -> bool {
        match self.modules.is_empty() {
            true => names.contains(&"command"),
            false => self.modules.iter().any(|module| names.contains(module)),
        }
    }
}

fn ansible_call(args: &[String]) -> AnsibleCall<'_> {
    // `-m shell`, `-mshell`, `--module-name shell`, `--module-name=shell`:
    // the value, and whether it is the next word.
    fn value<'a>(args: &'a [String], i: usize, short: &str, long: &str) -> Option<(&'a str, bool)> {
        let arg = args[i].as_str();
        if arg == short || arg == long {
            args.get(i + 1).map(|next| (next.as_str(), true))
        } else if let Some(value) = arg.strip_prefix(long) {
            value.strip_prefix('=').map(|value| (value, false))
        } else {
            arg.strip_prefix(short)
                .filter(|_| !arg.starts_with("--"))
                .map(|value| (value, false))
        }
    }
    let mut call = AnsibleCall {
        modules: Vec::new(),
        args: Vec::new(),
        as_root: false,
    };
    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        let module = value(args, i, "-m", "--module-name");
        let module_args = value(args, i, "-a", "--args");
        if let Some((name, _)) = module {
            call.modules.push(name.rsplit('.').next().unwrap_or(name));
        }
        if let Some((text, _)) = module_args {
            call.args.push(text);
        }
        call.as_root |= matches!(arg, "-b" | "-K" | "--become" | "--ask-become-pass")
            || arg.starts_with("--become-");
        // A value is not read as an option itself.
        let next_is_value = module.or(module_args).is_some_and(|(_, next)| next);
        i += if next_is_value { 2 } else { 1 };
    }
    call
}

/// The words of a `gh` or `glab` call that posts something (`gh pr create`,
/// `gh issue comment`, `glab mr note` …) without the text it posts: the
/// values of `--title`, `--body`, `--notes`, `--message`, `--description`
/// and their short forms. These programs show that text to people and do
/// not run it. Every other word, and every other program, is as it was.
fn without_posted_text(base: &str, mut words: Vec<String>) -> Vec<String> {
    let posts = matches!(base, "gh" | "glab")
        && words
            .get(1)
            .is_some_and(|what| POSTS_TO.contains(&what.as_str()));
    if !posts {
        return words;
    }
    let mut text_follows = false;
    words.retain(|word| {
        if std::mem::take(&mut text_follows) {
            return false;
        }
        if let Some((option, _)) = word.split_once('=')
            && POSTED_LONG.contains(&option)
        {
            return false;
        }
        text_follows =
            POSTED_LONG.contains(&word.as_str()) || POSTED_SHORT.contains(&word.as_str());
        true
    });
    words
}

/// What `gh` and `glab` post text to (`gh pr create`, `glab mr note` …).
const POSTS_TO: [&str; 6] = ["pr", "issue", "release", "mr", "discussion", "snippet"];

/// Their options whose value is the text they post.
const POSTED_LONG: [&str; 5] = ["--title", "--body", "--notes", "--message", "--description"];

/// The short forms of those.
const POSTED_SHORT: [&str; 5] = ["-t", "-b", "-n", "-m", "-d"];

/// Whether the word that follows `words` in their command, begun as
/// `word`, is a message the command shows to people and never runs: for
/// `git commit`, `git tag`, `git merge` and `git notes add` the value of
/// `-m` (`-am` too), `--message` and `--message=`; for a `gh` or `glab`
/// call that posts something, the value of an option
/// [`without_posted_text`] leaves out. Only for the command these words
/// start: not behind `sudo`, `env`, a keyword or an assignment.
///
/// Such a word written as `"$(cat <<'EOF' … EOF)"` is the lines of that
/// here-document and nothing else (see `Reader::substituted`): with a
/// quoted word after `<<` the shell expands nothing in them, `cat` prints
/// them, and the program takes them as text. They are read as the same
/// message in plain quotes is.
fn posts_text(words: &[String], word: &str) -> bool {
    let Some((program, args)) = words.split_first() else {
        return false;
    };
    match program.rsplit('/').next().unwrap_or(program) {
        "git" => {
            let options = match git_subcommand(args) {
                [what, options @ ..] if matches!(what.as_str(), "commit" | "tag" | "merge") => {
                    options
                }
                [what, add, options @ ..] if what == "notes" && add == "add" => options,
                _ => return false,
            };
            // `-m`, and `-am`, `-sm`: short options written as one.
            let short = |option: &str| {
                option.strip_prefix('-').is_some_and(|letters| {
                    letters.ends_with('m') && letters.chars().all(|c| c.is_ascii_alphabetic())
                })
            };
            match word {
                "" => options
                    .last()
                    .is_some_and(|option| option == "--message" || short(option)),
                _ => word == "--message=",
            }
        }
        "gh" | "glab" => {
            let options = match args {
                [what, options @ ..] if POSTS_TO.contains(&what.as_str()) => options,
                _ => return false,
            };
            match word {
                "" => options.last().is_some_and(|option| {
                    POSTED_LONG.contains(&option.as_str())
                        || POSTED_SHORT.contains(&option.as_str())
                }),
                _ => word
                    .strip_suffix('=')
                    .is_some_and(|option| POSTED_LONG.contains(&option)),
            }
        }
        _ => false,
    }
}

/// Whether `git` reads its message from its input: `git commit -F -`,
/// `git tag --file=-`. The lines of a here-document it is given are that
/// message (see [`Heredoc::message`]).
fn message_from_input(program: &str, args: &[String]) -> bool {
    if program.rsplit('/').next().unwrap_or(program) != "git" {
        return false;
    }
    let [what, options @ ..] = git_subcommand(args) else {
        return false;
    };
    matches!(what.as_str(), "commit" | "tag")
        && (options.iter().any(|option| option == "--file=-")
            || options
                .windows(2)
                .any(|pair| matches!(pair[0].as_str(), "-F" | "--file") && pair[1] == "-"))
}

/// A program name the shell works out when the command runs: a variable,
/// a substitution, a pattern for file names (`/bin/r?`, `r[m]`) or a
/// sequence in braces (`r{m..m}`). `[` and `[[` are the test commands.
fn is_computed(base: &str) -> bool {
    base.contains(['$', '`', '?', '*'])
        || (base.len() > 2 && base.contains('[') && base.contains(']'))
        || (base.contains('{') && base.contains('}'))
}

/// What the arguments of a program read like when its name is not known:
/// those of a recursive or forced delete or change (`-rf x`, `-R 755 x`,
/// `--force x`), or what makes `find`, `git` or `dd` dangerous (`-delete`,
/// `reset --hard`, `push --force`, `of=…`). `None` for anything else.
fn looks_destructive(args: &[String]) -> Option<&'static str> {
    // `-r`, `-R`, `-rf`, `-fr`, `-Rv` …: only letters that `rm`, `chmod`
    // and `chown` take, one of them the recursive one.
    let deletes = |arg: &String| {
        arg == "--recursive"
            || arg == "--force"
            || (arg.len() > 1
                && arg.starts_with('-')
                && !arg.starts_with("--")
                && arg[1..].contains(['r', 'R'])
                && arg[1..].chars().all(|c| "rRfivdIch".contains(c)))
    };
    if args.iter().any(deletes) && args.iter().any(|arg| !arg.starts_with('-')) {
        return Some("recursive or forced delete or change");
    }
    ["find", "git", "dd"]
        .into_iter()
        .find_map(|program| dangerous(program, args))
}

/// The words of a command after the first simple list in braces of each is
/// expanded (`{rm,-rf,x}` is `rm -rf x`, `/bin/{rm,-rf}` is `/bin/rm
/// /bin/-rf`); `None` when no word has one. `${…}` is a variable, not a
/// list. Lists inside lists are left for the next reading.
fn brace_expanded(program: &str, args: &[String]) -> Option<Vec<String>> {
    fn forms(word: &str) -> Option<Vec<String>> {
        let mut from = 0usize;
        while let Some(open) = word[from..].find('{').map(|at| at + from) {
            from = open + 1;
            if word[..open].ends_with('$') {
                continue;
            }
            let close = word[from..].find('}')? + from;
            let list = &word[from..close];
            if list.contains('{') || !list.contains(',') {
                continue;
            }
            let (before, after) = (&word[..open], &word[close + 1..]);
            return Some(
                list.split(',')
                    .map(|part| format!("{before}{part}{after}"))
                    .filter(|form| !form.is_empty())
                    .collect(),
            );
        }
        None
    }
    let mut changed = false;
    let mut words = Vec::with_capacity(args.len() + 1);
    for word in std::iter::once(program).chain(args.iter().map(String::as_str)) {
        match forms(word) {
            Some(expanded) => {
                changed = true;
                words.extend(expanded);
            }
            None => words.push(word.to_string()),
        }
    }
    // More words than a person writes: not read as a command.
    (changed && words.len() <= 256).then_some(words)
}

/// For an interpreter this policy reads code of (`python`, `python3.12`,
/// `perl`, `ruby`, `node`, `php`): the option letters and the long options
/// that are followed by code. `None` for any other program.
fn interpreter_options(base: &str) -> Option<(&'static str, &'static [&'static str])> {
    let python = base
        .strip_prefix("python")
        .is_some_and(|version| version.chars().all(|c| c.is_ascii_digit() || c == '.'));
    match base {
        _ if python => Some(("c", &[])),
        "perl" => Some(("eE", &[])),
        "ruby" => Some(("e", &[])),
        "node" | "nodejs" => Some(("ep", &["--eval", "--print"])),
        "php" => Some(("r", &[])),
        _ => None,
    }
}

/// The code an interpreter is given on its command line: `python -c`,
/// `perl -e`/`-E`, `ruby -e`, `node -e`/`-p`/`--eval`/`--print`, `php -r`.
fn one_liners<'a>(base: &str, args: &'a [String]) -> Vec<&'a str> {
    let Some((letters, long)) = interpreter_options(base) else {
        return Vec::new();
    };
    let mut codes = Vec::new();
    for (i, arg) in args.iter().enumerate() {
        if let Some((option, code)) = arg.split_once('=')
            && long.contains(&option)
        {
            codes.push(code);
        } else if long.contains(&arg.as_str()) {
            codes.extend(args.get(i + 1).map(String::as_str));
        } else if arg.starts_with('-') && !arg.starts_with("--") {
            // `-c CODE`, `-Ic CODE`, `-ne CODE`; `-eCODE` in one word.
            if arg.ends_with(|c| letters.contains(c)) {
                codes.extend(args.get(i + 1).map(String::as_str));
            }
            let mut rest = arg[1..].chars();
            if rest.next().is_some_and(|c| letters.contains(c)) && !rest.as_str().is_empty() {
                codes.push(rest.as_str());
            }
        }
    }
    codes
}

/// The strings in a piece of code: what stands between `'`, `"` or
/// backticks, with backslash escapes taken as the character they escape.
fn quoted_strings(code: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut chars = code.chars();
    while let Some(quote) = chars.next() {
        if !matches!(quote, '\'' | '"' | '`') {
            continue;
        }
        let mut text = String::new();
        while let Some(c) = chars.next() {
            match c {
                _ if c == quote => break,
                '\\' => text.extend(chars.next()),
                _ => text.push(c),
            }
        }
        if !text.is_empty() {
            out.push(text);
        }
    }
    out
}

/// The variables a simple command sets for the rest of the line (`a=rm`,
/// `export A=1 B=2`, `then a=rm`), each with its value when that is
/// written out and `None` when the shell computes it. Nothing for
/// variables set for one command only (`A=1 cmd`).
fn assignments(program: &str, args: &[String]) -> Vec<(String, Option<String>)> {
    let mut words = std::iter::once(program)
        .chain(args.iter().map(String::as_str))
        .map(|word| word.trim_start_matches('('))
        .skip_while(|word| word.is_empty() || KEYWORDS.contains(word))
        .peekable();
    if words.peek().is_some_and(|word| {
        matches!(
            *word,
            "export" | "declare" | "local" | "readonly" | "typeset"
        )
    }) {
        words.next();
        while words.peek().is_some_and(|word| word.starts_with('-')) {
            words.next();
        }
    }
    let mut out = Vec::new();
    for word in words {
        let Some((name, value)) = word.split_once('=').filter(|_| is_assignment(word)) else {
            return Vec::new();
        };
        let computed = name.ends_with('+') || value.contains(['$', '`']);
        out.push((
            name.trim_end_matches('+').to_string(),
            (!computed).then(|| value.to_string()),
        ));
    }
    out
}

/// The words of a command with `$NAME` and `${NAME}` replaced by what the
/// line assigned to them (`a=rm; $a -rf x` is `rm -rf x`); `None` when it
/// uses none of them. A value with spaces in it is several words where it
/// is the program (`RM="rm -rf"; $RM x`).
fn with_assigned(
    program: &str,
    args: &[String],
    assigned: &[(String, String)],
) -> Option<Vec<String>> {
    fn replaced(word: &str, assigned: &[(String, String)]) -> Option<String> {
        let mut out = String::with_capacity(word.len());
        let mut changed = false;
        let mut rest = word;
        while let Some(at) = rest.find('$') {
            out.push_str(&rest[..at]);
            let after = &rest[at + 1..];
            // `${NAME}` or `$NAME`, and how much of the word it takes.
            let (name, len) = match after.strip_prefix('{') {
                Some(braced) => match braced.find('}') {
                    Some(end) => (&braced[..end], end + 2),
                    None => ("", 0),
                },
                None => {
                    let end = after
                        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                        .unwrap_or(after.len());
                    (&after[..end], end)
                }
            };
            match assigned.iter().find(|(known, _)| known == name) {
                Some((_, value)) => {
                    out.push_str(value);
                    changed = true;
                    rest = &after[len..];
                }
                None => {
                    out.push('$');
                    rest = after;
                }
            }
        }
        out.push_str(rest);
        changed.then_some(out)
    }
    if assigned.is_empty() {
        return None;
    }
    let mut changed = false;
    let mut words = Vec::with_capacity(args.len() + 1);
    match replaced(program, assigned) {
        Some(value) => {
            changed = true;
            words.extend(value.split_whitespace().map(str::to_string));
        }
        None => words.push(program.to_string()),
    }
    for arg in args {
        let value = replaced(arg, assigned);
        changed |= value.is_some();
        words.push(value.unwrap_or_else(|| arg.clone()));
    }
    changed.then_some(words)
}

/// Shell words that are syntax in front of a command, not a program.
const KEYWORDS: [&str; 9] = [
    "if", "then", "else", "elif", "do", "while", "until", "!", "{",
];

/// `NAME=value` (or `NAME+=value`) in front of a command.
fn is_assignment(word: &str) -> bool {
    let Some((name, _)) = word.split_once('=') else {
        return false;
    };
    let name = name.strip_suffix('+').unwrap_or(name);
    let mut chars = name.chars();
    chars
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// The words of a simple command read once more, when that changes them:
/// a backslash left in a word taken as an escape (the tokenizer has
/// removed those outside quotes; one that stood in quotes, or was itself
/// escaped, is still there, and another shell may yet read it), and the
/// `)` that ends a subshell taken off the last word (`rm -rf /)` deletes
/// `/`; a descriptor number before a redirect may follow it).
fn as_the_shell_reads(program: &str, args: &[String]) -> Option<Vec<String>> {
    let mut words: Vec<String> = std::iter::once(program)
        .chain(args.iter().map(String::as_str))
        .map(|word| {
            // A backslash alone (a line continuation, `\;`) stays: it is
            // not an empty argument.
            let plain = oscar_self::unescape(word);
            if plain.is_empty() {
                word.to_string()
            } else {
                plain
            }
        })
        .collect();
    let mut end = words.len();
    if end > 1 && words[end - 1].chars().all(|c| c.is_ascii_digit()) {
        end -= 1;
    }
    while end > 0 && words[end - 1].ends_with(')') && !words[end - 1].contains('(') {
        let closed = words[end - 1].trim_end_matches(')').to_string();
        if closed.is_empty() {
            words.remove(end - 1);
            end -= 1;
        } else {
            words[end - 1] = closed;
            break;
        }
    }
    let same = words.len() == args.len() + 1
        && words[0] == program
        && words[1..].iter().zip(args).all(|(a, b)| a == b);
    (!same).then_some(words)
}

/// How the words of a command are read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct Reading {
    /// An unknown program in front of what reads like a dangerous command
    /// is dangerous too (see `Policy::hidden_danger`). Off for text that is
    /// one argument of an unknown program: prose that mentions a command
    /// is not that command, so only what it is known to run counts.
    scan: bool,
    /// A wrapper around these words (`env`, `timeout`, `sudo` …) looks for
    /// a hidden danger in all of them itself, so it is not looked for
    /// again at every command it wraps. Text that is judged on its own
    /// (`sh -c '…'`) is never covered.
    covered: bool,
    /// Take the command of `sudo` to start where this policy took it to
    /// start before it knew every option (see `escalated_command_start`).
    sudo_as_before: bool,
    /// The text is the body of a substitution: what it prints is used by
    /// the command around it (`sh -c "$(cat <<EOF …)"`), so a
    /// here-document it prints is not only text.
    captured: bool,
    /// How many commands these words are inside of (`sh -c`, `eval`, a
    /// substitution, a wrapper): see [`MAX_DEPTH`].
    depth: u8,
}

/// How deep commands inside commands are read (`eval eval …`, `$( $( … ))`,
/// `env env …`). Deeper than a person writes, and each level takes stack:
/// such a line is dangerous as it stands.
const MAX_DEPTH: u8 = 40;

thread_local! {
    /// The characters read so far for the command being evaluated: every
    /// substitution, `sh -c` string and quoted word that may be a command
    /// is read as a line of its own, once for every way its line is read.
    static SPENT: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    /// How many may be read for it: many times its length. A line that
    /// takes more is nested in more ways than a person writes, and is
    /// dangerous as it stands.
    static LIMIT: std::cell::Cell<u64> = const { std::cell::Cell::new(u64::MAX) };
    /// What the texts inside the command being evaluated were judged to
    /// be, each as it was read. A line is read in up to three ways and by
    /// two shells, and each reading finds the same substitutions: without
    /// this, every level of nesting would multiply the work.
    static JUDGED: std::cell::RefCell<std::collections::HashMap<(String, Reading), Verdict>> =
        std::cell::RefCell::new(std::collections::HashMap::new());
    /// What the simple commands of the command being evaluated were judged
    /// to be (program, arguments, how they were read): each reading of a
    /// line finds the same commands again, and each is judged once.
    static CLASSIFIED: std::cell::RefCell<std::collections::HashMap<Words, Verdict>> =
        std::cell::RefCell::new(std::collections::HashMap::new());
    /// Which texts inside the command being evaluated read a secret store
    /// (the text, and whether it is the body of a substitution).
    static STORE_READS: std::cell::RefCell<std::collections::HashMap<(String, bool), Found>> =
        std::cell::RefCell::new(std::collections::HashMap::new());
}

/// A simple command as it was judged: its program, its arguments, and how
/// they were read.
type Words = (String, Vec<String>, Reading);

/// Whether a text reads a secret store, and which.
type Found = Option<reads::StoreRead>;

/// Start counting for a command of `len` bytes, or stop (`None`).
fn budget(len: Option<usize>) {
    SPENT.with(|spent| spent.set(0));
    LIMIT.with(|limit| limit.set(len.map_or(u64::MAX, |len| 200_000 + 64 * len as u64)));
    JUDGED.with(|judged| judged.borrow_mut().clear());
    CLASSIFIED.with(|known| known.borrow_mut().clear());
    STORE_READS.with(|known| known.borrow_mut().clear());
    oscar_self::forget();
}

/// Whether a command is being evaluated: what is found out about the
/// texts in it is kept until it is judged (see [`budget`]).
pub(crate) fn evaluating() -> bool {
    LIMIT.with(std::cell::Cell::get) != u64::MAX
}

/// Count `chars` more characters read.
fn spend(chars: usize) {
    SPENT.with(|spent| spent.set(spent.get().saturating_add(chars as u64)));
}

/// More was read for the command than may be.
fn overspent() -> bool {
    SPENT.with(std::cell::Cell::get) > LIMIT.with(std::cell::Cell::get)
}

/// What is said of a line that is nested deeper, or in more ways, than
/// this policy reads.
const TOO_DEEP: &str = "commands nested deeper than this policy reads";

impl Reading {
    const FULL: Self = Self {
        scan: true,
        covered: false,
        sudo_as_before: false,
        captured: false,
        depth: 0,
    };
    const KNOWN: Self = Self {
        scan: false,
        covered: false,
        sudo_as_before: false,
        captured: false,
        depth: 0,
    };

    /// One command further in; `None` when that is deeper than this
    /// policy reads.
    fn deeper(self) -> Option<Self> {
        (self.depth < MAX_DEPTH).then_some(Self {
            depth: self.depth + 1,
            ..self
        })
    }

    /// Whether to look for a hidden danger behind an unknown program here.
    fn scans(self) -> bool {
        self.scan && !self.covered
    }

    /// For the command a wrapper runs, when the wrapper scans its words.
    fn covered(self) -> Self {
        Self {
            covered: true,
            ..self
        }
    }
}

/// The stricter of two readings of the same words. Equally dangerous ones
/// are for a session only when both are.
fn stricter(a: Verdict, b: Verdict) -> Verdict {
    if b.tier > a.tier {
        return b;
    }
    let session = a.session && (b.tier < a.tier || b.session);
    a.for_a_session(session)
}

/// A word that runs what follows it as another user: nothing next to it is
/// allowed for a session, wherever in the command it stands (`xargs ssh
/// host sudo rm`). A path only counts when it is absolute
/// (`/usr/bin/sudo`), so a folder named `su` under the workspace is a
/// folder.
fn escalates(word: &str) -> bool {
    let word = oscar_self::unescape(word);
    let word = word.trim_start_matches(['(', '{']);
    if word.contains('/') && !word.starts_with('/') {
        return false;
    }
    matches!(
        word.rsplit('/').next().unwrap_or(word),
        "sudo" | "su" | "doas" | "pkexec" | "runuser"
    )
}

/// The text of a command leaves what it works on to something else: a
/// variable, a command or process substitution. The same text is then
/// another command the next time, so it is never allowed for a session.
fn decided_elsewhere(command: &str) -> bool {
    command.contains('$')
        || command.contains('`')
        || command.contains("<(")
        || command.contains(">(")
}

/// `xargs -a file` / `--arg-file`: what it runs the command on is in a
/// file, not in the command.
fn xargs_reads_a_file(args: &[String]) -> bool {
    args.iter().any(|a| {
        a.starts_with("--arg-file")
            || (a.starts_with('-') && !a.starts_with("--") && a[1..].contains('a'))
    })
}

/// Options of `sudo` whose value is the next word, as this policy always
/// knew them.
const SUDO_VALUE_OPTIONS: [&str; 10] = [
    "-u", "-g", "-C", "-h", "-p", "-r", "-t", "-U", "--user", "--group",
];

/// The rest of them. Before these were known, their value was taken for
/// the command (`sudo -D /tmp rm -rf x` was `/tmp …`).
const SUDO_MORE_VALUE_OPTIONS: [&str; 12] = [
    "-D",
    "-R",
    "-T",
    "--close-from",
    "--host",
    "--prompt",
    "--role",
    "--type",
    "--other-user",
    "--chdir",
    "--chroot",
    "--command-timeout",
];

/// Whether the command of a `sudo` in these words started elsewhere for
/// this policy before it knew [`SUDO_MORE_VALUE_OPTIONS`] and `--`.
fn sudo_was_read_otherwise(program: &str, args: &[String]) -> bool {
    let is_sudo = |word: &str| {
        matches!(
            word.trim_start_matches('\\').rsplit('/').next(),
            Some("sudo" | "su" | "doas")
        )
    };
    (is_sudo(program) || args.iter().any(|a| is_sudo(a)))
        && args
            .iter()
            .any(|a| a == "--" || SUDO_MORE_VALUE_OPTIONS.contains(&a.as_str()))
}

/// Where the command of `sudo`, `doas` or `su` starts in its arguments:
/// after the options and the values of those that take one, `--`, and the
/// variables set for the command (`sudo -u www FOO=1 cmd`). `as_before`:
/// where this policy took it to start before it knew those (fewer options
/// with a value, no variables).
fn escalated_command_start(args: &[String], as_before: bool) -> Option<usize> {
    let mut i = 0usize;
    while i < args.len() && args[i].starts_with('-') {
        if args[i] == "--" && !as_before {
            i += 1;
            break;
        }
        let arg = args[i].as_str();
        let takes_value = SUDO_VALUE_OPTIONS.contains(&arg)
            || (!as_before && SUDO_MORE_VALUE_OPTIONS.contains(&arg));
        i += if takes_value { 2 } else { 1 };
    }
    while !as_before && i < args.len() && is_assignment(&args[i]) {
        i += 1;
    }
    (i < args.len()).then_some(i)
}

/// The commands `su` is given as one word: `-c CMD`, `--command=CMD`,
/// `-lc CMD`. The first and the last one given: which of several runs
/// depends on the `su`, and any between them is neither.
fn su_commands(args: &[String]) -> Vec<&str> {
    fn command(args: &[String], i: usize) -> Option<&str> {
        let arg = &args[i];
        if let Some(command) = arg
            .strip_prefix("--command=")
            .or_else(|| arg.strip_prefix("--session-command="))
        {
            Some(command)
        } else if arg == "--command"
            || arg == "--session-command"
            || (arg.starts_with('-') && !arg.starts_with("--") && arg.ends_with('c'))
        {
            args.get(i + 1).map(String::as_str)
        } else {
            None
        }
    }
    let first = (0..args.len()).find_map(|i| command(args, i));
    let last = (0..args.len()).rev().find_map(|i| command(args, i));
    let mut commands: Vec<&str> = first.into_iter().chain(last).collect();
    commands.dedup();
    commands
}

fn is_fd_dup(target: &str) -> bool {
    let t = target.trim();
    let Some(rest) = t.strip_prefix('&') else {
        return false;
    };
    !rest.is_empty() && (rest == "-" || rest.chars().all(|c| c.is_ascii_digit()))
}

fn is_duration(arg: &str) -> bool {
    let trimmed = arg.trim_end_matches(['s', 'm', 'h', 'd']);
    !trimmed.is_empty() && trimmed.chars().all(|c| c.is_ascii_digit())
}

fn sed_script_executes(args: &[String]) -> bool {
    for arg in args {
        if arg.starts_with('-') {
            continue;
        }
        for part in arg.split(';') {
            let trimmed = part.trim_start_matches(|c: char| {
                c.is_ascii_digit() || c == ',' || c == '$' || c == ' ' || c == '!'
            });
            if trimmed.starts_with('e') || trimmed.starts_with('w') {
                return true;
            }
        }
        if arg.starts_with('s')
            && let Some(flags) = arg.rsplit('/').next()
            && (flags.contains('e') || flags.contains('w'))
        {
            return true;
        }
    }
    false
}

/// What a human is asked to approve. `detail` is the complete command or
/// arguments, verbatim (renderers escape it for their channel). `phrase` never
/// contains model text.
#[derive(Debug, Clone)]
pub struct Prompt {
    pub tool: String,
    pub phrase: String,
    pub detail: String,
    /// 0 for the main agent, 1 for a task helper, 2 for its helper, and so on.
    pub depth: u8,
    /// `Tier::Confirm`: a human must answer; auto mode does not approve it.
    pub dangerous: bool,
    /// The folder the call runs in (the workspace of the agent or helper
    /// that makes it), set where the call is authorized. A grant "for this
    /// session" for a command is for that command in that folder: the same
    /// words in a helper's worktree, or after the workspace changed, are
    /// another command. `None`: not known (a dangerous command then has no
    /// session grant).
    pub workspace: Option<String>,
}

/// A denial reason. Deliberately has no `Display`: it may contain model text
/// and must never be printed to a terminal by accident.
#[derive(Debug, Clone)]
pub struct Reason(pub String);

#[derive(Debug, Clone)]
pub enum Gate {
    Allow,
    Deny(Reason),
    Ask(Prompt),
}

/// The one policy decision for a tool call. `oscar_core::gate` is the only
/// caller: the agent loop, scripts and helpers all reach it through there.
pub fn gate(tool: &str, args: &serde_json::Value, needs_approval: bool) -> Gate {
    gate_with(tool, args, needs_approval, &PathGuard::process_default())
}

/// A word for a shell command line: as is when plain, else single-quoted.
pub fn shell_word(word: &str) -> String {
    if !word.is_empty()
        && word
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "/._-+:@%,=".contains(c))
    {
        word.to_string()
    } else {
        format!("'{}'", word.replace('\'', "'\\''"))
    }
}

/// [`gate`] with the credential locations of the agent making the call. A
/// call under another name for a tool (`terminal`, `delegate_task` …) is
/// judged as that tool.
pub fn gate_with(
    tool: &str,
    args: &serde_json::Value,
    needs_approval: bool,
    guard: &PathGuard,
) -> Gate {
    if aliases::is_alias(tool) {
        let canonical = aliases::canonical(tool).into_owned();
        let args = aliases::translate_args(tool, args);
        return gate_with(&canonical, &args, needs_approval, guard);
    }
    if tool == "bash" {
        let command = args.get("command").and_then(|v| v.as_str()).unwrap_or("");
        if command.is_empty() {
            return Gate::Ask(Prompt {
                tool: tool.to_string(),
                phrase: "shell command requires approval".into(),
                detail: args.to_string(),
                depth: 0,
                dangerous: false,
                workspace: None,
            });
        }
        // A command run in another folder is shown as what it amounts to.
        let workdir = args
            .get("workdir")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|w| !w.is_empty() && *w != ".");
        if let Some(dir) = workdir
            && let Some(kind) = guard.word_credential(dir)
        {
            return Gate::Deny(Reason(format!(
                "workdir {dir} is {kind}: commands do not run there"
            )));
        }
        let detail = match workdir {
            Some(dir) => format!("cd {} && {command}", shell_word(dir)),
            None => command.to_string(),
        };
        let verdict = Policy::default()
            .with_guard(guard.clone())
            .evaluate_from(command, workdir);
        return match verdict.tier {
            Tier::Allow => Gate::Allow,
            Tier::Deny => Gate::Deny(Reason(verdict.reason)),
            Tier::Ask => Gate::Ask(Prompt {
                tool: tool.to_string(),
                phrase: "shell command requires approval".into(),
                detail,
                depth: 0,
                dangerous: false,
                workspace: None,
            }),
            Tier::Confirm => Gate::Ask(Prompt {
                tool: tool.to_string(),
                // The reason says which it is: one a human may allow for
                // a session, or one that asks every time.
                phrase: format!(
                    "dangerous: {}{MUST_APPROVE}{}",
                    verdict.reason,
                    if verdict.session { "" } else { EVERY_TIME }
                ),
                detail,
                depth: 0,
                dangerous: true,
                workspace: None,
            }),
        };
    }

    // A file tool naming a credential location outright is refused before
    // anyone is asked (the tool checks the real path again).
    if matches!(tool, "write_file" | "edit_file")
        && let Some(path) = args.get("path").and_then(|v| v.as_str())
        && let Some(kind) = guard.word_credential(path)
        && (path.starts_with('/') || path.starts_with('~') || path.starts_with('$'))
    {
        return Gate::Deny(Reason(format!(
            "{path} is {kind}: tools never write credential files"
        )));
    }

    if tool == "skill_manage" {
        return skill_manage_gate(args);
    }

    // Input sent to a background process can drive a shell, so it is
    // judged like a command: refused or dangerous input stays refused or
    // asks a human every time; anything else asks. Reading, waiting and
    // stopping one's own processes do not.
    if tool == "process_manage" {
        let action = args.get("action").and_then(|v| v.as_str()).unwrap_or("");
        if !matches!(action, "write" | "submit") {
            return Gate::Allow;
        }
        let data = args.get("data").and_then(|v| v.as_str()).unwrap_or("");
        let target = args
            .get("process_id")
            .and_then(|v| v.as_str())
            .unwrap_or("?");
        let verdict = Policy::default().with_guard(guard.clone()).evaluate(data);
        return match verdict.tier {
            Tier::Deny => Gate::Deny(Reason(verdict.reason)),
            Tier::Confirm => Gate::Ask(Prompt {
                tool: tool.to_string(),
                phrase: format!(
                    "dangerous input for background process {target}: {} — a human must approve",
                    verdict.reason
                ),
                detail: data.to_string(),
                depth: 0,
                dangerous: true,
                workspace: None,
            }),
            Tier::Allow | Tier::Ask => Gate::Ask(Prompt {
                tool: tool.to_string(),
                phrase: format!("send input to background process {target}"),
                detail: data.to_string(),
                depth: 0,
                dangerous: false,
                workspace: None,
            }),
        };
    }

    if tool == "browser_vault" {
        return vault_gate(args);
    }

    if tool == "cronjob" {
        return cronjob_gate(args);
    }

    if tool == "send_message" {
        return send_message_gate(args);
    }

    if tool == "vision_analyze" {
        return vision_gate(args);
    }

    if needs_approval {
        // A script is judged by reading it: show its code as written, not
        // escaped inside JSON. The calls it makes are each gated again.
        let script = (tool == "execute_code")
            .then(|| args.get("code").and_then(|c| c.as_str()))
            .flatten();
        // A multi-file patch is read the same way: as the patch text.
        let patch = (tool == "patch")
            .then(|| args.get("patch").and_then(|c| c.as_str()))
            .flatten();
        Gate::Ask(Prompt {
            tool: tool.to_string(),
            phrase: match script {
                Some(_) => "execute_code requires approval; each tool call the script makes \
                            is approved on its own"
                    .to_string(),
                None => format!("{tool} requires approval"),
            },
            detail: script
                .or(patch)
                .map(str::to_string)
                .unwrap_or_else(|| args.to_string()),
            depth: 0,
            dangerous: false,
            workspace: None,
        })
    } else {
        Gate::Allow
    }
}

/// The credential vault (`browser_vault`). Listing shows no secret and runs
/// freely. Filling a login into the page, entering a 2FA code and saving a
/// login ask; the detail names the action, the login and the site, and
/// "allow for this session" covers exactly that (see [`SessionAllows`]), never
/// another login or another site.
fn vault_gate(args: &serde_json::Value) -> Gate {
    let text = |key: &str| {
        args.get(key)
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
    };
    let action = text("action").unwrap_or("");
    let site = text("origin");
    let ask = |phrase: &str, detail: String| {
        Gate::Ask(Prompt {
            tool: "browser_vault".into(),
            phrase: phrase.into(),
            detail,
            depth: 0,
            dangerous: false,
            workspace: None,
        })
    };
    match action {
        "list" => Gate::Allow,
        "fill" | "enter_code" => {
            let Some(handle) = text("handle") else {
                return Gate::Deny(Reason(format!(
                    "browser_vault {action} needs the `handle` of a saved login (see action list)"
                )));
            };
            let phrase = if action == "fill" {
                "fill a saved login into the browser page (the password stays hidden from the model)"
            } else {
                "enter a 2FA code from a saved login into the browser page (the code stays hidden \
                 from the model)"
            };
            ask(
                phrase,
                format!(
                    "action: {action}\nlogin: {handle}\nsite: {}",
                    site.unwrap_or("the login's saved site")
                ),
            )
        }
        "save_login" => ask(
            "ask you to type a login for this site and save it in the vault",
            format!(
                "action: save_login\nsite: {}",
                site.unwrap_or("the current page's site")
            ),
        ),
        // A payment card is money: every fill asks a human, in every mode,
        // and is never remembered for the session.
        "fill_card" => match text("handle") {
            None => Gate::Deny(Reason(
                "browser_vault fill_card needs the `handle` of a saved card (see action list)"
                    .into(),
            )),
            Some(handle) => Gate::Ask(Prompt {
                tool: "browser_vault".into(),
                phrase: "fill a saved payment card into the browser page (the card number stays \
                         hidden from the model; nothing is submitted)"
                    .into(),
                detail: format!(
                    "action: fill_card\ncard: {handle}\nsite: {}",
                    site.unwrap_or("the card's saved sites")
                ),
                depth: 0,
                dangerous: true,
                workspace: None,
            }),
        },
        "fill_address" => match text("handle") {
            None => Gate::Deny(Reason(
                "browser_vault fill_address needs the `handle` of a saved address (see action \
                 list)"
                    .into(),
            )),
            Some(handle) => ask(
                "fill a saved address into the browser page",
                format!(
                    "action: fill_address\naddress: {handle}\nsite: {}",
                    site.unwrap_or("the address's saved sites")
                ),
            ),
        },
        _ => ask("browser_vault requires approval", args.to_string()),
    }
}

/// The user's own skills (`skill_manage`): every change asks, like a file
/// write, and the human sees which skill, which file and the new text.
fn skill_manage_gate(args: &serde_json::Value) -> Gate {
    let text = |key: &str| {
        args.get(key)
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
    };
    let action = text("action").unwrap_or("");
    let phrase = match action {
        "create" => "create a new skill in your skill folder",
        "edit" => "rewrite one of your skills",
        "patch" => "change text in one of your skills",
        "delete" => "delete one of your skills (it is moved to the skill archive)",
        "write_file" => "write a file inside one of your skills",
        "remove_file" => "remove a file from one of your skills",
        _ => "skill_manage requires approval",
    };
    let mut detail = format!("action: {action}");
    for key in ["name", "file"] {
        if let Some(value) = text(key) {
            detail.push_str(&format!("\n{key}: {value}"));
        }
    }
    for key in ["old", "new", "content"] {
        if let Some(value) = args.get(key).and_then(|v| v.as_str()) {
            detail.push_str(&format!("\n{key}:\n{value}"));
        }
    }
    Gate::Ask(Prompt {
        tool: "skill_manage".into(),
        phrase: phrase.into(),
        detail,
        depth: 0,
        dangerous: false,
        workspace: None,
    })
}

/// Scheduled jobs (`cronjob`). Listing runs freely. Everything else asks:
/// a job runs later with nobody watching, so the human sees what it will
/// do (the prompt), when (the schedule) and where its result goes.
fn cronjob_gate(args: &serde_json::Value) -> Gate {
    let text = |key: &str| {
        args.get(key)
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
    };
    let action = text("action").unwrap_or("");
    if action == "list" {
        return Gate::Allow;
    }
    let phrase = match action {
        "create" => "schedule a job that runs unattended, later and repeatedly",
        "update" => "change a scheduled job",
        "remove" => "remove a scheduled job",
        "run" => "run a scheduled job now, unattended",
        "pause" => "pause a scheduled job",
        "resume" => "resume a scheduled job",
        _ => "cronjob requires approval",
    };
    let mut detail = format!("action: {action}");
    for key in [
        "job_id",
        "name",
        "schedule",
        "deliver",
        "model",
        "reasoning",
        "workdir",
        "timezone",
        "toolsets",
        "context_from",
    ] {
        if let Some(value) = text(key) {
            detail.push_str(&format!("\n{key}: {value}"));
        }
    }
    for key in ["repeat", "catch_up", "skills", "grace_minutes", "wrap"] {
        if let Some(value) = args.get(key).filter(|v| !v.is_null()) {
            detail.push_str(&format!("\n{key}: {value}"));
        }
    }
    // Commands that will run unattended are shown in full, as written.
    for key in ["check", "script"] {
        if let Some(command) = text(key) {
            detail.push_str(&format!(
                "\n{key} (a shell command run unattended):\n{command}"
            ));
        }
    }
    if let Some(prompt) = text("prompt") {
        detail.push_str(&format!("\nprompt:\n{prompt}"));
    }
    Gate::Ask(Prompt {
        tool: "cronjob".into(),
        phrase: phrase.into(),
        detail,
        depth: 0,
        dangerous: false,
        workspace: None,
    })
}

/// `vision_analyze`: a local file or a `data:` URL is only read and runs
/// freely; an http(s) address is a request to wherever the model points, and
/// the address itself can carry data away, so it asks like `web_fetch` (the
/// fetch makes the same address checks).
fn vision_gate(args: &serde_json::Value) -> Gate {
    let source = args
        .get("image_url")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .unwrap_or("");
    if !fetches_url(source) {
        return Gate::Allow;
    }
    Gate::Ask(Prompt {
        tool: "vision_analyze".into(),
        phrase: "vision_analyze fetches an image from the web".into(),
        detail: format!("image_url: {source}"),
        depth: 0,
        dangerous: false,
        workspace: None,
    })
}

/// Whether a tool's source argument is a network address rather than a
/// file or inline data: http(s), any case, or a scheme-relative `//host`.
pub fn fetches_url(source: &str) -> bool {
    let lower = source.trim().to_ascii_lowercase();
    lower.starts_with("http://") || lower.starts_with("https://") || lower.starts_with("//")
}

/// The target of a `send_message` call as the prompt's first line names
/// it, so "allow for this session" covers that chat and no other.
fn send_message_target(args: &serde_json::Value) -> String {
    let target = args
        .get("target")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .unwrap_or("");
    match target.split_once(':') {
        Some((platform, room)) => {
            format!("{}:{}", platform.trim().to_ascii_lowercase(), room.trim())
        }
        None => target.to_ascii_lowercase(),
    }
}

/// `send_message` reaches people. Listing the chats Oscar may post to, and
/// posting into the chat the conversation is in (where the reply goes
/// anyway), run freely; any other chat asks, and a session grant covers
/// only that chat.
fn send_message_gate(args: &serde_json::Value) -> Gate {
    let action = args
        .get("action")
        .and_then(|v| v.as_str())
        .unwrap_or("send");
    if action == "list" {
        return Gate::Allow;
    }
    let target = send_message_target(args);
    if matches!(target.as_str(), "" | "here" | "origin") {
        return Gate::Allow;
    }
    let mut detail = format!("to: {target}");
    if let Some(file) = args
        .get("file")
        .and_then(|v| v.as_str())
        .filter(|f| !f.trim().is_empty())
    {
        detail.push_str(&format!("\nfile: {}", file.trim()));
    }
    let message = args.get("message").and_then(|v| v.as_str()).unwrap_or("");
    detail.push_str(&format!("\n\n{message}"));
    Gate::Ask(Prompt {
        tool: "send_message".into(),
        phrase: "send a message to another chat".into(),
        detail,
        depth: 0,
        dangerous: false,
        workspace: None,
    })
}

/// Approvals a human granted "for this session". A shell command is covered
/// only when it is exactly the same text; a vault action only for the same
/// login and site; any other tool is covered as a whole (the prompt says so).
///
/// A dangerous (Confirm) shell command can be remembered too, when every
/// danger in it is one of [`SESSION_DANGERS`]: exactly that command (in
/// that folder) and nothing like it. Every other dangerous call is never
/// remembered: it asks every time.
#[derive(Debug, Default)]
pub struct SessionAllows {
    keys: std::sync::Mutex<BTreeSet<String>>,
}

impl Prompt {
    /// A dangerous call that asks every time: no grant for a session is
    /// offered for it, and none covers it.
    pub fn asks_every_time(&self) -> bool {
        self.dangerous
            && !(self.tool == "bash"
                && self.phrase.ends_with(MUST_APPROVE)
                && self.workspace.is_some())
    }
}

impl SessionAllows {
    fn key(prompt: &Prompt) -> Option<String> {
        // The folder a command runs in is part of what it is: the same
        // words in a helper's worktree, or after the workspace changed,
        // are not covered.
        let folder = prompt.workspace.as_deref().unwrap_or("");
        if prompt.asks_every_time() {
            None
        } else if prompt.dangerous {
            // Exactly this command in this folder, kept apart from the
            // grants for commands that are not dangerous.
            Some(format!(
                "dangerous\u{0}{}\u{0}{folder}\u{0}{}",
                prompt.tool, prompt.detail
            ))
        } else if prompt.tool == "bash" {
            // Exactly this text, in this folder.
            Some(format!("bash\u{0}{folder}\u{0}{}", prompt.detail))
        } else if prompt.tool == "process_manage" || prompt.tool == "browser_vault" {
            // Input to a process: exactly this text only. Vault actions:
            // this action, login and site only (the detail names all
            // three).
            Some(format!("{}\u{0}{}", prompt.tool, prompt.detail))
        } else if prompt.tool == "send_message" {
            // Messages: this chat only, whatever the text (the detail's
            // first line names the chat).
            let to = prompt.detail.lines().next().unwrap_or("");
            Some(format!("send_message\u{0}{to}"))
        } else {
            Some(format!("tool\u{0}{}", prompt.tool))
        }
    }

    pub fn covers(&self, prompt: &Prompt) -> bool {
        Self::key(prompt).is_some_and(|k| {
            self.keys
                .lock()
                .map(|keys| keys.contains(&k))
                .unwrap_or(false)
        })
    }

    /// Remember the grant; `false` when the prompt cannot be remembered.
    pub fn remember(&self, prompt: &Prompt) -> bool {
        match (Self::key(prompt), self.keys.lock()) {
            (Some(k), Ok(mut keys)) => {
                keys.insert(k);
                true
            }
            _ => false,
        }
    }

    /// What "allow for this session" would cover, for the prompt text.
    pub fn scope(prompt: &Prompt) -> Option<String> {
        if prompt.asks_every_time() {
            None
        } else if prompt.dangerous {
            Some(dangerous_scope(prompt.workspace.as_deref().unwrap_or("?")))
        } else if prompt.tool == "bash" {
            Some("this exact command for the rest of the session".into())
        } else if prompt.tool == "process_manage" {
            Some("this exact input for the rest of the session".into())
        } else if prompt.tool == "send_message" {
            Some("messages to this chat for the rest of the session".into())
        } else if prompt.tool == "browser_vault" {
            Some(if prompt.detail.starts_with("action: save_login") {
                "saving logins for this site for the rest of the session".into()
            } else {
                "this action with this login on this site for the rest of the session".into()
            })
        } else {
            Some(format!("{} for the rest of the session", prompt.tool))
        }
    }
}
