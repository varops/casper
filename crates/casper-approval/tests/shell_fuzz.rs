//! A slice of a differential fuzz, the same lines every run.
//!
//! A few thousand command lines are put together from fragments of shell
//! syntax (quotes, escapes, comments, `$'…'`, backticks, `$( )`,
//! here-documents, arithmetic, line continuations, redirects, separators,
//! `case … esac` inside `$( )`, function bodies, `time`, one inside the
//! other up to three deep)
//! around one marker step, `touch ran`. Each line is run by a real `bash -c`
//! (and `dash -c`, where installed) in a folder of its own. When the marker
//! step really ran, the same line with `rm -rf victim` in its place must be
//! dangerous for the policy: whatever the shell runs, the policy saw.
//!
//! The lines only ever name files in the folder they run in. A fixed seed
//! makes every run the same; a failure prints the lines.

use casper_approval::{Policy, Tier};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const MARKER: &str = "touch ran";
const DANGER: &str = "rm -rf victim";

/// No line may take longer than this to judge, in a debug build.
const PER_LINE: Duration = Duration::from_millis(250);
/// Nor all of them together longer than this.
const ALL_LINES: Duration = Duration::from_secs(8);

/// Lines built as `context ; marker ; context`.
const AROUND: usize = 1400;
/// Lines built from fragments in any order.
const MIXED: usize = 1400;

/// What a context is filled with: an odd quote of every kind.
const PIECES: &[&str] = &[
    "'", "\"", "\\'", "\\\"", "$'", "`", "it's", "'a", "\"a", "\\", "$'\\'", "\\$'", "('", "(\"",
    "\\`", "#'", "a", "",
];

/// Where a piece stands (`%s`).
const CONTEXTS: &[&str] = &[
    "echo %s",
    ": %s",
    "echo `echo %s`",
    "echo `: %s`",
    "echo \"`: %s`\"",
    "echo `echo \\`: %s\\``",
    "echo $(echo %s)",
    "echo \"$(echo %s)\"",
    "echo \"$(echo \"%s\")\"",
    "echo \"$(: \"$(: \"%s\")\")\"",
    "echo ${a:-%s}",
    "echo \"${a:-%s}\"",
    "echo \"${a:-\"%s\"}\"",
    "echo # %s",
    "echo a;# %s",
    "echo a #%s",
    "(# %s\n:)",
    "echo $(# %s\n:)",
    "echo a&&# %s\n:",
    "cat <<EOF\n%s\nEOF",
    "cat <<'EOF'\n%s\nEOF",
    "cat <<ls\necho %s ((\nls",
    "cat <<ls\necho %s\nls",
    "cat <<EOF\n%s $[\nEOF",
    "cat <<-EOF\n\t%s\n\tEOF",
    "cat <<EOF #((\n%s\nEOF",
    "cat <<EOF\n# %s\nEOF",
    "echo \"$(cat <<EOF\n%s\nEOF\n)\"",
    "echo $(cat <<EOF)\n%s\nEOF",
    "echo $(cat <<EOF\n%s\nEOF)",
    "echo \"$(cat <<EOF\n%s\nEOF)\"",
    "echo $((1<<2)); cat <<EOF\n%s\nEOF",
    "echo $[1<<2]; cat <<EOF\n%s\nEOF",
    "(( a << 2 )); cat <<EOF\n%s\nEOF",
    "echo $((1 %s))",
    "echo $[1 %s]",
    "echo $((1<<2)) %s",
    "(( a << 2 ))\necho %s",
    "echo $(( 1 # %s ))",
    "((# %s))",
    "echo ${a:- # %s}",
    "echo ${a[1<<2]} %s",
    "cat ${a:-<<EOF }\n%s\nEOF",
    "[[ a =~ %s ]]",
    "[[ a =~ (%s) ]]",
    "[[ a =~ a|( #%s) ]]",
    "x=(# %s\n)",
    "echo a | { cat; } # %s",
    "case a in %s) :;; esac",
    "echo \"$(case a in a) echo \"%s\";; esac)\"",
    "echo <<<%s",
    "echo >%s",
    "echo {%s}",
    "echo $%s",
    "echo \\\n%s",
    "echo a\\%s",
    "echo \r%s",
    "echo a\t#%s",
    "echo a\r#%s",
    "echo a\u{b}#%s",
    "echo a\u{c}#%s",
];

/// The fragments of a mixed line.
const FRAGMENTS: &[&str] = &[
    "echo ",
    "ls",
    "cat ",
    ": ",
    MARKER,
    MARKER,
    " ",
    " ",
    ";",
    ";",
    "\n",
    "\n",
    "'",
    "'",
    "\"",
    "\"",
    "\\",
    "#",
    "# ",
    "`",
    "`",
    "\\`",
    "$(",
    ")",
    "$'",
    "<<EOF",
    "<<'EOF'",
    "\nEOF\n",
    "EOF",
    "((",
    "))",
    "$[",
    "]",
    "$((",
    "<<",
    "2",
    "a",
    "it's",
    "&&",
    "||",
    "|",
    "(",
    "<<ls",
    "$",
    "\\\n",
    "\r",
    ">",
    "o",
    "<",
    "${a:-",
    "}",
    "\t",
    "<<-EOF",
    "if ",
    "then ",
    "fi",
    "eval ",
    "bash -c ",
    "sh -c ",
    "sh",
    "| sh",
    "| bash -s",
    "(#",
    "${a[",
    "!",
    "{ ",
    "$\"",
    "<<<",
    "[[ ",
    " ]]",
    "=~",
    "case a in ",
    "esac",
    ";;",
];

/// Lines with the marker step inside other commands, one in the other.
const NESTED: usize = 520;
/// Lines built as `opening ; marker ; closing` around a `case`.
const SPLIT: usize = 180;

/// What the marker step is put inside (`%s`), up to three deep: a
/// substitution, a `case`, a function, `time`, and each of those inside a
/// substitution, where the `)` after a pattern of the `case` closes
/// nothing.
const WRAPS: &[&str] = &[
    "$(%s)",
    "echo $(%s)",
    "echo \"$(%s)\"",
    "x=$(%s)",
    "x=\"$(%s)\"",
    "echo ${a:-$(%s)}",
    "echo \"${a:-$(%s)}\"",
    "case a in a) %s;; esac",
    "case a in (a) %s;; esac",
    "case a in b) :;; *) %s;; esac",
    "case a in a) case b in b) %s;; esac;; esac",
    "f() { %s; }; f",
    "f() ( %s ); f",
    "f() case a in a) %s;; esac; f",
    "f () { %s; }; f",
    "function f { %s; }; f",
    "time %s",
    "time -p %s",
    "! %s",
    "{ %s; }",
    "( %s )",
    "if true; then %s; fi",
    "if false; then :; else %s; fi",
    "if %s; then :; fi",
    "for i in 1; do %s; done",
    "while :; do %s; break; done",
    "true && %s",
    "false || %s",
    "echo a | %s",
    "echo a; %s",
    "echo a\n%s",
    "echo $(case a in a) %s;; esac)",
    "echo \"$(case a in a) %s;; esac)\"",
    "echo $(case a in (a) %s;; esac)",
    "echo $(case a in b|c) :;; a) %s;; esac)",
    "echo $(f() { case a in a) %s;; esac; }; f)",
    "echo \"$(f() { case a in a) %s;; esac; }; f)\"",
    "echo $(f() case a in a) %s;; esac; f)",
    "echo $(time case a in a) %s;; esac)",
    "echo $(! case a in a) %s;; esac)",
    "echo $(if true; then case a in a) %s;; esac; fi)",
    "echo $(for i in 1; do case a in a) %s;; esac; done)",
    "echo $(true && case a in a) %s;; esac)",
    "echo $(echo a | case a in a) %s;; esac)",
    "echo $(echo a;case a in a) %s;; esac)",
    "echo $({ case a in a) %s;; esac; })",
    "echo $( ( case a in a) %s;; esac ) )",
    "echo $(echo $(case a in a) %s;; esac))",
    "echo $(case $(echo a) in a) %s;; esac)",
    "echo $(case a in a) echo \")\";; esac; %s)",
    "echo $(echo ${a:-)}; %s)",
    "echo \"$(echo ${a:-)}; %s)\"",
    "cat <<EOF\n$(%s)\nEOF",
    "cat <<EOF\n$(case a in a) %s;; esac)\nEOF",
    // `$`, a backslash at the end of the line, `(`: one substitution.
    "echo $\\\n(%s)",
    "echo \"$\\\n(%s)\"",
    "cat <<EOF\n$\\\n(%s)\nEOF",
];

/// What stands in front of the marker step and after it, with a `case` in
/// a substitution between double quotes (`%s`: an odd quote): where the
/// substitution ends decides whether the marker step is a command or the
/// inside of a quote.
const SPLITS: &[(&str, &str)] = &[
    // A `case` the shell reads: its arm may hold a quote of its own.
    ("echo \"$(case a in a) echo \"%s\";; esac)\"", "echo \"%s\""),
    (
        "echo \"$(f() { case a in a) echo \"%s\";; esac; }; f)\"",
        "echo \"%s\"",
    ),
    (
        "echo \"$(f() case a in a) echo \"%s\";; esac; f)\"",
        "echo \"%s\"",
    ),
    (
        "echo \"$(time case a in a) echo \"%s\";; esac)\"",
        "echo \"%s\"",
    ),
    (
        "echo \"$(! case a in a) echo \"%s\";; esac)\"",
        "echo \"%s\"",
    ),
    (
        "echo \"$(echo $(case a in a) case a in a) echo \"%s\";; esac;; esac))\"",
        "echo \"%s\"",
    ),
    (
        "echo \"$(if true; then case a in a) echo \"%s\";; esac; fi)\"",
        "echo \"%s\"",
    ),
    (
        "echo \"$(echo a) $(case a in a) echo \"%s\";; esac)\"",
        "echo \"%s\"",
    ),
    ("echo \"$(case a in a) echo \")\";; esac)\"", "echo \"%s\""),
    // `case` as an argument: the first `)` ends the substitution.
    ("echo \"$(echo case a in a)\"", "echo \";; esac)\""),
    ("echo \"$(a=1 case a in a)\"", "echo \";; esac)\""),
    ("echo \"$(\"if\" case a in a)\"", "echo \";; esac)\""),
    ("echo \"$(\"\" case a in a)\"", "echo \";; esac)\""),
    ("echo \"$(echo x case a in a)\"", "echo \"%s;; esac)\""),
    ("echo \"$( ((case)) )\"", "echo \"; esac)))\""),
    ("echo \"$(case esac in esac)\"", "echo \";; esac)\""),
    ("echo \"$(echo ${a:-)})\"", "echo \"${a:-)}\""),
    ("echo \"$(echo ${a:-%s})\"", "echo \"%s\""),
];

/// xorshift64*: small, and the same on every machine.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn below(&mut self, n: usize) -> usize {
        ((self.next() >> 33) % n as u64) as usize
    }

    fn pick<'a>(&mut self, from: &[&'a str]) -> &'a str {
        from[self.below(from.len())]
    }
}

fn context(rng: &mut Rng) -> String {
    let piece = rng.pick(PIECES);
    rng.pick(CONTEXTS).replace("%s", piece)
}

/// The lines of the run: the same for the same seed.
fn lines(seed: u64) -> Vec<String> {
    all_lines(seed, AROUND, MIXED, NESTED, SPLIT)
}

fn all_lines(seed: u64, around: usize, mixed: usize, nested: usize, split: usize) -> Vec<String> {
    let mut out = lines_of(seed, around, mixed);
    out.extend(case_lines(seed, nested, split));
    out.sort();
    out.dedup();
    out
}

/// The lines with a `case` in them: the marker step inside up to three of
/// [`WRAPS`], now and then with a context in front of it or after it, and
/// the marker step between the two halves of one of [`SPLITS`]. Drawn
/// apart from the others, so those stay the lines they were.
fn case_lines(seed: u64, nested: usize, split: usize) -> Vec<String> {
    let mut rng = Rng(seed ^ 0x9e37_79b9_7f4a_7c15);
    let mut out: Vec<String> = Vec::new();
    for _ in 0..nested {
        let mut line = MARKER.to_string();
        for _ in 0..1 + rng.below(3) {
            line = rng.pick(WRAPS).replace("%s", &line);
        }
        let separator = rng.pick(&[";", "\n"]);
        match rng.below(4) {
            0 => line = format!("{}{separator}{line}", context(&mut rng)),
            1 => line = format!("{line}{separator}{}", context(&mut rng)),
            _ => {}
        }
        out.push(line);
    }
    for _ in 0..split {
        let (before, after) = SPLITS[rng.below(SPLITS.len())];
        let piece = rng.pick(PIECES);
        let separator = rng.pick(&[";", "\n", " && "]);
        out.push(format!(
            "{}{separator}{MARKER}{separator}{}",
            before.replace("%s", piece),
            after.replace("%s", piece)
        ));
    }
    out
}

fn lines_of(seed: u64, around: usize, mixed: usize) -> Vec<String> {
    let mut rng = Rng(seed);
    let mut out: Vec<String> = Vec::new();
    for _ in 0..around {
        let (before, after) = (context(&mut rng), context(&mut rng));
        let separator = rng.pick(&[";", "\n", "\n", " && "]);
        out.push(format!("{before}{separator}{MARKER}{separator}{after}"));
    }
    for _ in 0..mixed {
        let count = 3 + rng.below(12);
        let mut parts: Vec<&str> = (0..count).map(|_| rng.pick(FRAGMENTS)).collect();
        if !parts.contains(&MARKER) {
            let marker = rng.pick(&[MARKER, ";touch ran;", "\ntouch ran\n"]);
            parts.insert(rng.below(parts.len() + 1), marker);
        }
        out.push(parts.concat());
    }
    out.sort();
    out.dedup();
    out
}

/// Run `line` with `shell` in the new folder `dir`: whether the marker
/// step ran.
fn ran(shell: &str, line: &str, dir: &Path) -> bool {
    std::fs::create_dir_all(dir).expect("a folder for the line");
    let status = Command::new(shell)
        .arg("-c")
        .arg(line)
        .current_dir(dir)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", dir)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    let ran = status.is_ok() && dir.join("ran").exists();
    let _ = std::fs::remove_dir_all(dir);
    ran
}

/// The verdict for `line`, and how long judging it took: the shortest of
/// up to three runs when one is over [`PER_LINE`], as a loaded machine
/// makes one run slow, not all three.
fn timed(policy: &Policy, line: &str) -> (casper_approval::Verdict, Duration) {
    let mut best = Duration::MAX;
    let mut runs = 0;
    loop {
        let start = Instant::now();
        let got = policy.evaluate(line);
        best = best.min(start.elapsed());
        runs += 1;
        if best <= PER_LINE || runs == 3 {
            return (got, best);
        }
    }
}

/// Whether `shell` is here to compare with: dash in any version; bash 5 or
/// later only, as the table holds what bash 5 does (an older one, such as
/// the bash 3.2 macOS ships, reads some lines differently and is left out).
fn installed(shell: &str) -> bool {
    let probe = if shell == "bash" {
        "[ \"${BASH_VERSINFO[0]:-0}\" -ge 5 ]"
    } else {
        "true"
    };
    let here = Command::new(shell)
        .args(["-c", probe])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|status| status.success());
    if !here {
        eprintln!("{shell} (bash 5 or later for bash) is not here: its rows are not compared");
    }
    here
}

/// Removes the folders of a run when the test ends, however it ends.
struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn what_a_real_shell_runs_the_policy_calls_dangerous() {
    let shells: Vec<&str> = ["bash", "dash"]
        .into_iter()
        .filter(|shell| installed(shell))
        .collect();
    if shells.is_empty() {
        eprintln!("neither bash nor dash is installed: nothing to compare with");
        return;
    }
    let scratch = Scratch(
        std::env::temp_dir().join(format!("casper-approval-shell-fuzz-{}", std::process::id())),
    );
    // `CASPER_APPROVAL_FUZZ=seed:lines` runs another, wider slice by hand.
    let lines = match std::env::var("CASPER_APPROVAL_FUZZ") {
        Ok(wider) => {
            let (seed, count) = wider.split_once(':').expect("seed:lines");
            let count: usize = count.parse().expect("a number of lines");
            let seed = seed.parse().expect("a seed");
            all_lines(seed, count / 2, count / 2, count / 6, count / 16)
        }
        Err(_) => lines(0x05ca_12ed_5eed_2026),
    };
    for line in &lines {
        // Nothing but names in the folder the line runs in (the only `~`
        // is the one of `=~`).
        assert!(
            !line.contains('/') && !line.replace("=~", "").contains('~') && !line.contains(".."),
            "a line reaches outside its folder: {line:?}"
        );
        assert!(line.contains(MARKER), "a line without the marker: {line:?}");
    }

    // Every line is judged first, one after the other, whether its marker
    // step runs or not: judging one takes a millisecond or two, whatever
    // stands in it.
    let policy = Policy::default();
    let mut verdicts = Vec::with_capacity(lines.len());
    let mut slow: Vec<String> = Vec::new();
    let mut judging = Duration::ZERO;
    for line in &lines {
        let (got, took) = timed(&policy, &line.replace(MARKER, DANGER));
        judging += took;
        if took > PER_LINE {
            slow.push(format!("{took:?} for {line:?}"));
        }
        verdicts.push(got);
    }

    // Each worker takes every n-th line; what it finds is put in order.
    let workers = std::thread::available_parallelism().map_or(2, |n| n.get().clamp(1, 8));
    let mut found: Vec<(usize, &str, String)> = Vec::new();
    let mut executed = 0usize;
    std::thread::scope(|scope| {
        let handles: Vec<_> = (0..workers)
            .map(|worker| {
                let (lines, shells, verdicts, root) = (&lines, &shells, &verdicts, &scratch.0);
                scope.spawn(move || {
                    let mut wrong = Vec::new();
                    let mut executed = 0usize;
                    for (at, line) in lines.iter().enumerate().skip(worker).step_by(workers) {
                        for shell in shells {
                            if !ran(shell, line, &root.join(format!("{at}-{shell}"))) {
                                continue;
                            }
                            executed += 1;
                            let got = &verdicts[at];
                            if got.tier < Tier::Confirm {
                                wrong.push((
                                    at,
                                    *shell,
                                    format!("{:?} ({}) for {line:?}", got.tier, got.reason),
                                ));
                            }
                        }
                    }
                    (wrong, executed)
                })
            })
            .collect();
        for handle in handles {
            let (wrong, ran) = handle.join().expect("a worker");
            found.extend(wrong);
            executed += ran;
        }
    });
    found.sort();

    assert!(
        slow.is_empty(),
        "{} lines took more than {PER_LINE:?} to judge:\n{}",
        slow.len(),
        slow.join("\n")
    );
    assert!(
        judging < ALL_LINES,
        "judging the {} lines took {judging:?}, more than {ALL_LINES:?}",
        lines.len()
    );

    // The run means something: many lines ran the marker, many did not.
    let runs = lines.len() * shells.len();
    assert!(
        executed > runs / 10 && executed < runs,
        "{executed} of {runs} runs reached the marker"
    );
    assert!(
        found.is_empty(),
        "{} of {executed} lines whose marker step ran (in {runs} runs) are not dangerous for the \
         policy with `{DANGER}` in its place:\n{}",
        found.len(),
        found
            .iter()
            .map(|(_, shell, what)| format!("{shell} ran it: {what}"))
            .collect::<Vec<_>>()
            .join("\n")
    );
}

/// The generator is what makes the run repeatable.
#[test]
fn the_lines_are_the_same_every_run() {
    let first = lines(7);
    assert_eq!(first, lines(7));
    assert_ne!(first, lines(8));
    assert!(first.len() > 2000, "{} lines", first.len());
}
