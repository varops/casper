//! Commands that read a secret store (see `paths`): another agent's key
//! files, SSH private keys, cloud, registry and database logins, Casper's
//! own keys, `.env` files outside the workspace.
//!
//! Such a command is put in the Confirm tier: a human answers every time,
//! whatever the approval mode, and with nobody to ask it is refused. The
//! reason names the file in plain words, never its contents.
//!
//! What counts as reading:
//! - any program naming such a file, except those that only look at names
//!   or metadata (`ls`, `stat`, `echo`, `test`, `find` without `-exec` …);
//! - input redirection (`< file`, `$(< file)`), whatever the program;
//! - for programs that copy, archive or search folders (`cp`, `tar`,
//!   `rsync`, `grep -r`, `rg` …), a folder that holds such files (the home
//!   folder included);
//! - a path inside a script or a quoted command (`python3 -c '…'`, `ssh
//!   host 'cat …'`), and names passed through `xargs`.
//!
//! Paths are seen through `~`, `$HOME`, `$CASPER_HOME`, variables set in
//! the same command, `cd`, globs and braces, inside `sh -c`, `eval`, `$( )`,
//! backticks and wrappers such as `env`, `sudo`, `timeout` or `xargs`.
//! Using a key without showing it (`ssh -i key`, `ssh-add`) is not reading
//! it. Like the rest of the classifier this reads words: it is a guard, not
//! a sandbox.

use crate::casper_self::unescape;
use crate::paths::{
    PathGuard, StoreHit, Stores, env_outside_kind, is_caspers_own, path_segments, relative_segments,
};
use crate::{Segment, parse_lines};

/// How deep `sh -c`, `eval` and substitutions are followed.
const MAX_DEPTH: u8 = 4;

/// At most this many forms of one word (variables, braces).
const MAX_FORMS: usize = 32;

/// Programs that look at names or metadata only: naming a credential file
/// to them is not reading it (input redirection still is).
const NAMES_ONLY: &[&str] = &[
    "ls",
    "dir",
    "vdir",
    "echo",
    "printf",
    "stat",
    "test",
    "[",
    "[[",
    "file",
    "du",
    "realpath",
    "readlink",
    "dirname",
    "basename",
    "which",
    "whereis",
    "type",
    "tree",
    "rm",
    "rmdir",
    "unlink",
    "shred",
    "touch",
    "mkdir",
    "chmod",
    "chown",
    "chgrp",
    "chattr",
    "lsattr",
    "getfacl",
    "namei",
    "true",
    "false",
    ":",
    "cd",
    "pushd",
    "popd",
    "export",
    "unset",
    "local",
    "declare",
    "readonly",
    "typeset",
    "alias",
    "hash",
    "for",
    "select",
    "case",
    "read",
    "mapfile",
    "readarray",
];

/// Programs that use a key without showing it: loading it into the agent,
/// printing its public half or fingerprint, installing the public key.
const KEY_USERS: &[&str] = &["ssh-add", "ssh-keygen", "ssh-copy-id"];

/// SSH clients: `-i key` (and `-F`, `-o …`) name a key to use, not to read.
const SSH_CLIENTS: &[&str] = &["ssh", "scp", "sftp", "autossh", "sshfs"];

/// Programs that copy, archive or move what they are given, folders
/// included: a folder that holds credential files counts.
const FOLDER_READERS: &[&str] = &[
    "cp", "scp", "rsync", "rclone", "mv", "ln", "tar", "bsdtar", "zip", "7z", "7za", "7zz", "rar",
    "pax", "ack", "ugrep", "rgrep",
];

/// Programs whose last name is where they copy to, not what they read
/// (unless `-t DIR` says where).
const COPIERS: &[&str] = &["cp", "mv", "ln", "scp", "rsync", "rclone", "install"];

/// Searchers that go into folders with `-r`, `-R` or `--recursive`.
const RECURSIVE_WITH_FLAG: &[&str] = &["grep", "egrep", "fgrep", "zgrep", "diff"];

/// Searchers that go into folders but skip hidden files unless told to
/// (`--hidden`, `-u`).
const SKIP_HIDDEN: &[&str] = &["rg", "ag"];

/// Interpreters whose `-c` / `-e` code may build a path from parts
/// (`os.path.join(home, '.ssh', 'id_rsa')`).
const INTERPRETERS: &[&str] = &[
    "perl",
    "ruby",
    "node",
    "nodejs",
    "deno",
    "bun",
    "php",
    "lua",
    "luajit",
    "Rscript",
    "julia",
    "tclsh",
    "pwsh",
    "osascript",
    "awk",
    "gawk",
    "mawk",
];

/// Shells whose `-c` string is a command.
const SHELLS: &[&str] = &["sh", "bash", "dash", "zsh", "ksh", "ash", "mksh", "fish"];

/// Words that start a compound command, before its first program.
const KEYWORDS: &[&str] = &[
    "if", "then", "else", "elif", "fi", "do", "done", "while", "until", "{", "}", "!", "esac",
    "function", "coproc",
];

/// Programs that run the command after their options, and those options
/// that take a value (`sudo -u root …`, `timeout -s KILL 5 …`).
fn wrapper_options(base: &str) -> Option<&'static [&'static str]> {
    Some(match base {
        "env" => &["-u", "--unset", "-C", "--chdir", "-S", "--split-string"],
        "sudo" | "doas" => &[
            "-u",
            "-g",
            "-C",
            "-h",
            "-p",
            "-r",
            "-t",
            "-U",
            "-D",
            "--user",
            "--group",
            "--chdir",
            "--host",
            "--prompt",
            "--role",
            "--type",
            "--other-user",
            "--close-from",
        ],
        "nice" => &["-n", "--adjustment"],
        "ionice" => &["-c", "-n", "-p", "-P", "-u", "--class", "--classdata"],
        "timeout" => &["-s", "-k", "--signal", "--kill-after"],
        "stdbuf" => &["-i", "-o", "-e", "--input", "--output", "--error"],
        "exec" => &["-a"],
        "time" => &["-f", "-o", "--format", "--output"],
        "xargs" => &[
            "-a",
            "-I",
            "-n",
            "-P",
            "-d",
            "-E",
            "-e",
            "-s",
            "-L",
            "--arg-file",
            "--delimiter",
            "--max-args",
            "--max-procs",
            "--replace",
            "--eof",
            "--max-chars",
            "--max-lines",
            "--process-slot-var",
        ],
        "nohup" | "setsid" | "builtin" | "command" | "unbuffer" | "chronic" | "busybox" => &[],
        _ => return None,
    })
}

/// Which folders a program reads, besides the files it is given.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reads {
    /// Files only (a folder given to `cat` is an error, not a read).
    Files,
    /// Folders too, whatever they hold.
    Folders,
    /// Folders, but not their hidden files: a folder counts only when it
    /// is itself hidden or inside one (`rg KEY ~/.hermes`).
    HiddenFolders,
}

impl Reads {
    fn folder(self, names: &[String]) -> bool {
        match self {
            Reads::Files => false,
            Reads::Folders => true,
            Reads::HiddenFolders => names.iter().any(|n| n.starts_with('.') && n != ".."),
        }
    }
}

/// Where relative paths in a command start.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Dir {
    /// This folder (absolute; a name may hold a glob).
    At(String),
    /// The workspace, where exactly not known: a `.env` there is the
    /// owner's project.
    Workspace,
    /// A folder the shell computes (`cd "$X"`).
    Unknown,
}

/// A path a word names, resolved as far as it can be.
#[derive(Debug, Clone)]
enum Target {
    Absolute(Vec<String>),
    /// Relative to a home folder (a command started there, or a script
    /// joining the parts).
    HomeRelative(Vec<String>),
    /// Relative to Casper's home (`$CASPER_HOME/…`).
    CasperRelative(Vec<String>),
    /// In a folder that is not known to be the workspace.
    Elsewhere(Vec<String>),
}

/// A command's read of a secret store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct StoreRead {
    /// What it reads, in plain words.
    pub reason: String,
    /// The store is Casper's own (its keys, sign-ins, vault): out of reach
    /// for tools, like the rest of Casper's home, so refused outright.
    pub caspers_own: bool,
}

/// Why `command` reads a secret store, in plain words, or `None`.
/// `workdir` is where it starts (the `bash` tool's argument), if not the
/// workspace. `captured`: the text is the body of a substitution, so the
/// lines of every here-document in it are read as commands; anywhere else
/// those that `cat` or `tee` only prints are text (a file that is written
/// may name a key file without reading it).
pub(crate) fn store_read(
    guard: &PathGuard,
    command: &str,
    workdir: Option<&str>,
    captured: bool,
) -> Option<StoreRead> {
    let dotglob = command.contains("dotglob") || command.contains("GLOBIGNORE");
    let stores = guard.stores(dotglob);
    if stores.is_empty() {
        return None;
    }
    let mut scan = Scan {
        guard,
        stores,
        home: guard
            .homes
            .first()
            .map(|h| h.to_string_lossy().trim_end_matches('/').to_string()),
        vars: Vec::new(),
        captured,
    };
    let workspace = match guard.workspaces.first() {
        Some(w) => Dir::At(w.to_string_lossy().into_owned()),
        None => Dir::Workspace,
    };
    let start = match workdir
        .map(str::trim)
        .filter(|w| !w.is_empty() && *w != ".")
    {
        Some(dir) => scan.chdir(&workspace, dir),
        None => workspace,
    };
    scan.command(command, &[start], 0)
}

struct Scan<'g> {
    guard: &'g PathGuard,
    stores: Stores,
    /// What `~` means.
    home: Option<String>,
    /// Variables the command sets (`F=…`, `export F=…`, `for F in …`).
    vars: Vec<(String, String)>,
    /// The text being read is the body of a substitution, or inside one:
    /// the lines of every here-document in it are read as commands.
    captured: bool,
}

impl Scan<'_> {
    fn command(&mut self, command: &str, dirs: &[Dir], depth: u8) -> Option<StoreRead> {
        if depth > MAX_DEPTH {
            return None;
        }
        let captured = self.captured;
        // What runs in substitutions is judged on its own (below); out here
        // it is a value the shell computes.
        let segments: Vec<Vec<String>> =
            parse_lines(&without_substitutions(command, captured), captured)
                .segments
                .into_iter()
                .filter_map(|s| match s {
                    Segment::Program { program, args } => {
                        let mut words = vec![program];
                        words.extend(args);
                        Some(words)
                    }
                    Segment::Redirect { .. } => None,
                })
                .collect();
        // Variables first, then every folder the command moves to: a
        // relative path is judged in each of them.
        for words in &segments {
            self.learn_vars(words);
        }
        let mut dirs = dirs.to_vec();
        for words in &segments {
            let Some(at) = first_program(words) else {
                continue;
            };
            let base = base_name(&words[at]);
            if !matches!(base.as_str(), "cd" | "pushd" | "popd") {
                continue;
            }
            let target = words[at + 1..]
                .iter()
                .find(|a| !a.starts_with('-') || *a == "-");
            let moved: Vec<Dir> = match (base.as_str(), target) {
                ("popd", _) => vec![Dir::Unknown],
                (_, None) => vec![self.home.clone().map_or(Dir::Unknown, Dir::At)],
                (_, Some(t)) => dirs.iter().map(|d| self.chdir(d, t)).collect(),
            };
            for d in moved {
                if !dirs.contains(&d) {
                    dirs.push(d);
                }
            }
        }
        for body in crate::substituted(command, captured) {
            if body.trim().is_empty() || body.len() >= command.len() {
                continue;
            }
            // What it prints is used by the command around it.
            self.captured = true;
            let found = self.command(&body, &dirs, depth + 1);
            self.captured = captured;
            if let Some(why) = found {
                return Some(why);
            }
        }
        let piped_to_reader = segments.iter().any(|w| xargs_reads(w));
        for words in &segments {
            if let Some(why) = self.segment(words, &dirs, depth, piped_to_reader) {
                return Some(why);
            }
        }
        None
    }

    /// One simple command. `piped_to_reader`: the command line hands names
    /// to a reader through `xargs`, so names count wherever they appear.
    fn segment(
        &mut self,
        words: &[String],
        dirs: &[Dir],
        depth: u8,
        piped_to_reader: bool,
    ) -> Option<StoreRead> {
        // Input redirection reads, whatever the program.
        for (i, word) in words.iter().enumerate() {
            if let Some(target) = input_redirect(word) {
                let target = if target.is_empty() {
                    words.get(i + 1).map(String::as_str).unwrap_or("")
                } else {
                    target
                };
                if let Some(why) = self.check(target, dirs, Reads::Files, false) {
                    return Some(why);
                }
            }
        }
        let mut dirs = dirs.to_vec();
        let mut i = first_program(words)?;
        // Wrappers: the program they run is what reads.
        loop {
            let base = base_name(&words[i]);
            match base.as_str() {
                "su" => return self.su(&words[i + 1..], &dirs, depth),
                "watch" => {
                    let rest: Vec<&str> = words[i + 1..]
                        .iter()
                        .skip_while(|w| w.starts_with('-'))
                        .map(String::as_str)
                        .collect();
                    return self.command(&rest.join(" "), &dirs, depth + 1);
                }
                "command" if words[i + 1..].iter().any(|a| a == "-v" || a == "-V") => {
                    return None;
                }
                _ => {}
            }
            let Some(options) = wrapper_options(&base) else {
                break;
            };
            let mut j = i + 1;
            let mut positional = usize::from(base == "timeout");
            while j < words.len() {
                let arg = &words[j];
                if arg == "--" {
                    j += 1;
                    break;
                }
                if matches!(base.as_str(), "env" | "sudo" | "doas") && is_assignment(arg) {
                    j += 1;
                    continue;
                }
                if arg.len() > 1 && arg.starts_with('-') {
                    let (option, inline) = split_option(arg, options);
                    let value = if options.contains(&option.as_str()) {
                        match inline {
                            Some(v) => Some(v),
                            None => {
                                j += 1;
                                words.get(j).cloned()
                            }
                        }
                    } else {
                        None
                    };
                    if let Some(value) = value {
                        match (base.as_str(), option.as_str()) {
                            ("env", "-C" | "--chdir") | ("sudo", "-D" | "--chdir") => {
                                let moved: Vec<Dir> =
                                    dirs.iter().map(|d| self.chdir(d, &value)).collect();
                                dirs = moved;
                            }
                            ("env", "-S" | "--split-string") => {
                                let rest: Vec<&str> =
                                    words[j + 1..].iter().map(String::as_str).collect();
                                let line = format!("{value} {}", rest.join(" "));
                                return self.command(&line, &dirs, depth + 1);
                            }
                            ("xargs", "-a" | "--arg-file") => {
                                if let Some(why) = self.check(&value, &dirs, Reads::Files, false) {
                                    return Some(why);
                                }
                            }
                            _ => {}
                        }
                    }
                    j += 1;
                    continue;
                }
                if positional > 0 {
                    positional -= 1;
                    j += 1;
                    continue;
                }
                break;
            }
            if j >= words.len() {
                return None;
            }
            i = j;
        }
        let program = &words[i];
        let args = &words[i + 1..];
        let base = base_name(program);
        // A script in the program's place (a here-document's lines).
        if is_code(program)
            && let Some(why) = self.check(program, &dirs, Reads::Files, true)
        {
            return Some(why);
        }
        if SHELLS.contains(&base.as_str())
            && let Some(at) = args.iter().position(|a| {
                a == "-c" || (!a.starts_with("--") && a.starts_with('-') && a.contains('c'))
            })
        {
            let inner = args.get(at + 1)?;
            return self.command(inner, &dirs, depth + 1);
        }
        if base == "eval" {
            let line: Vec<&str> = args.iter().map(String::as_str).collect();
            return self.command(&line.join(" "), &dirs, depth + 1);
        }
        let execs = args
            .iter()
            .position(|a| matches!(a.as_str(), "-exec" | "-execdir" | "-ok" | "-okdir"));
        if base == "find"
            && let Some(at) = execs
        {
            return self.find(args, at, &dirs, depth);
        }
        if base == "find"
            || NAMES_ONLY.contains(&base.as_str())
            || KEY_USERS.contains(&base.as_str())
        {
            // Names handed to a reader by `xargs` are read after all.
            if piped_to_reader && !KEY_USERS.contains(&base.as_str()) {
                for arg in args {
                    if let Some(why) = self.check_word(arg, &dirs, Reads::Folders, false) {
                        return Some(why);
                    }
                }
            }
            return None;
        }
        let reads = reads_of(&base, args);
        // Words that name no file read: where a copy goes, where `tar -C`
        // moves to, where `dd of=` writes, the key an SSH client uses.
        let mut skip = vec![false; args.len()];
        if COPIERS.contains(&base.as_str()) {
            match args
                .iter()
                .position(|a| a == "-t" || a == "--target-directory")
            {
                Some(t) if t + 1 < args.len() => skip[t + 1] = true,
                _ => {
                    let positional: Vec<usize> = (0..args.len())
                        .filter(|&k| !args[k].starts_with('-'))
                        .collect();
                    if positional.len() >= 2
                        && !args.iter().any(|a| a.starts_with("--target-directory="))
                    {
                        skip[positional[positional.len() - 1]] = true;
                    }
                }
            }
        }
        for (k, arg) in args.iter().enumerate() {
            if base == "tar" {
                // `tar -C DIR`: the names after it are in DIR.
                let dir = if arg == "-C" || arg == "--directory" {
                    if k + 1 < args.len() {
                        skip[k + 1] = true;
                    }
                    args.get(k + 1).cloned()
                } else if let Some(d) = arg.strip_prefix("--directory=") {
                    skip[k] = true;
                    Some(d.to_string())
                } else if let Some(d) = arg.strip_prefix("-C").filter(|d| !d.is_empty()) {
                    skip[k] = true;
                    Some(d.to_string())
                } else {
                    None
                };
                if let Some(dir) = dir {
                    let moved: Vec<Dir> = dirs.iter().map(|d| self.chdir(d, &dir)).collect();
                    dirs.extend(moved);
                }
            }
            if base == "dd" && arg.starts_with("of=") {
                skip[k] = true;
            }
            if SSH_CLIENTS.contains(&base.as_str()) {
                if matches!(arg.as_str(), "-i" | "-F" | "-o" | "-S" | "-E" | "-I") {
                    skip[k] = true;
                    if k + 1 < args.len() {
                        skip[k + 1] = true;
                    }
                } else if arg.starts_with("-i") || arg.starts_with("-o") || arg.starts_with("-F") {
                    skip[k] = true;
                }
            }
        }
        let interpreter = base.starts_with("python") || INTERPRETERS.contains(&base.as_str());
        for (k, arg) in args.iter().enumerate() {
            if skip[k] {
                continue;
            }
            if let Some(why) = self.check_word(arg, &dirs, reads, interpreter) {
                return Some(why);
            }
        }
        None
    }

    /// `find ROOTS … -exec PROGRAM …`: the program reads what is found.
    fn find(&mut self, args: &[String], exec: usize, dirs: &[Dir], depth: u8) -> Option<StoreRead> {
        let command: Vec<String> = args[exec + 1..]
            .iter()
            .take_while(|a| !matches!(a.as_str(), ";" | "\\;" | "+"))
            .cloned()
            .collect();
        let program = base_name(command.first()?);
        if NAMES_ONLY.contains(&program.as_str()) || KEY_USERS.contains(&program.as_str()) {
            return None;
        }
        for root in args
            .iter()
            .take_while(|a| !a.starts_with('-') && *a != "(" && *a != "!")
        {
            if let Some(why) = self.check(root, dirs, Reads::Folders, false) {
                return Some(why);
            }
        }
        self.segment(&command, dirs, depth + 1, false)
    }

    /// `su … -c COMMAND`.
    fn su(&mut self, args: &[String], dirs: &[Dir], depth: u8) -> Option<StoreRead> {
        let at = args.iter().position(|a| a == "-c" || a == "--command")?;
        self.command(args.get(at + 1)?, dirs, depth + 1)
    }

    /// The paths one word of a command may name.
    fn check_word(
        &self,
        word: &str,
        dirs: &[Dir],
        reads: Reads,
        joined: bool,
    ) -> Option<StoreRead> {
        let word = clean_word(word);
        if word.is_empty() || word == "-" {
            return None;
        }
        // Each form: the text, whether it came out of code, how it is read.
        let mut forms: Vec<(String, bool, Reads)> = Vec::new();
        if let Some(file) = word.strip_prefix("file://") {
            forms.push((file.to_string(), false, Reads::Files));
        } else if word.contains("://") {
            // Another machine's address.
            return None;
        } else {
            forms.push((word.clone(), false, reads));
            // `--file=PATH`, `if=PATH`.
            if let Some((_, value)) = word.split_once('=') {
                forms.push((value.to_string(), false, reads));
            }
            // `@PATH`, `name=@PATH` (curl).
            if let Some((_, value)) = word.split_once('@') {
                forms.push((value.to_string(), false, reads));
            }
            // `host:PATH` (scp, rsync): a file there is fetched; a folder
            // there may only be where a copy goes.
            if let Some((host, value)) = word.split_once(':')
                && !host.contains('/')
            {
                forms.push((value.to_string(), false, Reads::Files));
            }
            // `-fPATH`.
            if word.len() > 2
                && word.starts_with('-')
                && !word.starts_with("--")
                && word
                    .get(2..)
                    .is_some_and(|w| w.starts_with(['/', '~', '$']))
            {
                forms.push((word[2..].to_string(), false, reads));
            }
        }
        if is_code(&word) {
            for token in code_tokens(&word) {
                forms.push((token, true, reads));
            }
            if joined {
                for path in joined_names(&word) {
                    forms.push((path, true, reads));
                }
            }
        }
        for (form, code, reads) in forms {
            if let Some(why) = self.check(&form, dirs, reads, code) {
                return Some(why);
            }
        }
        None
    }

    /// Why the path `text` is a secret store a program that `reads` this
    /// way would read. `code`: the path came out of a script, where a home
    /// folder is often joined in by the script itself.
    fn check(&self, text: &str, dirs: &[Dir], reads: Reads, code: bool) -> Option<StoreRead> {
        let text = clean_word(text);
        if text.is_empty() {
            return None;
        }
        for form in self.forms(&text) {
            for target in self.targets(&form, dirs, code) {
                if let Some(why) = self.judge(&target, &form, reads) {
                    return Some(why);
                }
            }
        }
        None
    }

    fn judge(&self, target: &Target, written: &str, reads: Reads) -> Option<StoreRead> {
        let (hit, names, shown) = match target {
            Target::Absolute(names) => {
                let hit = self.stores.absolute(names).or_else(|| {
                    self.stores
                        .env_outside(names)
                        .then(|| StoreHit::File(env_outside_kind()))
                });
                (hit, names, self.stores.display(names))
            }
            Target::HomeRelative(names) => {
                // Only a hidden name at the start can lead to a store.
                if names
                    .first()
                    .is_none_or(|n| !n.starts_with('.') || n == "..")
                {
                    return None;
                }
                (
                    self.stores.home_relative(names),
                    names,
                    format!("~/{}", names.join("/")),
                )
            }
            Target::CasperRelative(names) => (
                self.stores.casper_relative(names),
                names,
                if names.is_empty() {
                    "$CASPER_HOME".to_string()
                } else {
                    format!("$CASPER_HOME/{}", names.join("/"))
                },
            ),
            Target::Elsewhere(names) => {
                let last = names.last()?;
                (
                    self.stores
                        .env_name(last)
                        .then(|| StoreHit::File(env_outside_kind())),
                    names,
                    written.to_string(),
                )
            }
        };
        let (reason, kind) = match hit? {
            StoreHit::File(kind) => (
                format!("reads a credential file: {} ({kind})", shown_safely(&shown)),
                Some(kind),
            ),
            StoreHit::Folder(kind) if reads.folder(names) => (
                match kind {
                    Some(kind) => format!(
                        "reads a folder of credential files: {} ({kind})",
                        shown_safely(&shown)
                    ),
                    None => format!(
                        "reads a folder that holds credential files: {}",
                        shown_safely(&shown)
                    ),
                },
                kind,
            ),
            StoreHit::Folder(_) => return None,
        };
        Some(StoreRead {
            reason,
            caspers_own: kind.is_some_and(is_caspers_own),
        })
    }

    /// Where a path written in a command may lead.
    fn targets(&self, form: &str, dirs: &[Dir], code: bool) -> Vec<Target> {
        let mut out = Vec::new();
        let form = form.trim();
        if form.is_empty() || form == "-" {
            return out;
        }
        if let Some(rest) = home_rest(form) {
            if let Some(home) = &self.home {
                out.push(Target::Absolute(path_segments(&format!("{home}/{rest}"))));
            }
            out.push(Target::HomeRelative(relative_segments(rest)));
        } else if let Some(path) = tilde_user(form) {
            out.push(Target::Absolute(path_segments(&path)));
        } else if let Some(rest) = var_rest(form, "CASPER_HOME") {
            for home in &self.guard.casper_homes {
                out.push(Target::Absolute(path_segments(&format!(
                    "{}/{rest}",
                    home.to_string_lossy()
                ))));
            }
            out.push(Target::CasperRelative(relative_segments(rest)));
        } else if let Some(rest) = var_rest(form, "PWD") {
            self.relative(rest, dirs, code, &mut out);
        } else if form.starts_with('/') {
            out.push(Target::Absolute(path_segments(form)));
            if code {
                out.push(Target::HomeRelative(relative_segments(form)));
            }
        } else if form.starts_with('$') {
            // A folder the shell computes (`$DIR/.env`).
            if let Some(rest) = after_variable(form).filter(|r| !r.is_empty()) {
                out.push(Target::HomeRelative(relative_segments(rest)));
                out.push(Target::Elsewhere(relative_segments(rest)));
            }
        } else {
            self.relative(form, dirs, code, &mut out);
        }
        out
    }

    fn relative(&self, rel: &str, dirs: &[Dir], code: bool, out: &mut Vec<Target>) {
        let names = relative_segments(rel);
        let mut known = true;
        for dir in dirs {
            match dir {
                Dir::At(path) => {
                    out.push(Target::Absolute(path_segments(&format!("{path}/{rel}"))))
                }
                Dir::Workspace => {
                    known = false;
                    if names.first().is_some_and(|n| n == "..") {
                        out.push(Target::Elsewhere(names.clone()));
                    }
                }
                Dir::Unknown => {
                    known = false;
                    out.push(Target::Elsewhere(names.clone()));
                }
            }
        }
        // Where the folder is not known (or a script joins a home folder
        // in), a path that starts with a hidden folder may be in a home.
        if code || !known {
            out.push(Target::HomeRelative(names));
        }
    }

    /// The folder `cd TARGET` leads to from `from`.
    fn chdir(&self, from: &Dir, target: &str) -> Dir {
        let target = clean_word(target);
        let Some(t) = self.forms(&target).into_iter().next() else {
            return Dir::Unknown;
        };
        if t == "-" || t.contains("$(") || t.contains('`') {
            return Dir::Unknown;
        }
        if let Some(rest) = home_rest(&t) {
            return self
                .home
                .as_ref()
                .map_or(Dir::Unknown, |h| Dir::At(format!("{h}/{rest}")));
        }
        if let Some(path) = tilde_user(&t) {
            return Dir::At(path);
        }
        if t.starts_with('/') {
            return Dir::At(t);
        }
        if let Some(rest) = var_rest(&t, "CASPER_HOME") {
            return self.guard.casper_homes.first().map_or(Dir::Unknown, |h| {
                Dir::At(format!("{}/{rest}", h.to_string_lossy()))
            });
        }
        if t.starts_with('$') {
            return Dir::Unknown;
        }
        match from {
            Dir::At(path) => Dir::At(format!("{path}/{t}")),
            Dir::Workspace if relative_segments(&t).first().is_none_or(|n| n != "..") => {
                Dir::Workspace
            }
            _ => Dir::Unknown,
        }
    }

    /// Variables the command sets, for the words that use them.
    fn learn_vars(&mut self, words: &[String]) {
        let mut i = 0;
        while let Some(word) = words.get(i)
            && let Some((name, value)) = assignment(word)
        {
            self.remember(name, value);
            i += 1;
        }
        let Some(program) = words.get(i) else {
            return;
        };
        match base_name(program).as_str() {
            "export" | "declare" | "local" | "readonly" | "typeset" => {
                for word in &words[i + 1..] {
                    if let Some((name, value)) = assignment(word) {
                        self.remember(name, value);
                    }
                }
            }
            "for" | "select" if words.get(i + 2).is_some_and(|w| w == "in") => {
                let name = words[i + 1].clone();
                for value in &words[i + 3..] {
                    self.remember(&name, value);
                }
            }
            _ => {}
        }
    }

    fn remember(&mut self, name: &str, value: &str) {
        let value = clean_word(value);
        if value.is_empty() || value.contains("$(") || value.contains('`') || self.vars.len() >= 64
        {
            return;
        }
        self.vars.push((name.to_string(), value));
    }

    /// A word with the command's own variables filled in and braces
    /// expanded.
    fn forms(&self, text: &str) -> Vec<String> {
        let mut out = vec![text.to_string()];
        for _ in 0..3 {
            let mut changed = false;
            let mut next = Vec::new();
            for form in &out {
                match self.expand_once(form) {
                    Some(list) => {
                        changed = true;
                        next.extend(list);
                    }
                    None => next.push(form.clone()),
                }
            }
            next.truncate(MAX_FORMS);
            out = next;
            if !changed {
                break;
            }
        }
        let mut expanded = Vec::new();
        for form in out {
            for e in braces(&form) {
                if expanded.len() < MAX_FORMS && !expanded.contains(&e) {
                    expanded.push(e);
                }
            }
        }
        expanded
    }

    /// `text` with the first known variable replaced by each of its values.
    fn expand_once(&self, text: &str) -> Option<Vec<String>> {
        if !text.contains('$') {
            return None;
        }
        for (name, _) in &self.vars {
            for written in [format!("${{{name}}}"), format!("${name}")] {
                let Some(at) = text.find(&written) else {
                    continue;
                };
                let end = at + written.len();
                if !written.starts_with("${")
                    && text[end..]
                        .chars()
                        .next()
                        .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
                {
                    continue;
                }
                return Some(
                    self.vars
                        .iter()
                        .filter(|(n, _)| n == name)
                        .map(|(_, value)| format!("{}{value}{}", &text[..at], &text[end..]))
                        .collect(),
                );
            }
        }
        None
    }
}

/// The index of a simple command's program: after assignments
/// (`NAME=value`) and keywords (`if`, `then`, `do` …).
fn first_program(words: &[String]) -> Option<usize> {
    words.iter().position(|w| {
        let w = w.trim_start_matches(['(', '{']);
        !w.is_empty() && !is_assignment(w) && !KEYWORDS.contains(&w)
    })
}

/// A program's name as the shell finds it: no path, no backslashes, no
/// opening parenthesis (`(cat …)`).
fn base_name(word: &str) -> String {
    let word = unescape(word);
    let word = word.trim_start_matches(['(', '{']);
    word.rsplit('/').next().unwrap_or(word).to_string()
}

/// `NAME=value` (or `NAME+=value`): the name and the value.
fn assignment(word: &str) -> Option<(&str, &str)> {
    let (name, value) = word.split_once('=')?;
    let name = name.strip_suffix('+').unwrap_or(name);
    let mut chars = name.chars();
    let first = chars.next()?;
    ((first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_'))
    .then_some((name, value))
}

fn is_assignment(word: &str) -> bool {
    assignment(word).is_some()
}

/// `-uVALUE` / `--user=VALUE` / `-u`: the option and a value written in
/// the same word.
fn split_option(arg: &str, options: &[&str]) -> (String, Option<String>) {
    if arg.starts_with("--") {
        return match arg.split_once('=') {
            Some((o, v)) => (o.to_string(), Some(v.to_string())),
            None => (arg.to_string(), None),
        };
    }
    if arg.len() > 2 && arg.is_char_boundary(2) && options.contains(&&arg[..2]) {
        return (arg[..2].to_string(), Some(arg[2..].to_string()));
    }
    (arg.to_string(), None)
}

/// How a searcher or copier reads folders, given its options.
fn reads_of(base: &str, args: &[String]) -> Reads {
    if base == "tar" || base == "bsdtar" {
        // Extracting or listing reads the archive, not the names given.
        let old_style = args
            .first()
            .filter(|a| !a.starts_with('-') && a.chars().all(|c| c.is_ascii_alphabetic()));
        let extracts = old_style.is_some_and(|a| a.contains(['x', 't']))
            || args.iter().any(|a| {
                matches!(a.as_str(), "--extract" | "--get" | "--list")
                    || (a.starts_with('-') && !a.starts_with("--") && a.contains(['x', 't']))
            });
        return if extracts {
            Reads::Files
        } else {
            Reads::Folders
        };
    }
    if FOLDER_READERS.contains(&base) {
        return Reads::Folders;
    }
    let short = |c: char| {
        args.iter()
            .any(|a| a.starts_with('-') && !a.starts_with("--") && a[1..].contains(c))
    };
    if RECURSIVE_WITH_FLAG.contains(&base) {
        let recursive = short('r')
            || short('R')
            || args.iter().any(|a| {
                a == "--recursive" || a == "--dereference-recursive" || a == "--directories=recurse"
            })
            || args.windows(2).any(|w| w[0] == "-d" && w[1] == "recurse");
        return if recursive {
            Reads::Folders
        } else {
            Reads::Files
        };
    }
    if SKIP_HIDDEN.contains(&base) {
        let hidden = short('u')
            || short('.')
            || args
                .iter()
                .any(|a| a == "--hidden" || a == "--unrestricted" || a == "--all-types");
        return if hidden {
            Reads::Folders
        } else {
            Reads::HiddenFolders
        };
    }
    Reads::Files
}

/// Whether `xargs` in these words runs a program that reads.
fn xargs_reads(words: &[String]) -> bool {
    let Some(at) = words.iter().position(|w| base_name(w) == "xargs") else {
        return false;
    };
    let options = wrapper_options("xargs").unwrap_or(&[]);
    let mut j = at + 1;
    while let Some(arg) = words.get(j) {
        if arg.len() > 1 && arg.starts_with('-') {
            let (option, inline) = split_option(arg, options);
            if options.contains(&option.as_str()) && inline.is_none() {
                j += 1;
            }
            j += 1;
            continue;
        }
        break;
    }
    words.get(j).is_some_and(|program| {
        let base = base_name(program);
        !NAMES_ONLY.contains(&base.as_str()) && !KEY_USERS.contains(&base.as_str())
    })
}

/// The file an input redirection in `word` reads (`<file`, `0<file`,
/// `cat<file`); empty when it is the next word (`<` alone). Here-documents,
/// here-strings, process substitution and descriptor copies are not files.
fn input_redirect(word: &str) -> Option<&str> {
    let at = word.find('<')?;
    let rest = &word[at + 1..];
    if rest.starts_with(['<', '(', '&']) {
        return None;
    }
    Some(rest.strip_prefix('>').unwrap_or(rest))
}

/// Whether a word looks like code or a quoted command (it has spaces,
/// quotes, parentheses or joins): paths inside it are looked for.
fn is_code(word: &str) -> bool {
    word.contains(|c: char| c.is_whitespace() || "'\"(),;+".contains(c))
}

/// Path-like pieces of a script or quoted command. The value after `-i`
/// or `IdentityFile` names a key to use and is left out.
fn code_tokens(code: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut skip = false;
    for raw in code.split(|c: char| c.is_whitespace() || "'\"(),;+=<>|&`".contains(c)) {
        if raw.is_empty() {
            continue;
        }
        if skip {
            skip = false;
            continue;
        }
        if raw == "-i" || raw.to_ascii_lowercase().ends_with("identityfile") {
            skip = true;
            continue;
        }
        // `{home}/.x`, `]}/.x`: what follows the closing brace.
        let token = match raw.rfind('}') {
            Some(at) if !raw.starts_with("${") && raw[at + 1..].starts_with('/') => &raw[at + 1..],
            _ => raw,
        };
        if token.trim_matches('/').is_empty() {
            continue;
        }
        if token.contains('/') || token.starts_with(['.', '~', '$']) {
            out.push(token.to_string());
        }
    }
    out
}

/// Paths a script builds from parts (`os.path.join(home, '.ssh',
/// 'id_rsa')`, `Path.home() / '.codex' / 'auth.json'`): each hidden name
/// joined with up to five names after it.
fn joined_names(code: &str) -> Vec<String> {
    let names: Vec<&str> = code
        .split(|c: char| c.is_whitespace() || "'\"(),;+=<>|&`/[]{}".contains(c))
        .filter(|n| !n.is_empty())
        .collect();
    let mut out = Vec::new();
    for (i, name) in names.iter().enumerate() {
        if !name.starts_with('.') || *name == "." || *name == ".." {
            continue;
        }
        for len in 2..=6 {
            if i + len > names.len() {
                break;
            }
            out.push(names[i..i + len].join("/"));
        }
    }
    out
}

/// A word as the shell reads it: backslashes removed, an unmatched `)`
/// at the end dropped (`$(cat x)` split by the outer command).
fn clean_word(word: &str) -> String {
    let mut word = unescape(word.trim());
    while word.ends_with(')') && word.matches(')').count() > word.matches('(').count() {
        word.pop();
    }
    word
}

/// `~`, `~/…`, `$HOME`, `${HOME}`, `$HOME/…`: the part after the home.
fn home_rest(form: &str) -> Option<&str> {
    if form == "~" {
        return Some("");
    }
    if let Some(rest) = form.strip_prefix("~/") {
        return Some(rest);
    }
    var_rest(form, "HOME")
}

/// `$NAME`, `${NAME}`, `$NAME/…`: the part after the variable.
fn var_rest<'a>(form: &'a str, name: &str) -> Option<&'a str> {
    for written in [format!("${{{name}}}"), format!("${name}")] {
        if let Some(rest) = form.strip_prefix(written.as_str()) {
            if rest.is_empty() {
                return Some("");
            }
            if let Some(rest) = rest.strip_prefix('/') {
                return Some(rest);
            }
        }
    }
    None
}

/// `~user/…`: `/root/…` or `/home/user/…`.
fn tilde_user(form: &str) -> Option<String> {
    let rest = form.strip_prefix('~')?;
    let (user, tail) = rest.split_once('/').unwrap_or((rest, ""));
    if user.is_empty()
        || !user
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "._-".contains(c))
    {
        return None;
    }
    Some(if user == "root" {
        format!("/root/{tail}")
    } else {
        format!("/home/{user}/{tail}")
    })
}

/// What follows a variable at the start of a word (`$DIR/.env` → `.env`);
/// `None` for a substitution.
fn after_variable(form: &str) -> Option<&str> {
    let rest = form.strip_prefix('$')?;
    let rest = if let Some(braced) = rest.strip_prefix('{') {
        &braced[braced.find('}')? + 1..]
    } else {
        let end = rest
            .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .unwrap_or(rest.len());
        if end == 0 {
            return None;
        }
        &rest[end..]
    };
    Some(rest.trim_start_matches('/'))
}

/// `command` with each `$( … )`, `` ` … ` ``, `<( … )` and `>( … )` replaced
/// by a variable (`$__SUB`), quotes respected as in
/// [`substitutions`](crate::casper_self::substitutions). `captured` as for
/// [`store_read`].
fn without_substitutions(command: &str, captured: bool) -> String {
    let chars: Vec<char> = command.chars().collect();
    let mut out = String::with_capacity(command.len());
    let mut i = 0usize;
    for span in crate::substitution_spans(command, captured) {
        // One inside another is replaced with it.
        if span.start < i {
            continue;
        }
        out.extend(&chars[i..span.start.min(chars.len())]);
        out.push_str("$__SUB");
        i = span.end.min(chars.len());
    }
    out.extend(&chars[i..]);
    out
}

/// Brace expansion (`{a,b}`), as many forms as [`MAX_FORMS`]. `${…}` is a
/// variable, not a brace.
///
/// The forms come in the order the shell writes them (the list furthest
/// to the right changes fastest), so the first [`MAX_FORMS`] differ only
/// in the last few lists: those are expanded, and every list in front of
/// them is written once, with its first form. A long text with many
/// lists in it (code, JSON) is read through once, not once for every list.
fn braces(text: &str) -> Vec<String> {
    if !text.contains('{') {
        return vec![text.to_string()];
    }
    Braces::new(text).forms(0, text.chars().count(), 0)
}

/// How deep lists in braces inside lists in braces are expanded; deeper
/// ones are left as they are written.
const MAX_BRACE_DEPTH: usize = 32;

/// A text and the lists in braces in it.
struct Braces {
    chars: Vec<char>,
    /// For each `{` that opens a list (it closes, it has commas of its
    /// own, no `$` stands in front of it): where it closes, and where its
    /// commas are. `None` for every other character.
    lists: Vec<Option<(usize, Vec<usize>)>>,
}

impl Braces {
    fn new(text: &str) -> Self {
        let chars: Vec<char> = text.chars().collect();
        let mut lists: Vec<Option<(usize, Vec<usize>)>> = vec![None; chars.len()];
        // The braces that are open, each with its commas so far.
        let mut open: Vec<(usize, Vec<usize>)> = Vec::new();
        for (at, &c) in chars.iter().enumerate() {
            match c {
                '{' => open.push((at, Vec::new())),
                '}' => {
                    if let Some((start, commas)) = open.pop()
                        && !commas.is_empty()
                        && !(start > 0 && chars[start - 1] == '$')
                    {
                        lists[start] = Some((at, commas));
                    }
                }
                ',' => {
                    if let Some((_, commas)) = open.last_mut() {
                        commas.push(at);
                    }
                }
                _ => {}
            }
        }
        Self { chars, lists }
    }

    /// The first form of `chars[from..to]`: each list replaced by the
    /// first form of its first part.
    fn first(&self, from: usize, to: usize, out: &mut String) {
        // Where to go on after the part being written, and up to where.
        let mut later: Vec<(usize, usize)> = Vec::new();
        let (mut at, mut to) = (from, to);
        loop {
            while at < to {
                match &self.lists[at] {
                    Some((close, commas)) if later.len() < MAX_BRACE_DEPTH => {
                        later.push((close + 1, to));
                        to = commas[0];
                        at += 1;
                    }
                    _ => {
                        out.push(self.chars[at]);
                        at += 1;
                    }
                }
            }
            match later.pop() {
                Some(next) => (at, to) = next,
                None => return,
            }
        }
    }

    /// The forms of `chars[from..to]`, at most [`MAX_FORMS`], in order.
    fn forms(&self, from: usize, to: usize, depth: usize) -> Vec<String> {
        if depth >= MAX_BRACE_DEPTH {
            return vec![self.chars[from..to].iter().collect()];
        }
        // The lists of this text, not those inside them.
        let mut lists = Vec::new();
        let mut at = from;
        while at < to {
            match &self.lists[at] {
                Some((close, _)) => {
                    lists.push(at);
                    at = close + 1;
                }
                None => at += 1,
            }
        }
        // From the right, until there are forms enough: the forms of what
        // stands from `end` on.
        let mut tails = vec![String::new()];
        let mut end = to;
        while tails.len() < MAX_FORMS
            && let Some(start) = lists.pop()
        {
            let Some((close, commas)) = &self.lists[start] else {
                continue;
            };
            let between: String = self.chars[close + 1..end].iter().collect();
            let mut bounds = vec![start];
            bounds.extend(commas);
            bounds.push(*close);
            let mut parts: Vec<String> = Vec::new();
            for pair in bounds.windows(2) {
                if parts.len() >= MAX_FORMS {
                    break;
                }
                parts.extend(self.forms(pair[0] + 1, pair[1], depth + 1));
            }
            let mut next = Vec::new();
            'all: for part in &parts {
                for tail in &tails {
                    if next.len() >= MAX_FORMS {
                        break 'all;
                    }
                    next.push(format!("{part}{between}{tail}"));
                }
            }
            tails = next;
            end = start;
        }
        // Every list in front of those changes only after more forms
        // than are kept.
        let mut head = String::new();
        self.first(from, end, &mut head);
        tails
            .into_iter()
            .map(|tail| format!("{head}{tail}"))
            .collect()
    }
}

/// A path for the approval prompt: control characters replaced, at most
/// 120 characters.
fn shown_safely(path: &str) -> String {
    let clean: String = path
        .chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .collect();
    if clean.chars().count() > 120 {
        let cut: String = clean.chars().take(119).collect();
        format!("{cut}…")
    } else {
        clean
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn braces_variables_and_redirections() {
        assert_eq!(braces("~/.x/{a,b}"), vec!["~/.x/a", "~/.x/b"]);
        assert_eq!(braces("${HOME}/.env"), vec!["${HOME}/.env"]);
        assert_eq!(braces("{a,{b,c}}d"), vec!["ad", "bd", "cd"]);
        assert_eq!(input_redirect("<~/.env"), Some("~/.env"));
        assert_eq!(input_redirect("cat<f"), Some("f"));
        assert_eq!(input_redirect("0<"), Some(""));
        assert_eq!(input_redirect("<<EOF"), None);
        assert_eq!(input_redirect("<<<"), None);
        assert_eq!(input_redirect("<(ls)"), None);
        assert_eq!(after_variable("$DIR/.env"), Some(".env"));
        assert_eq!(after_variable("${X}/a"), Some("a"));
        assert_eq!(after_variable("$(x)"), None);
        assert_eq!(clean_word("~/.hermes/.env)"), "~/.hermes/.env");
        assert_eq!(clean_word("f(x)"), "f(x)");
        assert_eq!(
            without_substitutions("a $(b $(c) d) `e` <(f) 'x $(y)' \"$(z)\"", false),
            "a $__SUB $__SUB $__SUB 'x $(y)' \"$__SUB\""
        );
    }

    /// Brace expansion as it was written first: the text is copied and
    /// read again for every list in it. Kept to compare with.
    fn braces_one_list_at_a_time(text: &str) -> Vec<String> {
        let chars: Vec<char> = text.chars().collect();
        for i in 0..chars.len() {
            if chars[i] != '{' || (i > 0 && chars[i - 1] == '$') {
                continue;
            }
            let mut depth = 0usize;
            let mut commas = Vec::new();
            let mut close = None;
            for (j, &c) in chars.iter().enumerate().skip(i) {
                match c {
                    '{' => depth += 1,
                    '}' => {
                        depth -= 1;
                        if depth == 0 {
                            close = Some(j);
                            break;
                        }
                    }
                    ',' if depth == 1 => commas.push(j),
                    _ => {}
                }
            }
            let Some(close) = close else {
                continue;
            };
            if commas.is_empty() {
                continue;
            }
            let prefix: String = chars[..i].iter().collect();
            let suffix: String = chars[close + 1..].iter().collect();
            let mut bounds = vec![i];
            bounds.extend(commas);
            bounds.push(close);
            let mut out = Vec::new();
            for pair in bounds.windows(2) {
                let alternative: String = chars[pair[0] + 1..pair[1]].iter().collect();
                for form in braces_one_list_at_a_time(&format!("{prefix}{alternative}{suffix}")) {
                    if out.len() >= MAX_FORMS {
                        return out;
                    }
                    out.push(form);
                }
            }
            return out;
        }
        vec![text.to_string()]
    }

    /// The forms are the ones a list-by-list expansion gives, in the same
    /// order, for every short text of braces, commas and names.
    #[test]
    fn braces_give_the_same_forms_read_once_as_list_by_list() {
        let mut state = 0x0b5e_55ed_u64;
        let mut next = move |n: usize| {
            state ^= state >> 12;
            state ^= state << 25;
            state ^= state >> 27;
            ((state.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 33) % n as u64) as usize
        };
        const PIECES: [&str; 12] = ["{", "{", "}", "}", ",", ",", "a", "b", "/", "$", ".x", "~"];
        for _ in 0..20_000 {
            let text: String = (0..1 + next(18))
                .map(|_| PIECES[next(PIECES.len())])
                .collect();
            // A list right after one whose part ends in `$`: read list by
            // list it was a variable (`a${c,d}`); the shell expands both.
            if text.contains("$,") || text.contains("$}") {
                continue;
            }
            assert_eq!(braces(&text), braces_one_list_at_a_time(&text), "{text:?}");
        }
        assert_eq!(braces("{a$,b}{c,d}"), vec!["a$c", "a$d", "bc", "bd"]);
    }

    /// Code or JSON in one word has a list in braces every few characters:
    /// it is read through once.
    #[test]
    fn braces_in_a_long_text_are_expanded_quickly() {
        let text = "fn f() { g(a, b); } let x = {\"k\": [1, 2], \"v\": {\"a\": 1, \"b\": 2}};\n"
            .repeat(2000);
        let start = std::time::Instant::now();
        let forms = braces(&text);
        assert_eq!(forms.len(), MAX_FORMS);
        // Every list but the last few is written with its first part.
        assert!(
            forms
                .iter()
                .all(|form| form.starts_with("fn f()  g(a let x = \"k\": [1;\n"))
        );
        assert!(
            start.elapsed() < std::time::Duration::from_secs(2),
            "{:?}",
            start.elapsed()
        );
    }

    #[test]
    fn code_tokens_skip_identity_files() {
        assert!(
            code_tokens("print(open('/root/.x/.env').read())").contains(&"/root/.x/.env".into())
        );
        assert!(code_tokens("ssh -i ~/.ssh/id_rsa host").is_empty());
        assert!(code_tokens("-oIdentityFile=~/.ssh/k").is_empty());
        assert_eq!(
            code_tokens("f\"{home}/.codex/auth.json\""),
            vec!["/.codex/auth.json"]
        );
        assert!(
            joined_names("os.path.join(h, '.codex', 'auth.json')")
                .contains(&".codex/auth.json".to_string())
        );
    }
}
