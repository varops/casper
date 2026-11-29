//! Credential locations: never written by a tool, never read through the
//! file tools.
//!
//! The built-in list is the places where a stolen or planted file gives
//! someone else a way in: SSH keys and `authorized_keys`, cloud and cluster
//! credentials, sudo rules, `.netrc`, GnuPG keys. Writes there are refused
//! for every tool (file tools by the real path, `bash` by the paths a
//! command names), whatever the approval mode; reads of those files and of
//! project `.env` files are refused for `read_file`, `search_files` and `@`
//! references. `protected_paths` adds more paths (refused for reads and
//! writes alike); `allow_credential_paths` turns the built-in list off,
//! never the user's own additions.
//!
//! A second list, the secret stores (`HOME_STORES`, `CASPER_STORES`), names
//! the files whose contents are keys: other agents' key files, SSH private
//! keys, cloud, registry and database logins, Casper's own keys (and, for
//! the shell, `.env` files outside the workspace). A shell command that
//! reads, copies or sends one asks a human every time (see `reads`), and
//! the file tools do not read them. `allow_credential_paths` turns this
//! list off too; `protected_paths` stay.

use std::path::{Component, Path, PathBuf};

/// `.env` files that are templates, meant to be shared: readable.
const ENV_TEMPLATES: [&str; 5] = ["example", "sample", "template", "dist", "defaults"];

/// What is guarded, for one agent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathGuard {
    /// Home folders whose credential folders are guarded. `/root`,
    /// `/home/<user>` and `/Users/<user>` always are.
    pub homes: Vec<PathBuf>,
    /// `protected_paths`: refused for reads and writes.
    pub extra: Vec<PathBuf>,
    /// `allow_credential_paths`: the built-in list is off (dangerous).
    pub allow_credentials: bool,
    /// The folders whose `.env` files are the owner's project (the
    /// workspace): reading one there is judged as before. Empty when not
    /// known.
    pub workspaces: Vec<PathBuf>,
    /// Casper's home folders besides `~/.casper` and its profiles
    /// (`CASPER_HOME`), whose key files are secret stores.
    pub casper_homes: Vec<PathBuf>,
}

/// The process's configuration (`protected_paths`, `allow_credential_paths`),
/// set once at start.
static CONFIGURED: std::sync::RwLock<(Vec<PathBuf>, bool)> =
    std::sync::RwLock::new((Vec::new(), false));

/// Apply the configuration to every [`PathGuard::process_default`] made from
/// now on.
pub fn configure(extra: Vec<PathBuf>, allow_credentials: bool) {
    if let Ok(mut c) = CONFIGURED.write() {
        *c = (extra, allow_credentials);
    }
}

impl Default for PathGuard {
    fn default() -> Self {
        Self::process_default()
    }
}

impl PathGuard {
    /// `$HOME`, with the process's configuration.
    pub fn process_default() -> Self {
        let (extra, allow_credentials) = CONFIGURED.read().map(|c| c.clone()).unwrap_or_default();
        let absolute = |name: &str| {
            std::env::var_os(name)
                .map(PathBuf::from)
                .filter(|h| h.is_absolute())
                .into_iter()
                .collect::<Vec<_>>()
        };
        Self {
            homes: absolute("HOME"),
            extra,
            allow_credentials,
            workspaces: Vec::new(),
            casper_homes: absolute("CASPER_HOME"),
        }
    }

    /// For one home folder, nothing added (tests, and callers that know
    /// the home).
    pub fn for_home(home: impl Into<PathBuf>) -> Self {
        Self {
            homes: vec![home.into()],
            extra: Vec::new(),
            allow_credentials: false,
            workspaces: Vec::new(),
            casper_homes: Vec::new(),
        }
    }

    /// The same guard, knowing that `workspace` is the owner's project
    /// (its `.env` files are judged as before).
    pub fn with_workspace(mut self, workspace: impl Into<PathBuf>) -> Self {
        let workspace = workspace.into();
        if workspace.is_absolute() && !self.workspaces.contains(&workspace) {
            self.workspaces.push(workspace);
        }
        self
    }

    /// The same guard, with `home` as one of Casper's home folders.
    pub fn with_casper_home(mut self, home: impl Into<PathBuf>) -> Self {
        let home = home.into();
        if home.is_absolute() && !self.casper_homes.contains(&home) {
            self.casper_homes.push(home);
        }
        self
    }

    pub fn with_extra(mut self, extra: Vec<PathBuf>) -> Self {
        self.extra = extra;
        self
    }

    pub fn allowing_credentials(mut self, allow: bool) -> Self {
        self.allow_credentials = allow;
        self
    }

    /// The first home folder (what `~` means in a command).
    fn home(&self) -> Option<&Path> {
        self.homes.first().map(PathBuf::as_path)
    }

    /// What kind of credential location `path` is, if it is one: the
    /// built-in list (unless allowed) and `protected_paths`.
    pub fn credential(&self, path: &Path) -> Option<&'static str> {
        let p = normalize(path);
        if !self.allow_credentials {
            if p.starts_with("/etc")
                && p.file_name().is_some()
                && p.strip_prefix("/etc").ok().is_some_and(|rest| {
                    rest.components().next().is_some_and(
                        |c| matches!(c, Component::Normal(n) if n.to_string_lossy().starts_with("sudoers")),
                    )
                })
            {
                return Some("sudo rules (/etc/sudoers)");
            }
            for home in self.home_candidates(&p) {
                if let Ok(rest) = p.strip_prefix(&home)
                    && let Some(kind) = in_home(rest)
                {
                    return Some(kind);
                }
            }
        }
        for extra in &self.extra {
            let lexical = normalize(extra);
            let real = extra.canonicalize().ok();
            if p.starts_with(&lexical) || real.is_some_and(|r| p.starts_with(r)) {
                return Some("a protected path (protected_paths)");
            }
        }
        None
    }

    /// Why a tool may not write `path`, or `None`.
    pub fn write_block(&self, path: &Path) -> Option<String> {
        self.credential(path)
            .map(|kind| refusal(path, kind, "write"))
    }

    /// Why the file tools may not read `path` (a credential file, a secret
    /// store such as another agent's key file, a project `.env` file, a
    /// protected path), or `None`.
    pub fn read_block(&self, path: &Path) -> Option<String> {
        if let Some(kind) = self.credential(path)
            && !ssh_client_config(path)
        {
            return Some(refusal(path, kind, "read"));
        }
        if let Some(StoreHit::File(kind)) = self.secret_store(path) {
            return Some(refusal(path, kind, "read"));
        }
        if !self.allow_credentials && is_env_file(path) {
            return Some(format!(
                "{} holds environment secrets (.env); file tools do not read it. Ask the \
                 user for the values you need, or read the project's .env.example",
                path.display()
            ));
        }
        None
    }

    /// The home folders that may hold `path`: the configured ones, `/root`,
    /// and `/home/<user>` or `/Users/<user>` when `path` is under one.
    fn home_candidates(&self, path: &Path) -> Vec<PathBuf> {
        let mut out: Vec<PathBuf> = self.homes.iter().map(|h| normalize(h)).collect();
        for h in &self.homes {
            if let Ok(real) = h.canonicalize() {
                out.push(real);
            }
        }
        out.push(PathBuf::from("/root"));
        let mut parts = path.components();
        if let (
            Some(Component::RootDir),
            Some(Component::Normal(top)),
            Some(Component::Normal(user)),
        ) = (parts.next(), parts.next(), parts.next())
            && (top == "home" || top == "Users")
        {
            out.push(Path::new("/").join(top).join(user));
        }
        out
    }

    /// The credential location a word of a shell command names, if any:
    /// `~/…`, `$HOME/…`, `${HOME}/…`, `~user/…`, an absolute path, or a
    /// relative path that starts with a credential folder (`.ssh/…`, as in
    /// a command run from the home folder).
    pub fn word_credential(&self, word: &str) -> Option<&'static str> {
        let word = word.trim().trim_matches(|c| c == '"' || c == '\'');
        if word.is_empty() {
            return None;
        }
        match self.expand_word(word) {
            Some(path) => self.credential(&path),
            None if !self.allow_credentials => in_home(Path::new(word)),
            None => None,
        }
    }

    /// The credential file (a secret store) a word of a shell command
    /// names, read like [`word_credential`](Self::word_credential): its
    /// kind, in plain words. A folder that holds one is not named.
    pub fn word_secret_store(&self, word: &str) -> Option<&'static str> {
        let word = word.trim().trim_matches(|c| c == '"' || c == '\'');
        if word.is_empty() {
            return None;
        }
        let stores = self.stores(false);
        let hit = match self.expand_word(word) {
            Some(path) => stores.absolute(&path_segments(&path.to_string_lossy())),
            None => stores.home_relative(&relative_segments(word)),
        };
        match hit {
            Some(StoreHit::File(kind)) => Some(kind),
            _ => None,
        }
    }

    /// A shell word as a path: `~`, `~/…`, `$HOME/…`, `${HOME}/…`,
    /// `~user/…` or an absolute path; `None` for anything else.
    pub(crate) fn expand_word(&self, word: &str) -> Option<PathBuf> {
        if word == "~" || word == "$HOME" || word == "${HOME}" {
            self.home().map(Path::to_path_buf)
        } else if let Some(rest) = word
            .strip_prefix("~/")
            .or_else(|| word.strip_prefix("$HOME/"))
            .or_else(|| word.strip_prefix("${HOME}/"))
        {
            self.home().map(|h| h.join(rest))
        } else if let Some(rest) = word.strip_prefix('~') {
            // `~user/…`
            let (user, tail) = rest.split_once('/').unwrap_or((rest, ""));
            if user.is_empty()
                || !user
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || "._-".contains(c))
            {
                None
            } else if user == "root" {
                Some(PathBuf::from("/root").join(tail))
            } else {
                Some(PathBuf::from("/home").join(user).join(tail))
            }
        } else if word.starts_with('/') {
            Some(PathBuf::from(word))
        } else {
            None
        }
    }

    /// The secret store `path` is: a credential file, or a folder that
    /// holds some. Read literally (a `*` in it is a name, not a glob).
    pub fn secret_store(&self, path: &Path) -> Option<StoreHit> {
        let mut stores = self.stores(false);
        stores.literal = true;
        stores.absolute(&path_segments(&path.to_string_lossy()))
    }

    /// The secret stores this guard knows, ready to match paths against.
    /// `dotglob`: a glob's `*` also matches names that start with a dot.
    pub fn stores(&self, dotglob: bool) -> Stores {
        fn add(list: &mut Vec<Vec<Part>>, parts: Vec<Part>) {
            if !list.contains(&parts) {
                list.push(parts);
            }
        }
        fn named(p: &Path) -> Vec<Part> {
            path_segments(&p.to_string_lossy())
                .into_iter()
                .map(Part::Name)
                .collect()
        }
        fn rooted(roots: &[Vec<Part>], list: &[(&[S], &'static str)]) -> Vec<Pattern> {
            let mut out = Vec::new();
            for root in roots {
                for (parts, kind) in list {
                    let mut full = root.clone();
                    full.extend(parts.iter().map(S::part));
                    out.push((full, *kind));
                }
            }
            out
        }
        let builtin = !self.allow_credentials;
        let mut homes: Vec<Vec<Part>> = Vec::new();
        for h in &self.homes {
            add(&mut homes, named(&normalize(h)));
            if let Ok(real) = h.canonicalize() {
                add(&mut homes, named(&real));
            }
        }
        add(&mut homes, vec![Part::name("root")]);
        add(&mut homes, vec![Part::name("home"), Part::Any]);
        add(&mut homes, vec![Part::name("Users"), Part::Any]);
        // Casper's homes: `~/.casper`, its profiles, and `CASPER_HOME`.
        let casper_in_home = [
            vec![Part::name(".casper")],
            vec![Part::name(".casper"), Part::name("profiles"), Part::Any],
        ];
        let mut casper: Vec<Vec<Part>> = Vec::new();
        for home in &homes {
            for tail in &casper_in_home {
                let mut full = home.clone();
                full.extend(tail.iter().cloned());
                add(&mut casper, full);
            }
        }
        for h in &self.casper_homes {
            add(&mut casper, named(&normalize(h)));
            if let Ok(real) = h.canonicalize() {
                add(&mut casper, named(&real));
            }
        }
        let mut stores = Stores {
            absolute: Vec::new(),
            home_relative: Vec::new(),
            casper_relative: Vec::new(),
            workspaces: Vec::new(),
            home: self.home().map(|h| path_segments(&h.to_string_lossy())),
            builtin,
            dotglob,
            literal: false,
        };
        if builtin {
            stores.absolute.extend(rooted(&homes, HOME_STORES));
            stores.absolute.extend(rooted(&casper, CASPER_STORES));
            stores
                .home_relative
                .extend(rooted(&[Vec::new()], HOME_STORES));
            stores
                .home_relative
                .extend(rooted(&casper_in_home, CASPER_STORES));
            stores
                .casper_relative
                .extend(rooted(&[Vec::new()], CASPER_STORES));
        }
        for extra in &self.extra {
            let mut forms = vec![named(&normalize(extra))];
            if let Ok(real) = extra.canonicalize() {
                forms.push(named(&real));
            }
            for form in forms {
                let mut below = form.clone();
                below.push(Part::Below);
                stores.absolute.push((form, PROTECTED));
                stores.absolute.push((below, PROTECTED));
            }
        }
        for w in &self.workspaces {
            let mut forms = vec![path_segments(&w.to_string_lossy())];
            if let Ok(real) = w.canonicalize() {
                forms.push(path_segments(&real.to_string_lossy()));
            }
            for form in forms {
                if !form.is_empty() && !stores.workspaces.contains(&form) {
                    stores.workspaces.push(form);
                }
            }
        }
        stores
    }
}

/// What reading a secret store gives away, in plain words (approval
/// prompts and refusals name it).
const AGENT_KEYS: &str = "another agent's keys";
const SSH_KEY: &str = "an SSH private key";
const CASPER_KEYS: &str = "Casper's own keys";
const CASPER_SIGN_INS: &str = "Casper's sign-ins";
const CASPER_VAULT: &str = "Casper's credential vault";
const PROTECTED: &str = "a protected path (protected_paths)";

/// Whether a store kind is Casper's own (keys, sign-ins, vault).
pub fn is_caspers_own(kind: &str) -> bool {
    matches!(kind, CASPER_KEYS | CASPER_SIGN_INS | CASPER_VAULT)
}
const ENV_OUTSIDE: &str = "environment secrets outside the workspace";

/// One name in a secret store's path, as the tables write it.
#[derive(Debug, Clone, Copy)]
enum S {
    /// This name.
    N(&'static str),
    /// Any one name (a profile, an agent).
    Any,
    /// Everything below: one name or more.
    Below,
    /// A private key's name in `~/.ssh`: anything but public keys
    /// (`*.pub`), client configuration (`config`, `config.d`, `*.conf`),
    /// `known_hosts` and `authorized_keys`.
    SshKey,
    /// `*.env` (`credentials.env`, `matrix.env` …).
    EnvName,
    /// `*-secret` (`telegram-webhook-secret` …).
    SecretName,
}

impl S {
    fn part(&self) -> Part {
        match *self {
            S::N(name) => Part::name(name),
            S::Any => Part::Any,
            S::Below => Part::Below,
            S::SshKey => Part::SshKey,
            S::EnvName => Part::EnvName,
            S::SecretName => Part::SecretName,
        }
    }
}

use S::{Any as AnyName, Below, EnvName, N, SecretName, SshKey};

/// Secret stores in a home folder (`~`, `/root`, `/home/<user>`,
/// `/Users/<user>`): files whose contents are keys, so reading one hands
/// them over. The one list both the shell check and the file tools use.
const HOME_STORES: &[(&[S], &str)] = &[
    // Other agents' homes.
    (&[N(".hermes"), N(".env")], AGENT_KEYS),
    (&[N(".hermes"), N("auth.json")], AGENT_KEYS),
    (&[N(".hermes"), N("auth.lock")], AGENT_KEYS),
    (&[N(".hermes"), N(".anthropic_oauth.json")], AGENT_KEYS),
    (&[N(".hermes"), N("credentials"), Below], AGENT_KEYS),
    (
        &[N(".hermes"), N("profiles"), AnyName, N(".env")],
        AGENT_KEYS,
    ),
    (
        &[N(".hermes"), N("profiles"), AnyName, N("auth.json")],
        AGENT_KEYS,
    ),
    (&[N(".claude"), N(".credentials.json")], AGENT_KEYS),
    (&[N(".claude.json")], AGENT_KEYS),
    (&[N(".codex"), N("auth.json")], AGENT_KEYS),
    (&[N(".openclaw"), N(".env")], AGENT_KEYS),
    (&[N(".openclaw"), N("openclaw.json")], AGENT_KEYS),
    (&[N(".openclaw"), N("credentials"), Below], AGENT_KEYS),
    (
        &[
            N(".openclaw"),
            N("agents"),
            AnyName,
            N("agent"),
            N("auth-profiles.json"),
        ],
        AGENT_KEYS,
    ),
    (
        &[
            N(".openclaw"),
            N("agents"),
            AnyName,
            N("agent"),
            N("auth.json"),
        ],
        AGENT_KEYS,
    ),
    (
        &[N(".config"), N("gh"), N("hosts.yml")],
        "GitHub CLI sign-in (~/.config/gh/hosts.yml)",
    ),
    // Personal credentials.
    (&[N(".ssh"), SshKey], SSH_KEY),
    (
        &[N(".aws"), N("credentials")],
        "cloud credentials (~/.aws/credentials)",
    ),
    (&[N(".netrc")], "login credentials (~/.netrc)"),
    (
        &[N(".docker"), N("config.json")],
        "registry logins (~/.docker/config.json)",
    ),
    (
        &[N(".kube"), N("config")],
        "cluster credentials (~/.kube/config)",
    ),
    (
        &[N(".git-credentials")],
        "saved git passwords (~/.git-credentials)",
    ),
    (&[N(".pgpass")], "database passwords (~/.pgpass)"),
    (&[N(".npmrc")], "package registry tokens (~/.npmrc)"),
    (&[N(".pypirc")], "package registry tokens (~/.pypirc)"),
    (
        &[N(".gnupg"), N("private-keys-v1.d"), Below],
        "GnuPG private keys",
    ),
    (&[N(".gnupg"), N("secring.gpg")], "GnuPG private keys"),
];

/// Secret stores in one of Casper's home folders (any `CASPER_HOME`,
/// `~/.casper` and its profiles).
const CASPER_STORES: &[(&[S], &str)] = &[
    (&[EnvName], CASPER_KEYS),
    (&[SecretName], CASPER_KEYS),
    (&[N("dashboard.token")], CASPER_KEYS),
    (&[N("auth"), Below], CASPER_SIGN_INS),
    (&[N("mcp"), N("tokens"), Below], CASPER_SIGN_INS),
    (&[N("vault"), Below], CASPER_VAULT),
];

/// One name in a full store pattern.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Part {
    Name(String),
    Any,
    Below,
    SshKey,
    EnvName,
    SecretName,
}

impl Part {
    fn name(name: &str) -> Self {
        Part::Name(name.to_string())
    }
}

type Pattern = (Vec<Part>, &'static str);

/// What a path is to the secret store list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoreHit {
    /// A credential file (or a glob that could match one), and its kind.
    File(&'static str),
    /// A folder that holds credential files; their kind when they are all
    /// of one kind.
    Folder(Option<&'static str>),
}

/// How a path fits a pattern.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Fit {
    No,
    /// The path is a folder above it.
    Above,
    Exact,
}

/// The secret stores of one guard, as patterns (see [`PathGuard::stores`]).
/// Paths are given as names (see [`path_segments`]); a name may hold a
/// shell glob (`*`, `?`, `[…]`, and `**` for any depth).
#[derive(Debug, Clone)]
pub struct Stores {
    absolute: Vec<Pattern>,
    home_relative: Vec<Pattern>,
    casper_relative: Vec<Pattern>,
    workspaces: Vec<Vec<String>>,
    home: Option<Vec<String>>,
    builtin: bool,
    dotglob: bool,
    /// Names are names, never globs.
    literal: bool,
}

impl Stores {
    /// Nothing to look for (`allow_credential_paths` on, no
    /// `protected_paths`).
    pub fn is_empty(&self) -> bool {
        !self.builtin && self.absolute.is_empty()
    }

    /// What an absolute path (its names) is.
    pub fn absolute(&self, names: &[String]) -> Option<StoreHit> {
        self.best(&self.absolute, names)
    }

    /// What a path relative to a home folder is (`.ssh/id_rsa`).
    pub fn home_relative(&self, names: &[String]) -> Option<StoreHit> {
        self.best(&self.home_relative, names)
    }

    /// What a path relative to Casper's home is (`$CASPER_HOME/…`).
    pub fn casper_relative(&self, names: &[String]) -> Option<StoreHit> {
        self.best(&self.casper_relative, names)
    }

    fn best(&self, patterns: &[Pattern], names: &[String]) -> Option<StoreHit> {
        // `**/**` is `**`; past a few, another `**` is taken as `*` (each
        // one multiplies the ways to match).
        let mut names: Vec<String> = names.to_vec();
        if !self.literal {
            names.dedup_by(|a, b| a == "**" && b == "**");
            let mut deep = 0;
            for name in &mut names {
                if name == "**" {
                    deep += 1;
                    if deep > 3 {
                        *name = "*".into();
                    }
                }
            }
        }
        let names = &names[..];
        let mut folder: Option<Option<&'static str>> = None;
        for (pattern, kind) in patterns {
            match self.fit(names, pattern) {
                Fit::Exact => return Some(StoreHit::File(kind)),
                Fit::Above => {
                    folder = Some(match folder {
                        None => Some(*kind),
                        Some(Some(k)) if k == *kind => Some(k),
                        Some(Some(k)) if is_caspers_own(k) && is_caspers_own(kind) => {
                            Some(CASPER_KEYS)
                        }
                        Some(_) => None,
                    })
                }
                Fit::No => {}
            }
        }
        folder.map(StoreHit::Folder)
    }

    /// Whether an absolute path is (or a glob could match) an environment
    /// file (`.env`, `.env.<name>`, `.envrc`) outside the workspace.
    pub fn env_outside(&self, names: &[String]) -> bool {
        let Some((last, dirs)) = names.split_last() else {
            return false;
        };
        self.env_name(last) && !self.in_workspace(dirs)
    }

    /// Whether a name is (or a glob could match) an environment file.
    pub fn env_name(&self, name: &str) -> bool {
        if !self.builtin {
            return false;
        }
        if self.literal || !has_glob(name) {
            return is_env_file(Path::new(name));
        }
        [".env", ".env.local", ".env.production", ".envrc"]
            .iter()
            .any(|n| self.glob(name, n))
    }

    /// Whether a folder (its names) is in the workspace (literally: a glob
    /// is never taken for the workspace).
    fn in_workspace(&self, dirs: &[String]) -> bool {
        self.workspaces
            .iter()
            .any(|w| dirs.len() >= w.len() && dirs[..w.len()] == w[..])
    }

    /// An absolute path for a person to read: `~/…` under the home folder.
    pub fn display(&self, names: &[String]) -> String {
        if let Some(home) = &self.home
            && !home.is_empty()
            && names.len() >= home.len()
            && names[..home.len()] == home[..]
        {
            let rest = &names[home.len()..];
            return if rest.is_empty() {
                "~".into()
            } else {
                format!("~/{}", rest.join("/"))
            };
        }
        format!("/{}", names.join("/"))
    }

    fn fit(&self, names: &[String], pattern: &[Part]) -> Fit {
        let Some((name, rest)) = names.split_first() else {
            return if pattern.is_empty() {
                Fit::Exact
            } else {
                Fit::Above
            };
        };
        if !self.literal && name == "**" {
            // Any depth: no names, or one more and still any depth.
            let mut best = self.fit(rest, pattern);
            if let Some((first, after)) = pattern.split_first() {
                best = best.max(if *first == Part::Below {
                    Fit::Exact
                } else {
                    self.fit(names, after)
                });
            }
            return best;
        }
        let Some((part, after)) = pattern.split_first() else {
            return Fit::No;
        };
        if !self.part_fits(name, part) {
            return Fit::No;
        }
        if *part == Part::Below {
            return Fit::Exact;
        }
        self.fit(rest, after)
    }

    fn part_fits(&self, name: &str, part: &Part) -> bool {
        match part {
            Part::Name(n) => self.glob(name, n),
            Part::Any | Part::Below => !name.is_empty(),
            Part::SshKey => self.could_be(name, ssh_private_key, &["id_rsa", "id_ed25519"]),
            Part::EnvName => self.could_be(
                name,
                |n| n.len() > 4 && n.ends_with(".env"),
                &["credentials.env", "matrix.env"],
            ),
            Part::SecretName => self.could_be(
                name,
                |n| n.len() > 7 && n.ends_with("-secret"),
                &["telegram-webhook-secret"],
            ),
        }
    }

    /// Whether `name` (a glob) could match a name `test` accepts: one of
    /// `examples`, or a name made from the glob itself.
    fn could_be(&self, name: &str, test: fn(&str) -> bool, examples: &[&str]) -> bool {
        if self.literal || !has_glob(name) {
            return test(name);
        }
        examples.iter().any(|e| self.glob(name, e))
            || witnesses(name)
                .iter()
                .any(|w| test(w) && self.glob(name, w))
    }

    /// Whether glob `pattern` matches `name` (a name of a store pattern).
    fn glob(&self, pattern: &str, name: &str) -> bool {
        if self.literal || !has_glob(pattern) {
            return pattern == name;
        }
        // A leading dot is matched only by a dot, unless `dotglob` is on.
        if name.starts_with('.') && !self.dotglob && !pattern.starts_with('.') {
            return false;
        }
        let p: Vec<char> = pattern.chars().collect();
        let t: Vec<char> = name.chars().collect();
        glob_match(&p, &t)
    }
}

/// An SSH client configuration file other than `~/.ssh/config` itself: one
/// `Include`d from it (`~/.ssh/work.conf`, `~/.ssh/config.d/hosts`). It
/// names hosts, users and key paths, so it may be read; writing it stays
/// guarded like the rest of `~/.ssh`.
fn ssh_client_config(path: &Path) -> bool {
    let names: Vec<String> = path
        .components()
        .filter_map(|c| match c {
            Component::Normal(n) => Some(n.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect();
    match names.as_slice() {
        [.., ssh, name] if ssh == ".ssh" => name.ends_with(".conf") || name.ends_with(".config"),
        [.., ssh, dir, _] if ssh == ".ssh" => dir == "config.d",
        _ => false,
    }
}

/// A private key's file name in `~/.ssh`. Client configuration (`config`,
/// `config.d/`, a file `Include`d from it such as `work.conf`) names hosts,
/// users and key paths, not keys.
fn ssh_private_key(name: &str) -> bool {
    !(name.ends_with(".pub")
        || name.starts_with("known_hosts")
        || name.starts_with("authorized_keys")
        || name.starts_with("config")
        || name.ends_with(".conf")
        || name.ends_with(".config")
        || matches!(name, "environment" | "rc"))
}

/// Whether a name holds a shell glob.
pub fn has_glob(name: &str) -> bool {
    name.contains(['*', '?', '['])
}

/// Names a glob matches, made from the glob: each `*` as nothing and as
/// `x`, each `?` as `x`, each `[…]` as a character it allows.
fn witnesses(pattern: &str) -> Vec<String> {
    let mut out = Vec::new();
    for star in ["", "x"] {
        let mut s = String::new();
        let mut chars = pattern.chars().peekable();
        while let Some(c) = chars.next() {
            match c {
                '*' => s.push_str(star),
                '?' => s.push('x'),
                '\\' => {
                    if let Some(n) = chars.next() {
                        s.push(n);
                    }
                }
                '[' => {
                    let mut class = String::new();
                    for d in chars.by_ref() {
                        if d == ']' && !class.is_empty() {
                            break;
                        }
                        class.push(d);
                    }
                    let negated = class.starts_with(['!', '^']);
                    let pick = if negated {
                        ['x', 'y', 'z', '0']
                            .into_iter()
                            .find(|c| !class[1..].contains(*c))
                            .unwrap_or('x')
                    } else {
                        class.chars().next().unwrap_or('x')
                    };
                    s.push(pick);
                }
                _ => s.push(c),
            }
        }
        out.push(s);
    }
    out
}

/// Shell pattern matching of one name: `*`, `?`, `[…]` (`!` or `^`
/// negates, ranges), `\` escapes.
/// Iterative, so a pattern full of stars costs no more than its length
/// times the name's.
fn glob_match(p: &[char], t: &[char]) -> bool {
    let (mut pi, mut ti) = (0usize, 0usize);
    // Where the last star was, and where in the name it started matching.
    let mut star: Option<(usize, usize)> = None;
    while ti < t.len() {
        if pi < p.len() && p[pi] == '*' {
            star = Some((pi, ti));
            pi += 1;
            continue;
        }
        if pi < p.len()
            && let Some(len) = one_char(&p[pi..], t[ti])
        {
            pi += len;
            ti += 1;
            continue;
        }
        match star {
            Some((sp, st)) => {
                pi = sp + 1;
                ti = st + 1;
                star = Some((sp, st + 1));
            }
            None => return false,
        }
    }
    p[pi..].iter().all(|c| *c == '*')
}

/// How much of the pattern its first element (`?`, `\x`, `[…]`, a
/// character) takes, when it matches `c`.
fn one_char(p: &[char], c: char) -> Option<usize> {
    match p[0] {
        '?' => Some(1),
        '\\' if p.len() > 1 => (p[1] == c).then_some(2),
        '[' => {
            let negated = matches!(p.get(1), Some('!' | '^'));
            let start = if negated { 2 } else { 1 };
            let mut i = start;
            let mut hit = false;
            while i < p.len() && (p[i] != ']' || i == start) {
                if i + 2 < p.len() && p[i + 1] == '-' && p[i + 2] != ']' {
                    hit |= p[i] <= c && c <= p[i + 2];
                    i += 3;
                } else {
                    hit |= p[i] == c;
                    i += 1;
                }
            }
            if i >= p.len() {
                // No closing bracket: a literal `[`.
                return (c == '[').then_some(1);
            }
            (hit != negated).then_some(i + 1)
        }
        x => (x == c).then_some(1),
    }
}

/// The names of an absolute path, with `.` and `..` resolved without
/// touching the filesystem.
pub fn path_segments(path: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                out.pop();
            }
            name => out.push(name.to_string()),
        }
    }
    out
}

/// The names of a relative path: `.` dropped, `..` resolved where it can
/// be and kept at the start where it cannot.
pub fn relative_segments(path: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." if out.last().is_some_and(|l| l != "..") => {
                out.pop();
            }
            name => out.push(name.to_string()),
        }
    }
    out
}

/// What an environment file outside the workspace is, for a reason.
pub(crate) fn env_outside_kind() -> &'static str {
    ENV_OUTSIDE
}

/// The message for a refused credential path.
fn refusal(path: &Path, kind: &str, verb: &str) -> String {
    if kind.contains("protected_paths") {
        format!("{} is {kind}; tools may not {verb} it", path.display())
    } else {
        format!(
            "{} is {kind}: tools never {verb} credential files, in any approval mode \
             (allow_credential_paths turns this off; dangerous)",
            path.display()
        )
    }
}

/// A credential location relative to a home folder.
fn in_home(rest: &Path) -> Option<&'static str> {
    let parts: Vec<String> = rest
        .components()
        .filter_map(|c| match c {
            Component::Normal(n) => Some(n.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect();
    let first = parts.first()?;
    match first.as_str() {
        ".ssh" => match parts.get(1).map(String::as_str) {
            // The client configuration and known hosts are ordinary files.
            Some("config" | "known_hosts" | "known_hosts.old") if parts.len() == 2 => None,
            _ => Some("SSH keys and authorized_keys (~/.ssh)"),
        },
        ".aws" => Some("cloud credentials (~/.aws)"),
        ".kube" if parts.get(1).map(String::as_str) == Some("config") => {
            Some("cluster credentials (~/.kube/config)")
        }
        ".netrc" if parts.len() == 1 => Some("login credentials (~/.netrc)"),
        ".gnupg" => Some("GnuPG keys (~/.gnupg)"),
        _ => None,
    }
}

/// `.env`, `.envrc` and `.env.<name>` files, except templates
/// (`.env.example`, `.env.sample` …).
pub fn is_env_file(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    if name == ".env" || name == ".envrc" {
        return true;
    }
    match name.strip_prefix(".env.") {
        Some(suffix) => {
            let suffix = suffix.to_ascii_lowercase();
            !suffix.is_empty() && !ENV_TEMPLATES.iter().any(|t| suffix == *t)
        }
        None => false,
    }
}

/// `..` and `.` removed without touching the filesystem.
fn normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for c in path.components() {
        match c {
            Component::ParentDir => {
                out.pop();
            }
            Component::CurDir => {}
            other => out.push(other),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn guard() -> PathGuard {
        PathGuard::for_home("/fake/home")
    }

    #[test]
    fn credential_locations_under_any_home() {
        let g = guard();
        for p in [
            "/fake/home/.ssh/id_ed25519",
            "/fake/home/.ssh/authorized_keys",
            "/fake/home/.ssh",
            "/fake/home/.aws/credentials",
            "/fake/home/.kube/config",
            "/fake/home/.netrc",
            "/fake/home/.gnupg/private-keys-v1.d/x.key",
            "/root/.ssh/authorized_keys",
            "/home/bob/.ssh/id_rsa",
            "/Users/ann/.aws/config",
            "/etc/sudoers",
            "/etc/sudoers.d/casper",
            "/fake/home/x/../.ssh/id_rsa",
        ] {
            assert!(g.credential(Path::new(p)).is_some(), "{p}");
        }
        for p in [
            "/fake/home/.ssh/config",
            "/fake/home/.ssh/known_hosts",
            "/fake/home/project/.ssh/id_rsa",
            "/fake/home/.kube/cache/x",
            "/etc/hosts",
            "/fake/home/notes.txt",
        ] {
            assert!(g.credential(Path::new(p)).is_none(), "{p}");
        }
    }

    #[test]
    fn extra_paths_and_the_escape_hatch() {
        let g = guard().with_extra(vec![PathBuf::from("/srv/secrets")]);
        assert!(g.write_block(Path::new("/srv/secrets/db.txt")).is_some());
        assert!(g.read_block(Path::new("/srv/secrets")).is_some());
        let open = g.clone().allowing_credentials(true);
        assert!(
            open.write_block(Path::new("/fake/home/.ssh/id_rsa"))
                .is_none()
        );
        assert!(open.read_block(Path::new("/w/.env")).is_none());
        // The user's own additions stay.
        assert!(open.write_block(Path::new("/srv/secrets/x")).is_some());
    }

    #[test]
    fn env_files_are_not_read_templates_are() {
        let g = guard();
        for p in [
            "/w/.env",
            "/w/sub/.env.local",
            "/w/.env.production",
            "/w/.envrc",
        ] {
            assert!(g.read_block(Path::new(p)).is_some(), "{p}");
            assert!(g.write_block(Path::new(p)).is_none(), "{p} stays writable");
        }
        for p in [
            "/w/.env.example",
            "/w/.env.sample",
            "/w/.environment",
            "/w/env",
        ] {
            assert!(g.read_block(Path::new(p)).is_none(), "{p}");
        }
    }

    #[test]
    fn words_of_a_command() {
        let g = guard();
        for w in [
            "~/.ssh/authorized_keys",
            "$HOME/.aws/credentials",
            "${HOME}/.netrc",
            "~root/.ssh/id_rsa",
            "~bob/.gnupg/pubring.kbx",
            "/root/.ssh/authorized_keys",
            ".ssh/authorized_keys",
            "'~/.kube/config'",
        ] {
            assert!(g.word_credential(w).is_some(), "{w}");
        }
        for w in [
            "~/.ssh/config",
            "notes/.ssh",
            "src/main.rs",
            "-f",
            "~/projects",
        ] {
            assert!(g.word_credential(w).is_none(), "{w}");
        }
    }

    fn glob(p: &str, t: &str) -> bool {
        let p: Vec<char> = p.chars().collect();
        let t: Vec<char> = t.chars().collect();
        glob_match(&p, &t)
    }

    #[test]
    fn shell_globs_one_name_at_a_time() {
        assert!(glob("*", "auth.json"));
        assert!(glob("id_*", "id_ed25519"));
        assert!(glob("a?c", "abc"));
        assert!(glob("[a-c]x", "bx"));
        assert!(glob("[!a]x", "bx"));
        assert!(!glob("[!b]x", "bx"));
        assert!(glob("\\*", "*"));
        assert!(!glob("\\*", "a"));
        assert!(glob("[x", "[x"));
        assert!(!glob("*.pub", "id_rsa"));
        // A pattern full of stars costs its length, not an explosion.
        let started = std::time::Instant::now();
        let stars = "*a".repeat(200);
        assert!(!glob(&stars, &"a".repeat(150)));
        assert!(started.elapsed() < std::time::Duration::from_secs(1));
        let stores = PathGuard::for_home("/fake/home").stores(false);
        let started = std::time::Instant::now();
        let deep: Vec<String> = std::iter::repeat_n("**", 60)
            .chain(["*", "**", "x"])
            .flat_map(|w| [w.to_string(), "**".to_string(), "a".to_string()])
            .collect();
        let _ = stores.absolute(&deep);
        assert!(started.elapsed() < std::time::Duration::from_secs(2));
    }

    #[test]
    fn store_patterns_and_dotfiles() {
        let stores = PathGuard::for_home("/fake/home").stores(false);
        let names = |p: &str| path_segments(p);
        assert_eq!(
            stores.absolute(&names("/fake/home/.hermes/*")),
            Some(StoreHit::File(AGENT_KEYS))
        );
        // `*` does not match a leading dot.
        assert_eq!(stores.absolute(&names("/fake/home/*/.env")), None);
        assert!(!stores.env_outside(&names("/srv/*")));
        let dotglob = PathGuard::for_home("/fake/home").stores(true);
        assert!(dotglob.env_outside(&names("/srv/*")));
        assert_eq!(
            stores.absolute(&names("/fake/home/**/auth.json")),
            Some(StoreHit::File(AGENT_KEYS))
        );
        assert_eq!(
            stores.absolute(&names("/fake/home/.ssh/id_ed25519.pub")),
            None
        );
        assert_eq!(stores.absolute(&names("/fake/home/.ssh/*.pub")), None);
        assert_eq!(
            stores.absolute(&names("/fake/home/.ssh/*_key")),
            Some(StoreHit::File(SSH_KEY))
        );
        assert_eq!(stores.display(&names("/fake/home/.netrc")), "~/.netrc");
        assert_eq!(stores.display(&names("/srv/a")), "/srv/a");
    }
}
