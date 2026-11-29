//! System prompt assembly, in three tiers.
//!
//! The tiers exist for one reason: the upstream prefix cache. `stable` and
//! `context` must not change between turns unless something real changed, or
//! every turn re-pays for the whole prompt. `volatile` is allowed to churn.
//!
//! Order is fixed: stable, context, volatile, joined by blank lines. Empty
//! tiers are omitted entirely so the rendered string has no stray separators.

#![forbid(unsafe_code)]

use std::fmt::Write as _;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SystemPrompt {
    pub stable: String,
    pub context: String,
    pub volatile: String,
}

impl SystemPrompt {
    pub fn new(
        stable: impl Into<String>,
        context: impl Into<String>,
        volatile: impl Into<String>,
    ) -> Self {
        Self {
            stable: stable.into(),
            context: context.into(),
            volatile: volatile.into(),
        }
    }

    pub fn render(&self) -> String {
        let mut out = String::new();
        for tier in [&self.stable, &self.context, &self.volatile] {
            let tier = tier.trim();
            if tier.is_empty() {
                continue;
            }
            if !out.is_empty() {
                out.push_str("\n\n");
            }
            out.push_str(tier);
        }
        out
    }

    /// Stable across processes for identical inputs. Used by the cache test
    /// and by logs; not a cryptographic hash.
    pub fn fingerprint(&self) -> u64 {
        fnv1a(self.render().as_bytes())
    }

    /// True when only the volatile tier differs — the case the cache cares about.
    pub fn same_prefix(&self, other: &SystemPrompt) -> bool {
        self.stable == other.stable && self.context == other.context
    }
}

fn fnv1a(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in bytes {
        hash ^= *byte as u64;
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

/// Convenience for building the stable tier without accidental volatility.
/// Anything derived from the clock or the environment belongs in `volatile`.
pub fn stable_identity(name: &str, guidance: &str) -> String {
    let mut s = String::new();
    let _ = write!(s, "You are {name}, a terminal agent.");
    if !guidance.trim().is_empty() {
        let _ = write!(s, "\n{}", guidance.trim());
    }
    s
}

/// Assemble the three tiers from real inputs. Kept here (not in the CLI) so the
/// cache-stability invariant is testable without a binary.
pub fn assemble(
    identity: &str,
    workspace: &std::path::Path,
    reach: &crate::tool::Reach,
    context_files: &[crate::identity::ContextFile],
    memory: &str,
    skills: &str,
    date: &str,
) -> SystemPrompt {
    assemble_at(
        identity,
        workspace,
        reach,
        None,
        context_files,
        memory,
        skills,
        date,
    )
}

/// [`assemble`], with `place` (where commands run, said in full) instead
/// of the description derived from `reach` when the backend needs its own
/// words (a container).
#[allow(clippy::too_many_arguments)]
pub fn assemble_at(
    identity: &str,
    workspace: &std::path::Path,
    reach: &crate::tool::Reach,
    place: Option<&str>,
    context_files: &[crate::identity::ContextFile],
    memory: &str,
    skills: &str,
    date: &str,
) -> SystemPrompt {
    // Where tools reach, stated up front: the model should not have to
    // discover it one approval prompt at a time.
    let remote_text;
    let reach_text = match reach {
        _ if place.is_some() => place.unwrap_or_default(),
        crate::tool::Reach::Workspace => {
            "File tools take paths in the workspace. `bash` runs in a sandbox: the workspace is \
             mounted at /work (the starting directory), nothing outside it exists, and there is \
             no network, so ssh, git push, curl and package installs cannot work there. \
             `web_fetch` is the only way to read the internet."
        }
        crate::tool::Reach::Host { .. } => {
            "Commands and file tools run on this machine as the user running Oscar, starting in \
             the workspace, with network access: you can reach other paths, ssh and the internet \
             when the work calls for it. Commands that change things pass the approval gate, \
             dangerous ones always need the human's yes, and Oscar's own data folder is out of \
             reach. Prefer the workspace; explain before touching anything outside it."
        }
        crate::tool::Reach::Remote(remote) => {
            remote_text = format!(
                "Commands and file tools run on the remote host {} over SSH, as that host's \
                 user, starting in the workspace above (a path on that host), with that host's \
                 network. Every path is a path on that host; nothing on the machine running \
                 Oscar is reachable. Commands that change things pass the approval gate, \
                 dangerous ones always need the human's yes.",
                remote.0.label()
            );
            &remote_text
        }
    };
    let mut context = format!(
        "Workspace: {}\nCalls that need approval pass the approval gate first; dangerous \
         commands always need the human's yes.\nNever print secrets or any part of them \
         (prefixes, lengths); keys are set by the user or `oscar setup`, not read from other \
         programs' key files. Prefer the `task` tool (a helper can use another model) and \
         `vision_analyze` for images over starting another oscar from the shell.\nNothing of \
         yours runs between messages unless a job is scheduled: never say you will keep an eye \
         on something, check back, follow up or flag it later unless you scheduled that check \
         now with the `cronjob` tool and say when it runs; otherwise offer to schedule one.\n\
         {reach_text}",
        workspace.display()
    );
    let rendered = crate::identity::render_context(context_files);
    if !rendered.is_empty() {
        context.push_str("\n\n");
        context.push_str(&rendered);
    }

    let mut volatile = format!("Today is {date}.");
    if !memory.is_empty() {
        volatile.push_str(&format!(
            "\n\n# Memory (editable; indices for the memory tool)\n{memory}"
        ));
    }
    if !skills.is_empty() {
        volatile.push_str(&format!(
            "\n\n# Skills (load one with skill_view)\n{skills}"
        ));
    }

    SystemPrompt::new(identity, context, volatile)
}
