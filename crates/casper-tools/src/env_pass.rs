//! Secret environment variables a command may still see.
//!
//! Commands never inherit Casper's secrets (`*_API_KEY`, `*_TOKEN` …; see
//! `host`). Two things put some back, for the commands of one conversation:
//! - a skill loaded in the conversation that declares variables it needs
//!   (`requires.env` / `required_environment_variables`): while it is
//!   loaded, those variables are passed — except Casper's own provider,
//!   vault and gateway secrets, which a skill can never ask for;
//! - `terminal_env_passthrough`: names the user lists, always passed
//!   (Casper's own secrets too, when listed by name).
//!
//! The trade-off: whatever runs in the conversation's commands can read a
//! passed variable and send it anywhere the command can reach. Only names
//! a skill you installed declares, or that you list, are passed.

use std::collections::{BTreeSet, VecDeque};
use std::sync::{Arc, Mutex};

/// The variables declared by the skills loaded in one conversation.
#[derive(Debug, Default)]
pub struct SkillEnv {
    names: Mutex<BTreeSet<String>>,
}

impl SkillEnv {
    /// Remember the variables a loaded skill declares.
    pub fn add(&self, names: impl IntoIterator<Item = String>) {
        if let Ok(mut set) = self.names.lock() {
            set.extend(names.into_iter().filter(|n| valid_name(n)));
        }
    }

    pub fn names(&self) -> Vec<String> {
        self.names
            .lock()
            .map(|s| s.iter().cloned().collect())
            .unwrap_or_default()
    }

    /// Forget them (the conversation starts over).
    pub fn clear(&self) {
        if let Ok(mut set) = self.names.lock() {
            set.clear();
        }
    }
}

/// Conversations remembered (a chat gateway builds a toolbox per message).
const KEEP_CONVERSATIONS: usize = 256;

/// Every conversation's skill variables, most recently used last.
type Conversations = Mutex<VecDeque<(String, Arc<SkillEnv>)>>;

/// The skill variables of conversation `id`, shared by every toolbox built
/// for it.
pub fn skills_for(id: &str) -> Arc<SkillEnv> {
    static ALL: std::sync::OnceLock<Conversations> = std::sync::OnceLock::new();
    let all = ALL.get_or_init(Default::default);
    let Ok(mut list) = all.lock() else {
        return Arc::default();
    };
    if let Some(pos) = list.iter().position(|(k, _)| k == id) {
        let entry = list.remove(pos).expect("position is valid");
        let state = entry.1.clone();
        list.push_back(entry);
        return state;
    }
    let state: Arc<SkillEnv> = Arc::default();
    list.push_back((id.to_string(), state.clone()));
    while list.len() > KEEP_CONVERSATIONS {
        list.pop_front();
    }
    state
}

type Lookup = Arc<dyn Fn(&str) -> Option<String> + Send + Sync>;
type Reserved = Arc<dyn Fn(&str) -> bool + Send + Sync>;

/// What a conversation's commands get back: the configured names, the
/// loaded skills' names minus Casper's own secrets, each with its value
/// (from the environment or `credentials.env`, through `lookup`).
#[derive(Clone)]
pub struct EnvPass {
    configured: Vec<String>,
    skills: Option<Arc<SkillEnv>>,
    lookup: Lookup,
    reserved: Reserved,
}

impl std::fmt::Debug for EnvPass {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EnvPass")
            .field("configured", &self.configured)
            .field("skills", &self.skills)
            .finish()
    }
}

impl EnvPass {
    pub fn new(
        configured: Vec<String>,
        lookup: impl Fn(&str) -> Option<String> + Send + Sync + 'static,
        reserved: impl Fn(&str) -> bool + Send + Sync + 'static,
    ) -> Self {
        Self {
            configured: configured.into_iter().filter(|n| valid_name(n)).collect(),
            skills: None,
            lookup: Arc::new(lookup),
            reserved: Arc::new(reserved),
        }
    }

    /// Also pass what the skills loaded in this conversation declare.
    pub fn with_skills(mut self, skills: Arc<SkillEnv>) -> Self {
        self.skills = Some(skills);
        self
    }

    /// The names passed now (whether set or not).
    pub fn names(&self) -> Vec<String> {
        let mut out: BTreeSet<String> = self.configured.iter().cloned().collect();
        if let Some(skills) = &self.skills {
            out.extend(skills.names().into_iter().filter(|n| !(self.reserved)(n)));
        }
        out.into_iter().collect()
    }

    /// The variables to set for a command: each passed name that has a
    /// value.
    pub fn vars(&self) -> Vec<(String, String)> {
        self.names()
            .into_iter()
            .filter_map(|name| (self.lookup)(&name).map(|value| (name, value)))
            .collect()
    }
}

/// An environment variable name: letters, digits and `_`, not starting with
/// a digit.
pub fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with(|c: char| c.is_ascii_digit())
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn skills_add_names_reserved_ones_need_listing() {
        let skills = skills_for("conv-env-pass-test");
        skills.add([
            "GITHUB_TOKEN".to_string(),
            "OPENAI_API_KEY".into(),
            "bad name".into(),
        ]);
        let pass = EnvPass::new(
            vec!["EXTRA_TOKEN".into(), "OPENAI_API_KEY_2".into()],
            |n| (n != "OPENAI_API_KEY_2").then(|| format!("value-of-{n}")),
            |n| n.starts_with("OPENAI_"),
        )
        .with_skills(skills.clone());
        assert_eq!(
            pass.names(),
            ["EXTRA_TOKEN", "GITHUB_TOKEN", "OPENAI_API_KEY_2"]
        );
        assert_eq!(
            pass.vars(),
            [
                (
                    "EXTRA_TOKEN".to_string(),
                    "value-of-EXTRA_TOKEN".to_string()
                ),
                ("GITHUB_TOKEN".into(), "value-of-GITHUB_TOKEN".into()),
            ]
        );
        // The same conversation shares the state; another does not.
        assert_eq!(skills_for("conv-env-pass-test").names().len(), 2);
        assert!(skills_for("conv-env-pass-other").names().is_empty());
        skills.clear();
        assert!(skills_for("conv-env-pass-test").names().is_empty());
    }
}
