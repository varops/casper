//! Other names for Oscar's tools.
//!
//! Skills, allow and deny rules and toolset lists written for other agents
//! use their tool names: `terminal` for a shell command, `delegate_task` for
//! a helper, `web_extract` for fetching a page, `cronjob_manage` for
//! scheduled jobs, `mcp__<server>__<tool>` for an MCP tool. Oscar accepts
//! those names wherever a tool is named and treats them as its own tool;
//! the model is only ever offered the canonical names.

use std::borrow::Cow;

/// `(alias, canonical tool)`.
pub const TOOL_ALIASES: [(&str, &str); 4] = [
    ("terminal", "bash"),
    ("delegate_task", "task"),
    ("web_extract", "web_fetch"),
    ("cronjob_manage", "cronjob"),
];

/// Toolset names from other agents and the group (or tool) they stand for
/// in a `tools` list. `terminal` there means the shell and its processes.
pub const GROUP_ALIASES: [(&str, &str); 7] = [
    ("terminal", "shell"),
    ("file", "files"),
    ("code_execution", "code"),
    ("vision", "vision_analyze"),
    ("image_gen", "image_generate"),
    ("tts", "text_to_speech"),
    ("todo", "todo_list"),
];

/// Argument names that differ under an alias: `(alias, from, to)`. Applied
/// only when the canonical name is not given as well.
const ARG_RENAMES: [(&str, &str, &str); 4] = [
    ("terminal", "watch_patterns", "watch"),
    ("delegate_task", "goal", "task"),
    ("delegate_task", "toolsets", "tools"),
    ("delegate_task", "max_iterations", "max_turns"),
];

/// The canonical tool for `name`: the alias table, then the
/// `mcp__<server>__<tool>` form (→ `mcp_<server>_<tool>`, characters other
/// than letters, digits, `_` and `-` becoming `_`, as MCP tools are named).
/// Anything else is returned unchanged. Glob stars pass through, so a rule
/// `mcp__github__*` reads as `mcp_github_*`.
pub fn canonical(name: &str) -> Cow<'_, str> {
    if let Some((_, to)) = TOOL_ALIASES.iter().find(|(from, _)| *from == name) {
        return Cow::Borrowed(to);
    }
    if let Some(mapped) = mcp_form(name) {
        return Cow::Owned(mapped);
    }
    Cow::Borrowed(name)
}

/// Whether `name` is one of the other names (not a canonical one).
pub fn is_alias(name: &str) -> bool {
    TOOL_ALIASES.iter().any(|(from, _)| *from == name) || mcp_form(name).is_some()
}

/// `mcp__server__tool` → `mcp_server_tool`.
fn mcp_form(name: &str) -> Option<String> {
    let rest = name.strip_prefix("mcp__")?;
    let (server, tool) = rest.split_once("__")?;
    if server.is_empty() || tool.is_empty() {
        return None;
    }
    let clean = |s: &str| -> String {
        s.chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '*') {
                    c
                } else {
                    '_'
                }
            })
            .collect()
    };
    Some(format!("mcp_{}_{}", clean(server), clean(tool)))
}

/// The group or tool a toolset-list entry stands for: a toolset alias, a
/// tool alias, or the entry itself.
pub fn canonical_group(name: &str) -> Cow<'_, str> {
    if let Some((_, to)) = GROUP_ALIASES.iter().find(|(from, _)| *from == name) {
        return Cow::Borrowed(to);
    }
    canonical(name)
}

/// The arguments of a call made under `alias`, with the alias's argument
/// names renamed to the canonical tool's (also inside `tasks` items for
/// `delegate_task`). Arguments the canonical tool does not know are left
/// for its schema check to report.
pub fn translate_args(alias: &str, args: &serde_json::Value) -> serde_json::Value {
    let rename = |object: &mut serde_json::Map<String, serde_json::Value>| {
        for (who, from, to) in ARG_RENAMES {
            if who == alias
                && !object.contains_key(to)
                && let Some(value) = object.remove(from)
            {
                object.insert(to.to_string(), value);
            }
        }
    };
    let mut out = args.clone();
    if let Some(object) = out.as_object_mut() {
        rename(object);
        if alias == "delegate_task"
            && let Some(tasks) = object.get_mut("tasks").and_then(|t| t.as_array_mut())
        {
            for task in tasks {
                if let Some(item) = task.as_object_mut() {
                    rename(item);
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn aliases_map_to_canonical_tools() {
        assert_eq!(canonical("terminal"), "bash");
        assert_eq!(canonical("delegate_task"), "task");
        assert_eq!(canonical("web_extract"), "web_fetch");
        assert_eq!(canonical("cronjob_manage"), "cronjob");
        assert_eq!(canonical("bash"), "bash");
        assert_eq!(
            canonical("mcp__github__create_issue"),
            "mcp_github_create_issue"
        );
        assert_eq!(canonical("mcp__my.server__do it"), "mcp_my_server_do_it");
        assert_eq!(canonical("mcp__github__*"), "mcp_github_*");
        assert_eq!(canonical("mcp__github"), "mcp__github");
        assert_eq!(canonical("mcp_github_x"), "mcp_github_x");
        assert!(is_alias("terminal") && is_alias("mcp__a__b"));
        assert!(!is_alias("bash") && !is_alias("mcp_a_b"));
    }

    #[test]
    fn toolset_names_map_to_groups() {
        assert_eq!(canonical_group("terminal"), "shell");
        assert_eq!(canonical_group("file"), "files");
        assert_eq!(canonical_group("delegate_task"), "task");
        assert_eq!(canonical_group("web"), "web");
    }

    #[test]
    fn arguments_are_renamed_without_overwriting() {
        let args = json!({"goal": "fix it", "toolsets": ["web"], "tasks": [{"goal": "a"}]});
        assert_eq!(
            translate_args("delegate_task", &args),
            json!({"task": "fix it", "tools": ["web"], "tasks": [{"task": "a"}]})
        );
        let both = json!({"goal": "x", "task": "y"});
        assert_eq!(translate_args("delegate_task", &both), both);
        let cmd = json!({"command": "ls", "watch_patterns": ["error"]});
        assert_eq!(
            translate_args("terminal", &cmd),
            json!({"command": "ls", "watch": ["error"]})
        );
        assert_eq!(translate_args("bash", &cmd), cmd);
    }
}
