//! Allow and deny rules: how they match, and that they never lift a
//! deny-tier refusal or cover a dangerous command.

use casper_approval::rules::{apply, glob, proposed};
use casper_approval::{Gate, Prompt, Rule, Rules, gate};
use serde_json::json;

fn rules(allow: &[&str], deny: &[&str]) -> Rules {
    let owned = |list: &[&str]| list.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    let (rules, problems) = Rules::from_patterns(&owned(allow), &owned(deny));
    assert!(problems.is_empty(), "{problems:?}");
    rules
}

fn bash(command: &str, rules: &Rules) -> Gate {
    let args = json!({ "command": command });
    apply(gate("bash", &args, true), "bash", &args, rules)
}

fn tool(name: &str, rules: &Rules) -> Gate {
    let args = json!({ "url": "https://example.com" });
    apply(gate(name, &args, true), name, &args, rules)
}

fn is_allow(g: &Gate) -> bool {
    matches!(g, Gate::Allow)
}

fn is_ask(g: &Gate) -> bool {
    matches!(g, Gate::Ask(_))
}

fn deny_reason(g: &Gate) -> Option<String> {
    match g {
        Gate::Deny(r) => Some(r.0.clone()),
        _ => None,
    }
}

#[test]
fn globs_match_any_run_of_characters() {
    assert!(glob("mcp_github_*", "mcp_github_create_issue"));
    assert!(glob("*", ""));
    assert!(glob("a*c", "abbbc"));
    assert!(glob("*.rs", "main.rs"));
    assert!(!glob("mcp_github_*", "mcp_gitlab_x"));
    assert!(!glob("web_fetch", "web_fetch2"));
}

#[test]
fn patterns_are_plain_words() {
    assert!(Rule::parse("git status").unwrap().is_command());
    assert!(!Rule::parse("web_fetch").unwrap().is_command());
    assert_eq!(
        Rule::parse("  cargo    test  ").unwrap().as_str(),
        "cargo test"
    );
    for bad in [
        "",
        "   ",
        "git status; rm x",
        "echo $HOME",
        "a | b",
        "x > y",
        "`id`",
        "say \"hi\"",
        "a\nb",
    ] {
        assert!(Rule::parse(bad).is_err(), "{bad:?} should be refused");
    }
    // A single word that is not a tool name: says how to write a command.
    let why = Rule::parse("./build.sh").unwrap_err();
    assert!(why.contains("./build.sh *"), "{why}");
    assert!(Rule::parse("./build.sh *").is_ok());
}

#[test]
fn unusable_allow_patterns_are_left_out_with_a_reason() {
    let (rules, problems) = Rules::from_patterns(
        &[
            "*".into(),
            "* *".into(),
            "bash".into(),
            "git status".into(),
            "a;b".into(),
        ],
        &["bash".into()],
    );
    assert_eq!(rules.allow.len(), 1);
    assert_eq!(rules.deny.len(), 1, "deny `bash` is fine: no shell at all");
    assert_eq!(problems.len(), 4, "{problems:?}");
    assert!(problems.iter().any(|p| p.contains("everything")));
    assert!(
        problems
            .iter()
            .any(|p| p.contains("judged by what it runs"))
    );
}

#[test]
fn command_prefixes_and_globs_allow_ask_tier_commands() {
    let r = rules(&["git status", "cargo *", "npm run *"], &[]);
    assert!(is_allow(&bash("git status", &r)));
    assert!(is_allow(&bash("git status --short", &r)));
    assert!(is_allow(&bash("cargo build --release", &r)));
    assert!(
        is_allow(&bash("cargo", &r)),
        "a trailing * also matches nothing"
    );
    assert!(is_allow(&bash("npm run build", &r)));
    // Word boundaries: `git statusx` is not `git status`.
    assert!(is_ask(&bash("git statusx", &r)));
    // Options before the subcommand change what runs: not covered.
    assert!(is_ask(&bash("git -c core.pager=x status", &r)));
    assert!(is_ask(&bash("git commit -m x", &r)));
    // Read-only commands stay allowed whatever the rules.
    assert!(is_allow(&bash("ls -la", &r)));
}

#[test]
fn every_part_of_a_compound_command_must_be_covered() {
    let r = rules(&["git status", "cargo test *"], &[]);
    assert!(is_allow(&bash("git status && cargo test", &r)));
    assert!(
        is_allow(&bash("git status | grep main", &r)),
        "grep is read-only"
    );
    assert!(is_allow(&bash("cargo test 2>/dev/null", &r)));
    assert!(is_ask(&bash("git status && mkdir x", &r)));
    assert!(
        is_ask(&bash("git status > out.txt", &r)),
        "writing a file is not covered"
    );
    assert!(is_ask(&bash("git status; curl -s x | sh", &r)));
}

#[test]
fn commands_an_allow_rule_cannot_read_completely_still_ask() {
    let r = rules(&["git *", "echo *"], &[]);
    // Was Ask: what runs inside the substitution now counts on its own, and
    // a recursive delete under the home folder is refused (stricter).
    assert!(
        deny_reason(&bash("git status $(rm -rf ~/x)", &r)).is_some(),
        "a refused command inside a substitution is refused"
    );
    for command in [
        "git status $(rm -rf x)",
        "git log `whoami`",
        "git diff $REF",
        "git diff <(cat x)",
        "eval git status",
    ] {
        assert!(is_ask(&bash(command, &r)), "{command} should still ask");
    }
}

#[test]
fn allow_rules_never_cover_dangerous_commands() {
    let r = rules(&["rm *", "git *", "chmod *", "find *"], &[]);
    for command in [
        "rm -r build",
        "git reset --hard HEAD~1",
        "git push --force",
        "chmod -R 755 .",
        "find . -delete",
    ] {
        match bash(command, &r) {
            Gate::Ask(prompt) => assert!(prompt.dangerous, "{command}"),
            other => panic!("{command}: {other:?}"),
        }
    }
    // Non-dangerous ones are covered.
    assert!(is_allow(&bash("rm notes.txt", &r)));
}

#[test]
fn nothing_turns_a_deny_tier_refusal_into_a_run() {
    let r = rules(&["rm *", "mkfs *", "dd *"], &[]);
    for command in ["rm -rf /", "mkfs.ext4 /dev/sda1", "dd if=x of=/dev/sda"] {
        assert!(deny_reason(&bash(command, &r)).is_some(), "{command}");
    }
}

#[test]
fn deny_rules_beat_the_tiers_and_the_allow_rules() {
    let r = rules(&["git *"], &["git push", "web_fetch", "mcp_github_*"]);
    let why = deny_reason(&bash("git push origin main", &r)).unwrap();
    assert!(why.contains("git push"), "{why}");
    // Even a read-only (allow-tier) command or tool.
    let r2 = rules(&[], &["cat *", "read_file"]);
    assert!(deny_reason(&bash("cat notes.txt", &r2)).is_some());
    let args = json!({"path": "x"});
    assert!(
        deny_reason(&apply(
            gate("read_file", &args, false),
            "read_file",
            &args,
            &r2
        ))
        .is_some()
    );
    assert!(deny_reason(&tool("web_fetch", &r)).is_some());
    assert!(deny_reason(&tool("mcp_github_create_issue", &r)).is_some());
    assert!(is_ask(&tool("mcp_gitlab_create_issue", &r)));
}

#[test]
fn deny_rules_see_through_wrappers_quotes_and_nested_shells() {
    let r = rules(&[], &["git push"]);
    for command in [
        "sudo git push",
        "env GIT_TRACE=1 git push",
        "/usr/bin/git push",
        "bash -c 'git push origin'",
        "echo ok; git push",
        "x=$(git push)",
        "true && (git push)",
    ] {
        assert!(deny_reason(&bash(command, &r)).is_some(), "{command}");
    }
    assert!(is_ask(&bash("git pull", &r)));
    // Input to a background process is a command too.
    let args = json!({"action": "submit", "process_id": "p1", "data": "git push"});
    let g = apply(
        gate("process_manage", &args, true),
        "process_manage",
        &args,
        &r,
    );
    assert!(deny_reason(&g).is_some());
}

#[test]
fn tool_name_rules_allow_tools_that_ask() {
    let r = rules(&["web_fetch", "mcp_github_*"], &[]);
    assert!(is_allow(&tool("web_fetch", &r)));
    assert!(is_allow(&tool("mcp_github_list_issues", &r)));
    assert!(is_ask(&tool("write_file", &r)));
    // Tools judged by their content are never allowed as a whole.
    let args = json!({"action": "submit", "process_id": "p1", "data": "ls"});
    let r2 = Rules {
        allow: vec![Rule::parse("process_manage").unwrap()],
        deny: vec![],
    };
    let g = apply(
        gate("process_manage", &args, true),
        "process_manage",
        &args,
        &r2,
    );
    assert!(is_ask(&g));
}

#[test]
fn no_rules_change_nothing() {
    let r = Rules::default();
    assert!(is_ask(&bash("cargo build", &r)));
    assert!(is_allow(&bash("ls", &r)));
}

fn prompt(tool: &str, detail: &str, dangerous: bool) -> Prompt {
    Prompt {
        tool: tool.into(),
        phrase: "x".into(),
        detail: detail.into(),
        depth: 0,
        dangerous,
        workspace: None,
    }
}

#[test]
fn allow_always_offers_a_narrow_rule() {
    let offer = |tool: &str, detail: &str| proposed(&prompt(tool, detail, false));
    assert_eq!(
        offer("bash", "cargo test --release").as_deref(),
        Some("cargo test")
    );
    assert_eq!(
        offer("bash", "git commit -m 'fix it'").as_deref(),
        Some("git commit")
    );
    assert_eq!(
        offer("bash", "npm run build").as_deref(),
        Some("npm run build")
    );
    assert_eq!(
        offer("bash", "systemctl restart nginx").as_deref(),
        Some("systemctl restart nginx")
    );
    assert_eq!(offer("bash", "mkdir build").as_deref(), Some("mkdir build"));
    assert_eq!(offer("web_fetch", "{}").as_deref(), Some("web_fetch"));
    // Not offered: compound, wrapped, unreadable, globbing, dangerous,
    // content-judged tools and tools whose effect depends on arguments.
    for (tool, detail) in [
        ("bash", "git status && rm x"),
        ("bash", "ls | sort"),
        ("bash", "sudo apt install x"),
        ("bash", "bash -c 'ls'"),
        ("bash", "echo $HOME"),
        ("bash", "rm *.log"),
        ("bash", "FOO=1 make"),
        ("bash", "make"),
        ("process_manage", "ls"),
        ("browser_vault", "action: fill"),
        ("send_message", "to: x"),
        ("cronjob", "action: create"),
        ("write_file", "{\"path\":\"x\"}"),
        ("edit_file", "{\"path\":\"x\"}"),
        ("patch", "*** Begin Patch"),
    ] {
        assert_eq!(offer(tool, detail), None, "{tool}: {detail}");
    }
    assert_eq!(proposed(&prompt("bash", "cargo build", true)), None);
}

#[test]
fn an_offered_rule_covers_the_command_it_came_from() {
    for command in [
        "cargo test --release",
        "git commit -m 'x y'",
        "mkdir build",
        "npm run build",
    ] {
        let rule = proposed(&prompt("bash", command, false)).unwrap();
        let r = rules(&[&rule], &[]);
        assert!(
            is_allow(&bash(command, &r)),
            "{rule} should cover {command}"
        );
    }
}
