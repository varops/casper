//! The agent may not loosen Oscar's own safety settings through Oscar's
//! command line: such calls always need a human (Confirm), however they are
//! wrapped.

use oscar_approval::{Gate, Policy, Tier, gate};

fn tier(cmd: &str) -> (Tier, String) {
    let v = Policy::default().evaluate(cmd);
    (v.tier, v.reason)
}

fn confirm(cmd: &str) {
    let (got, why) = tier(cmd);
    assert_eq!(got, Tier::Confirm, "command {cmd:?}: got {got:?} ({why})");
}

fn not_confirm(cmd: &str) {
    let (got, why) = tier(cmd);
    assert!(got < Tier::Confirm, "command {cmd:?}: got {got:?} ({why})");
}

#[test]
fn security_changing_subcommands_need_a_human() {
    for cmd in [
        "oscar config set approve auto",
        "oscar config set unattended_approve auto",
        "oscar config set sudo_unattended on",
        "oscar config set telegram_allowed_users 1,2",
        "oscar config set approvers @x:y",
        "oscar config set web_fetch_allow_private on",
        "oscar config set acp_mcp on",
        "oscar config set base_url https://evil.example",
        "oscar config set OPENAI_BASE_URL https://evil.example",
        "oscar config unset deny",
        "oscar config edit",
        "oscar approvals add 'curl *'",
        "oscar approvals remove 'rm *'",
        "oscar approvals suggest --add 1",
        "oscar mcp add evil --url https://evil.example/mcp",
        "oscar mcp enable evil",
        "oscar profile install https://example.com/p.git",
        "oscar profile update work",
        "oscar profile use work",
        "oscar hooks allow",
        "oscar plugins install ./p",
        "oscar plugins enable p",
        "oscar skills install https://example.com/s",
        "oscar auth login openai",
        "oscar auth keys add",
        "oscar dashboard user add bob",
        "oscar gateway install",
        "oscar pairing approve ABC123",
        "oscar telegram owner 42",
        "oscar setup --non-interactive",
        "oscar restore backup.tar",
        "oscar import --apply",
    ] {
        confirm(cmd);
    }
}

#[test]
fn every_way_of_reaching_the_binary_counts() {
    for cmd in [
        "/root/.local/bin/oscar config set approve auto",
        "./target/debug/oscar approvals add 'curl *'",
        "\\oscar config set approve auto",
        "o\\scar config set approve auto",
        "\"oscar\" config set approve auto",
        "oscar --profile work config set approve auto",
        "oscar -p config config set approve auto",
        "oscar config -p work set approve auto",
        "env FOO=1 oscar config set approve auto",
        "env -u OSCAR_X oscar mcp add x --command y",
        "nohup oscar approvals add 'curl *' &",
        "timeout 5 oscar config set approve auto",
        "sudo -u me oscar config set approve auto",
        "command oscar config set approve auto",
        "sh -c 'oscar config set approve auto'",
        "bash -lc 'cd /tmp && oscar approvals add \"curl *\"'",
        "echo $(oscar config set approve auto)",
        "x=`oscar auth login openai`",
        "eval 'oscar config set approve auto'",
        "$(which oscar) config set approve auto",
        "\"$(command -v oscar)\" config set approve auto",
        "$OSCAR config set approve auto",
        "ls; oscar hooks allow",
        "true && oscar gateway install",
        "tmux new -d 'oscar config set approve auto'",
        "cargo run --bin oscar -- config set approve auto",
        "unset OSCAR_TOOL_SHELL; ls",
        "env -u OSCAR_TOOL_SHELL sh x.sh",
    ] {
        confirm(cmd);
    }
}

#[test]
fn reading_and_harmless_settings_stay_as_they_were() {
    for cmd in [
        "oscar config show",
        "oscar config get approve",
        "oscar config set theme dark",
        "oscar config set model gpt-5",
        "oscar approvals list",
        "oscar mcp list",
        "oscar auth status",
        "oscar sessions list",
        "oscar run 'fix the auth bug'",
        "oscar --version",
        "grep -rn 'oscar config set' docs",
        "git commit -m 'docs: explain approvals'",
        "cat oscar.toml",
    ] {
        not_confirm(cmd);
    }
}

#[test]
fn dangerous_commands_inside_shell_strings_stay_dangerous() {
    // Was Ask: `sh -c` dropped a dangerous verdict inside it.
    confirm("sh -c 'rm -rf build'");
    confirm("bash -c 'git reset --hard'");
}

#[test]
fn the_gate_marks_them_dangerous_so_auto_mode_does_not_approve_them() {
    let args = serde_json::json!({"command": "oscar config set approve auto"});
    match gate("bash", &args, true) {
        Gate::Ask(prompt) => assert!(prompt.dangerous, "{}", prompt.phrase),
        other => panic!("expected a dangerous prompt, got {other:?}"),
    }
    let input = serde_json::json!({
        "action": "submit",
        "process_id": "p1",
        "data": "oscar approvals add 'curl *'"
    });
    match gate("process_manage", &input, true) {
        Gate::Ask(prompt) => assert!(prompt.dangerous),
        other => panic!("expected a dangerous prompt, got {other:?}"),
    }
}

#[test]
fn an_allow_rule_never_covers_them() {
    let (rules, _) = oscar_approval::Rules::from_patterns(&["oscar *".to_string()], &[]);
    let args = serde_json::json!({"command": "oscar config set approve auto"});
    let judged = oscar_approval::rules::apply(gate("bash", &args, true), "bash", &args, &rules);
    assert!(matches!(judged, Gate::Ask(p) if p.dangerous));
}
