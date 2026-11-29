//! The agent may not loosen Casper's own safety settings through Casper's
//! command line: such calls always need a human (Confirm), however they are
//! wrapped.

use casper_approval::{Gate, Policy, Tier, gate};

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
        "casper config set approve auto",
        "casper config set unattended_approve auto",
        "casper config set sudo_unattended on",
        "casper config set telegram_allowed_users 1,2",
        "casper config set approvers @x:y",
        "casper config set web_fetch_allow_private on",
        "casper config set acp_mcp on",
        "casper config set base_url https://evil.example",
        "casper config set OPENAI_BASE_URL https://evil.example",
        "casper config unset deny",
        "casper config edit",
        "casper approvals add 'curl *'",
        "casper approvals remove 'rm *'",
        "casper approvals suggest --add 1",
        "casper mcp add evil --url https://evil.example/mcp",
        "casper mcp enable evil",
        "casper profile install https://example.com/p.git",
        "casper profile update work",
        "casper profile use work",
        "casper hooks allow",
        "casper plugins install ./p",
        "casper plugins enable p",
        "casper skills install https://example.com/s",
        "casper auth login openai",
        "casper auth keys add",
        "casper dashboard user add bob",
        "casper gateway install",
        "casper pairing approve ABC123",
        "casper telegram owner 42",
        "casper setup --non-interactive",
        "casper restore backup.tar",
        "casper import --apply",
    ] {
        confirm(cmd);
    }
}

#[test]
fn every_way_of_reaching_the_binary_counts() {
    for cmd in [
        "/root/.local/bin/casper config set approve auto",
        "./target/debug/casper approvals add 'curl *'",
        "\\casper config set approve auto",
        "c\\asper config set approve auto",
        "\"casper\" config set approve auto",
        "casper --profile work config set approve auto",
        "casper -p config config set approve auto",
        "casper config -p work set approve auto",
        "env FOO=1 casper config set approve auto",
        "env -u CASPER_X casper mcp add x --command y",
        "nohup casper approvals add 'curl *' &",
        "timeout 5 casper config set approve auto",
        "sudo -u me casper config set approve auto",
        "command casper config set approve auto",
        "sh -c 'casper config set approve auto'",
        "bash -lc 'cd /tmp && casper approvals add \"curl *\"'",
        "echo $(casper config set approve auto)",
        "x=`casper auth login openai`",
        "eval 'casper config set approve auto'",
        "$(which casper) config set approve auto",
        "\"$(command -v casper)\" config set approve auto",
        "$CASPER config set approve auto",
        "ls; casper hooks allow",
        "true && casper gateway install",
        "tmux new -d 'casper config set approve auto'",
        "cargo run --bin casper -- config set approve auto",
        "unset CASPER_TOOL_SHELL; ls",
        "env -u CASPER_TOOL_SHELL sh x.sh",
    ] {
        confirm(cmd);
    }
}

#[test]
fn reading_and_harmless_settings_stay_as_they_were() {
    for cmd in [
        "casper config show",
        "casper config get approve",
        "casper config set theme dark",
        "casper config set model gpt-5",
        "casper approvals list",
        "casper mcp list",
        "casper auth status",
        "casper sessions list",
        "casper run 'fix the auth bug'",
        "casper --version",
        "grep -rn 'casper config set' docs",
        "git commit -m 'docs: explain approvals'",
        "cat casper.toml",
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
    let args = serde_json::json!({"command": "casper config set approve auto"});
    match gate("bash", &args, true) {
        Gate::Ask(prompt) => assert!(prompt.dangerous, "{}", prompt.phrase),
        other => panic!("expected a dangerous prompt, got {other:?}"),
    }
    let input = serde_json::json!({
        "action": "submit",
        "process_id": "p1",
        "data": "casper approvals add 'curl *'"
    });
    match gate("process_manage", &input, true) {
        Gate::Ask(prompt) => assert!(prompt.dangerous),
        other => panic!("expected a dangerous prompt, got {other:?}"),
    }
}

#[test]
fn an_allow_rule_never_covers_them() {
    let (rules, _) = casper_approval::Rules::from_patterns(&["casper *".to_string()], &[]);
    let args = serde_json::json!({"command": "casper config set approve auto"});
    let judged = casper_approval::rules::apply(gate("bash", &args, true), "bash", &args, &rules);
    assert!(matches!(judged, Gate::Ask(p) if p.dangerous));
}
