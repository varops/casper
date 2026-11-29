//! "Allow for this session" for dangerous commands: offered for the exact
//! command, and only when every danger in it is of the kind a task repeats
//! (deleting, resetting or re-owning work in a folder or a repository).
//! Everything else that is dangerous still asks every time.

use casper_approval::{
    EVERY_TIME, Gate, MUST_APPROVE, Prompt, SessionAllows, dangerous_scope, gate,
};
use serde_json::json;

/// The folder the calls of these tests run in.
const WORKSPACE: &str = "/ws";

/// What the gate decides for `args` of `tool`, as the caller that
/// authorizes the call sees it: a prompt names the folder the call runs in.
fn gated(tool: &str, args: &serde_json::Value) -> Gate {
    match gate(tool, args, true) {
        Gate::Ask(mut prompt) => {
            prompt.workspace = Some(WORKSPACE.into());
            Gate::Ask(prompt)
        }
        other => other,
    }
}

/// What the gate asks a human for `args` of `tool`; it must be dangerous.
fn dangerous(tool: &str, args: serde_json::Value) -> Prompt {
    match gated(tool, &args) {
        Gate::Ask(prompt) if prompt.dangerous => prompt,
        other => panic!("{args}: expected a dangerous prompt, got {other:?}"),
    }
}

fn bash(command: &str) -> Prompt {
    dangerous("bash", json!({"command": command}))
}

/// The same prompt, for a call in `folder`.
fn in_folder(prompt: &Prompt, folder: Option<&str>) -> Prompt {
    Prompt {
        workspace: folder.map(str::to_string),
        ..prompt.clone()
    }
}

/// A dangerous command a human answers every time: nothing to remember.
fn asks_every_time(command: &str) {
    let prompt = bash(command);
    assert!(prompt.asks_every_time(), "{command}: {}", prompt.phrase);
    assert!(
        prompt
            .phrase
            .ends_with(&format!("{MUST_APPROVE}{EVERY_TIME}")),
        "{command}: {}",
        prompt.phrase
    );
    assert_eq!(SessionAllows::scope(&prompt), None, "{command}");
    let allows = SessionAllows::default();
    assert!(!allows.remember(&prompt), "{command}: never remembered");
    assert!(!allows.covers(&prompt), "{command}");
}

#[test]
fn a_destructive_command_can_be_allowed_for_a_session_as_that_exact_command() {
    for command in [
        "rm -rf build",
        "rm -r -f ./target/debug",
        "find . -name '*.o' -delete",
        "chmod -R 755 dist",
        "chown -R www-data:www-data public",
        "truncate -s 0 app.log",
        "git reset --hard origin/main",
        "git clean -fd",
        "git push --force-with-lease origin feature",
        "git branch -D old-feature",
        "git stash drop",
        "git checkout .",
        // Wrapped, or one step of several: still only those dangers.
        "env CI=1 rm -rf build",
        "sh -c 'rm -rf build'",
        "cd web && rm -rf node_modules && echo done",
    ] {
        let prompt = bash(command);
        assert!(!prompt.asks_every_time(), "{command}: {}", prompt.phrase);
        assert!(
            prompt.phrase.starts_with("dangerous: ") && prompt.phrase.ends_with(MUST_APPROVE),
            "{command}: {}",
            prompt.phrase
        );
        assert_eq!(
            SessionAllows::scope(&prompt),
            Some(dangerous_scope(WORKSPACE)),
            "{command}"
        );

        let allows = SessionAllows::default();
        assert!(!allows.covers(&prompt), "{command}: nothing granted yet");
        assert!(allows.remember(&prompt), "{command}");
        assert!(allows.covers(&bash(command)), "{command}: the same again");
        // Nothing like it: another target, another flag, more after it.
        for other in [
            format!("{command} extra"),
            format!("{command} && rm -rf ~/notes"),
            "rm -rf src".to_string(),
            "git push --force origin main".to_string(),
        ] {
            if other == command {
                continue;
            }
            if let Gate::Ask(prompt) = gated("bash", &json!({"command": other})) {
                assert!(!allows.covers(&prompt), "{command} must not cover {other}");
            }
        }
    }
}

#[test]
fn the_grant_is_for_the_command_in_its_folder() {
    let here = bash("rm -rf build");
    let there = dangerous(
        "bash",
        json!({"command": "rm -rf build", "workdir": "../other-project"}),
    );
    let allows = SessionAllows::default();
    assert!(allows.remember(&here));
    assert!(
        !allows.covers(&there),
        "the same words in another folder: {}",
        there.detail
    );
    assert!(allows.remember(&there));
    assert!(allows.covers(&there) && allows.covers(&here));
    // A command that is not dangerous with the same text is its own grant.
    let plain = Prompt {
        dangerous: false,
        phrase: "shell command requires approval".into(),
        ..here.clone()
    };
    assert!(!SessionAllows::default().covers(&plain));
    let allows = SessionAllows::default();
    assert!(allows.remember(&plain));
    assert!(
        !allows.covers(&here),
        "a grant for a harmless command never covers a dangerous one"
    );
}

#[test]
fn a_dangerous_command_with_no_known_folder_asks_every_time() {
    // What the gate returns before the caller names the folder.
    let Gate::Ask(unplaced) = gate("bash", &json!({"command": "rm -rf build"}), true) else {
        panic!("rm -rf build asks")
    };
    assert!(unplaced.dangerous && unplaced.workspace.is_none());
    assert!(
        unplaced.phrase.ends_with(MUST_APPROVE),
        "{}",
        unplaced.phrase
    );
    assert!(
        unplaced.asks_every_time(),
        "no folder, no grant for a session"
    );
    assert_eq!(SessionAllows::scope(&unplaced), None);
    let allows = SessionAllows::default();
    assert!(!allows.remember(&unplaced));
    assert!(!allows.covers(&unplaced));
    // A grant for the command in a folder does not cover it either.
    let placed = in_folder(&unplaced, Some(WORKSPACE));
    assert!(!placed.asks_every_time());
    assert!(allows.remember(&placed));
    assert!(allows.covers(&placed));
    assert!(!allows.covers(&unplaced));
}

#[test]
fn the_same_command_in_two_workspaces_is_two_grants() {
    let dangerous = bash("rm -rf build");
    let Gate::Ask(ordinary) = gated("bash", &json!({"command": "cargo build"})) else {
        panic!("cargo build asks")
    };
    assert!(!ordinary.dangerous);
    for prompt in [dangerous, ordinary] {
        let one = in_folder(&prompt, Some("/ws/one"));
        let two = in_folder(&prompt, Some("/ws/two"));
        let allows = SessionAllows::default();
        assert!(allows.remember(&one), "{}", prompt.detail);
        assert!(allows.covers(&one), "{}", prompt.detail);
        assert!(
            !allows.covers(&two),
            "{}: a grant in one workspace must not cover another",
            prompt.detail
        );
        assert!(
            !allows.covers(&in_folder(&prompt, None)),
            "{}: nor a call whose folder is not known",
            prompt.detail
        );
        assert!(allows.remember(&two), "{}", prompt.detail);
        assert!(allows.covers(&one) && allows.covers(&two));
    }
    // The scope a human reads names the folder.
    let prompt = bash("rm -rf build");
    assert_ne!(
        SessionAllows::scope(&in_folder(&prompt, Some("/ws/one"))),
        SessionAllows::scope(&in_folder(&prompt, Some("/ws/two")))
    );
}

#[test]
fn other_dangers_still_ask_every_time() {
    for command in [
        // Data overwritten in place.
        "dd if=image.iso of=disk.img",
        // A danger behind eval or inside a substitution.
        "eval 'rm -rf build'",
        "echo $(rm -rf build)",
        // One danger of each kind in one line: the stricter one decides.
        "rm -rf build; dd if=a of=b",
        "git clean -fd && dd if=a of=b",
        // A wrapper does not turn what it runs into a plain delete: sudo,
        // eval and dd behind xargs ask every time as they do alone.
        "ls build | xargs -I{} sudo rm -rf build/{}",
        "ls | xargs -I{} env sudo rm -rf {}",
        "xargs -I{} eval rm -rf {}",
        "cat list | xargs -I{} sh -c 'dd if=/dev/zero of={}' rm",
    ] {
        asks_every_time(command);
    }
}

/// The grant is for the exact text; when the text does not say what is
/// deleted (a variable, a substitution, a list in a file), the same text
/// is another command the next time.
#[test]
fn a_target_decided_elsewhere_asks_every_time() {
    for command in [
        "rm -rf $(cat targets.txt)",
        "rm -rf `cat targets.txt`",
        "rm -rf \"$TARGET\"",
        "rm -rf ${TARGET}/build",
        ". ./env.sh && rm -rf \"$BUILD\"",
        "git push --force origin \"$BRANCH\"",
        "chmod -R 755 $(pwd)",
        "rm -rf build && echo \"$HOME\"",
        "rm -rf <(echo build)",
        "git reset --hard >(cat)",
        "xargs -a list.txt rm -rf",
        "xargs --arg-file list.txt rm -rf",
        "xargs -0a list.txt rm -rf",
        "sh -c 'rm -rf \"$1\"' _ build",
        "env T=build sh -c 'rm -rf $T'",
    ] {
        asks_every_time(command);
    }
}

#[test]
fn a_plain_target_keeps_the_session_grant() {
    for command in [
        "rm -rf build",
        "git reset --hard origin/main",
        "cd web && rm -rf node_modules && echo done",
        "env CI=1 rm -rf build",
        "sh -c 'rm -rf build'",
        // A folder named like `su` or `sudo` is a folder.
        "rm -rf su",
        "rm -rf build/su",
        "rm -rf node_modules/.cache/sudo",
        "chmod -R 755 sudo",
    ] {
        let prompt = bash(command);
        assert!(!prompt.asks_every_time(), "{command}: {}", prompt.phrase);
        assert!(
            prompt.phrase.ends_with(MUST_APPROVE),
            "{command}: {}",
            prompt.phrase
        );
        assert!(SessionAllows::default().remember(&prompt), "{command}");
    }
}

/// What `xargs` deletes is its input: a list in a file, the output of
/// another command. The same text deletes something else the next time.
#[test]
fn what_xargs_runs_on_its_input_asks_every_time() {
    for command in [
        "ls build | xargs rm",
        "xargs -I{} rm -rf {}",
        "xargs rm -rf x < list.txt",
        "cat list.txt | xargs rm -rf x",
        "find . -name '*.o' | xargs rm -f",
        "git ls-files -o | xargs -0 rm",
        "xargs git reset --hard",
        "xargs chmod -R 755",
        "cat list.txt | xargs -n1 git branch -D",
    ] {
        asks_every_time(command);
    }
}

/// `su` or `sudo` as the command, or handed to a program that runs its
/// arguments, is still never for a session.
#[test]
fn an_escalation_word_that_runs_still_asks_every_time() {
    for command in [
        "sudo rm -rf su",
        "env sudo rm -rf build",
        "xargs -I{} sudo rm -rf {}",
        "find . -exec sudo rm -rf {} +",
        "FOO=1 sudo rm -rf build",
    ] {
        asks_every_time(command);
    }
}

#[test]
fn a_danger_behind_sudo_still_asks_every_time_when_it_is_asked_at_all() {
    // Refused outright or asked: never one for a session.
    match gated("bash", &json!({"command": "sudo rm -rf build"})) {
        Gate::Ask(prompt) if prompt.dangerous => {
            assert!(prompt.asks_every_time(), "{}", prompt.phrase);
            assert_eq!(SessionAllows::scope(&prompt), None);
        }
        Gate::Ask(prompt) => panic!("sudo rm -rf is not dangerous? {prompt:?}"),
        Gate::Deny(_) => {}
        Gate::Allow => panic!("sudo rm -rf ran without asking"),
    }
}

#[test]
fn dangerous_input_to_a_background_process_still_asks_every_time() {
    let prompt = dangerous(
        "process_manage",
        json!({"action": "submit", "process_id": "p1", "data": "rm -rf build"}),
    );
    assert!(prompt.asks_every_time(), "{}", prompt.phrase);
    assert_eq!(SessionAllows::scope(&prompt), None);
    assert!(!SessionAllows::default().remember(&prompt));
}

#[test]
fn a_dangerous_call_of_another_tool_never_gets_a_session_grant() {
    // Whatever its reason reads like (an untrusted server's tool ends the
    // same way), only a shell command the policy marked can be remembered.
    let prompt = Prompt {
        tool: "mcp_files_delete".into(),
        phrase: format!("mcp_files_delete is a tool of an untrusted MCP server{MUST_APPROVE}"),
        detail: "{}".into(),
        depth: 0,
        dangerous: true,
        workspace: Some(WORKSPACE.into()),
    };
    assert!(prompt.asks_every_time());
    assert_eq!(SessionAllows::scope(&prompt), None);
    assert!(!SessionAllows::default().remember(&prompt));
}
