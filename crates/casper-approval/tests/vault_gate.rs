//! `browser_vault` approvals: listing runs freely; filling, entering a code
//! and saving ask; "allow for this session" covers one login on one site.

use casper_approval::{Gate, Prompt, SessionAllows, gate};
use serde_json::json;

fn ask(args: serde_json::Value) -> Prompt {
    match gate("browser_vault", &args, true) {
        Gate::Ask(prompt) => prompt,
        Gate::Allow => panic!("{args} was allowed without asking"),
        Gate::Deny(r) => panic!("{args} was denied: {}", r.0),
    }
}

#[test]
fn list_needs_no_approval() {
    assert!(matches!(
        gate("browser_vault", &json!({"action": "list"}), true),
        Gate::Allow
    ));
    assert!(matches!(
        gate(
            "browser_vault",
            &json!({"action": "list", "current_page": true}),
            true
        ),
        Gate::Allow
    ));
}

#[test]
fn fill_enter_code_and_save_ask_and_name_the_login_and_site() {
    let fill = ask(json!({"action": "fill", "handle": "github.com"}));
    assert_eq!(fill.tool, "browser_vault");
    assert!(!fill.dangerous);
    assert!(fill.detail.contains("action: fill"), "{}", fill.detail);
    assert!(fill.detail.contains("login: github.com"), "{}", fill.detail);
    assert!(
        fill.detail.contains("site: the login's saved site"),
        "{}",
        fill.detail
    );
    assert!(
        !fill.phrase.contains("github"),
        "the phrase carries no model text"
    );

    let with_origin =
        ask(json!({"action": "fill", "handle": "github.com", "origin": "https://github.com"}));
    assert!(with_origin.detail.contains("site: https://github.com"));

    let code = ask(json!({"action": "enter_code", "handle": "github.com"}));
    assert!(code.detail.contains("action: enter_code"));
    assert!(code.phrase.contains("2FA"));

    let save = ask(json!({"action": "save_login"}));
    assert!(save.detail.contains("action: save_login"));
    assert!(save.detail.contains("the current page's site"));
    let save_at = ask(json!({"action": "save_login", "origin": "https://example.com"}));
    assert!(save_at.detail.contains("site: https://example.com"));
}

#[test]
fn fill_without_a_handle_is_refused_without_asking() {
    for args in [
        json!({"action": "fill"}),
        json!({"action": "enter_code", "handle": "  "}),
    ] {
        match gate("browser_vault", &args, true) {
            Gate::Deny(reason) => assert!(reason.0.contains("handle"), "{}", reason.0),
            other => panic!("{args}: {other:?}"),
        }
    }
}

#[test]
fn unknown_actions_still_ask() {
    assert!(matches!(
        gate(
            "browser_vault",
            &json!({"action": "export_everything"}),
            true
        ),
        Gate::Ask(_)
    ));
}

#[test]
fn session_grants_cover_one_login_on_one_site() {
    let allows = SessionAllows::default();
    let github = ask(json!({"action": "fill", "handle": "github.com"}));
    assert!(
        SessionAllows::scope(&github)
            .unwrap()
            .contains("this login on this site")
    );
    assert!(!allows.covers(&github));
    assert!(allows.remember(&github));
    assert!(allows.covers(&ask(json!({"action": "fill", "handle": "github.com"}))));

    // Another login, the same login on a named site, or another action:
    // asked again.
    for other in [
        json!({"action": "fill", "handle": "gitlab.com"}),
        json!({"action": "fill", "handle": "github.com", "origin": "https://evil.example"}),
        json!({"action": "enter_code", "handle": "github.com"}),
        json!({"action": "save_login"}),
    ] {
        assert!(!allows.covers(&ask(other.clone())), "{other} was covered");
    }

    // A grant for a named site covers that site only.
    let at = ask(json!({"action": "fill", "handle": "github.com", "origin": "https://github.com"}));
    allows.remember(&at);
    assert!(allows.covers(&ask(
        json!({"action": "fill", "handle": "github.com", "origin": "https://github.com"})
    )));
    assert!(!allows.covers(&ask(
        json!({"action": "fill", "handle": "github.com", "origin": "https://github.com:8443"})
    )));

    // Grants for other tools do not leak into the vault and back.
    let browser = match gate(
        "browser",
        &json!({"action": "open", "url": "https://x"}),
        true,
    ) {
        Gate::Ask(p) => p,
        other => panic!("{other:?}"),
    };
    allows.remember(&browser);
    assert!(!allows.covers(&ask(json!({"action": "fill", "handle": "other"}))));

    let save = ask(json!({"action": "save_login", "origin": "https://example.com"}));
    assert!(
        SessionAllows::scope(&save)
            .unwrap()
            .contains("saving logins")
    );
}
