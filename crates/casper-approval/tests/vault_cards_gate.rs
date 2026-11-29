//! `browser_vault` cards and addresses: a card fill always asks and is
//! never remembered for the session; an address fill asks like a login.

use casper_approval::{Gate, SessionAllows, gate};
use serde_json::json;

#[test]
fn a_card_fill_always_asks_and_is_never_remembered() {
    let Gate::Ask(prompt) = gate(
        "browser_vault",
        &json!({"action": "fill_card", "handle": "visa-4242", "origin": "https://shop.example"}),
        true,
    ) else {
        panic!("a card fill must ask");
    };
    assert!(prompt.dangerous, "asked even in auto mode");
    assert!(
        prompt.detail.contains("card: visa-4242"),
        "{}",
        prompt.detail
    );
    assert!(prompt.detail.contains("site: https://shop.example"));
    assert!(prompt.phrase.contains("payment card"));
    let allows = SessionAllows::default();
    assert!(!allows.remember(&prompt), "never allowed for the session");
    assert!(!allows.covers(&prompt));
    assert!(SessionAllows::scope(&prompt).is_none());
    assert!(matches!(
        gate("browser_vault", &json!({"action": "fill_card"}), true),
        Gate::Deny(_)
    ));
}

#[test]
fn an_address_fill_asks_and_can_be_allowed_for_that_site() {
    let Gate::Ask(prompt) = gate(
        "browser_vault",
        &json!({"action": "fill_address", "handle": "home"}),
        true,
    ) else {
        panic!("an address fill must ask");
    };
    assert!(!prompt.dangerous);
    assert!(prompt.detail.contains("address: home"));
    assert!(prompt.detail.contains("the address's saved sites"));
    let allows = SessionAllows::default();
    assert!(allows.remember(&prompt));
    assert!(allows.covers(&prompt));
    let Gate::Ask(other) = gate(
        "browser_vault",
        &json!({"action": "fill_address", "handle": "work"}),
        true,
    ) else {
        panic!("asks");
    };
    assert!(!allows.covers(&other), "another address asks again");
    assert!(matches!(
        gate("browser_vault", &json!({"action": "fill_address"}), true),
        Gate::Deny(_)
    ));
}
