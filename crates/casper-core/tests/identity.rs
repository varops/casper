use casper_core::{PERSONA, SystemPrompt};

#[test]
fn the_persona_is_casper_the_sre() {
    assert!(PERSONA.starts_with("You are Casper"));
    assert!(PERSONA.contains("SRE agent for Linux"));
    assert!(PERSONA.contains("\"Casper by VarOps\""));
    assert!(PERSONA.contains("recommendation-only"));
    assert!(PERSONA.contains("approvals and an audit trail"));
}

#[test]
fn the_persona_lives_in_the_stable_tier() {
    let a = SystemPrompt::new(PERSONA, "ws=/tmp/x", "today=2026-11-22");
    let b = SystemPrompt::new(PERSONA, "ws=/tmp/x", "today=2026-11-22 23:00");
    assert!(a.same_prefix(&b));
    assert!(a.render().starts_with(PERSONA));
}
