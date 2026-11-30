//! "Allow always" in chat approvals: offered with the exact rule shown,
//! answered by a button, a pill or `!approve always`.

use async_trait::async_trait;
use casper_gateway::{
    Access, Answered, Approval, Approvals, Choice, GatewayError, Resolve, Transport,
};
use std::sync::{Arc, Mutex};
use std::time::Duration;

struct Echo {
    sent: Arc<Mutex<Vec<String>>>,
}

#[async_trait]
impl Transport for Echo {
    async fn send(&self, _room: &str, text: &str) -> Result<String, GatewayError> {
        self.sent.lock().unwrap().push(text.to_string());
        Ok("$approval-msg".into())
    }
}

fn access() -> Access {
    let mut a = Access::default();
    a.allowed_users.insert("@alice:test".into());
    a
}

fn broker() -> (Arc<Approvals>, Arc<Mutex<Vec<String>>>) {
    let sent = Arc::new(Mutex::new(Vec::new()));
    let transport: Arc<dyn Transport> = Arc::new(Echo { sent: sent.clone() });
    (Approvals::new(transport, Duration::from_secs(5)), sent)
}

#[tokio::test]
async fn always_shows_the_rule_and_answers_always() {
    let (approvals, sent) = broker();
    let ask = {
        let approvals = approvals.clone();
        tokio::spawn(async move {
            approvals
                .request_offering(
                    "!room",
                    "bash",
                    "cargo test --release",
                    Some("this exact command for the rest of the session"),
                    Some("cargo test"),
                )
                .await
        })
    };
    tokio::time::sleep(Duration::from_millis(50)).await;
    let text = sent.lock().unwrap()[0].clone();
    assert!(text.contains("📌 always allow"), "{text}");
    assert!(text.contains("`cargo test`"), "{text}");
    assert!(text.contains("!approve always"), "{text}");
    let outcome = approvals.resolve_choice(
        &access(),
        "!room",
        "@alice:test",
        "$approval-msg",
        Choice::Always,
    );
    assert_eq!(outcome, Resolve::Applied);
    assert_eq!(ask.await.unwrap(), Answered::Always);
}

#[tokio::test]
async fn always_where_none_was_offered_only_allows_once() {
    let (approvals, sent) = broker();
    let ask = {
        let approvals = approvals.clone();
        tokio::spawn(async move { approvals.request("!room", "bash", "ls").await })
    };
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(!sent.lock().unwrap()[0].contains("📌"));
    approvals.resolve_choice(
        &access(),
        "!room",
        "@alice:test",
        "$approval-msg",
        Choice::Always,
    );
    assert_eq!(ask.await.unwrap(), Approval::Allow);
}

#[test]
fn the_pin_and_the_word_stand_for_always() {
    assert_eq!(Choice::from_reaction("📌"), Some(Choice::Always));
    assert_eq!(Choice::from_reaction("always"), Some(Choice::Always));
    assert_eq!(Choice::from_offer_id("always"), Some(Choice::Always));
    assert_eq!(Choice::Always.offer_id(), "always");
    assert_eq!(
        casper_gateway::commands::parse("!approve always"),
        Some(casper_gateway::commands::RoomCommand::ApproveAlways)
    );
}
