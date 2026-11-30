//! Rooms shared by several people: people approved at run time count as
//! allowed, only approvers answer approval prompts, and one person's
//! queued messages can be dropped without touching the others'.

use async_trait::async_trait;
use casper_gateway::{
    Access, Admission, Approval, Approvals, Batch, ExtraUsers, GatewayError, Inbound, Ledger,
    Resolve, Transport, commit_for, plan,
};
use std::sync::{Arc, Mutex};
use std::time::Duration;

struct Quiet;

#[async_trait]
impl Transport for Quiet {
    async fn send(&self, _room: &str, _text: &str) -> Result<String, GatewayError> {
        Ok("$prompt".into())
    }
}

fn inbound(room: &str, sender: &str, id: &str) -> Inbound {
    Inbound {
        platform: "telegram".into(),
        room: room.into(),
        sender: sender.into(),
        text: format!("hello from {sender}"),
        thread: None,
        mentioned: true,
        event_id: Some(id.into()),
        media: None,
        meta: Default::default(),
    }
}

#[test]
fn people_approved_at_run_time_are_allowed_and_revoked_at_once() {
    let approved = Arc::new(Mutex::new(vec!["carol".to_string()]));
    let book = approved.clone();
    let mut access = Access {
        own_user: Some("bot".into()),
        extra_users: ExtraUsers::new(move |u| book.lock().unwrap().iter().any(|a| a == u)),
        ..Default::default()
    };
    access.allowed_users.insert("alice".into());
    assert!(access.allows("alice"));
    assert!(access.allows("carol"));
    assert!(!access.allows("mallory"));
    assert!(!access.allows("bot"));
    assert_eq!(
        access.admit(&inbound("-1", "carol", "1")),
        Admission::Admitted
    );
    approved.lock().unwrap().clear();
    assert!(!access.allows("carol"), "revoked: refused at once");
    assert_eq!(
        access.admit(&inbound("-1", "carol", "2")),
        Admission::Refused("sender not allowed")
    );
    // Without approvers, every allowed person may answer (as before).
    assert!(access.may_approve("alice"));
}

#[tokio::test]
async fn only_approvers_answer_approval_prompts() {
    let approvals = Approvals::new(Arc::new(Quiet), Duration::from_secs(5));
    let mut access = Access::default();
    access.allowed_users.insert("alice".into());
    access.allowed_users.insert("bob".into());
    access.approvers = Some(["alice".to_string()].into_iter().collect());
    let ask = {
        let approvals = approvals.clone();
        tokio::spawn(async move { approvals.request("-1", "bash", "make deploy").await })
    };
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(approvals.room_of("$prompt").as_deref(), Some("-1"));
    assert_eq!(
        approvals.resolve(&access, "-1", "bob", "$prompt", true),
        Resolve::Unauthorized,
        "bob may talk, not approve"
    );
    assert_eq!(
        approvals.resolve(&access, "-1", "mallory", "$prompt", true),
        Resolve::Unauthorized
    );
    assert_eq!(
        approvals.resolve(&access, "-1", "alice", "$prompt", true),
        Resolve::Applied
    );
    assert_eq!(ask.await.unwrap(), Approval::Allow);
    assert_eq!(approvals.room_of("$prompt"), None);
}

#[test]
fn one_persons_queued_messages_are_dropped_alone() {
    let dir = casper_testkit::TempDir::new("shared-access");
    let ledger = Ledger::open(dir.join("gateway.db")).unwrap();
    let batch = Batch {
        events: vec![
            inbound("-1", "alice", "a1"),
            inbound("-1", "bob", "b1"),
            inbound("-1", "alice", "a2"),
        ],
        reactions: Vec::new(),
        cursor: Some("1".into()),
    };
    commit_for("telegram", &plan(&batch, &ledger), &ledger).unwrap();
    assert_eq!(ledger.queued_in_room("telegram", "-1").len(), 3);
    let dropped = ledger
        .drop_queued_events("telegram", "-1", &["a1".to_string(), "a2".to_string()])
        .unwrap();
    assert_eq!(dropped, 2);
    let left = ledger.queued_in_room("telegram", "-1");
    assert_eq!(left.len(), 1);
    assert_eq!(left[0].sender, "bob");
    // Already gone: nothing more to drop.
    assert_eq!(
        ledger
            .drop_queued_events("telegram", "-1", &["a1".to_string()])
            .unwrap(),
        0
    );
    let _ = std::fs::remove_dir_all(&dir);
}
