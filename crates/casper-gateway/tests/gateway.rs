use async_trait::async_trait;
use casper_gateway::{Access, Admission, Gateway, GatewayError, Inbound, Ledger, Transport, chunk};
use std::sync::{Arc, Mutex};

fn inbound(user: &str, room: &str, mentioned: bool) -> Inbound {
    Inbound {
        platform: "matrix".into(),
        room: room.into(),
        sender: user.into(),
        text: "hi".into(),
        thread: None,
        mentioned,
        event_id: None,
        media: None,
        meta: Default::default(),
    }
}

#[test]
fn access_control() {
    let mut access = Access::default();
    access.allowed_users.insert("@alice:example.org".into());
    access.allowed_rooms.insert("!room:example.org".into());
    access.require_mention = true;

    assert_eq!(
        access.admit(&inbound("@alice:example.org", "!room:example.org", true)),
        Admission::Admitted
    );
    assert!(matches!(
        access.admit(&inbound("@mallory:example.org", "!room:example.org", true)),
        Admission::Refused(_)
    ));
    assert!(matches!(
        access.admit(&inbound("@alice:example.org", "!room:example.org", false)),
        Admission::Ignored(_)
    ));
    assert!(matches!(
        access.admit(&inbound("@alice:example.org", "!other:example.org", true)),
        Admission::Ignored(_)
    ));

    let open = Access {
        allow_all_users: true,
        ..Default::default()
    };
    assert_eq!(
        open.admit(&inbound("@anyone:example.org", "!r", false)),
        Admission::Admitted
    );
}

#[test]
fn chunking_respects_the_limit_and_paragraphs() {
    let text = "first paragraph.\n\nsecond paragraph.\n\nthird paragraph.";
    let parts = chunk(text, 25);
    assert!(parts.len() >= 2);
    for part in &parts {
        assert!(part.chars().count() <= 30, "over limit: {part:?}");
    }
    assert!(parts.concat().contains("third paragraph"));

    assert_eq!(chunk("short", 100), vec!["short".to_string()]);
}

#[test]
fn chunking_closes_and_reopens_code_fences() {
    let body = format!(
        "intro\n\n```rust\n{}\n```\n\nafter",
        "let x = 1;\n".repeat(10)
    );
    let parts = chunk(&body, 60);
    assert!(parts.len() > 1);
    for part in &parts {
        assert_eq!(
            part.matches("```").count() % 2,
            0,
            "chunk has an unbalanced fence:\n{part}"
        );
    }
}

struct Mock {
    sent: Arc<Mutex<Vec<(String, String)>>>,
}

#[async_trait]
impl Transport for Mock {
    async fn send(&self, room: &str, text: &str) -> Result<String, GatewayError> {
        self.sent
            .lock()
            .unwrap()
            .push((room.to_string(), text.to_string()));
        Ok("$event".into())
    }
}

#[test]
fn a_decision_notice_is_kept_across_restarts_until_forgotten() {
    use casper_gateway::Decision;
    let dir = casper_testkit::TempDir::new("ledger-decisions");
    let db = dir.join("gateway.db");
    let decision = Decision {
        room: "!room:test".into(),
        token: "dabc123".into(),
        kind: "skill".into(),
        items: vec!["p-20261127-141125-165".into()],
    };
    {
        let ledger = Ledger::open(&db).unwrap();
        assert_eq!(ledger.decision("matrix", "$notice"), None);
        ledger
            .remember_decision("matrix", "$notice", &decision)
            .unwrap();
        let memory = Decision {
            kind: "memory".into(),
            items: vec!["mem-1".into(), "mem-2".into()],
            ..decision.clone()
        };
        ledger
            .remember_decision("matrix", "$memory", &memory)
            .unwrap();
    }
    // After a restart: the same, per platform and message.
    let ledger = Ledger::open(&db).unwrap();
    assert_eq!(ledger.decision("matrix", "$notice"), Some(decision.clone()));
    assert_eq!(
        ledger.decision("matrix", "$memory").unwrap().items,
        vec!["mem-1", "mem-2"]
    );
    assert_eq!(ledger.decision("telegram", "$notice"), None);
    ledger.forget_decision("matrix", "$notice");
    assert_eq!(ledger.decision("matrix", "$notice"), None);
    assert!(ledger.decision("matrix", "$memory").is_some());
}

#[tokio::test]
async fn delivery_is_idempotent_across_restarts() {
    let dir = casper_testkit::TempDir::new("ledger");
    let db = dir.join("deliveries.db");
    let sent = Arc::new(Mutex::new(Vec::new()));

    {
        let gw = Gateway::new(Mock { sent: sent.clone() }, Ledger::open(&db).unwrap(), 20);
        let n = gw
            .deliver("matrix", "!room", "evt-1", "hello")
            .await
            .unwrap();
        assert_eq!(n, 1);
    }
    {
        // Same key after a "restart": nothing is re-sent.
        let gw = Gateway::new(Mock { sent: sent.clone() }, Ledger::open(&db).unwrap(), 20);
        let n = gw
            .deliver("matrix", "!room", "evt-1", "hello")
            .await
            .unwrap();
        assert_eq!(n, 0);
        assert_eq!(sent.lock().unwrap().len(), 1);
    }
}

use casper_gateway::{Handler, Progress};
use std::sync::atomic::{AtomicUsize, Ordering};

struct Counting {
    calls: Arc<AtomicUsize>,
}

#[async_trait]
impl Handler for Counting {
    async fn respond(
        &self,
        _inbound: &Inbound,
        _progress: &Progress,
    ) -> Result<String, GatewayError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok("the reply".to_string())
    }
}

fn event(id: &str) -> Inbound {
    Inbound {
        platform: "matrix".into(),
        room: "!room".into(),
        sender: "@alice:test".into(),
        text: "hi".into(),
        thread: None,
        mentioned: true,
        event_id: Some(id.into()),
        media: None,
        meta: Default::default(),
    }
}

#[tokio::test]
async fn a_running_claim_is_never_rerun() {
    let dir = casper_testkit::TempDir::new("gw-run");
    let db = dir.join("deliveries.db");

    // Simulate a crash mid-run: the claim exists, no reply was stored.
    {
        let ledger = Ledger::open(&db).unwrap();
        assert!(ledger.claim("matrix", "inbound:e1", "!room").unwrap());
    }

    let calls = Arc::new(AtomicUsize::new(0));
    let sent = Arc::new(Mutex::new(Vec::new()));
    let gw = Gateway::new(Mock { sent: sent.clone() }, Ledger::open(&db).unwrap(), 100);
    let access = Access {
        allow_all_users: true,
        ..Default::default()
    };
    let out = gw
        .handle(
            &access,
            &event("e1"),
            &Counting {
                calls: calls.clone(),
            },
        )
        .await
        .unwrap();
    assert_eq!(out, Some(0));
    assert_eq!(
        calls.load(Ordering::SeqCst),
        0,
        "handler re-ran after crash"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn a_stored_reply_is_redelivered_without_rerunning_the_handler() {
    let dir = casper_testkit::TempDir::new("gw-reply");
    let db = dir.join("deliveries.db");

    {
        let ledger = Ledger::open(&db).unwrap();
        ledger.claim("matrix", "inbound:e2", "!room").unwrap();
        ledger
            .set_replied("matrix", "inbound:e2", "stored reply", 100)
            .unwrap();
    }

    let calls = Arc::new(AtomicUsize::new(0));
    let sent = Arc::new(Mutex::new(Vec::new()));
    let gw = Gateway::new(Mock { sent: sent.clone() }, Ledger::open(&db).unwrap(), 100);
    let access = Access {
        allow_all_users: true,
        ..Default::default()
    };
    let out = gw
        .handle(
            &access,
            &event("e2"),
            &Counting {
                calls: calls.clone(),
            },
        )
        .await
        .unwrap();
    assert_eq!(out, Some(1));
    assert_eq!(calls.load(Ordering::SeqCst), 0, "handler re-ran on resume");
    assert_eq!(sent.lock().unwrap()[0].1, "stored reply");
    let _ = std::fs::remove_dir_all(&dir);
}

struct Failing;

#[async_trait]
impl Handler for Failing {
    async fn respond(
        &self,
        _inbound: &Inbound,
        _progress: &Progress,
    ) -> Result<String, GatewayError> {
        Err(GatewayError::Transport("provider 503".into()))
    }
}

#[tokio::test]
async fn a_handler_error_replies_once_and_never_reruns() {
    let dir = casper_testkit::TempDir::new("gw-fail");
    let db = dir.join("deliveries.db");
    let sent = Arc::new(Mutex::new(Vec::new()));
    let access = Access {
        allow_all_users: true,
        ..Default::default()
    };

    let gw = Gateway::new(Mock { sent: sent.clone() }, Ledger::open(&db).unwrap(), 100);
    let err = gw.handle(&access, &event("e9"), &Failing).await;
    assert!(err.is_err());
    let texts = sent.lock().unwrap().clone();
    assert_eq!(texts.len(), 1, "no notice sent: {texts:?}");
    assert!(texts[0].1.contains("resend"), "{texts:?}");

    // Redelivery must not run the handler again or send another notice.
    let out = gw.handle(&access, &event("e9"), &Failing).await.unwrap();
    assert_eq!(out, Some(0));
    assert_eq!(sent.lock().unwrap().len(), 1);
    let _ = std::fs::remove_dir_all(&dir);
}

use casper_gateway::{Batch, Reaction, RedactingTransport, commit, plan};

#[tokio::test]
async fn plan_is_pure_commit_moves_cursor_and_admissions_together() {
    let dir = casper_testkit::TempDir::new("gw-plan");
    let ledger = Ledger::open(dir.join("deliveries.db")).unwrap();

    let batch = Batch {
        events: vec![event("p1"), event("p2")],
        reactions: vec![Reaction {
            room: "!room".into(),
            sender: "@alice:test".into(),
            target: "$msg".into(),
            allow: true,
            session: false,
        }],
        cursor: Some("cursor-1".into()),
    };

    let planned = plan(&batch, &ledger);
    assert_eq!(planned.admit.len(), 2);
    assert!(ledger.entry("matrix", "inbound:p1").is_none(), "plan wrote");
    assert!(ledger.cursor("matrix").is_none(), "plan advanced cursor");
    assert_eq!(planned.resolve.len(), 1, "reactions pass through");

    commit(&planned, &ledger).unwrap();
    assert_eq!(ledger.entry("matrix", "inbound:p1").unwrap().0, "queued");
    assert_eq!(ledger.cursor("matrix").as_deref(), Some("cursor-1"));

    // A redelivered batch admits nothing and does not regress the cursor.
    let again = plan(&batch, &ledger);
    assert!(again.admit.is_empty());
    commit(&again, &ledger).unwrap();
    assert_eq!(ledger.cursor("matrix").as_deref(), Some("cursor-1"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn redacting_transport_masks_outbound_secrets() {
    let sent = Arc::new(Mutex::new(Vec::new()));
    let transport = RedactingTransport::new(Mock { sent: sent.clone() });
    transport
        .send("!room", "key sk-live-abcdef123456 and text")
        .await
        .unwrap();
    let text = sent.lock().unwrap()[0].1.clone();
    assert!(!text.contains("sk-live-abcdef123456"), "{text}");
    assert!(text.contains("<redacted"), "{text}");
    assert!(text.contains("and text"), "over-redacted: {text}");
}
