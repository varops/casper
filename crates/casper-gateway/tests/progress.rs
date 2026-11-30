//! Live activity: one status message per turn, edited as tools run, on
//! platforms that can edit; a short, redacted preview of each call by
//! default, all of it in verbose mode.

use async_trait::async_trait;
use casper_gateway::{
    Access, Gateway, GatewayError, Handler, Inbound, Ledger, Progress, Transport,
};
use std::sync::{Arc, Mutex};

#[derive(Clone, Default)]
struct Editable {
    log: Arc<Mutex<Vec<String>>>,
}

#[async_trait]
impl Transport for Editable {
    async fn send(&self, _room: &str, text: &str) -> Result<String, GatewayError> {
        self.log.lock().unwrap().push(format!("send {text}"));
        Ok("$reply".into())
    }
    fn can_edit(&self) -> bool {
        true
    }
    async fn status(&self, _room: &str, text: &str) -> Result<String, GatewayError> {
        self.log.lock().unwrap().push(format!("status {text}"));
        Ok("$status".into())
    }
    async fn edit(&self, _room: &str, event_id: &str, text: &str) -> Result<(), GatewayError> {
        self.log
            .lock()
            .unwrap()
            .push(format!("edit {event_id} {text}"));
        Ok(())
    }
}

struct Tools;

#[async_trait]
impl Handler for Tools {
    async fn respond(
        &self,
        _inbound: &Inbound,
        progress: &Progress,
    ) -> Result<String, GatewayError> {
        progress.step_started("read_file", "notes.txt").await;
        progress.step_finished("read_file", true).await;
        progress
            .step_started(
                "bash",
                "curl -H 'Authorization: Bearer sk-or-v1-SECRETSECRETSECRET0123' x",
            )
            .await;
        progress.step_finished("bash", false).await;
        progress.step_refused("write_file").await;
        Ok("the answer".into())
    }
}

fn run(detailed: bool) -> Vec<String> {
    run_with(detailed, &Tools)
}

fn run_with<H: Handler>(detailed: bool, handler: &H) -> Vec<String> {
    // A ledger per run: the same event id twice in one ledger is (rightly)
    // delivered once, and parallel tests must not share a database file.
    let dir = casper_testkit::TempDir::new(&format!("progress-{detailed}"));
    let transport = Editable::default();
    let log = transport.log.clone();
    let gw = Gateway::new(transport, Ledger::open(dir.join("g.db")).unwrap(), 4000)
        .with_detailed_progress(detailed);
    let mut access = Access::default();
    access.allowed_users.insert("@yuri:test".into());
    let inbound = Inbound {
        platform: "matrix".into(),
        room: "!r".into(),
        sender: "@yuri:test".into(),
        text: "go".into(),
        thread: None,
        mentioned: true,
        event_id: Some("$in".into()),
        media: None,
        meta: Default::default(),
    };
    tokio::runtime::Runtime::new()
        .unwrap()
        .block_on(gw.handle(&access, &inbound, handler))
        .unwrap();
    log.lock().unwrap().clone()
}

#[test]
fn one_status_message_is_kept_current_and_comes_before_the_reply() {
    let log = run(false);
    let statuses: Vec<&String> = log.iter().filter(|l| l.starts_with("status ")).collect();
    assert_eq!(statuses.len(), 1, "one activity message: {log:?}");
    assert!(
        statuses[0].contains("📖 read_file: \"notes.txt\" …"),
        "{statuses:?}"
    );
    let last_edit = log
        .iter()
        .rev()
        .find(|l| l.starts_with("edit $status "))
        .expect("final state written");
    assert!(
        last_edit.contains("📖 read_file: \"notes.txt\" ✓"),
        "{last_edit}"
    );
    assert!(last_edit.contains("💻 bash\n`curl"), "{last_edit}");
    assert!(last_edit.contains("` ✗ failed"), "{last_edit}");
    assert!(last_edit.contains("✏️ write_file × refused"), "{last_edit}");
    let reply = log
        .iter()
        .position(|l| l == "send the answer")
        .expect("reply sent");
    let activity = log.iter().position(|l| l.starts_with("status ")).unwrap();
    assert!(activity < reply, "activity before the reply: {log:?}");
    assert!(
        !log.iter().any(|l| l.contains("send · ")),
        "no separate notices when editing: {log:?}"
    );
}

#[test]
fn all_mode_shows_a_short_preview_and_verbose_mode_all_of_it_redacted() {
    let all = run(false).join("\n");
    assert!(all.contains("📖 read_file: \"notes.txt\""), "{all}");
    // The command's first 40 characters, cut after redaction.
    assert!(
        all.contains("`curl -H 'Authorization: Bearer <redac...` "),
        "{all}"
    );
    assert!(
        !all.contains("SECRETSECRETSECRET"),
        "secret redacted: {all}"
    );
    let detailed = run(true).join("\n");
    assert!(detailed.contains("```\nnotes.txt\n```"), "{detailed}");
    assert!(
        detailed.contains("```\ncurl -H 'Authorization: Bearer <redacted:"),
        "{detailed}"
    );
    assert!(
        detailed.contains("' x\n```"),
        "the whole command: {detailed}"
    );
    assert!(
        !detailed.contains("SECRETSECRETSECRET"),
        "secret redacted: {detailed}"
    );
}

#[test]
fn icons_tell_tool_families_apart() {
    assert_eq!(casper_gateway::tool_icon("bash"), "💻");
    assert_eq!(casper_gateway::tool_icon("write_file"), "✏️");
    assert_eq!(casper_gateway::tool_icon("mcp_call"), "🔌");
    assert_eq!(casper_gateway::tool_icon("word_count"), "⚙️");
    assert_eq!(casper_gateway::tool_icon("web_search"), "🔍");
    assert_eq!(casper_gateway::tool_icon("hindsight_recall"), "🧠");
}

struct Recalls;

#[async_trait]
impl Handler for Recalls {
    async fn respond(
        &self,
        _inbound: &Inbound,
        progress: &Progress,
    ) -> Result<String, GatewayError> {
        progress
            .note("hindsight", "hindsight: recalled 3 memories")
            .await;
        progress.step_started("web_search", "rust").await;
        progress.step_finished("web_search", true).await;
        Ok("answer".into())
    }
}

#[test]
fn a_memory_recall_is_its_own_line_in_the_activity() {
    let log = run_with(false, &Recalls);
    let last_status = log
        .iter()
        .rev()
        .find(|l| l.starts_with("status") || l.starts_with("edit"))
        .unwrap();
    assert!(
        last_status.contains("🧠 hindsight: recalled 3 memories\n🔍 web_search: \"rust\" ✓"),
        "{log:?}"
    );
}
