//! The `clarify` tool: argument checks, answers, outcomes.

use async_trait::async_trait;
use casper_core::clarify::{MAX_CHOICES, parse_questions, parse_reply};
use casper_core::{
    Answer, Clarifier, ClarifyOutcome, ClarifyTool, NoOne, Question, Tool, ToolContext,
};
use serde_json::json;
use std::sync::Arc;

fn q(choices: &[&str], multi: bool) -> Question {
    Question {
        question: "Which?".into(),
        choices: choices.iter().map(|c| c.to_string()).collect(),
        multi_select: multi,
    }
}

#[test]
fn replies_pick_choices_or_stay_as_typed() {
    let single = q(&["staging", "production"], false);
    assert_eq!(
        parse_reply(&single, "2"),
        Answer::Answered("production".into())
    );
    assert_eq!(
        parse_reply(&single, " 1 "),
        Answer::Answered("staging".into())
    );
    assert_eq!(
        parse_reply(&single, "1,2"),
        Answer::Answered("1,2".into()),
        "one pick only"
    );
    assert_eq!(
        parse_reply(&single, "7"),
        Answer::Answered("7".into()),
        "out of range is text"
    );
    assert_eq!(
        parse_reply(&single, "the test box"),
        Answer::Answered("the test box".into())
    );
    assert_eq!(parse_reply(&single, "   "), Answer::Skipped);
    let multi = q(&["a", "b", "c"], true);
    assert_eq!(parse_reply(&multi, "1, 3"), Answer::Answered("a, c".into()));
    let open = q(&[], false);
    assert_eq!(parse_reply(&open, "2"), Answer::Answered("2".into()));
}

#[test]
fn arguments_are_checked() {
    assert!(parse_questions(&json!({})).is_err());
    assert!(parse_questions(&json!({"questions": []})).is_err());
    assert!(parse_questions(&json!({"questions": [{"choices": ["a"]}]})).is_err());
    let too_many: Vec<String> = (0..=MAX_CHOICES).map(|i| i.to_string()).collect();
    assert!(
        parse_questions(&json!({"questions": [{"question": "x", "choices": too_many}]})).is_err()
    );
    let six: Vec<_> = (0..6)
        .map(|i| json!({"question": format!("q{i}")}))
        .collect();
    assert!(parse_questions(&json!({"questions": six})).is_err());
    let ok = parse_questions(
        &json!({"questions": [{"question": "Deploy where?", "choices": ["staging", "prod"]}]}),
    )
    .unwrap();
    assert_eq!(ok[0].choices, vec!["staging", "prod"]);
}

struct Scripted(Vec<Answer>, ClarifyOutcome);

#[async_trait]
impl Clarifier for Scripted {
    async fn ask(&self, _q: &[Question]) -> (Vec<Answer>, ClarifyOutcome) {
        (self.0.clone(), self.1)
    }
}

#[tokio::test]
async fn the_tool_reports_answers_in_order_with_the_outcome() {
    let tool = ClarifyTool::new(Arc::new(Scripted(
        vec![Answer::Answered("staging".into()), Answer::Skipped],
        ClarifyOutcome::Submitted,
    )));
    assert!(!tool.spec().needs_approval);
    let out = tool
        .run(
            json!({"questions": [{"question": "Where?", "choices": ["staging", "prod"]}, {"question": "When?"}]}),
            &ToolContext::new("/tmp"),
        )
        .await
        .unwrap();
    let v: serde_json::Value = serde_json::from_str(&out.content).unwrap();
    assert_eq!(v["outcome"], "submitted");
    assert_eq!(v["responses"][0]["user_response"], "staging");
    assert_eq!(v["responses"][1]["status"], "skipped");
    assert!(v.get("notice").is_none());
}

#[tokio::test]
async fn with_nobody_to_ask_the_model_is_told_to_decide() {
    let tool = ClarifyTool::new(Arc::new(NoOne));
    let out = tool
        .run(
            json!({"questions": [{"question": "Where?"}]}),
            &ToolContext::new("/tmp"),
        )
        .await
        .unwrap();
    let v: serde_json::Value = serde_json::from_str(&out.content).unwrap();
    assert_eq!(v["outcome"], "undelivered");
    assert_eq!(v["responses"][0]["status"], "unanswered");
    assert!(v["notice"].as_str().unwrap().contains("Decide yourself"));
}
