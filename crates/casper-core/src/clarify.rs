//! `clarify`: ask the user a question (or a few) and wait for the answer.
//!
//! The tool is surface-neutral; a [`Clarifier`] shows the questions where the
//! user is (the full-screen chat, the line chat, a Matrix room) and returns
//! what they chose or typed. Without a person to ask, [`NoOne`] answers
//! "undelivered" so the model decides itself and says what it assumed.

#![forbid(unsafe_code)]

use crate::tool::{Tool, ToolContext, ToolError, ToolOutput, ToolSpec};
use async_trait::async_trait;
use serde_json::{Value, json};
use std::sync::Arc;

/// Questions per call.
pub const MAX_QUESTIONS: usize = 5;
/// Choices per question (an "Other" free-text answer is always possible).
pub const MAX_CHOICES: usize = 4;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Question {
    pub question: String,
    /// Recommended first; empty for an open question.
    pub choices: Vec<String>,
    pub multi_select: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer {
    /// The user's answer: a choice (or several, joined with ", ") or text.
    Answered(String),
    /// The user chose not to answer this one.
    Skipped,
    /// The wait ended before this question was answered.
    Unanswered,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Submitted,
    Cancelled,
    TimedOut,
    /// Nobody could be asked (no interactive user on this surface).
    Undelivered,
}

impl Outcome {
    fn as_str(self) -> &'static str {
        match self {
            Self::Submitted => "submitted",
            Self::Cancelled => "cancelled",
            Self::TimedOut => "timed_out",
            Self::Undelivered => "undelivered",
        }
    }
}

#[async_trait]
pub trait Clarifier: Send + Sync {
    /// Ask; one answer per question, in order.
    async fn ask(&self, questions: &[Question]) -> (Vec<Answer>, Outcome);
}

/// For surfaces with nobody to ask.
pub struct NoOne;

#[async_trait]
impl Clarifier for NoOne {
    async fn ask(&self, questions: &[Question]) -> (Vec<Answer>, Outcome) {
        (
            vec![Answer::Unanswered; questions.len()],
            Outcome::Undelivered,
        )
    }
}

/// Parse a typed reply against a question's choices: a number picks a choice
/// ("2", or "1,3" for multi-select), anything else is the answer as typed;
/// an empty reply skips.
pub fn parse_reply(question: &Question, reply: &str) -> Answer {
    let reply = reply.trim();
    if reply.is_empty() {
        return Answer::Skipped;
    }
    if !question.choices.is_empty() {
        let picks: Option<Vec<usize>> = reply
            .split([',', ' '])
            .filter(|p| !p.trim().is_empty())
            .map(|p| p.trim().parse::<usize>().ok())
            .collect();
        if let Some(picks) = picks
            && !picks.is_empty()
            && picks
                .iter()
                .all(|n| *n >= 1 && *n <= question.choices.len())
            && (question.multi_select || picks.len() == 1)
        {
            let chosen: Vec<&str> = picks
                .iter()
                .map(|n| question.choices[n - 1].as_str())
                .collect();
            return Answer::Answered(chosen.join(", "));
        }
    }
    Answer::Answered(reply.to_string())
}

pub struct ClarifyTool {
    clarifier: Arc<dyn Clarifier>,
    /// How long the questions wait for an answer; then the model is told
    /// to decide itself. `None`: as long as the clarifier waits.
    timeout: Option<std::time::Duration>,
}

impl ClarifyTool {
    pub fn new(clarifier: Arc<dyn Clarifier>) -> Self {
        Self {
            clarifier,
            timeout: None,
        }
    }

    /// Stop waiting for an answer after `timeout` (`None`: no limit).
    pub fn with_timeout(mut self, timeout: Option<std::time::Duration>) -> Self {
        self.timeout = timeout;
        self
    }
}

fn invalid(message: impl Into<String>) -> ToolError {
    ToolError::InvalidArgs {
        tool: "clarify".into(),
        message: message.into(),
    }
}

/// Validate the tool's `questions` argument.
pub fn parse_questions(args: &Value) -> Result<Vec<Question>, ToolError> {
    let items = args
        .get("questions")
        .and_then(Value::as_array)
        .ok_or_else(|| invalid("`questions` must be an array of 1-5 questions"))?;
    if items.is_empty() || items.len() > MAX_QUESTIONS {
        return Err(invalid(format!(
            "ask between 1 and {MAX_QUESTIONS} questions per call"
        )));
    }
    items
        .iter()
        .map(|item| {
            let question = item
                .get("question")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|q| !q.is_empty())
                .ok_or_else(|| invalid("every question needs `question` text"))?
                .to_string();
            let choices: Vec<String> = item
                .get("choices")
                .and_then(Value::as_array)
                .map(|c| {
                    c.iter()
                        .filter_map(Value::as_str)
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .collect()
                })
                .unwrap_or_default();
            if choices.len() > MAX_CHOICES {
                return Err(invalid(format!(
                    "at most {MAX_CHOICES} choices per question (\"Other\" is added for free)"
                )));
            }
            Ok(Question {
                question,
                choices,
                multi_select: item
                    .get("multi_select")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
            })
        })
        .collect()
}

#[async_trait]
impl Tool for ClarifyTool {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "clarify".into(),
            description: format!(
                "Ask the user when you need a decision or feedback you cannot sensibly make \
                 yourself. Put every independent question in one call (1-{MAX_QUESTIONS}); ask \
                 separately only when one answer changes another question. Per question: up to \
                 {MAX_CHOICES} `choices` with your recommendation first (the user can always \
                 type another answer), `multi_select` for several, or no choices for an open \
                 question. Options go only in `choices`, never in the question text. Returns \
                 each answer (answered, skipped or unanswered) and the outcome (submitted, \
                 cancelled, timed_out, undelivered). Decide low-stakes questions yourself; \
                 never use this to confirm dangerous commands (approvals handle that)."
            ),
            parameters: json!({
                "type": "object",
                "properties": {
                    "questions": {
                        "type": "array",
                        "minItems": 1,
                        "maxItems": MAX_QUESTIONS,
                        "items": {
                            "type": "object",
                            "properties": {
                                "question": {"type": "string"},
                                "choices": {"type": "array", "items": {"type": "string"}, "maxItems": MAX_CHOICES},
                                "multi_select": {"type": "boolean"}
                            },
                            "required": ["question"]
                        }
                    }
                },
                "required": ["questions"],
                "additionalProperties": false
            }),
            needs_approval: false,
        }
    }

    async fn run(&self, args: Value, _ctx: &ToolContext) -> Result<ToolOutput, ToolError> {
        let questions = parse_questions(&args)?;
        let asked = self.clarifier.ask(&questions);
        let (answers, outcome) = match self.timeout {
            Some(limit) => match tokio::time::timeout(limit, asked).await {
                Ok(answered) => answered,
                Err(_) => (vec![Answer::Unanswered; questions.len()], Outcome::TimedOut),
            },
            None => asked.await,
        };
        let responses: Vec<Value> = questions
            .iter()
            .enumerate()
            .map(|(i, q)| {
                let answer = answers.get(i).cloned().unwrap_or(Answer::Unanswered);
                let (status, text) = match answer {
                    Answer::Answered(t) => ("answered", Some(t)),
                    Answer::Skipped => ("skipped", None),
                    Answer::Unanswered => ("unanswered", None),
                };
                json!({"question": q.question, "status": status, "user_response": text})
            })
            .collect();
        let mut out = json!({"responses": responses, "outcome": outcome.as_str()});
        let notice = match outcome {
            Outcome::Submitted => None,
            Outcome::Cancelled => Some(
                "The user dismissed the questions. Do not ask again \
                                        right away; continue with what you have or stop.",
            ),
            Outcome::TimedOut => Some(
                "Nobody answered in time. Decide yourself, carry on, and say what you \
                 assumed (the user can correct you).",
            ),
            Outcome::Undelivered => Some(
                "There is no one to ask here. Decide yourself, and \
                                          say what you assumed.",
            ),
        };
        if let Some(n) = notice {
            out["notice"] = json!(n);
        }
        Ok(ToolOutput::ok(out.to_string()))
    }
}
