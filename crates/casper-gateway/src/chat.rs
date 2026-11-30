//! Chat platforms that deliver events in batches: Telegram and Discord with
//! buttons, Matrix with reaction pills in their place.
//!
//! An adapter turns platform events into [`Incoming`] batches and answers
//! button presses; it implements [`Platform`] for that and
//! [`crate::Transport`] for everything it sends. Which messages to answer,
//! who may answer an approval and what was already delivered stay in the
//! gateway, once, for every platform.

use crate::Inbound;
use async_trait::async_trait;

/// How an offered option looks where the platform styles its buttons.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OfferStyle {
    Primary,
    Secondary,
    Success,
    Danger,
}

/// One option offered under a message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Offer {
    /// Short id carried in the button's data (`once`, `deny`, `2`).
    pub id: String,
    /// The button's label.
    pub label: String,
    /// The reaction pill used where the platform has no buttons.
    pub emoji: Option<String>,
    pub style: OfferStyle,
}

/// The options under one message, bound to one prompt by `token`. A press
/// counts only when it carries the token of a prompt that is still waiting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Offers {
    pub token: String,
    pub options: Vec<Offer>,
}

impl Offers {
    /// The data a button for `offer` carries: `<token>:<id>`. Short enough
    /// for Telegram's 64-byte `callback_data` and Discord's `custom_id`.
    pub fn data(&self, offer: &Offer) -> String {
        format!("{}:{}", self.token, offer.id)
    }
}

/// Split button data into `(token, option id)`.
pub fn parse_data(data: &str) -> Option<(&str, &str)> {
    let (token, option) = data.split_once(':')?;
    let valid = |s: &str| {
        !s.is_empty() && s.len() <= 32 && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
    };
    (valid(token) && valid(option)).then_some((token, option))
}

/// A fresh random token. `kind` names what it binds: `a` for an approval,
/// `q` for a question.
pub fn new_token(kind: char) -> String {
    let id = uuid::Uuid::new_v4().simple().to_string();
    format!("{kind}{}", &id[..15])
}

/// What a user picked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Pick {
    /// A button: its data, split.
    Button { token: String, option: String },
    /// A reaction on the message (platforms with pills instead of buttons).
    Reaction { key: String },
}

/// A press on an option under one of our messages.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Press {
    pub room: String,
    /// Who pressed, in the same form as [`Inbound::sender`].
    pub sender: String,
    /// The message the option sits on.
    pub message: String,
    pub pick: Pick,
    /// What the platform needs to answer this press (a callback query id,
    /// an interaction token). Opaque to the gateway.
    pub handle: String,
    /// The presser's roles where the platform has them (Discord), for
    /// allowed roles.
    pub roles: Vec<String>,
}

/// How a press ended, for the platform to show.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Ack {
    /// Applied; the note says what was decided and may be shown on the
    /// message itself (its buttons are then removed).
    Applied(String),
    /// Not applied; the note is for the presser only where the platform can
    /// do that.
    Refused(String),
}

/// A message addressed to us, with what the platform knows beyond the text.
/// An attached picture, voice note or file rides on [`Inbound::media`]: it
/// is queued with the message and fetched by the handler through
/// [`crate::Transport::fetch_media`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Received {
    pub inbound: Inbound,
    /// A private chat with the bot (not a group or a server channel).
    /// Strangers are told no here and ignored elsewhere.
    pub direct: bool,
}

/// One batch from the platform.
#[derive(Debug, Clone, Default)]
pub struct Incoming {
    /// Messages addressed to us. The adapter has already dropped what is not
    /// (group chatter without a mention, other bots, our own messages).
    pub messages: Vec<Received>,
    pub presses: Vec<Press>,
    /// Group messages not addressed to us, passed on only where the
    /// platform observes groups (Telegram's observe mode): the gateway keeps
    /// the allowed senders' ones in memory as context for a later mention.
    /// Never queued, never answered.
    pub observed: Vec<Received>,
    /// Where the next batch starts. Stored with the batch's admissions, so
    /// a restart neither loses nor repeats an answered message.
    pub cursor: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NextError {
    /// Try again (network trouble, a reconnect).
    Transient(String),
    /// Retrying cannot help (a revoked token, a missing intent).
    Fatal(String),
}

impl std::fmt::Display for NextError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Transient(e) | Self::Fatal(e) => f.write_str(e),
        }
    }
}

#[async_trait]
pub trait Platform: Send + Sync {
    /// The platform's name, also its namespace in the delivery ledger and
    /// the session store (`matrix`, `telegram`, `discord`).
    fn name(&self) -> &'static str;

    /// Wait for the next batch. `cursor` is the last committed
    /// [`Incoming::cursor`] (`None` on a fresh start).
    async fn next(&self, cursor: Option<&str>) -> Result<Incoming, NextError>;

    /// Answer a press: stop the client's spinner, show the note, remove the
    /// buttons once applied. Best effort; reactions need no answer.
    async fn ack(&self, _press: &Press, _ack: &Ack) {}

    /// Replace the platform's command menu (Telegram's `/` button, Discord's
    /// slash commands) with `commands`, (name, description) in order.
    /// Whether a menu was published; platforms without one do nothing.
    async fn set_commands(&self, _commands: &[(String, String)]) -> Result<bool, String> {
        Ok(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn button_data_round_trips_and_rejects_junk() {
        let offers = Offers {
            token: new_token('a'),
            options: vec![Offer {
                id: "once".into(),
                label: "Allow once".into(),
                emoji: None,
                style: OfferStyle::Success,
            }],
        };
        let data = offers.data(&offers.options[0]);
        assert!(data.len() <= 64, "{data}");
        assert_eq!(parse_data(&data), Some((offers.token.as_str(), "once")));
        assert_eq!(parse_data("no-colon"), None);
        assert_eq!(parse_data(":once"), None);
        assert_eq!(parse_data("a1:"), None);
        assert_eq!(parse_data("a1:once:extra"), None);
        assert_eq!(parse_data("a1:<script>"), None);
        assert_ne!(new_token('a'), new_token('a'));
        assert!(new_token('q').starts_with('q'));
    }
}
