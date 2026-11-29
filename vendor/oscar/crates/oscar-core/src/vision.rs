//! Whether the model can see, and how many images a request carries.
//!
//! Images live on messages ([`crate::ImagePart`]). The persisted transcript
//! keeps them all; what goes to the provider is shaped here, like
//! [`crate::compress`] shapes text: a model known to be blind gets a note in
//! place of each image, and every model gets only the newest few images, so
//! a long browsing session does not resend every screenshot on every turn.

use crate::message::{ImagePart, Message};
use serde::{Deserialize, Serialize};

/// Whether the model in use accepts image input.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Vision {
    /// A catalogue or a known family rule says it does.
    Yes,
    /// A catalogue or a known family rule says it does not: images are kept
    /// out of requests and named in text instead.
    No,
    /// Nobody says. Images are sent, and a refusal comes back from the API
    /// as an error naming the model.
    #[default]
    Unknown,
}

impl Vision {
    /// Whether images go into requests for this model.
    pub fn sends_images(self) -> bool {
        self != Vision::No
    }

    pub fn label(self) -> &'static str {
        match self {
            Vision::Yes => "yes",
            Vision::No => "no",
            Vision::Unknown => "unknown",
        }
    }
}

/// Images kept in a request: the newest ones, counting from the end of the
/// conversation. Older images are replaced by a note with their source.
pub const MAX_IMAGES_IN_CONTEXT: usize = 4;

/// The note that stands in for an image left out of a request.
pub fn elided_note(image: &ImagePart, why: &str) -> String {
    format!("[image {}: {why}]", image.label())
}

fn replace_with_notes(message: &mut Message, keep_newest: usize, why: &str) {
    let n = message.images.len();
    if keep_newest >= n {
        return;
    }
    let dropped: Vec<ImagePart> = message.images.drain(..n - keep_newest).collect();
    let notes: Vec<String> = dropped.iter().map(|i| elided_note(i, why)).collect();
    if !message.content.is_empty() {
        message.content.push('\n');
    }
    message.content.push_str(&notes.join("\n"));
}

/// Shape the images of a request: none for a blind model, otherwise at most
/// `keep` (the newest). Returns how many were left out.
pub fn shape_images(messages: &mut [Message], vision: Vision, keep: usize) -> usize {
    let mut left_out = 0usize;
    if !vision.sends_images() {
        for m in messages.iter_mut() {
            left_out += m.images.len();
            replace_with_notes(m, 0, "not shown: the current model cannot see images");
        }
        return left_out;
    }
    let mut budget = keep;
    for m in messages.iter_mut().rev() {
        let n = m.images.len();
        let kept = n.min(budget);
        budget -= kept;
        left_out += n - kept;
        replace_with_notes(m, kept, "no longer shown: older than the newest images");
    }
    left_out
}

/// Models that refused images in this process, by `provider/model`. A
/// gateway builds a new agent per message; without this, every turn with
/// an image in recent history would be refused once before going through.
static REFUSED: std::sync::OnceLock<std::sync::Mutex<std::collections::HashSet<String>>> =
    std::sync::OnceLock::new();

/// Remember that `key` (`provider/model`) refused images.
pub fn remember_refusal(key: &str) {
    if let Ok(mut set) = REFUSED.get_or_init(Default::default).lock() {
        set.insert(key.to_string());
    }
}

/// Whether `key` (`provider/model`) refused images earlier in this process.
pub fn has_refused(key: &str) -> bool {
    REFUSED
        .get()
        .and_then(|set| set.lock().ok().map(|s| s.contains(key)))
        .unwrap_or(false)
}

/// Whether a provider error is an API refusing image input (a text-only
/// model, a relay without image support), as opposed to any other failure.
pub fn refuses_images(error: &crate::provider::ProviderError) -> bool {
    use crate::provider::ProviderError;
    let text = match error {
        ProviderError::Http {
            status: 400 | 404 | 415 | 422,
            body,
            ..
        } => body,
        ProviderError::Api { message, .. } => message,
        _ => return false,
    };
    let text = text.to_ascii_lowercase();
    ["image", "vision", "multimodal", "multi-modal", "modalit"]
        .iter()
        .any(|word| text.contains(word))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn img(name: &str) -> ImagePart {
        ImagePart::new("image/png", "AAAA").with_source(name)
    }

    #[test]
    fn keeps_the_newest_images_and_names_the_rest() {
        let mut messages = vec![
            Message::user("first").with_images(vec![img("a.png"), img("b.png")]),
            Message::tool_result("c1", "shot").with_images(vec![img("c.png")]),
            Message::user("last").with_images(vec![img("d.png")]),
        ];
        let left_out = shape_images(&mut messages, Vision::Unknown, 2);
        assert_eq!(left_out, 2);
        assert!(messages[0].images.is_empty());
        assert!(
            messages[0]
                .content
                .contains("[image a.png: no longer shown")
        );
        assert!(
            messages[0]
                .content
                .contains("[image b.png: no longer shown")
        );
        assert_eq!(messages[1].images.len(), 1);
        assert_eq!(messages[2].images.len(), 1);
        assert_eq!(messages[2].content, "last");
    }

    #[test]
    fn a_blind_model_gets_notes_only() {
        let mut messages = vec![Message::user("look").with_images(vec![img("x.png")])];
        assert_eq!(shape_images(&mut messages, Vision::No, 4), 1);
        assert!(messages[0].images.is_empty());
        assert_eq!(
            messages[0].content,
            "look\n[image x.png: not shown: the current model cannot see images]"
        );
    }

    #[test]
    fn image_refusals_are_told_apart_from_other_errors() {
        use crate::provider::ProviderError;
        let http = |status: u16, body: &str| ProviderError::http("p", status, body);
        assert!(refuses_images(&http(
            400,
            r#"{"error":{"message":"This model does not support image input"}}"#
        )));
        assert!(refuses_images(&http(
            404,
            "No endpoints found that support image input"
        )));
        assert!(!refuses_images(&http(400, "max_tokens is too large")));
        assert!(!refuses_images(&http(500, "image service down")));
        assert!(!refuses_images(&ProviderError::NotConfigured("x".into())));
    }

    #[test]
    fn within_budget_nothing_changes() {
        let mut messages = vec![Message::user("look").with_images(vec![img("x.png")])];
        let before = messages.clone();
        assert_eq!(shape_images(&mut messages, Vision::Yes, 4), 0);
        assert_eq!(messages, before);
    }
}
