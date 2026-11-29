//! `vision_analyze` reaches the network only with approval: an image URL is
//! a request to wherever the model points (and the URL can carry data away),
//! while local files and inline data are only read.

use oscar_approval::{Gate, SessionAllows, gate};
use serde_json::json;

#[test]
fn web_images_ask_like_web_fetch() {
    for url in [
        "https://evil.example/pixel.png?q=secret",
        "http://evil.example/x.png",
        "  HTTPS://evil.example/x.png",
        "//evil.example/x.png",
    ] {
        // The tool's spec says it needs no approval; the gate still asks.
        match gate(
            "vision_analyze",
            &json!({"image_url": url, "question": "?"}),
            false,
        ) {
            Gate::Ask(prompt) => {
                assert!(!prompt.dangerous);
                assert!(prompt.detail.contains(url.trim()), "{}", prompt.detail);
                assert!(SessionAllows::scope(&prompt).is_some());
            }
            other => panic!("{url}: expected a question, got {other:?}"),
        }
    }
}

#[test]
fn files_and_inline_data_stay_free() {
    for source in [
        "screenshot.png",
        "/tmp/photo.jpg",
        "file:///tmp/photo.jpg",
        "data:image/png;base64,iVBORw0KGgo=",
    ] {
        assert!(
            matches!(
                gate(
                    "vision_analyze",
                    &json!({"image_url": source, "question": "?"}),
                    false
                ),
                Gate::Allow
            ),
            "{source}"
        );
    }
}
