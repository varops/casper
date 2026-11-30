//! The proxy URL check every platform uses, the default album send (one by
//! one), and album parts riding on an inbound message through the ledger.

use async_trait::async_trait;
use casper_gateway::{
    GatewayError, Inbound, Media, MediaKind, Meta, OutboundMedia, Transport, check_proxy_url,
};
use std::sync::Mutex;

#[test]
fn proxy_urls_are_checked_without_showing_them() {
    for ok in [
        "http://proxy.lan:3128",
        "https://proxy.example.org",
        "socks5://127.0.0.1:1080",
        "SOCKS5H://user:p%40ss@[::1]:1080",
    ] {
        assert!(check_proxy_url(ok).is_ok(), "{ok}");
    }
    for (bad, why) in [
        ("proxy.lan:3128", "not a URL"),
        ("ftp://user:hunter2@proxy.lan", "not http"),
        ("socks5://user:hunter2@", "no host"),
        ("http://:8080", "no host"),
    ] {
        let err = check_proxy_url(bad).unwrap_err();
        assert!(err.contains(why), "{bad}: {err}");
        assert!(!err.contains("hunter2"), "{err}");
    }
}

#[derive(Default)]
struct Recorder {
    sent: Mutex<Vec<String>>,
}

#[async_trait]
impl Transport for Recorder {
    async fn send(&self, _room: &str, _text: &str) -> Result<String, GatewayError> {
        Ok(String::new())
    }

    async fn send_media(&self, _room: &str, media: &OutboundMedia) -> Result<String, GatewayError> {
        self.sent.lock().unwrap().push(media.name.clone());
        if media.name == "broken.png" {
            return Err(GatewayError::Transport("refused".into()));
        }
        Ok(format!("id-{}", media.name))
    }
}

fn picture(name: &str) -> OutboundMedia {
    OutboundMedia {
        kind: MediaKind::Image,
        bytes: b"\x89PNG\r\n\x1a\nx".to_vec(),
        mime: "image/png".into(),
        name: name.into(),
        voice: false,
    }
}

#[tokio::test]
async fn without_albums_the_items_go_one_by_one_each_with_its_result() {
    let transport = Recorder::default();
    let results = transport
        .send_album(
            "room",
            &[picture("a.png"), picture("broken.png"), picture("c.png")],
        )
        .await;
    assert_eq!(results.len(), 3);
    assert_eq!(results[0].as_ref().unwrap(), "id-a.png");
    assert!(results[1].is_err());
    assert_eq!(
        *transport.sent.lock().unwrap(),
        vec!["a.png", "broken.png", "c.png"]
    );
}

#[test]
fn album_parts_survive_the_queue_and_old_rows_read_as_none() {
    let part = |url: &str| Media {
        kind: MediaKind::Image,
        url: url.into(),
        mime: Some("image/jpeg".into()),
        name: None,
        size: Some(10),
        duration_ms: None,
        voice: false,
        encryption: None,
    };
    let inbound = Inbound {
        platform: "telegram".into(),
        room: "5".into(),
        sender: "5".into(),
        text: "both".into(),
        thread: None,
        mentioned: true,
        event_id: Some("5:10".into()),
        media: Some(part("p1")),
        meta: Meta {
            more_media: vec![part("p2"), part("p3")],
            ..Default::default()
        },
    };
    let json = serde_json::to_string(&inbound).unwrap();
    let back: Inbound = serde_json::from_str(&json).unwrap();
    assert_eq!(back, inbound);
    // A row queued before albums existed has none.
    let old = r#"{"platform":"telegram","room":"5","sender":"5","text":"hi","thread":null,"mentioned":true}"#;
    let back: Inbound = serde_json::from_str(old).unwrap();
    assert!(back.meta.more_media.is_empty());
    // And a plain message writes no field for it.
    let plain = Inbound {
        meta: Meta::default(),
        media: None,
        ..inbound
    };
    assert!(
        !serde_json::to_string(&plain)
            .unwrap()
            .contains("more_media")
    );
}
