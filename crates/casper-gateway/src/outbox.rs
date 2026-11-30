//! Sending into any chat the process serves, from outside a turn.
//!
//! Each platform registers its (redacting) transport here while it is up and
//! removes it when it goes down. Anything that needs to post on its own — a
//! scheduled job delivering its result, a notice for every platform — asks
//! for a [`RoomSender`] by platform name and room, and gets `None` while that
//! platform is not running.

use crate::{GatewayError, OutboundMedia, Transport, chunk};
use std::collections::HashMap;
use std::sync::{Arc, RwLock};

struct Route {
    transport: Arc<dyn Transport>,
    /// Replies are cut into pieces of at most this many characters.
    chunk: usize,
}

/// The platforms that are up, by name (`matrix`, `telegram`, `discord`).
/// Cheap to clone; every clone sees the same registrations.
#[derive(Clone, Default)]
pub struct Outbox {
    routes: Arc<RwLock<HashMap<String, Route>>>,
}

impl Outbox {
    pub fn new() -> Self {
        Self::default()
    }

    /// `platform` is up and sends through `transport`, in pieces of at most
    /// `chunk` characters. The transport should redact (the gateways register
    /// their `RedactingTransport`). Replaces an earlier registration.
    pub fn register(&self, platform: &str, transport: Arc<dyn Transport>, chunk: usize) {
        if let Ok(mut routes) = self.routes.write() {
            routes.insert(platform.to_string(), Route { transport, chunk });
        }
    }

    /// `platform` went down.
    pub fn unregister(&self, platform: &str) {
        if let Ok(mut routes) = self.routes.write() {
            routes.remove(platform);
        }
    }

    /// The platforms that are up, sorted.
    pub fn platforms(&self) -> Vec<String> {
        let mut names: Vec<String> = self
            .routes
            .read()
            .map(|r| r.keys().cloned().collect())
            .unwrap_or_default();
        names.sort();
        names
    }

    /// A sender for `room` on `platform`, or `None` while that platform is
    /// not up.
    pub fn sender(&self, platform: &str, room: &str) -> Option<RoomSender> {
        let routes = self.routes.read().ok()?;
        let route = routes.get(platform)?;
        Some(RoomSender {
            platform: platform.to_string(),
            room: room.to_string(),
            transport: route.transport.clone(),
            chunk: route.chunk,
        })
    }
}

/// Posts into one room of one platform.
#[derive(Clone)]
pub struct RoomSender {
    platform: String,
    room: String,
    transport: Arc<dyn Transport>,
    chunk: usize,
}

impl RoomSender {
    pub fn platform(&self) -> &str {
        &self.platform
    }

    pub fn room(&self) -> &str {
        &self.room
    }

    /// The platform's transport, for anything beyond text and files.
    pub fn transport(&self) -> Arc<dyn Transport> {
        self.transport.clone()
    }

    /// Send `text`, cut into the platform's pieces; returns the message ids.
    pub async fn send(&self, text: &str) -> Result<Vec<String>, GatewayError> {
        let mut ids = Vec::new();
        for piece in chunk(text, self.chunk) {
            if piece.trim().is_empty() {
                continue;
            }
            ids.push(self.transport.send(&self.room, &piece).await?);
        }
        Ok(ids)
    }

    /// Send `text` with an idempotency key, so a retry after a crash does
    /// not post twice where the platform can tell (Matrix transaction ids).
    pub async fn send_keyed(&self, text: &str, key: &str) -> Result<Vec<String>, GatewayError> {
        let mut ids = Vec::new();
        for (index, piece) in chunk(text, self.chunk).into_iter().enumerate() {
            if piece.trim().is_empty() {
                continue;
            }
            ids.push(
                self.transport
                    .send_keyed(&self.room, &piece, &format!("{key}:{index}"))
                    .await?,
            );
        }
        Ok(ids)
    }

    /// A quiet note (a notice, sent without a notification where possible).
    pub async fn notice(&self, text: &str) -> Result<(), GatewayError> {
        self.transport.notice(&self.room, text).await
    }

    /// Post a file (a picture, a voice note, a document).
    pub async fn send_media(&self, media: &OutboundMedia) -> Result<String, GatewayError> {
        self.transport.send_media(&self.room, media).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use std::sync::Mutex;

    #[derive(Default)]
    struct Recorder(Mutex<Vec<(String, String)>>);

    #[async_trait]
    impl Transport for Recorder {
        async fn send(&self, room: &str, text: &str) -> Result<String, GatewayError> {
            let mut sent = self.0.lock().unwrap();
            sent.push((room.to_string(), text.to_string()));
            Ok(format!("m{}", sent.len()))
        }
    }

    #[tokio::test]
    async fn senders_exist_only_while_their_platform_is_up() {
        let outbox = Outbox::new();
        assert!(outbox.sender("telegram", "5").is_none());
        let transport = Arc::new(Recorder::default());
        outbox.register("telegram", transport.clone(), 10);
        assert_eq!(outbox.platforms(), vec!["telegram".to_string()]);

        let sender = outbox.sender("telegram", "5").unwrap();
        assert_eq!((sender.platform(), sender.room()), ("telegram", "5"));
        let ids = sender.send("one two three four five").await.unwrap();
        assert!(ids.len() > 1, "cut into pieces: {ids:?}");
        let sent = transport.0.lock().unwrap().clone();
        assert!(
            sent.iter()
                .all(|(room, text)| room == "5" && text.len() <= 10)
        );

        outbox.unregister("telegram");
        assert!(outbox.sender("telegram", "5").is_none());
        assert!(outbox.platforms().is_empty());
    }
}
