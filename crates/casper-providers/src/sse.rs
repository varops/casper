//! Server-sent-event line extraction shared by the adapters.

use futures_util::StreamExt;
use std::ops::ControlFlow;

/// One `data:` payload and the `event:` name in force for it, if any.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SseEvent {
    pub event: Option<String>,
    pub data: String,
}

/// Calls `on_event` for each `data:` line as it arrives, skipping comments
/// and blank keep-alives; `on_event` returns `Break` to stop reading.
/// Lines are split on raw bytes and decoded whole, so a multi-byte character
/// split across network chunks survives. A stream that sends nothing for
/// `limits.request`, or only keep-alives for `limits.stream_idle`, ends
/// with a transport error (see [`crate::http`]).
pub async fn each_event(
    response: reqwest::Response,
    provider: &str,
    limits: crate::http::Limits,
    mut on_event: impl FnMut(SseEvent) -> ControlFlow<()>,
) -> Result<(), casper_core::ProviderError> {
    let mut stream = response.bytes_stream();
    let mut buf: Vec<u8> = Vec::new();
    let mut name: Option<String> = None;
    let mut watch = crate::http::Watch::new(limits);

    loop {
        let chunk = match tokio::time::timeout(watch.next_wait(), stream.next()).await {
            Ok(Some(chunk)) => chunk,
            Ok(None) => break,
            Err(_) => return Err(watch.timed_out(provider)),
        };
        let bytes = chunk.map_err(|e| casper_core::ProviderError::Transport {
            provider: provider.to_string(),
            message: e.to_string(),
        })?;
        buf.extend_from_slice(&bytes);

        while let Some(idx) = buf.iter().position(|b| *b == b'\n') {
            let raw: Vec<u8> = buf.drain(..=idx).collect();
            if is_data(&raw) {
                watch.event();
            }
            if line(&raw, &mut name, &mut on_event).is_break() {
                return Ok(());
            }
        }
    }
    if !buf.is_empty() {
        let _ = line(&buf, &mut name, &mut on_event);
    }
    Ok(())
}

/// A `data:` line with something in it (not a keep-alive or a comment).
fn is_data(raw: &[u8]) -> bool {
    raw.strip_prefix(b"data:")
        .is_some_and(|rest| rest.iter().any(|b| !b.is_ascii_whitespace()))
}

fn line(
    raw: &[u8],
    name: &mut Option<String>,
    on_event: &mut impl FnMut(SseEvent) -> ControlFlow<()>,
) -> ControlFlow<()> {
    let text = String::from_utf8_lossy(raw);
    let text = text.trim_end_matches(['\r', '\n']);
    if text.is_empty() {
        // A blank line ends the event; the next one names itself afresh.
        *name = None;
    } else if let Some(value) = text.strip_prefix("event:") {
        *name = Some(value.trim().to_string());
    } else if let Some(data) = text.strip_prefix("data:") {
        let data = data.trim();
        if !data.is_empty() {
            return on_event(SseEvent {
                event: name.clone(),
                data: data.to_string(),
            });
        }
    }
    ControlFlow::Continue(())
}
