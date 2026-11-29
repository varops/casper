//! What a file is, from its first bytes. Names and declared types are what
//! a sender *says*; every media decision in the gateways (an image for the
//! model, audio for speech-to-text, a photo or a voice note or a plain
//! document on the way out) is made on the bytes instead.

/// What the bytes are, as far as the gateways care.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Family {
    Image,
    Audio,
    Video,
    /// Readable text (UTF-8 without control bytes other than whitespace).
    Text,
    /// Anything else: a document, an archive, unknown bytes.
    Other,
}

/// The MIME type of `bytes`, from their signature, or `None` when it is not
/// one we recognise. Text is not guessed here (see [`describe`]).
pub fn sniff(bytes: &[u8]) -> Option<&'static str> {
    let at = |offset: usize, magic: &[u8]| {
        bytes.len() >= offset + magic.len() && &bytes[offset..offset + magic.len()] == magic
    };
    // Images.
    if at(0, b"\x89PNG\r\n\x1a\n") {
        return Some("image/png");
    }
    if at(0, &[0xFF, 0xD8, 0xFF]) {
        return Some("image/jpeg");
    }
    if at(0, b"GIF87a") || at(0, b"GIF89a") {
        return Some("image/gif");
    }
    if at(0, b"RIFF") && at(8, b"WEBP") {
        return Some("image/webp");
    }
    // Audio.
    if at(0, b"OggS") {
        return Some("audio/ogg");
    }
    if at(0, b"ID3") {
        return Some("audio/mpeg");
    }
    if at(0, b"fLaC") {
        return Some("audio/flac");
    }
    if at(0, b"RIFF") && at(8, b"WAVE") {
        return Some("audio/wav");
    }
    if at(0, b"#!AMR") {
        return Some("audio/amr");
    }
    if at(0, b"caff") {
        return Some("audio/x-caf");
    }
    if at(0, b"FORM") && (at(8, b"AIFF") || at(8, b"AIFC")) {
        return Some("audio/aiff");
    }
    // MPEG-4 family: `ftyp` at 4, the brand says audio or video.
    if at(4, b"ftyp") {
        let brand = bytes.get(8..12).unwrap_or_default();
        return Some(match brand {
            b"M4A " | b"M4B " | b"M4P " | b"F4A " => "audio/mp4",
            b"heic" | b"heix" | b"mif1" => "image/heic",
            b"avif" => "image/avif",
            b"qt  " => "video/quicktime",
            _ => "video/mp4",
        });
    }
    // Matroska / WebM: voice notes from browsers are WebM with Opus.
    if at(0, &[0x1A, 0x45, 0xDF, 0xA3]) {
        let head = &bytes[..bytes.len().min(64)];
        let webm = head.windows(4).any(|w| w == b"webm");
        return Some(if webm {
            "video/webm"
        } else {
            "video/x-matroska"
        });
    }
    // MPEG audio frames without a tag, and ADTS AAC.
    if bytes.len() >= 2 && bytes[0] == 0xFF && bytes[1] & 0xE0 == 0xE0 {
        let layer = (bytes[1] >> 1) & 0x03;
        return Some(if layer == 0 {
            "audio/aac"
        } else {
            "audio/mpeg"
        });
    }
    // Documents and archives worth naming.
    if at(0, b"%PDF-") {
        return Some("application/pdf");
    }
    if at(0, b"PK\x03\x04") {
        return Some("application/zip");
    }
    if at(0, &[0x1F, 0x8B]) {
        return Some("application/gzip");
    }
    None
}

/// The family of a MIME type.
pub fn family_of(mime: &str) -> Family {
    match mime.split('/').next().unwrap_or("") {
        "image" => Family::Image,
        "audio" => Family::Audio,
        "video" => Family::Video,
        "text" => Family::Text,
        _ => Family::Other,
    }
}

/// Text when the bytes are UTF-8 without control characters (other than
/// tab, newline and carriage return).
pub fn is_text(bytes: &[u8]) -> bool {
    std::str::from_utf8(bytes).is_ok_and(|s| {
        !s.chars()
            .any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
    })
}

/// `(mime, family)` of `bytes`: the signature when there is one, else text
/// or `application/octet-stream`.
pub fn describe(bytes: &[u8]) -> (&'static str, Family) {
    match sniff(bytes) {
        Some(mime) => (mime, family_of(mime)),
        None if is_text(bytes) => ("text/plain", Family::Text),
        None => ("application/octet-stream", Family::Other),
    }
}

/// A file extension for `mime`, for naming a file whose name says nothing.
pub fn extension(mime: &str) -> &'static str {
    match mime {
        "image/png" => "png",
        "image/jpeg" => "jpg",
        "image/gif" => "gif",
        "image/webp" => "webp",
        "image/heic" => "heic",
        "image/avif" => "avif",
        "audio/ogg" => "ogg",
        "audio/mpeg" => "mp3",
        "audio/flac" => "flac",
        "audio/wav" => "wav",
        "audio/amr" => "amr",
        "audio/aac" => "aac",
        "audio/mp4" => "m4a",
        "audio/aiff" => "aiff",
        "audio/x-caf" => "caf",
        "video/mp4" => "mp4",
        "video/quicktime" => "mov",
        "video/webm" => "webm",
        "video/x-matroska" => "mkv",
        "application/pdf" => "pdf",
        "application/zip" => "zip",
        "application/gzip" => "gz",
        "text/plain" => "txt",
        _ => "bin",
    }
}

/// A file name safe to write and to show: letters, digits, `.-_` (others
/// become `_`), no leading dot, at most 80 characters, and an extension
/// that matches `mime` when the given one does not.
pub fn safe_name(name: &str, mime: &str) -> String {
    let mut clean: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect();
    clean = clean.trim_start_matches('.').chars().take(80).collect();
    let stem_ok = !clean.trim_matches(['.', '_']).is_empty();
    if !stem_ok {
        clean = match family_of(mime) {
            Family::Image => "image".into(),
            Family::Audio => "audio".into(),
            Family::Video => "video".into(),
            _ => "file".into(),
        };
    }
    let ext = extension(mime);
    let has = std::path::Path::new(&clean)
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.to_ascii_lowercase());
    let fits = match has.as_deref() {
        None => false,
        // The given extension stands when the bytes say nothing more
        // specific, or when it names the same type.
        Some(e) => ext == "bin" || e == ext || same_type(e, mime),
    };
    if !fits {
        clean = format!("{clean}.{ext}");
    }
    clean
}

/// Extensions that name the same type as the canonical one.
fn same_type(ext: &str, mime: &str) -> bool {
    matches!(
        (ext, mime),
        ("jpeg", "image/jpeg")
            | ("oga" | "opus", "audio/ogg")
            | ("m4a" | "mp4", "audio/mp4")
            | ("aif", "audio/aiff")
            | ("mov" | "m4v", "video/mp4")
            | ("tgz", "application/gzip")
            // Office documents, e-books and Java archives are zip files.
            | (
                "docx" | "xlsx" | "pptx" | "odt" | "ods" | "odp" | "epub" | "jar" | "apk",
                "application/zip"
            )
            | (
                "md" | "csv" | "log" | "json" | "toml" | "yaml" | "yml" | "rs" | "py" | "html"
                    | "xml" | "sh" | "js" | "ts" | "ini" | "conf",
                "text/plain"
            )
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signatures_decide_not_names() {
        assert_eq!(sniff(b"\x89PNG\r\n\x1a\nrest"), Some("image/png"));
        assert_eq!(sniff(&[0xFF, 0xD8, 0xFF, 0xE0]), Some("image/jpeg"));
        assert_eq!(sniff(b"RIFF\0\0\0\0WEBPVP8 "), Some("image/webp"));
        assert_eq!(sniff(b"OggS fake voice"), Some("audio/ogg"));
        assert_eq!(sniff(b"ID3-fake-speech"), Some("audio/mpeg"));
        assert_eq!(sniff(b"RIFF\0\0\0\0WAVEfmt "), Some("audio/wav"));
        assert_eq!(sniff(b"\0\0\0\x20ftypM4A \0\0"), Some("audio/mp4"));
        assert_eq!(sniff(b"\0\0\0\x20ftypisom\0\0"), Some("video/mp4"));
        assert_eq!(sniff(&[0xFF, 0xFB, 0x90, 0x00]), Some("audio/mpeg"));
        assert_eq!(sniff(&[0xFF, 0xF1, 0x50, 0x80]), Some("audio/aac"));
        assert_eq!(sniff(b"%PDF-1.7"), Some("application/pdf"));
        assert_eq!(sniff(b"hello"), None);
        assert_eq!(describe(b"hello\nworld"), ("text/plain", Family::Text));
        assert_eq!(
            describe(b"\x00\x01\x02"),
            ("application/octet-stream", Family::Other)
        );
        assert_eq!(family_of("audio/ogg"), Family::Audio);
    }

    #[test]
    fn names_are_safe_and_match_the_bytes() {
        assert_eq!(
            safe_name("../../etc/passwd", "text/plain"),
            "_.._etc_passwd.txt"
        );
        assert_eq!(safe_name("cat photo.JPG", "image/jpeg"), "cat_photo.JPG");
        assert_eq!(safe_name("cat.jpeg", "image/jpeg"), "cat.jpeg");
        assert_eq!(
            safe_name("not-a-picture.png", "application/pdf"),
            "not-a-picture.png.pdf"
        );
        assert_eq!(safe_name("", "image/webp"), "image.webp");
        assert_eq!(safe_name("...", "audio/ogg"), "audio.ogg");
        assert_eq!(safe_name("report.docx", "application/zip"), "report.docx");
        assert_eq!(safe_name("photo.docx", "image/png"), "photo.docx.png");
        assert_eq!(
            safe_name("data.bin", "application/octet-stream"),
            "data.bin"
        );
        assert_eq!(safe_name("notes.md", "text/plain"), "notes.md");
        assert!(safe_name(&"x".repeat(300), "image/png").len() <= 84);
    }
}
