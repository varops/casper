//! Finding a piece of text in a file when the model's copy of it is not
//! byte-exact: different indentation, trailing spaces, collapsed runs of
//! whitespace, typographic quotes, or `\n` written out literally.
//!
//! Strategies run from strictest to loosest, and the first one that finds
//! anything decides: one match is used, several are reported as ambiguous
//! with their line numbers (never guessed). Line-based strategies match whole
//! lines and re-indent the replacement to the file's indentation.
//!
//! Text is expected with `\n` line endings; callers convert CRLF files
//! before and after (see [`LineEndings`]).

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Strategy {
    Exact,
    /// Each line compared with surrounding whitespace removed.
    LineTrimmed,
    /// Runs of whitespace inside lines count as one space.
    Whitespace,
    /// Typographic quotes, dashes, non-breaking spaces made plain first.
    Unicode,
    /// `\n`, `\t` written out literally in the search text.
    Escapes,
}

impl Strategy {
    pub fn describe(self) -> &'static str {
        match self {
            Strategy::Exact => "exact",
            Strategy::LineTrimmed => "ignoring indentation and trailing spaces",
            Strategy::Whitespace => "ignoring differences in whitespace",
            Strategy::Unicode => "ignoring typographic quotes and dashes",
            Strategy::Escapes => "with literal \\n and \\t read as line breaks and tabs",
        }
    }
}

/// One match: a byte range of the content, and how to rewrite the
/// replacement for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Span {
    pub start: usize,
    pub end: usize,
    /// For line matches: the indentation of the matched block and of the
    /// search text, so the replacement can be moved from one to the other.
    reindent: Option<(String, String)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FindError {
    NotFound {
        /// Where something close was seen, for the model's next try.
        hint: Option<String>,
    },
    Ambiguous {
        strategy: Strategy,
        /// 1-based first lines of the matches (at most a few).
        lines: Vec<usize>,
        count: usize,
    },
}

impl FindError {
    /// A message for the model. `what` names the search text (`old`).
    pub fn message(&self, what: &str, file: &str) -> String {
        match self {
            FindError::NotFound { hint } => {
                let mut msg = format!("{what} not found in {file}");
                if let Some(hint) = hint {
                    msg.push_str("; ");
                    msg.push_str(hint);
                }
                msg
            }
            FindError::Ambiguous {
                strategy,
                lines,
                count,
            } => {
                let at: Vec<String> = lines.iter().map(|l| l.to_string()).collect();
                let how = if *strategy == Strategy::Exact {
                    String::new()
                } else {
                    format!(" (matching {})", strategy.describe())
                };
                format!(
                    "{what} matches {count} places in {file}{how}, starting at lines {}; \
                     include more surrounding lines so it matches once, or set replace_all",
                    at.join(", ")
                )
            }
        }
    }
}

/// Line endings and byte-order mark of a file, kept across an edit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LineEndings {
    pub crlf: bool,
    pub bom: bool,
}

impl LineEndings {
    /// Split `text` into its style and a `\n`-only body.
    pub fn detect(text: &str) -> (Self, String) {
        let (bom, body) = match text.strip_prefix('\u{feff}') {
            Some(rest) => (true, rest),
            None => (false, text),
        };
        let crlf_count = body.matches("\r\n").count();
        let lf_count = body.matches('\n').count();
        // Mostly CRLF: a CRLF file (a stray LF is normalised with the rest).
        let crlf = crlf_count > 0 && crlf_count * 2 >= lf_count;
        let normal = if crlf_count > 0 {
            body.replace("\r\n", "\n")
        } else {
            body.to_string()
        };
        (Self { crlf, bom }, normal)
    }

    /// Put the style back on a `\n`-only body.
    pub fn apply(self, body: &str) -> String {
        let mut out = String::with_capacity(body.len() + 8);
        if self.bom {
            out.push('\u{feff}');
        }
        if self.crlf {
            out.push_str(&body.replace('\n', "\r\n"));
        } else {
            out.push_str(body);
        }
        out
    }
}

/// `\r\n` to `\n` in text the model sent.
pub fn normalize_newlines(text: &str) -> String {
    text.replace("\r\n", "\n")
}

/// Find every match of `old` under the first strategy that finds any.
pub fn find_all(content: &str, old: &str) -> Result<(Strategy, Vec<Span>), FindError> {
    if old.is_empty() {
        return Err(FindError::NotFound { hint: None });
    }
    let exact: Vec<Span> = content
        .match_indices(old)
        .map(|(at, m)| Span {
            start: at,
            end: at + m.len(),
            reindent: None,
        })
        .collect();
    if !exact.is_empty() {
        return Ok((Strategy::Exact, exact));
    }
    let lines = Lines::new(content);
    for (strategy, normal) in [
        (Strategy::LineTrimmed, trimmed as fn(&str) -> String),
        (Strategy::Whitespace, collapsed),
        (Strategy::Unicode, plain),
    ] {
        let found = lines.find(old, normal);
        if !found.is_empty() {
            return Ok((strategy, found));
        }
    }
    if !old.contains('\n') && (old.contains("\\n") || old.contains("\\t")) {
        let unescaped = old.replace("\\n", "\n").replace("\\t", "\t");
        if let Ok((_, spans)) = find_all(content, &unescaped) {
            return Ok((Strategy::Escapes, spans));
        }
    }
    Err(FindError::NotFound {
        hint: closest(content, old),
    })
}

/// Find exactly one match of `old`.
pub fn find_unique(content: &str, old: &str) -> Result<(Strategy, Span), FindError> {
    let (strategy, spans) = find_all(content, old)?;
    if spans.len() == 1 {
        return Ok((strategy, spans.into_iter().next().expect("one span")));
    }
    Err(ambiguous(content, strategy, &spans))
}

pub fn ambiguous(content: &str, strategy: Strategy, spans: &[Span]) -> FindError {
    FindError::Ambiguous {
        strategy,
        lines: spans
            .iter()
            .take(5)
            .map(|s| line_of(content, s.start))
            .collect(),
        count: spans.len(),
    }
}

/// 1-based line number of byte offset `at`.
pub fn line_of(content: &str, at: usize) -> usize {
    // Bytes, so an offset inside a character never panics.
    let end = at.min(content.len());
    content.as_bytes()[..end]
        .iter()
        .filter(|b| **b == b'\n')
        .count()
        + 1
}

/// The outcome of a replacement.
#[derive(Debug, Clone)]
pub struct Replaced {
    pub text: String,
    pub strategy: Strategy,
    pub count: usize,
    /// Byte ranges of the inserted text in the result, in order.
    pub inserted: Vec<(usize, usize)>,
}

/// Replace one match of `old` with `new` (or every match with `all`),
/// keeping the file's indentation when the match was by lines.
pub fn replace(content: &str, old: &str, new: &str, all: bool) -> Result<Replaced, FindError> {
    let (strategy, spans) = find_all(content, old)?;
    if spans.len() > 1 && !all {
        return Err(ambiguous(content, strategy, &spans));
    }
    let new = if strategy == Strategy::Escapes && !new.contains('\n') {
        new.replace("\\n", "\n").replace("\\t", "\t")
    } else {
        new.to_string()
    };
    Ok(splice(content, &spans, &new, strategy))
}

/// Put `new` in place of every span (non-overlapping, in order).
pub fn splice(content: &str, spans: &[Span], new: &str, strategy: Strategy) -> Replaced {
    let mut text = String::with_capacity(content.len() + new.len());
    let mut inserted = Vec::new();
    let mut at = 0;
    for span in spans {
        if span.start < at {
            continue;
        }
        text.push_str(&content[at..span.start]);
        let replacement = match &span.reindent {
            Some((file_indent, old_indent)) => reindent(new, old_indent, file_indent),
            None => new.to_string(),
        };
        let start = text.len();
        text.push_str(&replacement);
        inserted.push((start, text.len()));
        at = span.end;
    }
    text.push_str(&content[at..]);
    Replaced {
        text,
        strategy,
        count: inserted.len(),
        inserted,
    }
}

/// Move `text` from indentation `from` to indentation `to`: lines that
/// start with `from` get `to` instead; others are left alone.
fn reindent(text: &str, from: &str, to: &str) -> String {
    if from == to {
        return text.to_string();
    }
    let mut out = String::with_capacity(text.len());
    for (i, line) in text.split('\n').enumerate() {
        if i > 0 {
            out.push('\n');
        }
        if line.trim().is_empty() {
            out.push_str(line);
        } else if let Some(rest) = line.strip_prefix(from) {
            out.push_str(to);
            out.push_str(rest);
        } else {
            out.push_str(line);
        }
    }
    out
}

fn trimmed(line: &str) -> String {
    line.trim().to_string()
}

fn collapsed(line: &str) -> String {
    line.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn plain(line: &str) -> String {
    let mapped: String = line
        .chars()
        .map(|c| match c {
            '\u{2018}' | '\u{2019}' | '\u{201a}' | '\u{201b}' | '\u{2032}' => '\'',
            '\u{201c}' | '\u{201d}' | '\u{201e}' | '\u{201f}' | '\u{2033}' => '"',
            '\u{2010}' | '\u{2011}' | '\u{2012}' | '\u{2013}' | '\u{2014}' | '\u{2015}'
            | '\u{2212}' => '-',
            '\u{00a0}' | '\u{2007}' | '\u{202f}' | '\u{2009}' | '\u{200a}' => ' ',
            other => other,
        })
        .collect();
    collapsed(&mapped.replace('\u{2026}', "..."))
}

/// Leading whitespace of a line.
fn indent_of(line: &str) -> &str {
    &line[..line.len() - line.trim_start().len()]
}

/// The indentation shared by the first non-blank line of a block.
fn base_indent<'a>(lines: impl IntoIterator<Item = &'a str>) -> String {
    lines
        .into_iter()
        .find(|l| !l.trim().is_empty())
        .map(|l| indent_of(l).to_string())
        .unwrap_or_default()
}

/// The content's lines with their byte offsets.
struct Lines<'a> {
    content: &'a str,
    /// (start, end) of each line, end excluding the `\n`.
    spans: Vec<(usize, usize)>,
}

impl<'a> Lines<'a> {
    fn new(content: &'a str) -> Self {
        let mut spans = Vec::new();
        let mut start = 0;
        for (i, b) in content.bytes().enumerate() {
            if b == b'\n' {
                spans.push((start, i));
                start = i + 1;
            }
        }
        if start < content.len() {
            spans.push((start, content.len()));
        }
        Self { content, spans }
    }

    fn line(&self, i: usize) -> &'a str {
        let (s, e) = self.spans[i];
        &self.content[s..e]
    }

    /// Windows of whole lines equal to `old`'s lines under `normal`.
    fn find(&self, old: &str, normal: fn(&str) -> String) -> Vec<Span> {
        let ends_with_newline = old.ends_with('\n');
        let mut wanted: Vec<&str> = old.split('\n').collect();
        if ends_with_newline {
            wanted.pop();
        }
        // Blank lines at the edges of the search text carry no information
        // and often differ; match on the rest.
        while wanted.first().is_some_and(|l| l.trim().is_empty()) {
            wanted.remove(0);
        }
        while wanted.last().is_some_and(|l| l.trim().is_empty()) {
            wanted.pop();
        }
        if wanted.is_empty() {
            return Vec::new();
        }
        let wanted_normal: Vec<String> = wanted.iter().map(|l| normal(l)).collect();
        let n = wanted.len();
        let mut out = Vec::new();
        let mut i = 0;
        while i + n <= self.spans.len() {
            let hit = (0..n).all(|k| normal(self.line(i + k)) == wanted_normal[k]);
            if hit {
                let start = self.spans[i].0;
                let mut end = self.spans[i + n - 1].1;
                if ends_with_newline && end < self.content.len() {
                    end += 1;
                }
                let file_indent = base_indent((i..i + n).map(|k| self.line(k)));
                let old_indent = base_indent(wanted.iter().copied());
                out.push(Span {
                    start,
                    end,
                    reindent: Some((file_indent, old_indent)),
                });
                i += n;
            } else {
                i += 1;
            }
        }
        out
    }
}

/// "closest: line 12: …" for the line most like the first line of `old`.
fn closest(content: &str, old: &str) -> Option<String> {
    let first = old.lines().find(|l| !l.trim().is_empty())?.trim();
    let words = |s: &str| -> Vec<String> {
        s.split(|c: char| !c.is_alphanumeric() && c != '_')
            .filter(|w| !w.is_empty())
            .map(str::to_lowercase)
            .collect()
    };
    let want = words(first);
    if want.is_empty() {
        return None;
    }
    let mut best: Option<(f64, usize, &str)> = None;
    for (i, line) in content.lines().enumerate() {
        let have = words(line);
        if have.is_empty() {
            continue;
        }
        let common = want.iter().filter(|w| have.contains(w)).count();
        let score = common as f64 / want.len().max(have.len()) as f64;
        if score >= 0.5 && best.is_none_or(|(b, _, _)| score > b) {
            best = Some((score, i + 1, line));
        }
    }
    best.map(|(_, n, line)| {
        let shown: String = line.trim().chars().take(120).collect();
        format!("the closest is line {n}: {shown}")
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_line_of_an_offset_inside_a_character_does_not_panic() {
        let text = "é\né\n";
        assert_eq!(line_of(text, 1), 1);
        assert_eq!(line_of(text, 4), 2);
        assert_eq!(line_of(text, 99), 3);
    }

    #[test]
    fn exact_first_and_ambiguity_is_reported_with_lines() {
        let text = "a\nfoo\nb\nfoo\n";
        let err = find_unique(text, "foo").unwrap_err();
        assert_eq!(
            err,
            FindError::Ambiguous {
                strategy: Strategy::Exact,
                lines: vec![2, 4],
                count: 2
            }
        );
        let r = replace(text, "foo", "bar", true).unwrap();
        assert_eq!(r.text, "a\nbar\nb\nbar\n");
        assert_eq!(r.count, 2);
    }

    #[test]
    fn indentation_differences_match_and_keep_the_files_indentation() {
        let text = "fn main() {\n        if x {\n            go();\n        }\n}\n";
        let old = "if x {\n    go();\n}";
        let new = "if y {\n    stop();\n    go();\n}";
        let r = replace(text, old, new, false).unwrap();
        assert_eq!(r.strategy, Strategy::LineTrimmed);
        assert_eq!(
            r.text,
            "fn main() {\n        if y {\n            stop();\n            go();\n        }\n}\n"
        );
    }

    #[test]
    fn whitespace_runs_and_typographic_quotes() {
        let text = "let  x =   \"a\";\n";
        let r = replace(text, "let x = \"a\";", "let x = \"b\";", false).unwrap();
        assert_eq!(r.strategy, Strategy::Whitespace);
        assert_eq!(r.text, "let x = \"b\";\n");

        let text = "say(\"hello\") // it's\n";
        let r = replace(
            text,
            "say(\u{201c}hello\u{201d}) // it\u{2019}s",
            "x",
            false,
        )
        .unwrap();
        assert_eq!(r.strategy, Strategy::Unicode);
        assert_eq!(r.text, "x\n");
    }

    #[test]
    fn literal_escapes() {
        let text = "one\ntwo\n";
        let r = replace(text, "one\\ntwo", "1\\n2", false).unwrap();
        assert_eq!(r.strategy, Strategy::Escapes);
        assert_eq!(r.text, "1\n2\n");
    }

    #[test]
    fn crlf_and_bom_survive() {
        let (style, body) = LineEndings::detect("\u{feff}a\r\nb\r\n");
        assert!(style.crlf && style.bom);
        assert_eq!(body, "a\nb\n");
        assert_eq!(style.apply("a\nc\n"), "\u{feff}a\r\nc\r\n");
        let (style, body) = LineEndings::detect("a\nb\n");
        assert!(!style.crlf && !style.bom);
        assert_eq!(style.apply(&body), "a\nb\n");
    }

    #[test]
    fn not_found_names_the_closest_line() {
        let text = "fn alpha() {}\nfn compute_total(items: &[u32]) -> u32 {\n";
        let err = find_unique(text, "fn compute_total(items: &[u64]) -> u64 {").unwrap_err();
        match err {
            FindError::NotFound { hint: Some(h) } => assert!(h.contains("line 2"), "{h}"),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn trailing_newline_in_old_takes_the_line_break_with_it() {
        let text = "keep\n\tdrop me\nkeep too\n";
        let r = replace(text, "    drop me\n", "", false).unwrap();
        assert_eq!(r.strategy, Strategy::LineTrimmed);
        assert_eq!(r.text, "keep\nkeep too\n");
    }
}
