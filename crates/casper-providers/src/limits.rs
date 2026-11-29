//! What Casper knows about well-known model families when a catalogue does
//! not say: context window and output cap, and for Claude models which
//! thinking setting they take and whether they accept sampling parameters.
//!
//! Ids are matched in every form they come in: `claude-opus-4-5-20251101`,
//! OpenRouter's `anthropic/claude-sonnet-4.5`, Bedrock's
//! `us.anthropic.claude-opus-4-1-20250805-v1:0`, `claude-3-7-sonnet-latest`.
//! Anything not listed is unknown (`None`), never guessed.

use casper_core::ReasoningEffort;

/// A model's context window and output cap, in tokens, when known.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Limits {
    pub context: Option<u64>,
    pub max_output: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Family {
    Opus,
    Sonnet,
    Haiku,
    Fable,
    Mythos,
}

/// A Claude model: its family and version (`4.5` is major 4, minor 5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Claude {
    pub family: Family,
    pub major: u32,
    pub minor: u32,
}

/// How a Claude model is asked to think.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Thinking {
    /// `thinking: {type: "adaptive"}` with `output_config.effort`.
    Adaptive {
        /// `thinking: {type: "disabled"}` is accepted (otherwise the lowest
        /// effort is as far down as it goes).
        can_disable: bool,
        /// The `xhigh` effort exists (otherwise `high` is the top used).
        xhigh: bool,
        /// Reasoning is omitted unless `display: "summarized"` asks for it.
        display: bool,
    },
    /// `thinking: {type: "enabled", budget_tokens: N}`.
    Budget,
    /// No extended thinking.
    None,
}

impl Claude {
    /// `None` for anything that is not a Claude model id.
    pub fn parse(model: &str) -> Option<Self> {
        let lower = model.trim().to_ascii_lowercase();
        let at = lower.find("claude-")?;
        let id = lower[at..]
            .split(['@', ':', '['])
            .next()
            .unwrap_or_default()
            .replace('.', "-");
        let parts: Vec<&str> = id.split('-').skip(1).collect();
        let number = |s: Option<&&str>| {
            s.filter(|s| !s.is_empty() && s.len() <= 2 && s.chars().all(|c| c.is_ascii_digit()))
                .and_then(|s| s.parse::<u32>().ok())
        };
        let family = |s: &str| match s {
            "opus" => Some(Family::Opus),
            "sonnet" => Some(Family::Sonnet),
            "haiku" => Some(Family::Haiku),
            "fable" => Some(Family::Fable),
            "mythos" => Some(Family::Mythos),
            _ => None,
        };
        // `claude-3-7-sonnet`: the version comes first.
        if let Some(major) = number(parts.first()) {
            let minor = number(parts.get(1));
            let name = if minor.is_some() {
                parts.get(2)
            } else {
                parts.get(1)
            };
            return Some(Self {
                family: family(name?)?,
                major,
                minor: minor.unwrap_or(0),
            });
        }
        Some(Self {
            family: family(parts.first()?)?,
            major: number(parts.get(1))?,
            minor: number(parts.get(2)).unwrap_or(0),
        })
    }

    fn version(&self) -> u32 {
        self.major * 10 + self.minor.min(9)
    }

    pub fn thinking(&self) -> Thinking {
        let v = self.version();
        let adaptive = |can_disable, xhigh, display| Thinking::Adaptive {
            can_disable,
            xhigh,
            display,
        };
        match self.family {
            Family::Fable | Family::Mythos => adaptive(false, true, true),
            Family::Opus => match v {
                55.. => adaptive(false, true, true),
                47.. => adaptive(true, true, true),
                46 => adaptive(true, false, false),
                40.. => Thinking::Budget,
                _ => Thinking::None,
            },
            Family::Sonnet => match v {
                55.. => adaptive(false, true, true),
                50.. => adaptive(true, true, true),
                46 => adaptive(true, false, false),
                37.. => Thinking::Budget,
                _ => Thinking::None,
            },
            Family::Haiku => match v {
                55.. => adaptive(true, true, true),
                45.. => Thinking::Budget,
                _ => Thinking::None,
            },
        }
    }

    /// Accepts `temperature` (newer models refuse sampling parameters).
    pub fn sampling(&self) -> bool {
        let v = self.version();
        !match self.family {
            Family::Fable | Family::Mythos => true,
            Family::Opus => v >= 47,
            Family::Sonnet => v >= 50,
            Family::Haiku => v >= 55,
        }
    }

    pub fn limits(&self) -> Limits {
        let v = self.version();
        let (context, output) = match self.family {
            Family::Fable | Family::Mythos => (1_000_000, 128_000),
            Family::Opus => match v {
                46.. => (1_000_000, 128_000),
                45 => (200_000, 64_000),
                40.. => (200_000, 32_000),
                _ => (200_000, 4_096),
            },
            Family::Sonnet => match v {
                46.. => (1_000_000, 128_000),
                37.. => (200_000, 64_000),
                35 => (200_000, 8_192),
                _ => (200_000, 4_096),
            },
            Family::Haiku => match v {
                55.. => (1_000_000, 128_000),
                45.. => (200_000, 64_000),
                35 => (200_000, 8_192),
                _ => (200_000, 4_096),
            },
        };
        Limits {
            context: Some(context),
            max_output: Some(output),
        }
    }
}

/// The thinking budget for `effort` on a budget-thinking model, kept below
/// `max_tokens` (the API requires it) and at least 1,024. `None` when the
/// output cap leaves no room for thinking.
pub fn thinking_budget(effort: ReasoningEffort, max_tokens: u32) -> Option<u32> {
    let wanted: u32 = match effort {
        ReasoningEffort::None => return None,
        ReasoningEffort::Minimal => 1_024,
        ReasoningEffort::Low => 2_048,
        ReasoningEffort::Medium => 8_000,
        ReasoningEffort::High => 16_000,
        ReasoningEffort::Xhigh => 32_000,
        ReasoningEffort::Max => 64_000,
    };
    let room = max_tokens.checked_sub(1_024)?;
    (room >= 1_024).then(|| wanted.min(room))
}

/// The `output_config.effort` an adaptive-thinking Claude model gets for
/// `effort` (not `none`, which turns thinking off or down instead): Claude
/// has no `minimal` (sent as `low`), `xhigh` only where `xhigh` says so
/// (`high` otherwise), and `max` on every adaptive model.
pub fn adaptive_effort(effort: ReasoningEffort, xhigh: bool) -> &'static str {
    match effort {
        ReasoningEffort::None | ReasoningEffort::Minimal | ReasoningEffort::Low => "low",
        ReasoningEffort::Medium => "medium",
        ReasoningEffort::High => "high",
        ReasoningEffort::Xhigh if xhigh => "xhigh",
        ReasoningEffort::Xhigh => "high",
        ReasoningEffort::Max => "max",
    }
}

/// The bare model id: no vendor or region prefix, lowercase.
fn bare(model: &str) -> String {
    let lower = model.trim().to_ascii_lowercase();
    lower.rsplit('/').next().unwrap_or_default().to_string()
}

/// Limits of well-known families: Claude, OpenAI's GPT-4o/4.1/5 and o-series,
/// Gemini 2.5 and later.
pub fn known(model: &str) -> Limits {
    if let Some(claude) = Claude::parse(model) {
        return claude.limits();
    }
    let bare = bare(model);
    let starts = |p: &str| bare.starts_with(p);
    let (context, output) = if starts("gpt-5") {
        (400_000, 128_000)
    } else if starts("gpt-4.1") {
        (1_047_576, 32_768)
    } else if starts("gpt-4o") {
        (128_000, 16_384)
    } else if starts("o3") || starts("o4") || starts("o1") {
        (200_000, 100_000)
    } else if starts("gemini-2.5") || starts("gemini-3") {
        (1_048_576, 65_536)
    } else {
        return Limits::default();
    };
    Limits {
        context: Some(context),
        max_output: Some(output),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn claude_ids_parse_in_every_form() {
        let opus45 = Claude {
            family: Family::Opus,
            major: 4,
            minor: 5,
        };
        for id in [
            "claude-opus-4-5-20251101",
            "claude-opus-4-5",
            "anthropic/claude-opus-4.5",
            "us.anthropic.claude-opus-4-5-20251101-v1:0",
            "claude-opus-4-5@20251101",
        ] {
            assert_eq!(Claude::parse(id), Some(opus45), "{id}");
        }
        assert_eq!(
            Claude::parse("claude-sonnet-4-20250514").map(|c| (c.major, c.minor)),
            Some((4, 0))
        );
        assert_eq!(
            Claude::parse("claude-3-7-sonnet-latest"),
            Some(Claude {
                family: Family::Sonnet,
                major: 3,
                minor: 7
            })
        );
        assert_eq!(Claude::parse("gpt-5.6-luna"), None);
        assert_eq!(Claude::parse("claude-instant-1"), None);
    }

    #[test]
    fn thinking_and_sampling_follow_the_generation() {
        let t = |id: &str| Claude::parse(id).unwrap().thinking();
        assert_eq!(t("claude-sonnet-4-5"), Thinking::Budget);
        assert_eq!(t("claude-haiku-4-5-20251001"), Thinking::Budget);
        assert_eq!(t("claude-3-5-sonnet-20241022"), Thinking::None);
        assert!(matches!(
            t("claude-opus-4-6"),
            Thinking::Adaptive {
                can_disable: true,
                xhigh: false,
                ..
            }
        ));
        assert!(matches!(
            t("claude-opus-5-5"),
            Thinking::Adaptive {
                can_disable: false,
                xhigh: true,
                display: true
            }
        ));
        assert!(Claude::parse("claude-sonnet-4-5").unwrap().sampling());
        assert!(!Claude::parse("claude-opus-4-7").unwrap().sampling());
        assert!(!Claude::parse("claude-fable-5-2").unwrap().sampling());
    }

    #[test]
    fn budgets_stay_below_the_output_cap() {
        assert_eq!(thinking_budget(ReasoningEffort::High, 64_000), Some(16_000));
        assert_eq!(
            thinking_budget(ReasoningEffort::Xhigh, 20_000),
            Some(18_976)
        );
        assert_eq!(thinking_budget(ReasoningEffort::Low, 1_500), None);
        assert_eq!(thinking_budget(ReasoningEffort::None, 64_000), None);
    }

    #[test]
    fn known_limits_cover_the_big_families_and_nothing_else() {
        assert_eq!(known("claude-opus-5-5").max_output, Some(128_000));
        assert_eq!(known("anthropic/claude-sonnet-4.5").context, Some(200_000));
        assert_eq!(known("openai/gpt-5.6-luna").max_output, Some(128_000));
        assert_eq!(known("gemini-3.6-flash").context, Some(1_048_576));
        assert_eq!(known("glm-5.3"), Limits::default());
    }
}
