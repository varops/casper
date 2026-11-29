//! Who makes a model, from its id: `z-ai/glm-5.3` and `glm-5.3` are both
//! Z.ai's. Routers and gateways (OpenRouter, OpenCode Go, …) serve models
//! from many labs under one provider; the model pickers show the lab next
//! to each id. Only well-known families are named; anything else gets
//! `None` rather than a guess.

/// The lab behind a router's vendor prefix (`z-ai`, `moonshotai`, …).
fn vendor(prefix: &str) -> Option<&'static str> {
    Some(match prefix {
        "openai" => "OpenAI",
        "anthropic" => "Anthropic",
        "google" | "gemini" => "Google",
        "x-ai" | "xai" => "xAI",
        "z-ai" | "zai" | "zhipuai" | "thudm" => "Z.ai",
        "moonshotai" | "moonshot" => "Moonshot AI",
        "qwen" | "alibaba" => "Alibaba (Qwen)",
        "deepseek" | "deepseek-ai" => "DeepSeek",
        "minimax" | "minimaxai" => "MiniMax",
        "mistralai" | "mistral" => "Mistral",
        "meta-llama" | "meta" => "Meta",
        "xiaomi" | "xiaomimimo" => "Xiaomi",
        "tencent" => "Tencent",
        "stepfun-ai" | "stepfun" => "StepFun",
        "meituan" | "meituan-longcat" => "Meituan",
        "nvidia" => "NVIDIA",
        "cohere" => "Cohere",
        "microsoft" => "Microsoft",
        "amazon" => "Amazon",
        "ibm-granite" | "ibm" => "IBM",
        "baidu" => "Baidu",
        "bytedance" | "bytedance-seed" => "ByteDance",
        "ai21" => "AI21",
        "perplexity" => "Perplexity",
        "inclusionai" => "Ant Group",
        "allenai" => "Ai2",
        _ => return None,
    })
}

/// Model families by id prefix. A prefix matches at the start of the id
/// when the id ends there or goes on with a digit, `-`, `.`, `_` or `:`
/// (so `step-5` is StepFun's but `stepwise` is nobody's).
const FAMILIES: &[(&str, &str)] = &[
    ("gpt", "OpenAI"),
    ("chatgpt", "OpenAI"),
    ("codex", "OpenAI"),
    ("claude", "Anthropic"),
    ("gemini", "Google"),
    ("gemma", "Google"),
    ("grok", "xAI"),
    ("glm", "Z.ai"),
    ("kimi", "Moonshot AI"),
    ("qwen", "Alibaba (Qwen)"),
    ("qwq", "Alibaba (Qwen)"),
    ("deepseek", "DeepSeek"),
    ("minimax", "MiniMax"),
    ("mistral", "Mistral"),
    ("codestral", "Mistral"),
    ("devstral", "Mistral"),
    ("magistral", "Mistral"),
    ("ministral", "Mistral"),
    ("pixtral", "Mistral"),
    ("llama", "Meta"),
    ("mimo", "Xiaomi"),
    ("hunyuan", "Tencent"),
    ("hy", "Tencent"),
    ("step", "StepFun"),
    ("longcat", "Meituan"),
    ("nemotron", "NVIDIA"),
    ("command", "Cohere"),
    ("phi", "Microsoft"),
    ("nova", "Amazon"),
    ("granite", "IBM"),
    ("ernie", "Baidu"),
    ("doubao", "ByteDance"),
    ("seed", "ByteDance"),
    ("jamba", "AI21"),
    ("sonar", "Perplexity"),
    ("ling", "Ant Group"),
    ("ring", "Ant Group"),
    ("olmo", "Ai2"),
];

fn family(id: &str) -> Option<&'static str> {
    // OpenAI's reasoning models: o1, o3-mini, o4-mini…
    let mut chars = id.chars();
    if chars.next() == Some('o') && chars.next().is_some_and(|c| c.is_ascii_digit()) {
        return Some("OpenAI");
    }
    FAMILIES.iter().find_map(|(prefix, lab)| {
        let rest = id.strip_prefix(prefix)?;
        match rest.chars().next() {
            None => Some(*lab),
            Some(c) if c.is_ascii_digit() || matches!(c, '-' | '.' | '_' | ':') => Some(*lab),
            Some(_) => None,
        }
    })
}

/// The lab that makes `model` (`OpenAI`, `Z.ai`, `Moonshot AI`, …), from a
/// router's vendor prefix or the model's family name; `None` when the id
/// does not say.
pub fn maker(model: &str) -> Option<&'static str> {
    let id = model.trim().to_ascii_lowercase();
    let id = id.strip_prefix("models/").unwrap_or(&id);
    if let Some((prefix, rest)) = id.rsplit_once('/') {
        let prefix = prefix.rsplit('/').next().unwrap_or(prefix);
        if let Some(lab) = vendor(prefix) {
            return Some(lab);
        }
        return family(rest);
    }
    // Cloud ids: `us.anthropic.claude-…`, `anthropic.claude-…`.
    let bare = id.rsplit('.').find(|part| family(part).is_some());
    family(id).or_else(|| bare.and_then(family))
}

#[cfg(test)]
mod tests {
    use super::maker;

    #[test]
    fn names_the_lab_from_the_family_or_the_vendor_prefix() {
        for (id, lab) in [
            ("glm-5.3", "Z.ai"),
            ("glm-5.3-flash", "Z.ai"),
            ("z-ai/glm-5.3", "Z.ai"),
            ("kimi-k3", "Moonshot AI"),
            ("moonshotai/kimi-k2.7-code", "Moonshot AI"),
            ("qwen3.8-max", "Alibaba (Qwen)"),
            ("qwen/qwen4-max", "Alibaba (Qwen)"),
            ("deepseek-v4-pro", "DeepSeek"),
            ("grok-4.7", "xAI"),
            ("gpt-5.6-luna", "OpenAI"),
            ("o3-mini", "OpenAI"),
            ("o4", "OpenAI"),
            ("claude-haiku-5-5", "Anthropic"),
            ("us.anthropic.claude-sonnet-5", "Anthropic"),
            ("gemini-4-argon", "Google"),
            ("models/gemini-4-pro", "Google"),
            ("minimax-m3.1-flash", "MiniMax"),
            ("mimo-v2.6-pro", "Xiaomi"),
            ("hy4-preview", "Tencent"),
            ("hy3", "Tencent"),
            ("step-5-preview", "StepFun"),
            ("longcat-2.5", "Meituan"),
            ("meta-llama/llama-5-70b", "Meta"),
            ("mistralai/devstral-3", "Mistral"),
        ] {
            assert_eq!(maker(id), Some(lab), "{id}");
        }
    }

    #[test]
    fn unknown_ids_get_no_guess() {
        for id in [
            "beam-free",
            "iceman-contributor-free",
            "stepwise-1",
            "hyper-1",
            "ollie",
            "phoenix",
            "",
        ] {
            assert_eq!(maker(id), None, "{id}");
        }
    }
}
