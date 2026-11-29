//! The website blocklist (`website_blocklist`): sites Casper's web tools do
//! not visit. `web_fetch` checks the address and every redirect, `@url:`
//! references and the browser check where they are sent; a blocked site is
//! refused with a message saying so.
//!
//! A rule is a domain or a pattern: `example.com` blocks that domain and
//! every subdomain; `*.corp.example` blocks the subdomains only; `*` stands
//! for any characters (`admin.*`). An IP address blocks that address.

/// The rules, lowercase, without schemes or paths.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Blocklist {
    rules: Vec<String>,
}

static CONFIGURED: std::sync::RwLock<Option<Blocklist>> = std::sync::RwLock::new(None);

/// Use `list` wherever no other blocklist is given, from now on.
pub fn configure(list: Blocklist) {
    if let Ok(mut c) = CONFIGURED.write() {
        *c = Some(list);
    }
}

impl Blocklist {
    /// Rules separated by commas, spaces or new lines; `#` starts a
    /// comment. A full URL is reduced to its host.
    pub fn parse(text: &str) -> Self {
        let mut rules = Vec::new();
        for line in text.lines() {
            let line = line.split('#').next().unwrap_or("");
            for raw in line.split(|c: char| c == ',' || c.is_whitespace()) {
                let raw = raw.trim().trim_matches(|c| c == '"' || c == '\'');
                if raw.is_empty() {
                    continue;
                }
                let rule = host_of(raw).unwrap_or_else(|| raw.to_ascii_lowercase());
                if !rule.is_empty() && !rules.contains(&rule) {
                    rules.push(rule);
                }
            }
        }
        Self { rules }
    }

    /// The configured blocklist of this process (empty when none).
    pub fn process_default() -> Self {
        CONFIGURED
            .read()
            .ok()
            .and_then(|c| c.clone())
            .unwrap_or_default()
    }

    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    pub fn rules(&self) -> &[String] {
        &self.rules
    }

    /// The rule that blocks `host`, if any.
    pub fn blocking(&self, host: &str) -> Option<&str> {
        let host = host
            .trim()
            .trim_start_matches('[')
            .trim_end_matches(']')
            .trim_end_matches('.')
            .to_ascii_lowercase();
        if host.is_empty() {
            return None;
        }
        self.rules
            .iter()
            .find(|rule| {
                if rule.contains('*') {
                    glob(rule, &host)
                } else {
                    host == **rule || host.ends_with(&format!(".{rule}"))
                }
            })
            .map(String::as_str)
    }

    /// `Err` with a message for the model when `url`'s host is blocked.
    pub fn check_url(&self, url: &str) -> Result<(), String> {
        if self.is_empty() {
            return Ok(());
        }
        let Some(host) = host_of(url) else {
            return Ok(());
        };
        match self.blocking(&host) {
            Some(rule) => Err(blocked_message(&host, rule)),
            None => Ok(()),
        }
    }
}

/// What the model is told about a blocked site.
pub fn blocked_message(host: &str, rule: &str) -> String {
    format!(
        "{host} is blocked by the website blocklist (rule `{rule}`): Casper does not visit it. \
         Tell the user if they need it; they can change website_blocklist"
    )
}

/// The host of a URL or of a bare `host[:port][/path]`, lowercase.
pub fn host_of(url: &str) -> Option<String> {
    let rest = match url.split_once("://") {
        Some((_, rest)) => rest,
        None => url,
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let authority = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    let host = if let Some(v6) = authority.strip_prefix('[') {
        v6.split(']').next().unwrap_or("")
    } else {
        authority.split(':').next().unwrap_or("")
    };
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    (!host.is_empty()).then_some(host)
}

/// `*` matches any run of characters.
fn glob(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star: Option<(usize, usize)> = None;
    while ti < t.len() {
        if pi < p.len() && p[pi] == '*' {
            star = Some((pi, ti));
            pi += 1;
        } else if pi < p.len() && p[pi] == t[ti] {
            pi += 1;
            ti += 1;
        } else if let Some((sp, st)) = star {
            pi = sp + 1;
            ti = st + 1;
            star = Some((sp, st + 1));
        } else {
            return false;
        }
    }
    p[pi..].iter().all(|c| *c == '*')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn domains_subdomains_and_patterns() {
        let list = Blocklist::parse(
            "example.com, *.corp.example\nadmin.* # admin panels\nhttps://Tracker.io/path 10.0.0.5",
        );
        assert_eq!(
            list.rules(),
            [
                "example.com",
                "*.corp.example",
                "admin.*",
                "tracker.io",
                "10.0.0.5"
            ]
        );
        for host in [
            "example.com",
            "www.example.com",
            "a.b.example.com",
            "git.corp.example",
            "admin.site.org",
            "TRACKER.IO",
            "10.0.0.5",
        ] {
            assert!(list.blocking(host).is_some(), "{host}");
        }
        for host in [
            "notexample.com",
            "corp.example",
            "example.org",
            "myadmin.org",
        ] {
            assert!(list.blocking(host).is_none(), "{host}");
        }
        assert!(
            list.check_url("https://user@www.example.com:8443/x?y")
                .is_err()
        );
        let err = list.check_url("http://example.com").unwrap_err();
        assert!(err.contains("website blocklist") && err.contains("example.com"));
        assert!(list.check_url("https://rust-lang.org/").is_ok());
        assert!(
            Blocklist::default()
                .check_url("https://example.com")
                .is_ok()
        );
    }

    #[test]
    fn hosts_of_urls() {
        assert_eq!(host_of("https://a.b/c").as_deref(), Some("a.b"));
        assert_eq!(host_of("http://[::1]:80/").as_deref(), Some("::1"));
        assert_eq!(host_of("example.com:80").as_deref(), Some("example.com"));
        assert_eq!(host_of("https://"), None);
    }
}
