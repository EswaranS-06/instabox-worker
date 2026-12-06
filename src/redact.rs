use regex::Regex;
use std::sync::OnceLock;

fn ibk_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"ibk_[A-Za-z0-9_-]+").expect("valid ibk regex"))
}

/// Mask an API key for display as `ibk_…last4`.
pub fn mask_key(key: &str) -> String {
    let trimmed = key.trim();
    let chars: Vec<char> = trimmed.chars().collect();
    if chars.len() < 4 {
        return "ibk_…****".to_string();
    }
    let last4: String = chars[chars.len() - 4..].iter().collect();
    format!("ibk_…{last4}")
}

/// Scrub all `ibk_...` key patterns from text.
pub fn redact(text: &str) -> String {
    ibk_regex()
        .replace_all(text, "ibk_…[REDACTED]")
        .into_owned()
}

/// Scrub `ibk_...` patterns and any explicit secret values from text.
pub fn redact_with_extra(text: &str, secrets: &[&str]) -> String {
    let mut out = redact(text);
    for secret in secrets {
        let s = secret.trim();
        if s.len() >= 4 {
            out = out.replace(s, "[REDACTED]");
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn masks_and_redacts_keys() {
        assert_eq!(mask_key("ibk_abcdef9876"), "ibk_…9876");
        assert_eq!(mask_key("abc"), "ibk_…****");
        let cleaned = redact("Authorization: Bearer ibk_fake_token_1234 failed");
        assert!(!cleaned.contains("ibk_fake_token_1234"));
        assert!(cleaned.contains("ibk_…[REDACTED]"));

        let cleaned2 = redact_with_extra("err with rawsecret_99 and ibk_abc_11", &["rawsecret_99"]);
        assert!(!cleaned2.contains("rawsecret_99"));
        assert!(!cleaned2.contains("ibk_abc_11"));
    }
}
