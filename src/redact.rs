use regex::Regex;
use std::sync::OnceLock;

fn ibk_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"ibk_[A-Za-z0-9_-]+").expect("valid ibk regex"))
}

fn whsec_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"whsec_[A-Za-z0-9+/=_-]+").expect("valid whsec regex"))
}

fn env_secret_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)\b(ENCRYPTION_KEY|CLOUDFLARE_API_TOKEN|API_KEY|WHSEC|SLACK_URL|SLACK_BOT_TOKEN|SLACK_SIGNING_SECRET)\s*=\s*[^\s]+")
            .expect("valid env secret regex")
    })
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

/// Scrub all `ibk_...`, `whsec_...`, and sensitive `VAR=value` patterns from text.
pub fn redact(text: &str) -> String {
    let s1 = ibk_regex().replace_all(text, "ibk_…[REDACTED]");
    let s2 = whsec_regex().replace_all(&s1, "whsec_…[REDACTED]");
    env_secret_regex()
        .replace_all(&s2, "$1=[REDACTED]")
        .into_owned()
}

/// Scrub token patterns and any explicit secret values from text.
pub fn redact_with_extra(text: &str, secrets: &[&str]) -> String {
    let mut out = text.to_string();
    for secret in secrets {
        let s = secret.trim();
        if s.len() >= 4 {
            out = out.replace(s, "[REDACTED]");
        }
    }
    redact(&out)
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

        let cleaned_wh = redact("whsec_FAKEBASE64SECRET== leaked ENCRYPTION_KEY=abc12345");
        assert!(!cleaned_wh.contains("whsec_FAKEBASE64SECRET=="));
        assert!(cleaned_wh.contains("whsec_…[REDACTED]"));
        assert!(!cleaned_wh.contains("abc12345"));
        assert!(cleaned_wh.contains("ENCRYPTION_KEY=[REDACTED]"));

        let cleaned2 = redact_with_extra("err with rawsecret_99 and ibk_abc_11", &["rawsecret_99"]);
        assert!(!cleaned2.contains("rawsecret_99"));
        assert!(!cleaned2.contains("ibk_abc_11"));
    }
}
