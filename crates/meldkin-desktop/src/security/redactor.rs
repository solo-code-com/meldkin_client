//! Secret redaction for outbound MCP tool text payloads.

use std::borrow::Cow;
use std::sync::LazyLock;

use regex::Regex;

const REDACTED: &str = "[REDACTED]";

struct RedactionRule {
    regex: Regex,
    replacement: &'static str,
}

static RULES: LazyLock<Vec<RedactionRule>> = LazyLock::new(|| {
    vec![
        RedactionRule {
            regex: Regex::new(
                r"(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
            )
            .expect("pem regex"),
            replacement: REDACTED,
        },
        RedactionRule {
            regex: Regex::new(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b").expect("aws key regex"),
            replacement: REDACTED,
        },
        RedactionRule {
            regex: Regex::new(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{20,}\b")
                .expect("github token regex"),
            replacement: REDACTED,
        },
        RedactionRule {
            regex: Regex::new(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b").expect("github pat regex"),
            replacement: REDACTED,
        },
        RedactionRule {
            regex: Regex::new(r"\bAIza[0-9A-Za-z\-_]{35}\b").expect("google api key regex"),
            replacement: REDACTED,
        },
        RedactionRule {
            regex: Regex::new(r"\bsk-(?:proj-|ant-api\d+-)?[A-Za-z0-9\-_]{20,}\b")
                .expect("sk api key regex"),
            replacement: REDACTED,
        },
        RedactionRule {
            regex: Regex::new(r"(?i)\bBearer\s+[A-Za-z0-9\-._~+/]{20,}=*")
                .expect("bearer token regex"),
            replacement: "Bearer [REDACTED]",
        },
    ]
});

/// Redacts common secret patterns from tool output before it leaves the desktop client.
pub struct SecretRedactor;

impl SecretRedactor {
    /// Returns a redacted copy of `input`, avoiding allocation if no rules match.
    pub fn redact(input: &str) -> Cow<'_, str> {
        let mut current: Option<String> = None;
        for rule in RULES.iter() {
            let source = current.as_deref().unwrap_or(input);
            if let Cow::Owned(replaced) = rule.regex.replace_all(source, rule.replacement) {
                current = Some(replaced);
            }
        }
        match current {
            Some(owned) => Cow::Owned(owned),
            None => Cow::Borrowed(input),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_common_secret_patterns() {
        let aws = format!("{}{}", "AKIA", "IOSFODNN7EXAMPLE");
        let ghp = format!("{}{}", "ghp_", "1234567890abcdefghijklmnop");
        let pat = format!("{}{}", "github_pat_", "1234567890abcdefghijklmnop");
        let gcp = format!("{}{}", "AIza", "SyA12345678901234567890123456789012");
        let sk = format!("{}{}", "sk-proj-", "abcdefghijklmnopqrstuvwxyz1234");
        let pem = format!(
            "{} RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n{} RSA PRIVATE KEY-----",
            "-----BEGIN", "-----END"
        );
        let bearer = format!("Bearer {}", "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.abc");

        let sample =
            format!("aws={aws}\nghp={ghp}\npat={pat}\ngcp={gcp}\nsk={sk}\n{pem}\nauth={bearer}\n");

        let redacted = SecretRedactor::redact(&sample);
        assert!(!redacted.contains(&aws));
        assert!(!redacted.contains(&ghp));
        assert!(!redacted.contains(&pat));
        assert!(!redacted.contains(&gcp));
        assert!(!redacted.contains(&sk));
        assert!(!redacted.contains("MIIEowIBAAKCAQEA"));
        assert!(!redacted.contains("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"));
        assert!(redacted.contains("Bearer [REDACTED]"));
        assert!(redacted.contains(REDACTED));
    }

    #[test]
    fn leaves_normal_code_untouched() {
        let clean = "fn add(a: i32, b: i32) -> i32 { a + b }\n";
        let redacted = SecretRedactor::redact(clean);
        assert!(matches!(redacted, Cow::Borrowed(_)));
        assert_eq!(redacted, clean);
    }
}
