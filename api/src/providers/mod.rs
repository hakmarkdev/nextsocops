pub mod distil;
pub mod gemini;
pub mod tavily;

use regex::Regex;
use std::sync::OnceLock;

/// Deterministically redacts internal/private operational identifiers from finding summaries
/// before any external provider call: RFC1918 IPs, internal hostnames, email addresses,
/// bearer/API credentials, and private URLs.
pub fn sanitize_finding_summary(input: &str) -> String {
    static RE_RFC1918: OnceLock<Regex> = OnceLock::new();
    static RE_EMAIL: OnceLock<Regex> = OnceLock::new();
    static RE_INTERNAL_HOST: OnceLock<Regex> = OnceLock::new();
    static RE_SECRET: OnceLock<Regex> = OnceLock::new();
    static RE_PRIVATE_URL: OnceLock<Regex> = OnceLock::new();

    let re_rfc1918 = RE_RFC1918.get_or_init(|| {
        Regex::new(
            r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|127\.\d{1,3}\.\d{1,3}\.\d{1,3})\b",
        )
        .expect("valid rfc1918 regex")
    });
    let re_email = RE_EMAIL.get_or_init(|| {
        Regex::new(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
            .expect("valid email regex")
    });
    let re_internal_host = RE_INTERNAL_HOST.get_or_init(|| {
        Regex::new(r"\b[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)*\.(?:local|internal|corp|lan|intranet)\b")
            .expect("valid internal host regex")
    });
    let re_secret = RE_SECRET.get_or_init(|| {
        Regex::new(
            r"(?i)(?:bearer\s+[A-Za-z0-9._\-+/=]{12,}|(?:api[_-]?key|token|password|secret)\s*[:=]\s*\S+|(?:sk|tvly|ghp|AIza)[A-Za-z0-9_\-]{12,})",
        )
        .expect("valid secret regex")
    });
    let re_private_url = RE_PRIVATE_URL.get_or_init(|| {
        Regex::new(r"https?://(?:localhost|127\.\d+\.\d+\.\d+|10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+|[^\s/]+\.(?:local|internal|corp))(?::\d+)?(?:/[^\s]*)?")
            .expect("valid private url regex")
    });

    let step1 = re_private_url.replace_all(input, "[REDACTED_PRIVATE_URL]");
    let step2 = re_secret.replace_all(&step1, "[REDACTED_CREDENTIAL]");
    let step3 = re_email.replace_all(&step2, "[REDACTED_EMAIL]");
    let step4 = re_rfc1918.replace_all(&step3, "[REDACTED_PRIVATE_IP]");
    let step5 = re_internal_host.replace_all(&step4, "[REDACTED_INTERNAL_HOST]");
    step5.into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn privacy_filter_redacts_internal_identifiers_and_keeps_product_versions() {
        let raw = "Host bastion-01.corp.internal (10.24.1.9) user alice@acme.com reported OpenSSH 9.6p1 via https://siem.internal/case/42 with Bearer abcdef1234567890";
        let clean = sanitize_finding_summary(raw);
        assert!(!clean.contains("10.24.1.9"));
        assert!(!clean.contains("alice@acme.com"));
        assert!(!clean.contains("bastion-01.corp.internal"));
        assert!(!clean.contains("siem.internal"));
        assert!(!clean.contains("abcdef1234567890"));
        assert!(clean.contains("OpenSSH 9.6p1"));
    }
}
