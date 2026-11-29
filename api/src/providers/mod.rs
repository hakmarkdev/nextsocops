pub mod distil;
pub mod gemini;
pub mod tavily;
pub mod worker_engine;

use regex::{Captures, Regex};
use std::sync::OnceLock;

/// Deterministically redacts internal/private operational identifiers from finding text
/// (both `source_label` and `summary`) before any external provider call:
/// - Private/internal URLs (including IPv6, userinfo, `.local`/`.internal`/`.corp`/`.lan`/`.intranet`,
///   RFC1918, loopback, link-local `169.254.0.0/16`, and CGNAT `100.64.0.0/10`)
/// - Credentials (PEM keys, Bearer/Basic auth, bare JWTs, AWS keys, API key prefixes, JSON/KV secrets)
/// - Email addresses and Active Directory `DOMAIN\user` accounts & UNC paths
/// - Private/loopback/link-local/CGNAT IPv4 (even underscore-adjacent) and IPv6 literals
/// - Internal hostnames (case-insensitive)
pub fn sanitize_finding_summary(input: &str) -> String {
    static RE_PEM: OnceLock<Regex> = OnceLock::new();
    static RE_PRIVATE_URL: OnceLock<Regex> = OnceLock::new();
    static RE_USERINFO_URL: OnceLock<Regex> = OnceLock::new();
    static RE_SECRET: OnceLock<Regex> = OnceLock::new();
    static RE_EMAIL: OnceLock<Regex> = OnceLock::new();
    static RE_UNC: OnceLock<Regex> = OnceLock::new();
    static RE_AD_ACCOUNT: OnceLock<Regex> = OnceLock::new();
    static RE_PRIVATE_IPV6: OnceLock<Regex> = OnceLock::new();
    static RE_PRIVATE_IPV4: OnceLock<Regex> = OnceLock::new();
    static RE_INTERNAL_HOST: OnceLock<Regex> = OnceLock::new();

    let re_pem = RE_PEM.get_or_init(|| {
        Regex::new(
            r"(?is)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----(?:[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----|[^\r\n]*)",
        )
        .expect("valid pem regex")
    });

    // Any URL containing embedded userinfo (user:pass@host) is treated as sensitive.
    let re_userinfo_url = RE_USERINFO_URL.get_or_init(|| {
        Regex::new(r"(?i)https?://[^\s/@]+@[^\s/]+(?::\d+)?(?:/[^\s]*)?")
            .expect("valid userinfo url regex")
    });

    let re_private_url = RE_PRIVATE_URL.get_or_init(|| {
        Regex::new(
            r"(?i)https?://(?:localhost|127\.\d{1,3}\.\d{1,3}\.\d{1,3}|10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|169\.254\.\d{1,3}\.\d{1,3}|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d{1,3}\.\d{1,3}|\[(?:::1|f[cd][0-9a-f:]*|fe[89ab][0-9a-f:]*|::ffff:[^\]]+)\]|[^\s/:]+\.(?:local|internal|corp|lan|intranet|priv|home\.arpa))(?::\d+)?(?:/[^\s]*)?",
        )
        .expect("valid private url regex")
    });

    let re_secret = RE_SECRET.get_or_init(|| {
        Regex::new(
            r#"(?i)(?:(?:bearer|basic)\s+[A-Za-z0-9._\-+/=]{8,}|\beyJ[A-Za-z0-9_\-]{6,}\.[A-Za-z0-9_\-]{6,}\.[A-Za-z0-9_\-]{6,}\b|\b(?:AKIA|ASIA|AIDA|AROA)[0-9A-Z]{16}\b|["']?(?:api[_-]?key|access[_-]?token|auth[_-]?token|secret[_-]?key|client[_-]?secret|private[_-]?key|token|password|passwd|pwd|pass|secret)["']?\s*[:=]\s*["']?[^\s"',;}\]]+["']?|\b(?:sk|pk|tvly|ghp|gho|ghu|ghs|ghr|AIza|xox[baprs])[A-Za-z0-9_\-]{12,}\b)"#,
        )
        .expect("valid secret regex")
    });

    let re_email = RE_EMAIL.get_or_init(|| {
        Regex::new(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
            .expect("valid email regex")
    });

    let re_unc = RE_UNC.get_or_init(|| {
        Regex::new(r"\\\\[A-Za-z0-9._-]+\\[^\s]+").expect("valid unc regex")
    });

    let re_ad_account = RE_AD_ACCOUNT.get_or_init(|| {
        Regex::new(r"\b[A-Za-z][A-Za-z0-9._-]{1,31}\\[A-Za-z0-9._$-]{2,64}\b")
            .expect("valid ad account regex")
    });

    // IPv6 loopback (::1, 0:0:0:0:0:0:0:1), IPv4-mapped private, ULA (fc00::/7), link-local (fe80::/10)
    let re_private_ipv6 = RE_PRIVATE_IPV6.get_or_init(|| {
        Regex::new(
            r"(?i)(^|[^0-9A-Fa-f:])(\[?(?:::ffff:(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|127\.\d{1,3}\.\d{1,3}\.\d{1,3}|169\.254\.\d{1,3}\.\d{1,3}|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d{1,3}\.\d{1,3}|[0-9a-f]{1,4}:[0-9a-f]{1,4})|f[cd][0-9a-f]{2}:[0-9a-f:]+|fe[89ab][0-9a-f]:[0-9a-f:]+|(?:0{1,4}:){7}0{0,3}1|::1)\]?)($|[^0-9A-Fa-f:])",
        )
        .expect("valid private ipv6 regex")
    });

    // IPv4 RFC1918, loopback, link-local 169.254/16, CGNAT 100.64/10 with non-digit/non-dot boundaries
    // so underscore-adjacent forms like `host_10.24.1.9` are also caught.
    let re_private_ipv4 = RE_PRIVATE_IPV4.get_or_init(|| {
        Regex::new(
            r"(^|[^0-9.])((?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|127\.\d{1,3}\.\d{1,3}\.\d{1,3}|169\.254\.\d{1,3}\.\d{1,3}|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d{1,3}\.\d{1,3}))($|[^0-9.])",
        )
        .expect("valid private ipv4 regex")
    });

    let re_internal_host = RE_INTERNAL_HOST.get_or_init(|| {
        Regex::new(
            r"(?i)\b[a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:local|internal|corp|lan|intranet|priv|home\.arpa)\b",
        )
        .expect("valid internal host regex")
    });

    let s = re_pem.replace_all(input, "[REDACTED_CREDENTIAL]");
    let s = re_userinfo_url.replace_all(&s, "[REDACTED_PRIVATE_URL]");
    let s = re_private_url.replace_all(&s, "[REDACTED_PRIVATE_URL]");
    let s = re_secret.replace_all(&s, "[REDACTED_CREDENTIAL]");
    let s = re_email.replace_all(&s, "[REDACTED_EMAIL]");
    let s = re_unc.replace_all(&s, "[REDACTED_INTERNAL_PATH]");
    let s = re_ad_account.replace_all(&s, "[REDACTED_ACCOUNT]");

    // Run boundary-preserving IP replacements twice to handle back-to-back separated IPs
    // where the trailing boundary char of match 1 is the leading boundary char of match 2.
    let mut s = s.into_owned();
    for _ in 0..2 {
        s = re_private_ipv6
            .replace_all(&s, |caps: &Captures| {
                format!("{}[REDACTED_PRIVATE_IP]{}", &caps[1], &caps[3])
            })
            .into_owned();
        s = re_private_ipv4
            .replace_all(&s, |caps: &Captures| {
                format!("{}[REDACTED_PRIVATE_IP]{}", &caps[1], &caps[3])
            })
            .into_owned();
    }

    re_internal_host
        .replace_all(&s, "[REDACTED_INTERNAL_HOST]")
        .into_owned()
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

    #[test]
    fn privacy_filter_blocks_ipv6_metadata_cgnat_underscore_secrets_and_ad() {
        let samples = [
            ("IPv6 loopback http://[::1]:8080 and ::1", "::1"),
            ("IPv6 ULA fd12:3456:789a::1", "fd12:3456:789a::1"),
            ("IPv6 link-local fe80::1ff:fe23:4567:890a", "fe80::1ff:fe23:4567:890a"),
            ("IPv4-mapped ::ffff:10.0.0.1", "10.0.0.1"),
            ("AWS metadata 169.254.169.254", "169.254.169.254"),
            ("CGNAT 100.64.12.34", "100.64.12.34"),
            ("Underscore host_10.24.1.9_prod", "10.24.1.9"),
            ("Uppercase HOST-01.CORP.INTERNAL", "HOST-01.CORP.INTERNAL"),
            ("LAN URL https://wiki.lan/ops and https://app.intranet/x", "wiki.lan"),
            ("Userinfo URL https://user:secret@10.0.0.1/api", "user:secret"),
            (r#"JSON {"api_key": "supersecretvalue123"}"#, "supersecretvalue123"),
            ("Basic auth Basic dXNlcjpwYXNzMTIz", "dXNlcjpwYXNzMTIz"),
            ("JWT eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTYifQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c", "eyJhbGciOiJIUzI1NiJ9"),
            ("AWS key AKIAIOSFODNN7EXAMPLE", "AKIAIOSFODNN7EXAMPLE"),
            ("PEM -----BEGIN RSA PRIVATE KEY-----\nMIIE...\n-----END RSA PRIVATE KEY-----", "MIIE"),
            ("Query pwd=hunter2 pass=letmein", "hunter2"),
            (r"AD account CORP\jdoe logged in", r"CORP\jdoe"),
        ];
        for (raw, secret) in samples {
            let clean = sanitize_finding_summary(raw);
            assert!(
                !clean.contains(secret),
                "expected '{secret}' to be redacted from '{raw}', got '{clean}'"
            );
        }
        // Product versions remain intact
        let ver = sanitize_finding_summary("Ubuntu 22.04 LTS host runs OpenSSH 9.6p1 and OpenSSL 3.0.2-0ubuntu1.17");
        assert!(ver.contains("OpenSSH 9.6p1"));
        assert!(ver.contains("3.0.2-0ubuntu1.17"));
    }
}
