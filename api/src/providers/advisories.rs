use chrono::{DateTime, Duration as ChronoDuration, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{Mutex, RwLock};

pub const CISA_KEV_FEED_URL: &str =
    "https://www.cisa.gov/sites/default/files/feeds/known-exploited-vulnerabilities.json";
const KEV_CACHE_TTL_MINUTES: i64 = 30;
const MAX_ADVISORY_URL_CHARS: usize = 1000;
const MAX_KEV_FEED_BYTES: usize = 20 * 1024 * 1024; // 20 MiB upper bound

pub const ALLOWED_ADVISORY_DOMAINS: &[&str] = &[
    "nvd.nist.gov",
    "cisa.gov",
    "www.cisa.gov",
    "github.com",
    "ubuntu.com",
    "access.redhat.com",
    "security.debian.org",
    "msrc.microsoft.com",
    "www.openssl.org",
    "httpd.apache.org",
    "www.openssh.com",
    "forums.ivanti.com",
    "cve.org",
    "www.cve.org",
    "security.paloaltonetworks.com",
    "fortiguard.fortinet.com",
    "nginx.org",
    "kernel.org",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KevStatus {
    Listed,
    NotListedAsOfCheck,
    Unverified,
}

impl KevStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            KevStatus::Listed => "listed",
            KevStatus::NotListedAsOfCheck => "not_listed_as_of_check",
            KevStatus::Unverified => "unverified",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KevEntry {
    #[serde(rename = "cveID")]
    pub cve_id: String,
    #[serde(rename = "vendorProject")]
    pub vendor_project: Option<String>,
    pub product: Option<String>,
    #[serde(rename = "dateAdded")]
    pub date_added: Option<String>,
    #[serde(rename = "dueDate")]
    pub due_date: Option<String>,
    #[serde(rename = "shortDescription")]
    pub short_description: Option<String>,
}

#[derive(Debug, Deserialize)]
struct KevFeedDocument {
    vulnerabilities: Vec<KevEntry>,
}

#[derive(Debug, Clone)]
struct CachedKev {
    fetched_at: DateTime<Utc>,
    by_cve: HashMap<String, KevEntry>,
}

#[derive(Debug, Clone)]
pub struct KevCache {
    inner: Arc<RwLock<Option<CachedKev>>>,
    refresh_lock: Arc<Mutex<()>>,
    feed_url: Arc<String>,
}

impl Default for KevCache {
    fn default() -> Self {
        Self::with_feed_url(CISA_KEV_FEED_URL.to_string())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KevLookupResult {
    pub status: KevStatus,
    pub checked_at: DateTime<Utc>,
    pub date_added: Option<String>,
    pub due_date: Option<String>,
    pub source_url: String,
}

impl KevCache {
    pub fn with_feed_url(feed_url: impl Into<String>) -> Self {
        Self {
            inner: Arc::new(RwLock::new(None)),
            refresh_lock: Arc::new(Mutex::new(())),
            feed_url: Arc::new(feed_url.into()),
        }
    }

    pub fn from_entries(entries: Vec<KevEntry>, fetched_at: DateTime<Utc>) -> Self {
        let by_cve = entries
            .into_iter()
            .map(|e| (e.cve_id.to_uppercase(), e))
            .collect();
        Self {
            inner: Arc::new(RwLock::new(Some(CachedKev { fetched_at, by_cve }))),
            refresh_lock: Arc::new(Mutex::new(())),
            feed_url: Arc::new(CISA_KEV_FEED_URL.to_string()),
        }
    }

    /// Looks up a CVE in the cached CISA KEV catalog, refreshing the pinned feed URL
    /// with single-flight locking, bounded timeout, and response size limit.
    /// If the direct feed is unavailable and `tavily_confirming_url` is `Some(url)`,
    /// falls back to `KevStatus::Listed` citing that confirming URL.
    pub async fn lookup(
        &self,
        http: &reqwest::Client,
        cve_id: &str,
        tavily_confirming_url: Option<&str>,
        timeout: Duration,
    ) -> KevLookupResult {
        let now = Utc::now();
        let key = cve_id.trim().to_uppercase();
        if key.is_empty() {
            return KevLookupResult {
                status: KevStatus::Unverified,
                checked_at: now,
                date_added: None,
                due_date: None,
                source_url: self.feed_url.as_ref().clone(),
            };
        }

        if let Some(res) = self.lookup_cached(&key, now).await {
            return res;
        }

        // Single-flight refresh lock to prevent thundering herd on cold/expired cache.
        let _refresh_guard = self.refresh_lock.lock().await;
        let now = Utc::now();
        if let Some(res) = self.lookup_cached(&key, now).await {
            return res;
        }

        if let Ok(by_cve) = self.fetch_feed(http, timeout).await {
            let entry = by_cve.get(&key).cloned();
            {
                let mut guard = self.inner.write().await;
                *guard = Some(CachedKev {
                    fetched_at: now,
                    by_cve,
                });
            }
            return match entry {
                Some(e) => KevLookupResult {
                    status: KevStatus::Listed,
                    checked_at: now,
                    date_added: e.date_added,
                    due_date: e.due_date,
                    source_url: self.feed_url.as_ref().clone(),
                },
                None => KevLookupResult {
                    status: KevStatus::NotListedAsOfCheck,
                    checked_at: now,
                    date_added: None,
                    due_date: None,
                    source_url: self.feed_url.as_ref().clone(),
                },
            };
        }

        match tavily_confirming_url {
            Some(url) if is_allowed_advisory_url(url) => KevLookupResult {
                status: KevStatus::Listed,
                checked_at: now,
                date_added: None,
                due_date: None,
                source_url: url.to_string(),
            },
            _ => KevLookupResult {
                status: KevStatus::Unverified,
                checked_at: now,
                date_added: None,
                due_date: None,
                source_url: self.feed_url.as_ref().clone(),
            },
        }
    }

    async fn fetch_feed(
        &self,
        http: &reqwest::Client,
        timeout: Duration,
    ) -> Result<HashMap<String, KevEntry>, &'static str> {
        let mut resp = http
            .get(self.feed_url.as_str())
            .timeout(timeout)
            .send()
            .await
            .map_err(|e| {
                let sanitized = e.without_url();
                let category = if sanitized.is_timeout() {
                    "kev_timeout"
                } else {
                    "kev_network_error"
                };
                tracing::warn!(error_category = category, "CISA KEV feed request failed");
                category
            })?;

        if !resp.status().is_success() {
            tracing::warn!(status = resp.status().as_u16(), "CISA KEV feed returned non-2xx");
            return Err("kev_http_error");
        }

        if let Some(len) = resp.content_length() {
            if len as usize > MAX_KEV_FEED_BYTES {
                tracing::warn!(content_length = len, "CISA KEV feed exceeded size limit");
                return Err("kev_body_too_large");
            }
        }

        let mut buf = Vec::new();
        while let Some(chunk) = resp.chunk().await.map_err(|_| {
            tracing::warn!("CISA KEV feed stream error");
            "kev_stream_error"
        })? {
            if buf.len().saturating_add(chunk.len()) > MAX_KEV_FEED_BYTES {
                tracing::warn!("CISA KEV feed exceeded streaming size limit");
                return Err("kev_body_too_large");
            }
            buf.extend_from_slice(&chunk);
        }

        let doc: KevFeedDocument = serde_json::from_slice(&buf).map_err(|_| {
            tracing::warn!("failed to parse CISA KEV JSON catalog");
            "kev_parse_error"
        })?;

        Ok(doc
            .vulnerabilities
            .into_iter()
            .map(|e| (e.cve_id.to_uppercase(), e))
            .collect())
    }

    async fn lookup_cached(&self, key: &str, now: DateTime<Utc>) -> Option<KevLookupResult> {
        let guard = self.inner.read().await;
        let cached = guard.as_ref()?;
        if now - cached.fetched_at > ChronoDuration::minutes(KEV_CACHE_TTL_MINUTES) {
            return None;
        }
        Some(match cached.by_cve.get(key) {
            Some(e) => KevLookupResult {
                status: KevStatus::Listed,
                checked_at: cached.fetched_at,
                date_added: e.date_added.clone(),
                due_date: e.due_date.clone(),
                source_url: self.feed_url.as_ref().clone(),
            },
            None => KevLookupResult {
                status: KevStatus::NotListedAsOfCheck,
                checked_at: cached.fetched_at,
                date_added: None,
                due_date: None,
                source_url: self.feed_url.as_ref().clone(),
            },
        })
    }
}

/// Checks whether a retrieved CISA KEV catalog page explicitly confirms a CVE listing.
pub fn is_confirming_cisa_kev_source(
    url: &str,
    advisory_class: &str,
    title: &str,
    excerpt: &str,
    cve_id: &str,
) -> bool {
    if advisory_class != "cisa_kev" || !is_allowed_advisory_url(url) {
        return false;
    }
    let cve_upper = cve_id.trim().to_uppercase();
    if cve_upper.is_empty() {
        return false;
    }
    let combined_upper = format!("{title} {excerpt} {url}").to_uppercase();
    if !combined_upper.contains(&cve_upper) {
        return false;
    }
    let combined_lower = combined_upper.to_ascii_lowercase();
    if combined_lower.contains("not listed")
        || combined_lower.contains("not in the kev")
        || combined_lower.contains("not in cisa kev")
    {
        return false;
    }
    true
}

/// Validates that a retrieved advisory URL uses https://, has no userinfo or non-default port,
/// fits the DB length limit (<= 1000 chars), and uses an allowlisted host.
/// For github.com, restricts strictly to `/advisories` or `/advisories/...` paths.
pub fn is_allowed_advisory_url(raw: &str) -> bool {
    if raw.is_empty() || raw.chars().count() > MAX_ADVISORY_URL_CHARS {
        return false;
    }
    let Ok(parsed) = url::Url::parse(raw) else {
        return false;
    };
    if parsed.scheme() != "https" {
        return false;
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return false;
    }
    if parsed.port().is_some() {
        return false;
    }
    let Some(host) = parsed.host_str() else {
        return false;
    };
    let host_lower = host.to_ascii_lowercase();
    if !ALLOWED_ADVISORY_DOMAINS.iter().any(|d| *d == host_lower) {
        return false;
    }
    if host_lower == "github.com" {
        let path = parsed.path();
        if path != "/advisories" && !path.starts_with("/advisories/") {
            return false;
        }
    }
    true
}

pub fn classify_advisory_url(raw: &str) -> &'static str {
    let Ok(parsed) = url::Url::parse(raw) else {
        return "other";
    };
    let host = parsed.host_str().unwrap_or_default().to_ascii_lowercase();
    let path = parsed.path().to_ascii_lowercase();
    if host == "cisa.gov" || host == "www.cisa.gov" {
        if path == "/known-exploited-vulnerabilities-catalog"
            || path.starts_with("/known-exploited-vulnerabilities-catalog/")
            || path == "/sites/default/files/feeds/known-exploited-vulnerabilities.json"
        {
            "cisa_kev"
        } else {
            "cisa_advisory"
        }
    } else if host == "nvd.nist.gov" || host == "cve.org" || host == "www.cve.org" {
        "nvd_cve"
    } else if host == "ubuntu.com" || host == "access.redhat.com" || host == "security.debian.org" {
        "distro_advisory"
    } else if host == "github.com" {
        "ghsa"
    } else {
        "vendor_advisory"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn advisory_url_allowlist_and_scheme_checks() {
        assert!(is_allowed_advisory_url(
            "https://nvd.nist.gov/vuln/detail/CVE-2024-6387"
        ));
        assert!(is_allowed_advisory_url(
            "https://github.com/advisories/GHSA-1234-5678-9012"
        ));
        assert!(is_allowed_advisory_url("https://github.com/advisories"));
        assert!(is_allowed_advisory_url(
            "https://ubuntu.com/security/notices/USN-6859-1"
        ));
        assert!(is_allowed_advisory_url(
            "https://security.paloaltonetworks.com/CVE-2024-3400"
        ));
        assert!(is_allowed_advisory_url(
            "https://fortiguard.fortinet.com/psirt/FG-IR-24-015"
        ));
        assert!(is_allowed_advisory_url(
            "https://nginx.org/en/security_advisories.html"
        ));
        assert!(is_allowed_advisory_url(
            "https://kernel.org/category/releases.html"
        ));

        // Rejected bypasses
        assert!(!is_allowed_advisory_url(
            "http://nvd.nist.gov/vuln/detail/CVE-2024-6387"
        ));
        assert!(!is_allowed_advisory_url(
            "https://github.com/random-user/exploit-poc"
        ));
        assert!(!is_allowed_advisory_url(
            "https://github.com/advisories-evil/poc"
        ));
        assert!(!is_allowed_advisory_url(
            "https://evil.com@nvd.nist.gov/vuln/detail/CVE-2024-6387"
        ));
        assert!(!is_allowed_advisory_url(
            "https://user:pass@nvd.nist.gov/vuln/detail/CVE-2024-6387"
        ));
        assert!(!is_allowed_advisory_url(
            "https://nvd.nist.gov:8443/vuln/detail/CVE-2024-6387"
        ));
        assert!(!is_allowed_advisory_url(
            "https://evil.example.com/CVE-2024-6387"
        ));
        let too_long = format!("https://nvd.nist.gov/{}", "a".repeat(1000));
        assert!(!is_allowed_advisory_url(&too_long));
    }

    #[test]
    fn cisa_classification_distinguishes_kev_from_other_cisa_pages() {
        assert_eq!(
            classify_advisory_url("https://www.cisa.gov/known-exploited-vulnerabilities-catalog"),
            "cisa_kev"
        );
        assert_eq!(
            classify_advisory_url(CISA_KEV_FEED_URL),
            "cisa_kev"
        );
        assert_eq!(
            classify_advisory_url("https://www.cisa.gov/news-events/ics-advisories/icsa-24-001-01"),
            "cisa_advisory"
        );
        assert_eq!(
            classify_advisory_url("https://evil-cisa.gov.example.com/known-exploited-vulnerabilities-catalog"),
            "vendor_advisory"
        );
    }

    #[tokio::test]
    async fn kev_cache_returns_listed_and_not_listed_from_cache() {
        let cache = KevCache::from_entries(
            vec![KevEntry {
                cve_id: "CVE-2024-21887".into(),
                vendor_project: Some("Ivanti".into()),
                product: Some("Connect Secure".into()),
                date_added: Some("2024-01-10".into()),
                due_date: Some("2024-01-31".into()),
                short_description: None,
            }],
            Utc::now(),
        );
        let client = reqwest::Client::new();

        let listed = cache
            .lookup(&client, "CVE-2024-21887", None, Duration::from_secs(5))
            .await;
        assert_eq!(listed.status, KevStatus::Listed);
        assert_eq!(listed.date_added.as_deref(), Some("2024-01-10"));

        let missing = cache
            .lookup(&client, "CVE-2024-99999", None, Duration::from_secs(5))
            .await;
        assert_eq!(missing.status, KevStatus::NotListedAsOfCheck);
    }
}
