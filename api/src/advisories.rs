use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::RwLock;

pub const CISA_KEV_FEED_URL: &str =
    "https://www.cisa.gov/sites/default/files/feeds/known-exploited-vulnerabilities.json";
const KEV_CACHE_TTL_MINUTES: i64 = 30;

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
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KevStatus {
    Listed,
    NotListedAsOfCheck,
    Unverified,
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

#[derive(Debug, Clone, Default)]
pub struct KevCache {
    inner: Arc<RwLock<Option<CachedKev>>>,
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
    pub fn from_entries(entries: Vec<KevEntry>, fetched_at: DateTime<Utc>) -> Self {
        let by_cve = entries
            .into_iter()
            .map(|e| (e.cve_id.to_uppercase(), e))
            .collect();
        Self {
            inner: Arc::new(RwLock::new(Some(CachedKev { fetched_at, by_cve }))),
        }
    }

    pub async fn lookup(
        &self,
        http: &reqwest::Client,
        cve_id: &str,
        tavily_confirms_cisa_kev: bool,
    ) -> KevLookupResult {
        let now = Utc::now();
        let key = cve_id.trim().to_uppercase();

        if let Some(res) = self.lookup_cached(&key, now).await {
            return res;
        }

        // Refresh pinned single-URL CISA KEV JSON feed
        match http.get(CISA_KEV_FEED_URL).send().await {
            Ok(resp) if resp.status().is_success() => match resp.json::<KevFeedDocument>().await {
                Ok(doc) => {
                    let by_cve: HashMap<String, KevEntry> = doc
                        .vulnerabilities
                        .into_iter()
                        .map(|e| (e.cve_id.to_uppercase(), e))
                        .collect();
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
                            source_url: CISA_KEV_FEED_URL.to_string(),
                        },
                        None => KevLookupResult {
                            status: KevStatus::NotListedAsOfCheck,
                            checked_at: now,
                            date_added: None,
                            due_date: None,
                            source_url: CISA_KEV_FEED_URL.to_string(),
                        },
                    };
                }
                Err(err) => {
                    tracing::warn!(error = %err, "failed to parse CISA KEV JSON catalog");
                }
            },
            Ok(resp) => {
                tracing::warn!(status = %resp.status(), "CISA KEV feed returned non-2xx");
            }
            Err(err) => {
                tracing::warn!(error = %err, "CISA KEV feed request failed");
            }
        }

        KevLookupResult {
            status: if tavily_confirms_cisa_kev {
                KevStatus::Listed
            } else {
                KevStatus::Unverified
            },
            checked_at: now,
            date_added: None,
            due_date: None,
            source_url: CISA_KEV_FEED_URL.to_string(),
        }
    }

    async fn lookup_cached(&self, key: &str, now: DateTime<Utc>) -> Option<KevLookupResult> {
        let guard = self.inner.read().await;
        let cached = guard.as_ref()?;
        if now - cached.fetched_at > Duration::minutes(KEV_CACHE_TTL_MINUTES) {
            return None;
        }
        Some(match cached.by_cve.get(key) {
            Some(e) => KevLookupResult {
                status: KevStatus::Listed,
                checked_at: cached.fetched_at,
                date_added: e.date_added.clone(),
                due_date: e.due_date.clone(),
                source_url: CISA_KEV_FEED_URL.to_string(),
            },
            None => KevLookupResult {
                status: KevStatus::NotListedAsOfCheck,
                checked_at: cached.fetched_at,
                date_added: None,
                due_date: None,
                source_url: CISA_KEV_FEED_URL.to_string(),
            },
        })
    }
}

/// Validates that a retrieved advisory URL uses https:// and an allowlisted host.
/// For github.com, restricts to /advisories/ paths.
pub fn is_allowed_advisory_url(raw: &str) -> bool {
    let Ok(parsed) = url::Url::parse(raw) else {
        return false;
    };
    if parsed.scheme() != "https" {
        return false;
    }
    let Some(host) = parsed.host_str() else {
        return false;
    };
    let host_lower = host.to_ascii_lowercase();
    if !ALLOWED_ADVISORY_DOMAINS
        .iter()
        .any(|d| *d == host_lower)
    {
        return false;
    }
    if host_lower == "github.com" && !parsed.path().starts_with("/advisories") {
        return false;
    }
    true
}

pub fn classify_advisory_url(raw: &str) -> &'static str {
    let Ok(parsed) = url::Url::parse(raw) else {
        return "other";
    };
    let host = parsed.host_str().unwrap_or_default().to_ascii_lowercase();
    if host.contains("cisa.gov") {
        "cisa_kev"
    } else if host.contains("nvd.nist.gov") || host.contains("cve.org") {
        "nvd_cve"
    } else if host.contains("ubuntu.com")
        || host.contains("redhat.com")
        || host.contains("debian.org")
    {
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
        assert!(is_allowed_advisory_url(
            "https://ubuntu.com/security/notices/USN-6859-1"
        ));
        assert!(!is_allowed_advisory_url(
            "http://nvd.nist.gov/vuln/detail/CVE-2024-6387"
        ));
        assert!(!is_allowed_advisory_url(
            "https://github.com/random-user/exploit-poc"
        ));
        assert!(!is_allowed_advisory_url(
            "https://evil.example.com/CVE-2024-6387"
        ));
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

        let listed = cache.lookup(&client, "CVE-2024-21887", false).await;
        assert_eq!(listed.status, KevStatus::Listed);
        assert_eq!(listed.date_added.as_deref(), Some("2024-01-10"));

        let missing = cache.lookup(&client, "CVE-2024-99999", false).await;
        assert_eq!(missing.status, KevStatus::NotListedAsOfCheck);
    }
}
