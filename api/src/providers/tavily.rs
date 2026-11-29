use crate::providers::advisories::{
    classify_advisory_url, is_allowed_advisory_url, ALLOWED_ADVISORY_DOMAINS,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::time::Duration;

pub const TAVILY_SEARCH_URL: &str = "https://api.tavily.com/search";
const MAX_EXCERPT_CHARS: usize = 1500;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RetrievedSource {
    pub source_id: String,
    pub url: String,
    pub title: String,
    pub excerpt: String,
    pub retrieved_at: DateTime<Utc>,
    pub advisory_class: String,
}

#[derive(Debug, Clone)]
pub struct TavilySearchReport {
    pub sources: Vec<RetrievedSource>,
    pub total_requests: usize,
    pub succeeded_requests: usize,
    pub failed_requests: usize,
}

impl TavilySearchReport {
    pub fn outcome_label(&self) -> &'static str {
        if self.failed_requests == 0 {
            "ok"
        } else {
            "partial"
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum TavilyError {
    #[error("tavily_timeout")]
    Timeout,
    #[error("tavily_connect_error")]
    ConnectError,
    #[error("tavily_network_error")]
    NetworkError,
    #[error("tavily_rate_limited")]
    RateLimited,
    #[error("tavily_http_5xx")]
    Http5xx,
    #[error("tavily_http_4xx")]
    Http4xx,
    #[error("tavily_parse_error")]
    ParseError,
    #[error("all_tavily_requests_failed")]
    AllRequestsFailed,
}

impl TavilyError {
    pub const fn code(self) -> &'static str {
        match self {
            Self::Timeout => "tavily_timeout",
            Self::ConnectError => "tavily_connect_error",
            Self::NetworkError => "tavily_network_error",
            Self::RateLimited => "tavily_rate_limited",
            Self::Http5xx => "tavily_http_5xx",
            Self::Http4xx => "tavily_http_4xx",
            Self::ParseError => "tavily_parse_error",
            Self::AllRequestsFailed => "all_tavily_requests_failed",
        }
    }
}

#[derive(Debug, Serialize)]
struct TavilyRequest<'a> {
    api_key: &'a str,
    query: &'a str,
    search_depth: &'a str,
    max_results: usize,
    include_answer: bool,
    include_domains: &'a [&'a str],
}

#[derive(Debug, Deserialize)]
struct TavilyResponse {
    #[serde(default)]
    results: Vec<TavilyResultItem>,
}

#[derive(Debug, Deserialize)]
struct TavilyResultItem {
    url: String,
    #[serde(default)]
    title: String,
    #[serde(default)]
    content: String,
}

/// Runs up to 3 concurrent Tavily searches (max 5 results each, generated answers disabled),
/// validates https:// and allowlisted advisory domains, deduplicates URLs, and assigns V1..Vn IDs.
pub async fn search_advisories(
    http: &reqwest::Client,
    api_key: &str,
    primary_query: &str,
    cve_id: Option<&str>,
    timeout: Duration,
) -> Result<TavilySearchReport, TavilyError> {
    search_advisories_with_url(
        http,
        TAVILY_SEARCH_URL,
        api_key,
        primary_query,
        cve_id,
        timeout,
    )
    .await
}

pub async fn search_advisories_with_url(
    http: &reqwest::Client,
    endpoint_url: &str,
    api_key: &str,
    primary_query: &str,
    cve_id: Option<&str>,
    timeout: Duration,
) -> Result<TavilySearchReport, TavilyError> {
    let mut queries = vec![primary_query.to_string()];
    if let Some(cve) = cve_id.map(str::trim).filter(|s| !s.is_empty()) {
        queries.push(format!("{cve} NVD CISA KEV"));
        queries.push(format!("{cve} Ubuntu Red Hat Debian vendor advisory fixed"));
    }
    queries.truncate(3);

    let total_requests = queries.len();
    let results = match queries.len() {
        1 => vec![run_single_search(http, endpoint_url, api_key, &queries[0], timeout).await],
        2 => {
            let (a, b) = tokio::join!(
                run_single_search(http, endpoint_url, api_key, &queries[0], timeout),
                run_single_search(http, endpoint_url, api_key, &queries[1], timeout)
            );
            vec![a, b]
        }
        _ => {
            let (a, b, c) = tokio::join!(
                run_single_search(http, endpoint_url, api_key, &queries[0], timeout),
                run_single_search(http, endpoint_url, api_key, &queries[1], timeout),
                run_single_search(http, endpoint_url, api_key, &queries[2], timeout)
            );
            vec![a, b, c]
        }
    };

    let now = Utc::now();
    let mut seen_urls = HashSet::new();
    let mut sources = Vec::new();
    let mut succeeded_requests = 0usize;
    let mut failed_requests = 0usize;

    for res in results {
        match res {
            Ok(items) => {
                succeeded_requests += 1;
                for item in items {
                    let trimmed_url = item.url.trim();
                    if !is_allowed_advisory_url(trimmed_url) {
                        continue;
                    }
                    if !seen_urls.insert(trimmed_url.to_string()) {
                        continue;
                    }
                    let idx = sources.len() + 1;
                    let title = truncate_chars(item.title.trim(), 280);
                    let excerpt = truncate_chars(item.content.trim(), MAX_EXCERPT_CHARS);
                    sources.push(RetrievedSource {
                        source_id: format!("V{idx}"),
                        advisory_class: classify_advisory_url(trimmed_url).to_string(),
                        url: trimmed_url.to_string(),
                        title: if title.is_empty() {
                            format!("Advisory V{idx}")
                        } else {
                            title
                        },
                        excerpt,
                        retrieved_at: now,
                    });
                }
            }
            Err(err) => {
                failed_requests += 1;
                tracing::warn!(error_category = err.code(), "tavily search call failed");
            }
        }
    }

    if succeeded_requests == 0 {
        return Err(TavilyError::AllRequestsFailed);
    }
    Ok(TavilySearchReport {
        sources,
        total_requests,
        succeeded_requests,
        failed_requests,
    })
}

async fn run_single_search(
    http: &reqwest::Client,
    endpoint_url: &str,
    api_key: &str,
    query: &str,
    timeout: Duration,
) -> Result<Vec<TavilyResultItem>, TavilyError> {
    let payload = TavilyRequest {
        api_key,
        query,
        search_depth: "basic",
        max_results: 5,
        include_answer: false,
        include_domains: ALLOWED_ADVISORY_DOMAINS,
    };

    let resp = http
        .post(endpoint_url)
        .timeout(timeout)
        .json(&payload)
        .send()
        .await
        .map_err(|e| {
            let clean = e.without_url();
            if clean.is_timeout() {
                TavilyError::Timeout
            } else if clean.is_connect() {
                TavilyError::ConnectError
            } else {
                TavilyError::NetworkError
            }
        })?;

    let status = resp.status();
    if !status.is_success() {
        return Err(if status.as_u16() == 429 {
            TavilyError::RateLimited
        } else if status.is_server_error() {
            TavilyError::Http5xx
        } else {
            TavilyError::Http4xx
        });
    }

    let body: TavilyResponse = resp.json().await.map_err(|_| TavilyError::ParseError)?;
    Ok(body.results)
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        s.to_string()
    } else {
        s.chars().take(max_chars).collect()
    }
}
