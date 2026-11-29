use crate::advisories::{
    classify_advisory_url, is_allowed_advisory_url, ALLOWED_ADVISORY_DOMAINS,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::time::Duration;

const TAVILY_SEARCH_URL: &str = "https://api.tavily.com/search";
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
) -> Result<Vec<RetrievedSource>, String> {
    let mut queries = vec![primary_query.to_string()];
    if let Some(cve) = cve_id {
        queries.push(format!("{cve} NVD CISA KEV"));
        queries.push(format!("{cve} Ubuntu Red Hat Debian vendor advisory fixed"));
    }
    queries.truncate(3);

    let futs = queries
        .iter()
        .map(|q| run_single_search(http, api_key, q, timeout));
    let results = match queries.len() {
        1 => vec![run_single_search(http, api_key, &queries[0], timeout).await],
        2 => {
            let (a, b) = tokio::join!(
                run_single_search(http, api_key, &queries[0], timeout),
                run_single_search(http, api_key, &queries[1], timeout)
            );
            vec![a, b]
        }
        _ => {
            let _ = futs;
            let (a, b, c) = tokio::join!(
                run_single_search(http, api_key, &queries[0], timeout),
                run_single_search(http, api_key, &queries[1], timeout),
                run_single_search(http, api_key, &queries[2], timeout)
            );
            vec![a, b, c]
        }
    };

    let now = Utc::now();
    let mut seen_urls = HashSet::new();
    let mut sources = Vec::new();
    let mut any_ok = false;

    for res in results {
        match res {
            Ok(items) => {
                any_ok = true;
                for item in items {
                    if !is_allowed_advisory_url(&item.url) {
                        continue;
                    }
                    if !seen_urls.insert(item.url.clone()) {
                        continue;
                    }
                    let idx = sources.len() + 1;
                    let title = truncate_chars(item.title.trim(), 280);
                    let excerpt = truncate_chars(item.content.trim(), MAX_EXCERPT_CHARS);
                    sources.push(RetrievedSource {
                        source_id: format!("V{idx}"),
                        advisory_class: classify_advisory_url(&item.url).to_string(),
                        url: item.url,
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
                tracing::warn!(error = %err, "tavily search call failed");
            }
        }
    }

    if !any_ok {
        return Err("all_tavily_requests_failed".to_string());
    }
    Ok(sources)
}

async fn run_single_search(
    http: &reqwest::Client,
    api_key: &str,
    query: &str,
    timeout: Duration,
) -> Result<Vec<TavilyResultItem>, String> {
    let payload = TavilyRequest {
        api_key,
        query,
        search_depth: "basic",
        max_results: 5,
        include_answer: false,
        include_domains: ALLOWED_ADVISORY_DOMAINS,
    };

    let resp = http
        .post(TAVILY_SEARCH_URL)
        .timeout(timeout)
        .json(&payload)
        .send()
        .await
        .map_err(|e| format!("tavily_network_error: {e}"))?;

    if !resp.status().is_success() {
        return Err(format!("tavily_http_{}", resp.status().as_u16()));
    }

    let body: TavilyResponse = resp
        .json()
        .await
        .map_err(|e| format!("tavily_parse_error: {e}"))?;
    Ok(body.results)
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        s.to_string()
    } else {
        s.chars().take(max_chars).collect()
    }
}
