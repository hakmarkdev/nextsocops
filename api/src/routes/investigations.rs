use crate::auth::{AnalystCsrfUser, AuthUser};
use crate::domain::is_valid_cve_id;
use crate::error::ApiError;
use crate::extractors::{ApiJson, ApiPath};
use crate::AppState;
use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::get;
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::Row;
use std::collections::{BTreeMap, HashMap, HashSet};
use uuid::Uuid;

pub const MAX_RUNNING_PER_TEAM: i64 = 2;
pub const MAX_QUEUED_PER_TEAM: i64 = 10;
pub const INVESTIGATION_NOTIFY_CHANNEL: &str = "investigation_jobs";

pub const ALLOWED_TOPICS: &[(&str, &str)] = &[
    (
        "cve_applicability",
        "vulnerability advisory affected fixed versions",
    ),
    ("kev_exploitation", "CISA KEV active exploitation advisory"),
    (
        "vendor_mitigation",
        "vendor security advisory mitigation workaround",
    ),
    (
        "distro_backport",
        "Ubuntu Red Hat Debian security advisory backport",
    ),
];

pub const ALLOWED_PRODUCTS: &[(&str, &str)] = &[
    ("openssh", "OpenSSH"),
    ("openssl", "OpenSSL"),
    ("apache-httpd", "Apache HTTP Server"),
    ("nginx", "NGINX"),
    ("ivanti-connect-secure", "Ivanti Connect Secure"),
    ("palo-alto-panos", "Palo Alto PAN-OS"),
    ("fortios", "Fortinet FortiOS"),
    ("linux-kernel", "Linux kernel"),
];

pub fn router() -> Router<AppState> {
    Router::new()
        .route(
            "/api/cases/{id}/investigations",
            get(list_investigations).post(start_investigation),
        )
        .route(
            "/api/cases/{id}/investigations/{run_id}",
            get(get_investigation),
        )
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StructuredQueryInputs {
    pub cve_id: Option<String>,
    pub topic_id: Option<String>,
    pub product_slug: Option<String>,
}

impl StructuredQueryInputs {
    /// Trims whitespace and coerces empty strings to `None`.
    pub fn normalize(&self) -> Self {
        Self {
            cve_id: self
                .cve_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string),
            topic_id: self
                .topic_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string),
            product_slug: self
                .product_slug
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct StartInvestigationRequest {
    pub request_id: Uuid,
    pub selected_finding_ids: Vec<Uuid>,
    pub query_inputs: StructuredQueryInputs,
    pub approved_query: String,
    #[serde(default)]
    pub request_deeper_review: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct StartInvestigationResponse {
    pub run_id: Uuid,
    pub status: String,
    pub approved_query: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InvestigationSourceView {
    pub source_id: String,
    pub url: String,
    pub title: String,
    pub excerpt: String,
    pub retrieved_at: DateTime<Utc>,
    pub advisory_class: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InvestigationRunView {
    pub id: Uuid,
    pub case_id: Uuid,
    pub requester_id: Uuid,
    pub request_id: Uuid,
    pub query_inputs: serde_json::Value,
    pub approved_query: String,
    pub selected_finding_ids: Vec<Uuid>,
    pub request_deeper_review: bool,
    pub status: String,
    pub stage: String,
    pub enrichment: Option<serde_json::Value>,
    pub draft: Option<serde_json::Value>,
    pub review_recommendation: Option<String>,
    pub critique: Option<serde_json::Value>,
    pub stage_outcomes: serde_json::Value,
    pub failure_reason: Option<String>,
    pub model_version: Option<String>,
    pub prompt_version: Option<String>,
    pub created_at: DateTime<Utc>,
    pub started_at: Option<DateTime<Utc>>,
    pub finished_at: Option<DateTime<Utc>>,
    pub sources: Vec<InvestigationSourceView>,
}

/// Deterministically constructs the exact outbound public search query from structured inputs.
/// Rejects arbitrary free-text queries, invalid CVE IDs, or unknown topic/product slugs.
pub fn build_public_query(inputs: &StructuredQueryInputs) -> Result<String, ApiError> {
    let norm = inputs.normalize();
    let cve = norm.cve_id.as_deref();
    let topic = norm.topic_id.as_deref();
    let product = norm.product_slug.as_deref();

    if let Some(cve_id) = cve {
        if !is_valid_cve_id(cve_id) {
            return Err(ApiError::Unprocessable(
                "cve_id must match ^CVE-\\d{4}-\\d{4,}$".to_string(),
            ));
        }
        let mut parts = vec![cve_id.to_string()];
        if let Some(prod_slug) = product {
            let prod_name = lookup_product(prod_slug)?;
            parts.push(prod_name.to_string());
        }
        if let Some(topic_id) = topic {
            let topic_phrase = lookup_topic(topic_id)?;
            parts.push(topic_phrase.to_string());
        } else {
            parts.push("security advisory affected fixed versions".to_string());
        }
        return Ok(parts.join(" "));
    }

    match (topic, product) {
        (Some(topic_id), Some(prod_slug)) => {
            let prod_name = lookup_product(prod_slug)?;
            let topic_phrase = lookup_topic(topic_id)?;
            Ok(format!("{prod_name} {topic_phrase}"))
        }
        _ => Err(ApiError::Unprocessable(
            "provide either a valid cve_id or both controlled topic_id and product_slug"
                .to_string(),
        )),
    }
}

fn lookup_topic(topic_id: &str) -> Result<&'static str, ApiError> {
    ALLOWED_TOPICS
        .iter()
        .find(|(k, _)| *k == topic_id)
        .map(|(_, v)| *v)
        .ok_or_else(|| ApiError::Unprocessable(format!("unknown topic_id: {topic_id}")))
}

fn lookup_product(slug: &str) -> Result<&'static str, ApiError> {
    ALLOWED_PRODUCTS
        .iter()
        .find(|(k, _)| *k == slug)
        .map(|(_, v)| *v)
        .ok_or_else(|| ApiError::Unprocessable(format!("unknown product_slug: {slug}")))
}

#[must_use]
pub fn canonical_investigation_digest(
    selected_finding_ids: &[Uuid],
    normalized_inputs: &StructuredQueryInputs,
    approved_query: &str,
    request_deeper_review: bool,
) -> String {
    let mut query_map: BTreeMap<&str, serde_json::Value> = BTreeMap::new();
    query_map.insert("cve_id", serde_json::json!(normalized_inputs.cve_id));
    query_map.insert(
        "product_slug",
        serde_json::json!(normalized_inputs.product_slug),
    );
    query_map.insert("topic_id", serde_json::json!(normalized_inputs.topic_id));

    let mut root: BTreeMap<&str, serde_json::Value> = BTreeMap::new();
    root.insert("approved_query", serde_json::json!(approved_query));
    root.insert(
        "query_inputs",
        serde_json::to_value(query_map).expect("serializable query_inputs"),
    );
    root.insert(
        "request_deeper_review",
        serde_json::json!(request_deeper_review),
    );
    let ids: Vec<String> = selected_finding_ids.iter().map(Uuid::to_string).collect();
    root.insert("selected_finding_ids", serde_json::json!(ids));

    let bytes = serde_json::to_vec(&root).expect("serializable digest");
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

async fn start_investigation(
    State(state): State<AppState>,
    AnalystCsrfUser(user): AnalystCsrfUser,
    ApiPath(case_id): ApiPath<Uuid>,
    ApiJson(body): ApiJson<StartInvestigationRequest>,
) -> Result<(StatusCode, Json<StartInvestigationResponse>), ApiError> {
    if !state.config.enable_investigations {
        return Err(ApiError::Conflict("investigations_disabled"));
    }

    if body.selected_finding_ids.is_empty() || body.selected_finding_ids.len() > 20 {
        return Err(ApiError::Unprocessable(
            "selected_finding_ids must contain 1..=20 findings".to_string(),
        ));
    }

    let mut seen_findings = HashSet::with_capacity(body.selected_finding_ids.len());
    for fid in &body.selected_finding_ids {
        if !seen_findings.insert(*fid) {
            return Err(ApiError::Unprocessable(format!(
                "duplicate finding_id in selected_finding_ids: {fid}"
            )));
        }
    }

    let normalized_inputs = body.query_inputs.normalize();
    let expected_query = build_public_query(&normalized_inputs)?;
    if body.approved_query.trim() != expected_query {
        return Err(ApiError::Unprocessable(format!(
            "approved_query does not match server-constructed query: '{expected_query}'"
        )));
    }

    let digest = canonical_investigation_digest(
        &body.selected_finding_ids,
        &normalized_inputs,
        &expected_query,
        body.request_deeper_review,
    );

    let mut tx = state.db.begin().await?;

    // Consistent lock hierarchy: teams -> cases -> investigation_runs
    // (cases.rs / handoffs.rs lock only cases; worker locks teams -> investigation_runs).
    sqlx::query("SELECT id FROM teams WHERE id = $1 FOR UPDATE")
        .bind(user.team_id)
        .fetch_one(&mut *tx)
        .await?;

    // Lock the case row FOR UPDATE so concurrent case close / finding detach cannot race.
    let case_status: String =
        sqlx::query_scalar("SELECT status FROM cases WHERE id = $1 AND team_id = $2 FOR UPDATE")
            .bind(case_id)
            .bind(user.team_id)
            .fetch_optional(&mut *tx)
            .await?
            .ok_or(ApiError::NotFound)?;

    // Idempotent replay check before queue cap or state checks
    if let Some(existing) = sqlx::query(
        r#"
        SELECT id, requester_id, request_digest, status, approved_query
        FROM investigation_runs
        WHERE case_id = $1 AND request_id = $2
        "#,
    )
    .bind(case_id)
    .bind(body.request_id)
    .fetch_optional(&mut *tx)
    .await?
    {
        let existing_requester: Uuid = existing.try_get("requester_id")?;
        let existing_digest: String = existing.try_get("request_digest")?;
        if existing_requester == user.member_id && existing_digest == digest {
            let run_id: Uuid = existing.try_get("id")?;
            let status: String = existing.try_get("status")?;
            let approved_query: String = existing.try_get("approved_query")?;
            tx.commit().await?;
            return Ok((
                StatusCode::ACCEPTED,
                Json(StartInvestigationResponse {
                    run_id,
                    status,
                    approved_query,
                }),
            ));
        }
        return Err(ApiError::Conflict("request_id_conflict"));
    }

    if case_status != "open" {
        return Err(ApiError::Conflict("case_closed"));
    }

    // Verify all selected findings are currently linked to this case under the case lock
    let linked_ids: Vec<Uuid> = sqlx::query_scalar(
        "SELECT finding_id FROM case_findings WHERE team_id = $1 AND case_id = $2",
    )
    .bind(user.team_id)
    .bind(case_id)
    .fetch_all(&mut *tx)
    .await?;
    let linked_set: HashSet<Uuid> = linked_ids.into_iter().collect();
    for fid in &body.selected_finding_ids {
        if !linked_set.contains(fid) {
            return Err(ApiError::Unprocessable(format!(
                "finding {fid} is not linked to case {case_id}"
            )));
        }
    }

    // Enforce team queued backlog cap (<= 10 queued)
    let queued_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM investigation_runs WHERE team_id = $1 AND status = 'queued'",
    )
    .bind(user.team_id)
    .fetch_one(&mut *tx)
    .await?;
    if queued_count >= MAX_QUEUED_PER_TEAM {
        return Err(ApiError::TooManyRequests("team_investigation_queue_full"));
    }

    let run_id = Uuid::new_v4();
    let inputs_json = serde_json::to_value(&normalized_inputs).map_err(|_| ApiError::Internal)?;

    sqlx::query(
        r#"
        INSERT INTO investigation_runs (
            id, team_id, case_id, requester_id, request_id, request_digest,
            query_inputs, approved_query, selected_finding_ids, request_deeper_review,
            status, stage
        )
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, 'queued', 'queued')
        "#,
    )
    .bind(run_id)
    .bind(user.team_id)
    .bind(case_id)
    .bind(user.member_id)
    .bind(body.request_id)
    .bind(&digest)
    .bind(&inputs_json)
    .bind(&expected_query)
    .bind(&body.selected_finding_ids)
    .bind(body.request_deeper_review)
    .execute(&mut *tx)
    .await?;

    sqlx::query("SELECT pg_notify($1, $2)")
        .bind(INVESTIGATION_NOTIFY_CHANNEL)
        .bind(run_id.to_string())
        .execute(&mut *tx)
        .await?;

    tx.commit().await?;

    Ok((
        StatusCode::ACCEPTED,
        Json(StartInvestigationResponse {
            run_id,
            status: "queued".to_string(),
            approved_query: expected_query,
        }),
    ))
}

async fn list_investigations(
    State(state): State<AppState>,
    user: AuthUser,
    ApiPath(case_id): ApiPath<Uuid>,
) -> Result<Json<Vec<InvestigationRunView>>, ApiError> {
    let exists: bool =
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM cases WHERE id = $1 AND team_id = $2)")
            .bind(case_id)
            .bind(user.team_id)
            .fetch_one(&state.db)
            .await?;
    if !exists {
        return Err(ApiError::NotFound);
    }

    let rows = sqlx::query(
        r#"
        SELECT
            id, case_id, requester_id, request_id, query_inputs, approved_query,
            selected_finding_ids, request_deeper_review, status, stage,
            enrichment, draft, review_recommendation, critique, stage_outcomes,
            failure_reason, model_version, prompt_version, created_at, started_at, finished_at
        FROM investigation_runs
        WHERE team_id = $1 AND case_id = $2
        ORDER BY created_at DESC
        LIMIT 20
        "#,
    )
    .bind(user.team_id)
    .bind(case_id)
    .fetch_all(&state.db)
    .await?;

    let mut run_ids = Vec::with_capacity(rows.len());
    for row in &rows {
        run_ids.push(row.try_get::<Uuid, _>("id")?);
    }
    let mut sources_by_run = load_sources_batch(&state.db, &run_ids).await?;

    let mut runs = Vec::with_capacity(rows.len());
    for row in rows {
        let run_id: Uuid = row.try_get("id")?;
        let sources = sources_by_run.remove(&run_id).unwrap_or_default();
        runs.push(row_to_run_view(&row, sources)?);
    }
    Ok(Json(runs))
}

async fn get_investigation(
    State(state): State<AppState>,
    user: AuthUser,
    ApiPath((case_id, run_id)): ApiPath<(Uuid, Uuid)>,
) -> Result<Json<InvestigationRunView>, ApiError> {
    let row = sqlx::query(
        r#"
        SELECT
            id, case_id, requester_id, request_id, query_inputs, approved_query,
            selected_finding_ids, request_deeper_review, status, stage,
            enrichment, draft, review_recommendation, critique, stage_outcomes,
            failure_reason, model_version, prompt_version, created_at, started_at, finished_at
        FROM investigation_runs
        WHERE team_id = $1 AND case_id = $2 AND id = $3
        "#,
    )
    .bind(user.team_id)
    .bind(case_id)
    .bind(run_id)
    .fetch_optional(&state.db)
    .await?
    .ok_or(ApiError::NotFound)?;

    let mut batch = load_sources_batch(&state.db, &[run_id]).await?;
    let sources = batch.remove(&run_id).unwrap_or_default();
    Ok(Json(row_to_run_view(&row, sources)?))
}

async fn load_sources_batch(
    pool: &sqlx::PgPool,
    run_ids: &[Uuid],
) -> Result<HashMap<Uuid, Vec<InvestigationSourceView>>, ApiError> {
    if run_ids.is_empty() {
        return Ok(HashMap::new());
    }

    let rows = sqlx::query(
        r#"
        SELECT run_id, source_id, url, title, excerpt, retrieved_at, advisory_class
        FROM investigation_sources
        WHERE run_id = ANY($1)
        ORDER BY run_id ASC, source_id ASC
        "#,
    )
    .bind(run_ids)
    .fetch_all(pool)
    .await?;

    let mut grouped: HashMap<Uuid, Vec<InvestigationSourceView>> = HashMap::new();
    for r in rows {
        let run_id: Uuid = r.try_get("run_id")?;
        grouped
            .entry(run_id)
            .or_default()
            .push(InvestigationSourceView {
                source_id: r.try_get("source_id")?,
                url: r.try_get("url")?,
                title: r.try_get("title")?,
                excerpt: r.try_get("excerpt")?,
                retrieved_at: r.try_get("retrieved_at")?,
                advisory_class: r.try_get("advisory_class")?,
            });
    }
    Ok(grouped)
}

fn row_to_run_view(
    row: &sqlx::postgres::PgRow,
    sources: Vec<InvestigationSourceView>,
) -> Result<InvestigationRunView, ApiError> {
    Ok(InvestigationRunView {
        id: row.try_get("id")?,
        case_id: row.try_get("case_id")?,
        requester_id: row.try_get("requester_id")?,
        request_id: row.try_get("request_id")?,
        query_inputs: row.try_get("query_inputs")?,
        approved_query: row.try_get("approved_query")?,
        selected_finding_ids: row.try_get("selected_finding_ids")?,
        request_deeper_review: row.try_get("request_deeper_review")?,
        status: row.try_get("status")?,
        stage: row.try_get("stage")?,
        enrichment: row.try_get("enrichment")?,
        draft: row.try_get("draft")?,
        review_recommendation: row.try_get("review_recommendation")?,
        critique: row.try_get("critique")?,
        stage_outcomes: row.try_get("stage_outcomes")?,
        failure_reason: row.try_get("failure_reason")?,
        model_version: row.try_get("model_version")?,
        prompt_version: row.try_get("prompt_version")?,
        created_at: row.try_get("created_at")?,
        started_at: row.try_get("started_at")?,
        finished_at: row.try_get("finished_at")?,
        sources,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_query_builder_enforces_cve_and_controlled_lists() {
        let q1 = build_public_query(&StructuredQueryInputs {
            cve_id: Some("CVE-2024-6387".into()),
            topic_id: None,
            product_slug: Some("openssh".into()),
        })
        .unwrap();
        assert_eq!(
            q1,
            "CVE-2024-6387 OpenSSH security advisory affected fixed versions"
        );

        let q2 = build_public_query(&StructuredQueryInputs {
            cve_id: Some("   ".into()),
            topic_id: Some("distro_backport".into()),
            product_slug: Some("openssl".into()),
        })
        .unwrap();
        assert_eq!(
            q2,
            "OpenSSL Ubuntu Red Hat Debian security advisory backport"
        );

        // Rejects invalid CVE
        assert!(build_public_query(&StructuredQueryInputs {
            cve_id: Some("CVE-BAD".into()),
            topic_id: None,
            product_slug: None,
        })
        .is_err());

        // Rejects arbitrary uncataloged product
        assert!(build_public_query(&StructuredQueryInputs {
            cve_id: None,
            topic_id: Some("cve_applicability".into()),
            product_slug: Some("internal-secret-corp-app".into()),
        })
        .is_err());
    }

    #[test]
    fn query_inputs_normalize_trims_and_clears_blanks() {
        let norm = StructuredQueryInputs {
            cve_id: Some("  ".into()),
            topic_id: Some(" distro_backport ".into()),
            product_slug: Some("openssh".into()),
        }
        .normalize();
        assert_eq!(norm.cve_id, None);
        assert_eq!(norm.topic_id.as_deref(), Some("distro_backport"));
        assert_eq!(norm.product_slug.as_deref(), Some("openssh"));
    }

    #[test]
    fn canonical_investigation_digest_is_deterministic() {
        let f1 = Uuid::new_v4();
        let inputs = StructuredQueryInputs {
            cve_id: Some("CVE-2024-6387".into()),
            topic_id: None,
            product_slug: Some("openssh".into()),
        };
        let d1 = canonical_investigation_digest(&[f1], &inputs, "CVE-2024-6387 OpenSSH", false);
        let d2 = canonical_investigation_digest(&[f1], &inputs, "CVE-2024-6387 OpenSSH", false);
        let d3 = canonical_investigation_digest(&[f1], &inputs, "CVE-2024-6387 OpenSSH", true);
        assert_eq!(d1, d2);
        assert_ne!(d1, d3);
    }
}
