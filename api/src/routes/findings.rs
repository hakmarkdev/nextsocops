use crate::auth::{AnalystCsrfUser, AuthUser};
use crate::domain::{
    decode_finding_cursor, encode_finding_cursor, is_valid_cve_id, BulkIngestFindingsRequest,
    CreateFindingRequest, FindingView, MAX_FINDINGS_SEARCH_Q_CHARS, MAX_SOURCE_LABEL_CHARS,
};
use crate::error::ApiError;
use crate::extractors::{ApiJson, ApiPath, ApiQuery};
use crate::storage::clickhouse::ChFindingRow;
use crate::storage::outbox::{
    enqueue_outbox_tx, finding_outbox_payload, insert_case_event_with_outbox_tx,
    try_flush_outbox_now, OutboxTopic,
};
use crate::AppState;
use axum::extract::State;
use axum::http::{HeaderName, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::Row;
use uuid::Uuid;

const DEFAULT_FINDINGS_LIMIT: i64 = 100;
const MAX_FINDINGS_LIMIT: i64 = 200;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/findings", get(list_findings).post(create_finding))
        .route("/api/findings/ingest", post(bulk_ingest_findings))
        .route(
            "/api/cases/{id}/findings/{finding_id}",
            put(link_finding).delete(detach_finding),
        )
}

#[derive(Debug, Deserialize)]
pub struct ListFindingsQuery {
    pub q: Option<String>,
    pub cve_id: Option<String>,
    pub source_label: Option<String>,
    pub cursor: Option<String>,
    pub limit: Option<i64>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct BulkIngestFindingsResponse {
    pub ingested: usize,
    pub storage: String,
    pub ids: Vec<Uuid>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedFindingsFilter {
    pub q: Option<String>,
    pub cve_id: Option<String>,
    pub source_label: Option<String>,
}

pub fn clamp_findings_limit(limit: Option<i64>) -> i64 {
    limit
        .unwrap_or(DEFAULT_FINDINGS_LIMIT)
        .clamp(1, MAX_FINDINGS_LIMIT)
}

async fn create_finding(
    State(state): State<AppState>,
    AnalystCsrfUser(user): AnalystCsrfUser,
    ApiJson(body): ApiJson<CreateFindingRequest>,
) -> Result<(StatusCode, Json<FindingView>), ApiError> {
    let valid = body.validate()?;
    let id = Uuid::new_v4();

    let mut tx = state.db.begin().await?;
    let ts_row = sqlx::query(
        r#"
        INSERT INTO findings (id, team_id, source_label, observed_at, summary, source_reference, cve_id, created_by, created_at)
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, NOW())
        RETURNING observed_at, created_at
        "#,
    )
    .bind(id)
    .bind(user.team_id)
    .bind(&valid.source_label)
    .bind(valid.observed_at)
    .bind(&valid.summary)
    .bind(&valid.source_reference)
    .bind(&valid.cve_id)
    .bind(user.member_id)
    .fetch_one(&mut *tx)
    .await?;

    let observed_at: DateTime<Utc> = ts_row.try_get("observed_at")?;
    let created_at: DateTime<Utc> = ts_row.try_get("created_at")?;

    enqueue_outbox_tx(
        &mut tx,
        OutboxTopic::Finding,
        user.team_id,
        id,
        &finding_outbox_payload(&ChFindingRow {
            team_id: user.team_id,
            id,
            source_label: valid.source_label.clone(),
            observed_at,
            summary: valid.summary.clone(),
            source_reference: valid.source_reference.clone(),
            cve_id: valid.cve_id.clone(),
            created_by: user.member_id,
            created_at,
        }),
    )
    .await?;

    tx.commit().await?;
    try_flush_outbox_now(&state.db, state.clickhouse.as_ref()).await;

    Ok((
        StatusCode::CREATED,
        Json(FindingView {
            id,
            source_label: valid.source_label,
            observed_at,
            summary: valid.summary,
            source_reference: valid.source_reference,
            cve_id: valid.cve_id,
            created_by: user.member_id,
            created_at,
        }),
    ))
}

async fn bulk_ingest_findings(
    State(state): State<AppState>,
    AnalystCsrfUser(user): AnalystCsrfUser,
    ApiJson(body): ApiJson<BulkIngestFindingsRequest>,
) -> Result<(StatusCode, Json<BulkIngestFindingsResponse>), ApiError> {
    let validated = body.validate()?;
    let now = Utc::now();
    let mut ids = Vec::with_capacity(validated.len());
    let mut ch_rows = Vec::with_capacity(validated.len());

    for item in &validated {
        let id = Uuid::new_v4();
        ids.push(id);
        ch_rows.push(ChFindingRow {
            team_id: user.team_id,
            id,
            source_label: item.source_label.clone(),
            observed_at: item.observed_at,
            summary: item.summary.clone(),
            source_reference: item.source_reference.clone(),
            cve_id: item.cve_id.clone(),
            created_by: user.member_id,
            created_at: now,
        });
    }

    if let Some(ref ch) = state.clickhouse {
        ch.insert_json_each_row("findings", &ch_rows)
            .await
            .map_err(|err| {
                tracing::error!(
                    error_category = err.category(),
                    "clickhouse bulk finding ingest failed"
                );
                ApiError::Internal
            })?;

        return Ok((
            StatusCode::CREATED,
            Json(BulkIngestFindingsResponse {
                ingested: ids.len(),
                storage: "clickhouse".to_string(),
                ids,
            }),
        ));
    }

    let mut tx = state.db.begin().await?;
    for row in &ch_rows {
        let ts_row = sqlx::query(
            r#"
            INSERT INTO findings (id, team_id, source_label, observed_at, summary, source_reference, cve_id, created_by, created_at)
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
            RETURNING observed_at, created_at
            "#,
        )
        .bind(row.id)
        .bind(user.team_id)
        .bind(&row.source_label)
        .bind(row.observed_at)
        .bind(&row.summary)
        .bind(&row.source_reference)
        .bind(&row.cve_id)
        .bind(user.member_id)
        .bind(row.created_at)
        .fetch_one(&mut *tx)
        .await?;

        let stored_observed_at: DateTime<Utc> = ts_row.try_get("observed_at")?;
        let stored_created_at: DateTime<Utc> = ts_row.try_get("created_at")?;
        let mut outbox_row = row.clone();
        outbox_row.observed_at = stored_observed_at;
        outbox_row.created_at = stored_created_at;

        enqueue_outbox_tx(
            &mut tx,
            OutboxTopic::Finding,
            user.team_id,
            row.id,
            &finding_outbox_payload(&outbox_row),
        )
        .await?;
    }
    tx.commit().await?;
    try_flush_outbox_now(&state.db, state.clickhouse.as_ref()).await;

    Ok((
        StatusCode::CREATED,
        Json(BulkIngestFindingsResponse {
            ingested: ids.len(),
            storage: "postgres".to_string(),
            ids,
        }),
    ))
}

pub fn ch_finding_to_view(row: ChFindingRow) -> FindingView {
    FindingView {
        id: row.id,
        source_label: row.source_label,
        observed_at: row.observed_at,
        summary: row.summary,
        source_reference: row.source_reference,
        cve_id: row.cve_id,
        created_by: row.created_by,
        created_at: row.created_at,
    }
}

pub fn escape_like_pattern(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\\' | '%' | '_' => {
                out.push('\\');
                out.push(ch);
            }
            other => out.push(other),
        }
    }
    out
}

pub fn validate_findings_filters(
    query: &ListFindingsQuery,
) -> Result<ValidatedFindingsFilter, ApiError> {
    let q = match query.q.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        None => None,
        Some(val) if val.chars().count() > MAX_FINDINGS_SEARCH_Q_CHARS => {
            return Err(ApiError::Unprocessable(format!(
                "q must be at most {MAX_FINDINGS_SEARCH_Q_CHARS} characters"
            )));
        }
        Some(val) => Some(val.to_string()),
    };

    let source_label = match query
        .source_label
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        None => None,
        Some(val) if val.chars().count() > MAX_SOURCE_LABEL_CHARS => {
            return Err(ApiError::Unprocessable(format!(
                "source_label must be at most {MAX_SOURCE_LABEL_CHARS} characters"
            )));
        }
        Some(val) => Some(val.to_string()),
    };

    let cve_id = match query
        .cve_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        None => None,
        Some(val) if !is_valid_cve_id(val) => {
            return Err(ApiError::Unprocessable(
                "cve_id must match ^CVE-[0-9]{4}-[0-9]{4,}$".to_string(),
            ));
        }
        Some(val) => Some(val.to_string()),
    };

    Ok(ValidatedFindingsFilter {
        q,
        cve_id,
        source_label,
    })
}

async fn list_findings(
    State(state): State<AppState>,
    user: AuthUser,
    ApiQuery(query): ApiQuery<ListFindingsQuery>,
) -> Result<Response, ApiError> {
    let filters = validate_findings_filters(&query)?;
    let cursor = match query.cursor.as_deref().filter(|s| !s.is_empty()) {
        None => None,
        Some(c) => Some(decode_finding_cursor(c)?),
    };
    let limit = clamp_findings_limit(query.limit);
    let fetch_limit = limit + 1;

    let mut out: Option<Vec<FindingView>> = None;
    let mut has_more = false;

    if let Some(ref ch) = state.clickhouse {
        match ch
            .query_findings(
                user.team_id,
                filters.q.as_deref(),
                filters.cve_id.as_deref(),
                filters.source_label.as_deref(),
                cursor,
                fetch_limit,
            )
            .await
        {
            Ok(rows) => {
                has_more = rows.len() as i64 > limit;
                out = Some(
                    rows.into_iter()
                        .take(limit as usize)
                        .map(ch_finding_to_view)
                        .collect(),
                );
            }
            Err(err) => {
                tracing::warn!(
                    error_category = err.category(),
                    "clickhouse findings query failed; falling back to postgres"
                );
            }
        }
    }

    let out = match out {
        Some(v) => v,
        None => {
            let q_like = filters
                .q
                .as_deref()
                .map(|q| format!("%{}%", escape_like_pattern(q)));

            let rows = sqlx::query(
                r#"
                SELECT id, source_label, observed_at, summary, source_reference, cve_id, created_by, created_at
                FROM findings
                WHERE team_id = $1
                  AND ($2::text IS NULL OR summary ILIKE $2 ESCAPE '\')
                  AND ($3::text IS NULL OR cve_id = $3)
                  AND ($4::text IS NULL OR source_label = $4)
                  AND (
                      $5::timestamptz IS NULL
                      OR (observed_at, id) < ($5, $6)
                  )
                ORDER BY observed_at DESC, id DESC
                LIMIT $7
                "#,
            )
            .bind(user.team_id)
            .bind(q_like)
            .bind(filters.cve_id)
            .bind(filters.source_label)
            .bind(cursor.map(|(ts, _)| ts))
            .bind(cursor.map(|(_, id)| id))
            .bind(fetch_limit)
            .fetch_all(&state.db)
            .await?;

            has_more = rows.len() as i64 > limit;
            let mut pg_out = Vec::with_capacity(rows.len().min(limit as usize));
            for r in rows.into_iter().take(limit as usize) {
                pg_out.push(FindingView {
                    id: r.try_get("id")?,
                    source_label: r.try_get("source_label")?,
                    observed_at: r.try_get("observed_at")?,
                    summary: r.try_get("summary")?,
                    source_reference: r.try_get("source_reference")?,
                    cve_id: r.try_get("cve_id")?,
                    created_by: r.try_get("created_by")?,
                    created_at: r.try_get("created_at")?,
                });
            }
            pg_out
        }
    };

    let next_cursor = if has_more {
        out.last()
            .map(|last| encode_finding_cursor(last.observed_at, last.id))
    } else {
        None
    };

    let mut resp = Json(out).into_response();
    if let Some(cur) = next_cursor {
        if let Ok(val) = HeaderValue::from_str(&cur) {
            resp.headers_mut()
                .insert(HeaderName::from_static("x-next-cursor"), val);
        }
    }
    Ok(resp)
}

pub async fn promote_ch_finding_tx(
    tx: &mut sqlx::PgConnection,
    team_id: Uuid,
    row: &ChFindingRow,
) -> Result<bool, ApiError> {
    if row.team_id != team_id {
        return Ok(false);
    }
    sqlx::query(
        r#"
        INSERT INTO findings (id, team_id, source_label, observed_at, summary, source_reference, cve_id, created_by, created_at)
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
        ON CONFLICT (id) DO NOTHING
        "#,
    )
    .bind(row.id)
    .bind(team_id)
    .bind(&row.source_label)
    .bind(row.observed_at)
    .bind(&row.summary)
    .bind(&row.source_reference)
    .bind(&row.cve_id)
    .bind(row.created_by)
    .bind(row.created_at)
    .execute(&mut *tx)
    .await?;

    let exists: bool =
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM findings WHERE id = $1 AND team_id = $2)")
            .bind(row.id)
            .bind(team_id)
            .fetch_one(&mut *tx)
            .await?;

    Ok(exists)
}

async fn link_finding(
    State(state): State<AppState>,
    AnalystCsrfUser(user): AnalystCsrfUser,
    ApiPath((case_id, finding_id)): ApiPath<(Uuid, Uuid)>,
) -> Result<Json<serde_json::Value>, ApiError> {
    // Check Postgres first; if absent and ClickHouse is enabled, fetch from ClickHouse BEFORE
    // acquiring the cases FOR UPDATE lock so no database locks are held across HTTP calls.
    let pg_has_finding: bool =
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM findings WHERE id = $1 AND team_id = $2)")
            .bind(finding_id)
            .bind(user.team_id)
            .fetch_one(&state.db)
            .await?;

    let ch_candidate = if !pg_has_finding {
        if let Some(ref ch) = state.clickhouse {
            match ch.fetch_finding_by_id(user.team_id, finding_id).await {
                Ok(opt) => opt.filter(|r| r.team_id == user.team_id),
                Err(err) => {
                    tracing::warn!(
                        error_category = err.category(),
                        "clickhouse finding lookup failed during case link"
                    );
                    None
                }
            }
        } else {
            None
        }
    } else {
        None
    };

    let mut tx = state.db.begin().await?;
    let status: String =
        sqlx::query_scalar("SELECT status FROM cases WHERE id = $1 AND team_id = $2 FOR UPDATE")
            .bind(case_id)
            .bind(user.team_id)
            .fetch_optional(&mut *tx)
            .await?
            .ok_or(ApiError::NotFound)?;

    if status != "open" {
        return Err(ApiError::Conflict("case_closed"));
    }

    let finding_exists: bool =
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM findings WHERE id = $1 AND team_id = $2)")
            .bind(finding_id)
            .bind(user.team_id)
            .fetch_one(&mut *tx)
            .await?;

    if !finding_exists {
        let promoted = match ch_candidate.as_ref() {
            Some(row) => promote_ch_finding_tx(&mut tx, user.team_id, row).await?,
            None => false,
        };
        if !promoted {
            return Err(ApiError::NotFound);
        }
    }

    let res = sqlx::query(
        r#"
        INSERT INTO case_findings (team_id, case_id, finding_id, linked_by, linked_at)
        VALUES ($1, $2, $3, $4, NOW())
        ON CONFLICT (case_id, finding_id) DO NOTHING
        "#,
    )
    .bind(user.team_id)
    .bind(case_id)
    .bind(finding_id)
    .bind(user.member_id)
    .execute(&mut *tx)
    .await?;

    let inserted = res.rows_affected() > 0;
    if inserted {
        let updated_at: DateTime<Utc> = sqlx::query_scalar(
            "UPDATE cases SET updated_at = NOW() WHERE id = $1 RETURNING updated_at",
        )
        .bind(case_id)
        .fetch_one(&mut *tx)
        .await?;

        let details = json!({ "finding_id": finding_id });
        insert_case_event_with_outbox_tx(
            &mut tx,
            user.team_id,
            case_id,
            user.member_id,
            None,
            "finding_linked",
            &details,
            Some(updated_at),
        )
        .await?;
    }

    tx.commit().await?;
    if inserted {
        try_flush_outbox_now(&state.db, state.clickhouse.as_ref()).await;
    }

    Ok(Json(json!({
        "case_id": case_id,
        "finding_id": finding_id,
        "linked": true
    })))
}

async fn detach_finding(
    State(state): State<AppState>,
    AnalystCsrfUser(user): AnalystCsrfUser,
    ApiPath((case_id, finding_id)): ApiPath<(Uuid, Uuid)>,
) -> Result<StatusCode, ApiError> {
    let mut tx = state.db.begin().await?;
    let status: String =
        sqlx::query_scalar("SELECT status FROM cases WHERE id = $1 AND team_id = $2 FOR UPDATE")
            .bind(case_id)
            .bind(user.team_id)
            .fetch_optional(&mut *tx)
            .await?
            .ok_or(ApiError::NotFound)?;

    if status != "open" {
        return Err(ApiError::Conflict("case_closed"));
    }

    let res = sqlx::query(
        "DELETE FROM case_findings WHERE team_id = $1 AND case_id = $2 AND finding_id = $3",
    )
    .bind(user.team_id)
    .bind(case_id)
    .bind(finding_id)
    .execute(&mut *tx)
    .await?;

    let deleted = res.rows_affected() > 0;
    if deleted {
        let updated_at: DateTime<Utc> = sqlx::query_scalar(
            "UPDATE cases SET updated_at = NOW() WHERE id = $1 RETURNING updated_at",
        )
        .bind(case_id)
        .fetch_one(&mut *tx)
        .await?;

        let details = json!({ "finding_id": finding_id });
        insert_case_event_with_outbox_tx(
            &mut tx,
            user.team_id,
            case_id,
            user.member_id,
            None,
            "finding_detached",
            &details,
            Some(updated_at),
        )
        .await?;
    }

    tx.commit().await?;
    if deleted {
        try_flush_outbox_now(&state.db, state.clickhouse.as_ref()).await;
    }

    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clamp_findings_limit_bounds() {
        assert_eq!(clamp_findings_limit(None), DEFAULT_FINDINGS_LIMIT);
        assert_eq!(clamp_findings_limit(Some(0)), 1);
        assert_eq!(clamp_findings_limit(Some(500)), MAX_FINDINGS_LIMIT);
    }

    #[test]
    fn escape_like_pattern_escapes_wildcards() {
        assert_eq!(
            escape_like_pattern(r"100% _test_\val"),
            r"100\% \_test\_\\val"
        );
    }

    #[test]
    fn findings_filters_validate_bounds_and_cve() {
        let valid = validate_findings_filters(&ListFindingsQuery {
            q: Some("  OpenSSH  ".into()),
            cve_id: Some("CVE-2024-6387".into()),
            source_label: Some("  SIEM  ".into()),
            cursor: None,
            limit: None,
        })
        .unwrap();
        assert_eq!(valid.q.as_deref(), Some("OpenSSH"));
        assert_eq!(valid.cve_id.as_deref(), Some("CVE-2024-6387"));
        assert_eq!(valid.source_label.as_deref(), Some("SIEM"));

        assert!(validate_findings_filters(&ListFindingsQuery {
            q: None,
            cve_id: Some("not-a-cve".into()),
            source_label: None,
            cursor: None,
            limit: None,
        })
        .is_err());

        assert!(validate_findings_filters(&ListFindingsQuery {
            q: Some("a".repeat(MAX_FINDINGS_SEARCH_Q_CHARS + 1)),
            cve_id: None,
            source_label: None,
            cursor: None,
            limit: None,
        })
        .is_err());
    }
}
