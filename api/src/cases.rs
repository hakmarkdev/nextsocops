use crate::auth::{AnalystCsrfUser, AuthUser, MemberRole};
use crate::clickhouse::ChFindingRow;
use crate::models::{
    compute_handoff_state, ApiError, ApiJson, ApiPath, ApiQuery, CaseDetailResponse,
    CaseEventView, CaseListItem, CaseStatus, FindingView, MemberSummary, Priority,
};
use crate::outbox::{
    enqueue_outbox_tx, finding_outbox_payload, insert_case_event_with_outbox_tx, OutboxTopic,
};
use crate::schemas::{
    decode_case_cursor, decode_finding_cursor, encode_case_cursor, encode_finding_cursor,
    is_valid_cve_id, BulkIngestFindingsRequest, CreateCaseRequest, CreateFindingRequest,
    UpdateAssigneeRequest, UpdateCaseRequest, MAX_FINDINGS_SEARCH_Q_CHARS, MAX_SOURCE_LABEL_CHARS,
};
use crate::AppState;
use axum::extract::State;
use axum::http::{HeaderName, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, patch, post, put};
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::Row;
use uuid::Uuid;

const DEFAULT_PAGE_LIMIT: i64 = 20;
const MAX_PAGE_LIMIT: i64 = 100;
const DEFAULT_FINDINGS_LIMIT: i64 = 100;
const MAX_FINDINGS_LIMIT: i64 = 200;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/cases", get(list_cases).post(create_case))
        .route("/api/cases/{id}", get(get_case).patch(update_case))
        .route("/api/cases/{id}/assignee", patch(update_assignee))
        .route("/api/findings", get(list_findings).post(create_finding))
        .route("/api/findings/ingest", post(bulk_ingest_findings))
        .route(
            "/api/cases/{id}/findings/{finding_id}",
            put(link_finding).delete(detach_finding),
        )
}

#[derive(Debug, Deserialize)]
pub struct ListCasesQuery {
    pub assignee: Option<String>,
    pub status: Option<String>,
    pub cursor: Option<String>,
    pub limit: Option<i64>,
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

#[derive(Debug, Serialize)]
pub struct ListCasesResponse {
    pub items: Vec<CaseListItem>,
    pub next_cursor: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AssigneeFilter {
    All,
    Unassigned,
    Member(Uuid),
}

impl AssigneeFilter {
    pub fn parse(raw: Option<&str>, me: Uuid) -> Result<Self, ApiError> {
        match raw.map(str::trim).filter(|s| !s.is_empty()) {
            None | Some("all") => Ok(AssigneeFilter::All),
            Some("me") => Ok(AssigneeFilter::Member(me)),
            Some("unassigned") => Ok(AssigneeFilter::Unassigned),
            Some(other) => {
                let id = Uuid::parse_str(other).map_err(|_| {
                    ApiError::Unprocessable("invalid assignee filter".to_string())
                })?;
                Ok(AssigneeFilter::Member(id))
            }
        }
    }
}

pub fn clamp_limit(limit: Option<i64>) -> i64 {
    limit.unwrap_or(DEFAULT_PAGE_LIMIT).clamp(1, MAX_PAGE_LIMIT)
}

pub fn clamp_findings_limit(limit: Option<i64>) -> i64 {
    limit
        .unwrap_or(DEFAULT_FINDINGS_LIMIT)
        .clamp(1, MAX_FINDINGS_LIMIT)
}

async fn list_cases(
    State(state): State<AppState>,
    user: AuthUser,
    ApiQuery(query): ApiQuery<ListCasesQuery>,
) -> Result<Json<ListCasesResponse>, ApiError> {
    let assignee_filter = AssigneeFilter::parse(query.assignee.as_deref(), user.member_id)?;
    let status_filter = match query
        .status
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        None => None,
        Some(s) => Some(
            CaseStatus::parse(s)
                .ok_or_else(|| ApiError::Unprocessable("invalid status filter".to_string()))?,
        ),
    };
    let cursor = match query.cursor.as_deref().filter(|s| !s.is_empty()) {
        None => None,
        Some(c) => Some(decode_case_cursor(c)?),
    };
    let limit = clamp_limit(query.limit);
    let fetch_limit = limit + 1;

    let (assignee_mode, assignee_uuid): (&str, Option<Uuid>) = match assignee_filter {
        AssigneeFilter::All => ("all", None),
        AssigneeFilter::Unassigned => ("unassigned", None),
        AssigneeFilter::Member(id) => ("member", Some(id)),
    };

    let rows = sqlx::query(
        r#"
        SELECT
            c.id,
            c.title,
            c.priority,
            c.status,
            c.created_by,
            c.current_assignee_id,
            m.display_name AS current_assignee_name,
            c.created_at,
            c.updated_at,
            hr.revision AS latest_revision,
            hr.recipient_id AS latest_recipient_id,
            hr.acknowledged_at AS latest_acknowledged_at
        FROM cases c
        LEFT JOIN members m ON m.id = c.current_assignee_id
        LEFT JOIN LATERAL (
            SELECT revision, recipient_id, acknowledged_at
            FROM handoff_revisions
            WHERE case_id = c.id
            ORDER BY revision DESC
            LIMIT 1
        ) hr ON TRUE
        WHERE c.team_id = $1
          AND ($2::text IS NULL OR c.status = $2)
          AND (
              $3 = 'all'
              OR ($3 = 'unassigned' AND c.current_assignee_id IS NULL)
              OR ($3 = 'member' AND c.current_assignee_id = $4)
          )
          AND (
              $5::timestamptz IS NULL
              OR (c.updated_at, c.id) < ($5, $6)
          )
        ORDER BY c.updated_at DESC, c.id DESC
        LIMIT $7
        "#,
    )
    .bind(user.team_id)
    .bind(status_filter.map(|s| s.as_str()))
    .bind(assignee_mode)
    .bind(assignee_uuid)
    .bind(cursor.map(|(ts, _)| ts))
    .bind(cursor.map(|(_, id)| id))
    .bind(fetch_limit)
    .fetch_all(&state.db)
    .await?;

    let mut items = Vec::with_capacity(rows.len().min(limit as usize));
    let has_more = rows.len() as i64 > limit;

    for row in rows.into_iter().take(limit as usize) {
        let priority_str: String = row.try_get("priority")?;
        let status_str: String = row.try_get("status")?;
        let current_assignee_id: Option<Uuid> = row.try_get("current_assignee_id")?;
        let latest_revision: Option<i32> = row.try_get("latest_revision")?;
        let latest_recipient_id: Option<Uuid> = row.try_get("latest_recipient_id")?;
        let latest_acknowledged_at: Option<DateTime<Utc>> = row.try_get("latest_acknowledged_at")?;

        let handoff_state = latest_recipient_id.map(|recip| {
            compute_handoff_state(recip, current_assignee_id, latest_acknowledged_at)
        });

        items.push(CaseListItem {
            id: row.try_get("id")?,
            title: row.try_get("title")?,
            priority: Priority::parse(&priority_str).ok_or(ApiError::Internal)?,
            status: CaseStatus::parse(&status_str).ok_or(ApiError::Internal)?,
            created_by: row.try_get("created_by")?,
            current_assignee_id,
            current_assignee_name: row.try_get("current_assignee_name")?,
            latest_revision,
            handoff_state,
            created_at: row.try_get("created_at")?,
            updated_at: row.try_get("updated_at")?,
        });
    }

    let next_cursor = if has_more {
        items
            .last()
            .map(|last| encode_case_cursor(last.updated_at, last.id))
    } else {
        None
    };

    Ok(Json(ListCasesResponse { items, next_cursor }))
}

async fn create_case(
    State(state): State<AppState>,
    AnalystCsrfUser(user): AnalystCsrfUser,
    ApiJson(body): ApiJson<CreateCaseRequest>,
) -> Result<(StatusCode, Json<CaseListItem>), ApiError> {
    let title = body.validate()?;

    let mut tx = state.db.begin().await?;
    let case_id = Uuid::new_v4();

    let ts_row = sqlx::query(
        r#"
        INSERT INTO cases (id, team_id, title, priority, status, created_by, created_at, updated_at)
        VALUES ($1, $2, $3, $4, 'open', $5, NOW(), NOW())
        RETURNING created_at, updated_at
        "#,
    )
    .bind(case_id)
    .bind(user.team_id)
    .bind(&title)
    .bind(body.priority.as_str())
    .bind(user.member_id)
    .fetch_one(&mut *tx)
    .await?;

    let created_at: DateTime<Utc> = ts_row.try_get("created_at")?;
    let updated_at: DateTime<Utc> = ts_row.try_get("updated_at")?;

    let created_details = json!({ "priority": body.priority.as_str() });
    insert_case_event_with_outbox_tx(
        &mut tx,
        user.team_id,
        case_id,
        user.member_id,
        None,
        "case_created",
        &created_details,
        Some(created_at),
    )
    .await?;

    tx.commit().await?;
    crate::outbox::try_flush_outbox_now(&state.db, state.clickhouse.as_ref()).await;

    Ok((
        StatusCode::CREATED,
        Json(CaseListItem {
            id: case_id,
            title,
            priority: body.priority,
            status: CaseStatus::Open,
            created_by: user.member_id,
            current_assignee_id: None,
            current_assignee_name: None,
            latest_revision: None,
            handoff_state: None,
            created_at,
            updated_at,
        }),
    ))
}

async fn get_case(
    State(state): State<AppState>,
    user: AuthUser,
    ApiPath(case_id): ApiPath<Uuid>,
) -> Result<Json<CaseDetailResponse>, ApiError> {
    let mut tx = state.db.begin().await?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
        .execute(&mut *tx)
        .await?;

    let row = sqlx::query(
        r#"
        SELECT
            c.id,
            c.title,
            c.priority,
            c.status,
            c.created_by,
            c.current_assignee_id,
            m.display_name AS current_assignee_name,
            c.created_at,
            c.updated_at
        FROM cases c
        LEFT JOIN members m ON m.id = c.current_assignee_id
        WHERE c.id = $1 AND c.team_id = $2
        "#,
    )
    .bind(case_id)
    .bind(user.team_id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(ApiError::NotFound)?;

    let finding_rows = sqlx::query(
        r#"
        SELECT
            f.id,
            f.source_label,
            f.observed_at,
            f.summary,
            f.source_reference,
            f.cve_id,
            f.created_by,
            f.created_at
        FROM case_findings cf
        INNER JOIN findings f ON f.id = cf.finding_id AND f.team_id = cf.team_id
        WHERE cf.case_id = $1 AND cf.team_id = $2
        ORDER BY f.observed_at DESC, f.id DESC
        "#,
    )
    .bind(case_id)
    .bind(user.team_id)
    .fetch_all(&mut *tx)
    .await?;

    let mut findings = Vec::with_capacity(finding_rows.len());
    for fr in finding_rows {
        findings.push(FindingView {
            id: fr.try_get("id")?,
            source_label: fr.try_get("source_label")?,
            observed_at: fr.try_get("observed_at")?,
            summary: fr.try_get("summary")?,
            source_reference: fr.try_get("source_reference")?,
            cve_id: fr.try_get("cve_id")?,
            created_by: fr.try_get("created_by")?,
            created_at: fr.try_get("created_at")?,
        });
    }

    let event_rows = sqlx::query(
        r#"
        SELECT
            e.id,
            e.actor_id,
            m.display_name AS actor_name,
            e.revision,
            e.event_type,
            e.details,
            e.created_at
        FROM case_events e
        INNER JOIN members m ON m.id = e.actor_id
        WHERE e.case_id = $1 AND e.team_id = $2
        ORDER BY e.created_at ASC, e.id ASC
        "#,
    )
    .bind(case_id)
    .bind(user.team_id)
    .fetch_all(&mut *tx)
    .await?;

    let mut events = Vec::with_capacity(event_rows.len());
    for er in event_rows {
        events.push(CaseEventView {
            id: er.try_get("id")?,
            actor_id: er.try_get("actor_id")?,
            actor_name: er.try_get("actor_name")?,
            revision: er.try_get("revision")?,
            event_type: er.try_get("event_type")?,
            details: er.try_get("details")?,
            created_at: er.try_get("created_at")?,
        });
    }

    let member_rows = sqlx::query(
        r#"
        SELECT id, display_name, role, active
        FROM members
        WHERE team_id = $1
        ORDER BY display_name ASC
        "#,
    )
    .bind(user.team_id)
    .fetch_all(&mut *tx)
    .await?;

    let mut team_members = Vec::with_capacity(member_rows.len());
    for mr in member_rows {
        let role_str: String = mr.try_get("role")?;
        team_members.push(MemberSummary {
            id: mr.try_get("id")?,
            display_name: mr.try_get("display_name")?,
            role: MemberRole::parse(&role_str).ok_or(ApiError::Internal)?,
            active: mr.try_get("active")?,
        });
    }

    tx.commit().await?;

    let priority_str: String = row.try_get("priority")?;
    let status_str: String = row.try_get("status")?;

    Ok(Json(CaseDetailResponse {
        id: row.try_get("id")?,
        title: row.try_get("title")?,
        priority: Priority::parse(&priority_str).ok_or(ApiError::Internal)?,
        status: CaseStatus::parse(&status_str).ok_or(ApiError::Internal)?,
        created_by: row.try_get("created_by")?,
        current_assignee_id: row.try_get("current_assignee_id")?,
        current_assignee_name: row.try_get("current_assignee_name")?,
        created_at: row.try_get("created_at")?,
        updated_at: row.try_get("updated_at")?,
        findings,
        events,
        team_members,
    }))
}

async fn update_case(
    State(state): State<AppState>,
    AnalystCsrfUser(user): AnalystCsrfUser,
    ApiPath(case_id): ApiPath<Uuid>,
    ApiJson(body): ApiJson<UpdateCaseRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let mut tx = state.db.begin().await?;
    let row = sqlx::query(
        r#"
        SELECT status, updated_at
        FROM cases
        WHERE id = $1 AND team_id = $2
        FOR UPDATE
        "#,
    )
    .bind(case_id)
    .bind(user.team_id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(ApiError::NotFound)?;

    let current_status: String = row.try_get("status")?;
    let existing_updated_at: DateTime<Utc> = row.try_get("updated_at")?;
    let target_status = body.status.as_str();

    let status_changed = current_status != target_status;
    let updated_at = if status_changed {
        let new_updated_at: DateTime<Utc> = sqlx::query_scalar(
            "UPDATE cases SET status = $1, updated_at = NOW() WHERE id = $2 RETURNING updated_at",
        )
        .bind(target_status)
        .bind(case_id)
        .fetch_one(&mut *tx)
        .await?;

        let event_type = match body.status {
            CaseStatus::Closed => "case_closed",
            CaseStatus::Open => "case_reopened",
        };
        insert_case_event_with_outbox_tx(
            &mut tx,
            user.team_id,
            case_id,
            user.member_id,
            None,
            event_type,
            &json!({}),
            Some(new_updated_at),
        )
        .await?;

        new_updated_at
    } else {
        existing_updated_at
    };

    tx.commit().await?;
    if status_changed {
        crate::outbox::try_flush_outbox_now(&state.db, state.clickhouse.as_ref()).await;
    }

    Ok(Json(json!({
        "id": case_id,
        "status": target_status,
        "updated_at": updated_at
    })))
}

async fn update_assignee(
    State(state): State<AppState>,
    AnalystCsrfUser(user): AnalystCsrfUser,
    ApiPath(case_id): ApiPath<Uuid>,
    ApiJson(body): ApiJson<UpdateAssigneeRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let mut tx = state.db.begin().await?;
    let row = sqlx::query(
        r#"
        SELECT status, current_assignee_id, updated_at
        FROM cases
        WHERE id = $1 AND team_id = $2
        FOR UPDATE
        "#,
    )
    .bind(case_id)
    .bind(user.team_id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(ApiError::NotFound)?;

    let status: String = row.try_get("status")?;
    if status != "open" {
        return Err(ApiError::Conflict("case_closed"));
    }

    let current_assignee_id: Option<Uuid> = row.try_get("current_assignee_id")?;
    let existing_updated_at: DateTime<Utc> = row.try_get("updated_at")?;
    if current_assignee_id != body.expected_assignee_id {
        return Err(ApiError::Conflict("assignee_conflict"));
    }

    // No-op: skip updating updated_at and skip emitting a bogus case_assigned event
    if current_assignee_id == body.assignee_id {
        tx.commit().await?;
        return Ok(Json(json!({
            "id": case_id,
            "current_assignee_id": current_assignee_id,
            "updated_at": existing_updated_at
        })));
    }

    if let Some(target_id) = body.assignee_id {
        let active: Option<bool> = sqlx::query_scalar(
            "SELECT active FROM members WHERE id = $1 AND team_id = $2 FOR SHARE",
        )
        .bind(target_id)
        .bind(user.team_id)
        .fetch_optional(&mut *tx)
        .await?;

        match active {
            Some(true) => {}
            _ => {
                return Err(ApiError::Unprocessable(
                    "assignee must be an active member of the same team".to_string(),
                ));
            }
        }
    }

    let updated_at: DateTime<Utc> = sqlx::query_scalar(
        "UPDATE cases SET current_assignee_id = $1, updated_at = NOW() WHERE id = $2 RETURNING updated_at",
    )
    .bind(body.assignee_id)
    .bind(case_id)
    .fetch_one(&mut *tx)
    .await?;

    let assign_details = json!({
        "previous_assignee_id": current_assignee_id,
        "assignee_id": body.assignee_id
    });
    insert_case_event_with_outbox_tx(
        &mut tx,
        user.team_id,
        case_id,
        user.member_id,
        None,
        "case_assigned",
        &assign_details,
        Some(updated_at),
    )
    .await?;

    tx.commit().await?;
    crate::outbox::try_flush_outbox_now(&state.db, state.clickhouse.as_ref()).await;

    Ok(Json(json!({
        "id": case_id,
        "current_assignee_id": body.assignee_id,
        "updated_at": updated_at
    })))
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
    crate::outbox::try_flush_outbox_now(&state.db, state.clickhouse.as_ref()).await;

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
    crate::outbox::try_flush_outbox_now(&state.db, state.clickhouse.as_ref()).await;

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

fn validate_findings_filters(
    query: &ListFindingsQuery,
) -> Result<(Option<String>, Option<String>, Option<String>), ApiError> {
    let q = match query
        .q
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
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

    Ok((q, cve_id, source_label))
}

async fn list_findings(
    State(state): State<AppState>,
    user: AuthUser,
    ApiQuery(query): ApiQuery<ListFindingsQuery>,
) -> Result<Response, ApiError> {
    let (q_filter, cve_filter, label_filter) = validate_findings_filters(&query)?;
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
                q_filter.as_deref(),
                cve_filter.as_deref(),
                label_filter.as_deref(),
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
            let q_like = q_filter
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
            .bind(cve_filter)
            .bind(label_filter)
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

    let exists: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM findings WHERE id = $1 AND team_id = $2)",
    )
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
    let pg_has_finding: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM findings WHERE id = $1 AND team_id = $2)",
    )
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
    let status: String = sqlx::query_scalar(
        "SELECT status FROM cases WHERE id = $1 AND team_id = $2 FOR UPDATE",
    )
    .bind(case_id)
    .bind(user.team_id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(ApiError::NotFound)?;

    if status != "open" {
        return Err(ApiError::Conflict("case_closed"));
    }

    let finding_exists: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM findings WHERE id = $1 AND team_id = $2)",
    )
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

    if res.rows_affected() > 0 {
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
    if res.rows_affected() > 0 {
        crate::outbox::try_flush_outbox_now(&state.db, state.clickhouse.as_ref()).await;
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
    let status: String = sqlx::query_scalar(
        "SELECT status FROM cases WHERE id = $1 AND team_id = $2 FOR UPDATE",
    )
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

    if res.rows_affected() > 0 {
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
    if res.rows_affected() > 0 {
        crate::outbox::try_flush_outbox_now(&state.db, state.clickhouse.as_ref()).await;
    }
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn assignee_filter_parsing() {
        let me = Uuid::new_v4();
        let other = Uuid::new_v4();

        assert_eq!(AssigneeFilter::parse(None, me).unwrap(), AssigneeFilter::All);
        assert_eq!(
            AssigneeFilter::parse(Some("all"), me).unwrap(),
            AssigneeFilter::All
        );
        assert_eq!(
            AssigneeFilter::parse(Some("me"), me).unwrap(),
            AssigneeFilter::Member(me)
        );
        assert_eq!(
            AssigneeFilter::parse(Some("unassigned"), me).unwrap(),
            AssigneeFilter::Unassigned
        );
        assert_eq!(
            AssigneeFilter::parse(Some(&other.to_string()), me).unwrap(),
            AssigneeFilter::Member(other)
        );
        assert!(AssigneeFilter::parse(Some("not-a-uuid"), me).is_err());
    }

    #[test]
    fn clamp_limit_bounds() {
        assert_eq!(clamp_limit(None), DEFAULT_PAGE_LIMIT);
        assert_eq!(clamp_limit(Some(0)), 1);
        assert_eq!(clamp_limit(Some(500)), MAX_PAGE_LIMIT);
        assert_eq!(clamp_limit(Some(35)), 35);

        assert_eq!(clamp_findings_limit(None), DEFAULT_FINDINGS_LIMIT);
        assert_eq!(clamp_findings_limit(Some(0)), 1);
        assert_eq!(clamp_findings_limit(Some(500)), MAX_FINDINGS_LIMIT);
    }
}
