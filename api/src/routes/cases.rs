use crate::auth::{AnalystCsrfUser, AuthUser, MemberRole};
use crate::domain::{
    compute_handoff_state, decode_case_cursor, encode_case_cursor, CaseDetailResponse,
    CaseEventView, CaseListItem, CaseStatus, CreateCaseRequest, FindingView, MemberSummary,
    Priority, UpdateAssigneeRequest, UpdateCaseRequest,
};
use crate::error::ApiError;
use crate::extractors::{ApiJson, ApiPath, ApiQuery};
use crate::routes::clamp_limit;
use crate::storage::outbox::{insert_case_event_with_outbox_tx, try_flush_outbox_now};
use crate::AppState;
use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::{get, patch};
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::Row;
use uuid::Uuid;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/cases", get(list_cases).post(create_case))
        .route("/api/cases/{id}", get(get_case).patch(update_case))
        .route("/api/cases/{id}/assignee", patch(update_assignee))
}

#[derive(Debug, Deserialize)]
pub struct ListCasesQuery {
    pub assignee: Option<String>,
    pub status: Option<String>,
    pub cursor: Option<String>,
    pub limit: Option<i64>,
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
                let id = Uuid::parse_str(other)
                    .map_err(|_| ApiError::Unprocessable("invalid assignee filter".to_string()))?;
                Ok(AssigneeFilter::Member(id))
            }
        }
    }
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
        let latest_acknowledged_at: Option<DateTime<Utc>> =
            row.try_get("latest_acknowledged_at")?;

        let handoff_state = latest_recipient_id
            .map(|recip| compute_handoff_state(recip, current_assignee_id, latest_acknowledged_at));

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
    try_flush_outbox_now(&state.db, state.clickhouse.as_ref()).await;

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
    let changed = current_status != target_status;

    let updated_at = if changed {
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
    if changed {
        try_flush_outbox_now(&state.db, state.clickhouse.as_ref()).await;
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
    try_flush_outbox_now(&state.db, state.clickhouse.as_ref()).await;

    Ok(Json(json!({
        "id": case_id,
        "current_assignee_id": body.assignee_id,
        "updated_at": updated_at
    })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn assignee_filter_parsing() {
        let me = Uuid::new_v4();
        let other = Uuid::new_v4();

        assert_eq!(
            AssigneeFilter::parse(None, me).unwrap(),
            AssigneeFilter::All
        );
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
}
