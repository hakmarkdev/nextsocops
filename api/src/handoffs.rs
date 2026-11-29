use crate::auth::{AnalystCsrfUser, AuthUser, CsrfAuthUser};
use crate::cases::clamp_limit;
use crate::models::{
    compute_handoff_state, AcknowledgmentResponse, ApiError, ApiJson, ApiPath, ApiQuery,
    FindingView, HandoffCitationView, HandoffRevisionView,
};
use crate::schemas::{
    canonical_handoff_digest, CitationInput, PublishHandoffRequest, StoredHandoffPayload,
};
use crate::AppState;
use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::{get, put};
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::{PgConnection, Row};
use std::collections::{HashMap, HashSet};
use uuid::Uuid;

pub fn router() -> Router<AppState> {
    Router::new()
        .route(
            "/api/cases/{id}/handoff",
            get(get_current_handoff).post(publish_handoff),
        )
        .route("/api/cases/{id}/handoff/history", get(get_handoff_history))
        .route(
            "/api/cases/{id}/handoff/{revision}/acknowledgment",
            put(acknowledge_handoff),
        )
}

#[derive(Debug, Deserialize)]
pub struct HistoryQuery {
    pub before_revision: Option<i32>,
    pub limit: Option<i64>,
}

#[derive(Debug, Serialize)]
pub struct HandoffHistoryResponse {
    pub items: Vec<HandoffRevisionView>,
    pub next_before_revision: Option<i32>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum AckDecision {
    AlreadyAcknowledgedByActor,
    RecordNewReceipt,
}

/// Pure authorization and precedence evaluator for handoff acknowledgments.
pub fn evaluate_ack_rules(
    actor_id: Uuid,
    recipient_id: Uuid,
    acknowledged_by: Option<Uuid>,
    case_status: &str,
    current_assignee_id: Option<Uuid>,
    target_revision: i32,
    latest_revision: i32,
) -> Result<AckDecision, ApiError> {
    if acknowledged_by == Some(actor_id) {
        return Ok(AckDecision::AlreadyAcknowledgedByActor);
    }
    if recipient_id != actor_id {
        return Err(ApiError::Forbidden("not_addressed_recipient"));
    }
    if acknowledged_by.is_some() {
        return Err(ApiError::Conflict("already_acknowledged"));
    }
    if case_status != "open" {
        return Err(ApiError::Conflict("case_closed"));
    }
    if current_assignee_id != Some(actor_id) {
        return Err(ApiError::Conflict("recipient_changed"));
    }
    if target_revision != latest_revision {
        return Err(ApiError::Conflict("revision_superseded"));
    }
    Ok(AckDecision::RecordNewReceipt)
}

/// Resolves cited findings against currently linked case findings.
/// Detached or inaccessible findings are masked without leaking metadata while preserving observation text.
pub fn hydrate_citations(
    citations: &[CitationInput],
    linked_findings: &HashMap<Uuid, FindingView>,
) -> Vec<HandoffCitationView> {
    citations
        .iter()
        .map(|c| match linked_findings.get(&c.finding_id) {
            Some(f) => HandoffCitationView {
                finding_id: c.finding_id,
                observation: c.observation.clone(),
                available: true,
                source_label: Some(f.source_label.clone()),
                summary: Some(f.summary.clone()),
                source_reference: f.source_reference.clone(),
                cve_id: f.cve_id.clone(),
            },
            None => HandoffCitationView {
                finding_id: c.finding_id,
                observation: c.observation.clone(),
                available: false,
                source_label: None,
                summary: None,
                source_reference: None,
                cve_id: None,
            },
        })
        .collect()
}

async fn load_linked_findings_map(
    conn: &mut PgConnection,
    team_id: Uuid,
    case_id: Uuid,
) -> Result<HashMap<Uuid, FindingView>, ApiError> {
    let rows = sqlx::query(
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
        WHERE cf.team_id = $1 AND cf.case_id = $2
        "#,
    )
    .bind(team_id)
    .bind(case_id)
    .fetch_all(conn)
    .await?;

    let mut map = HashMap::with_capacity(rows.len());
    for r in rows {
        let id: Uuid = r.try_get("id")?;
        map.insert(
            id,
            FindingView {
                id,
                source_label: r.try_get("source_label")?,
                observed_at: r.try_get("observed_at")?,
                summary: r.try_get("summary")?,
                source_reference: r.try_get("source_reference")?,
                cve_id: r.try_get("cve_id")?,
                created_by: r.try_get("created_by")?,
                created_at: r.try_get("created_at")?,
            },
        );
    }
    Ok(map)
}

async fn load_revision_view(
    conn: &mut PgConnection,
    team_id: Uuid,
    case_id: Uuid,
    revision: i32,
    current_assignee_id: Option<Uuid>,
    linked_findings: &HashMap<Uuid, FindingView>,
) -> Result<HandoffRevisionView, ApiError> {
    let row = sqlx::query(
        r#"
        SELECT
            hr.case_id,
            hr.revision,
            hr.request_id,
            hr.author_id,
            ma.display_name AS author_name,
            hr.recipient_id,
            mr.display_name AS recipient_name,
            hr.published_at,
            hr.payload,
            hr.acknowledged_by,
            mack.display_name AS acknowledged_by_name,
            hr.acknowledged_at
        FROM handoff_revisions hr
        INNER JOIN members ma ON ma.id = hr.author_id
        INNER JOIN members mr ON mr.id = hr.recipient_id
        LEFT JOIN members mack ON mack.id = hr.acknowledged_by
        WHERE hr.team_id = $1 AND hr.case_id = $2 AND hr.revision = $3
        "#,
    )
    .bind(team_id)
    .bind(case_id)
    .bind(revision)
    .fetch_one(conn)
    .await?;

    row_to_revision_view(&row, current_assignee_id, linked_findings)
}

fn row_to_revision_view(
    row: &sqlx::postgres::PgRow,
    current_assignee_id: Option<Uuid>,
    linked_findings: &HashMap<Uuid, FindingView>,
) -> Result<HandoffRevisionView, ApiError> {
    let payload_val: serde_json::Value = row.try_get("payload")?;
    let payload: StoredHandoffPayload =
        serde_json::from_value(payload_val).map_err(|_| ApiError::Internal)?;

    let recipient_id: Uuid = row.try_get("recipient_id")?;
    let acknowledged_at: Option<DateTime<Utc>> = row.try_get("acknowledged_at")?;
    let state = compute_handoff_state(recipient_id, current_assignee_id, acknowledged_at);
    let citations = hydrate_citations(&payload.citations, linked_findings);

    Ok(HandoffRevisionView {
        case_id: row.try_get("case_id")?,
        revision: row.try_get("revision")?,
        request_id: row.try_get("request_id")?,
        author_id: row.try_get("author_id")?,
        author_name: row.try_get("author_name")?,
        recipient_id,
        recipient_name: row.try_get("recipient_name")?,
        published_at: row.try_get("published_at")?,
        assessment: payload.assessment,
        confidence_level: payload.confidence_level,
        confidence_rationale: payload.confidence_rationale,
        next_action: payload.next_action,
        open_questions: payload.open_questions,
        citations,
        acknowledged_by: row.try_get("acknowledged_by")?,
        acknowledged_by_name: row.try_get("acknowledged_by_name")?,
        acknowledged_at,
        state,
    })
}

async fn get_current_handoff(
    State(state): State<AppState>,
    user: AuthUser,
    ApiPath(case_id): ApiPath<Uuid>,
) -> Result<Json<Option<HandoffRevisionView>>, ApiError> {
    let mut tx = state.db.begin().await?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
        .execute(&mut *tx)
        .await?;

    let case_row = sqlx::query(
        "SELECT current_assignee_id FROM cases WHERE id = $1 AND team_id = $2",
    )
    .bind(case_id)
    .bind(user.team_id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(ApiError::NotFound)?;

    let current_assignee_id: Option<Uuid> = case_row.try_get("current_assignee_id")?;
    let latest_rev: Option<i32> = sqlx::query_scalar(
        "SELECT MAX(revision) FROM handoff_revisions WHERE team_id = $1 AND case_id = $2",
    )
    .bind(user.team_id)
    .bind(case_id)
    .fetch_one(&mut *tx)
    .await?;

    let Some(rev) = latest_rev else {
        tx.commit().await?;
        return Ok(Json(None));
    };

    let linked = load_linked_findings_map(&mut tx, user.team_id, case_id).await?;
    let view = load_revision_view(
        &mut tx,
        user.team_id,
        case_id,
        rev,
        current_assignee_id,
        &linked,
    )
    .await?;
    tx.commit().await?;
    Ok(Json(Some(view)))
}

async fn get_handoff_history(
    State(state): State<AppState>,
    user: AuthUser,
    ApiPath(case_id): ApiPath<Uuid>,
    ApiQuery(query): ApiQuery<HistoryQuery>,
) -> Result<Json<HandoffHistoryResponse>, ApiError> {
    let mut tx = state.db.begin().await?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
        .execute(&mut *tx)
        .await?;

    let case_row = sqlx::query(
        "SELECT current_assignee_id FROM cases WHERE id = $1 AND team_id = $2",
    )
    .bind(case_id)
    .bind(user.team_id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(ApiError::NotFound)?;
    let current_assignee_id: Option<Uuid> = case_row.try_get("current_assignee_id")?;

    let limit = clamp_limit(query.limit);
    let fetch_limit = limit + 1;

    let rows = sqlx::query(
        r#"
        SELECT
            hr.case_id,
            hr.revision,
            hr.request_id,
            hr.author_id,
            ma.display_name AS author_name,
            hr.recipient_id,
            mr.display_name AS recipient_name,
            hr.published_at,
            hr.payload,
            hr.acknowledged_by,
            mack.display_name AS acknowledged_by_name,
            hr.acknowledged_at
        FROM handoff_revisions hr
        INNER JOIN members ma ON ma.id = hr.author_id
        INNER JOIN members mr ON mr.id = hr.recipient_id
        LEFT JOIN members mack ON mack.id = hr.acknowledged_by
        WHERE hr.team_id = $1
          AND hr.case_id = $2
          AND ($3::int IS NULL OR hr.revision < $3)
        ORDER BY hr.revision DESC
        LIMIT $4
        "#,
    )
    .bind(user.team_id)
    .bind(case_id)
    .bind(query.before_revision)
    .bind(fetch_limit)
    .fetch_all(&mut *tx)
    .await?;

    let linked = load_linked_findings_map(&mut tx, user.team_id, case_id).await?;
    tx.commit().await?;

    let has_more = rows.len() as i64 > limit;

    let mut items = Vec::with_capacity(rows.len().min(limit as usize));
    for row in rows.into_iter().take(limit as usize) {
        items.push(row_to_revision_view(&row, current_assignee_id, &linked)?);
    }

    let next_before_revision = if has_more {
        items.last().map(|last| last.revision)
    } else {
        None
    };

    Ok(Json(HandoffHistoryResponse {
        items,
        next_before_revision,
    }))
}

async fn publish_handoff(
    State(state): State<AppState>,
    AnalystCsrfUser(user): AnalystCsrfUser,
    ApiPath(case_id): ApiPath<Uuid>,
    ApiJson(body): ApiJson<PublishHandoffRequest>,
) -> Result<(StatusCode, Json<HandoffRevisionView>), ApiError> {
    let payload = body.validate()?;
    let request_digest =
        canonical_handoff_digest(body.expected_revision, body.recipient_id, &payload);

    let mut tx = state.db.begin().await?;

    let case_row = sqlx::query(
        r#"
        SELECT status, current_assignee_id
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

    let status: String = case_row.try_get("status")?;
    let current_assignee_id: Option<Uuid> = case_row.try_get("current_assignee_id")?;

    // Check idempotent author retry BEFORE comparing expected_revision / recipient_id
    if let Some(existing) = sqlx::query(
        r#"
        SELECT revision, author_id, request_digest
        FROM handoff_revisions
        WHERE case_id = $1 AND request_id = $2
        "#,
    )
    .bind(case_id)
    .bind(body.request_id)
    .fetch_optional(&mut *tx)
    .await?
    {
        let existing_author: Uuid = existing.try_get("author_id")?;
        let existing_digest: String = existing.try_get("request_digest")?;
        let existing_rev: i32 = existing.try_get("revision")?;

        if existing_author == user.member_id && existing_digest == request_digest {
            let linked = load_linked_findings_map(&mut tx, user.team_id, case_id).await?;
            let view = load_revision_view(
                &mut tx,
                user.team_id,
                case_id,
                existing_rev,
                current_assignee_id,
                &linked,
            )
            .await?;
            tx.commit().await?;
            return Ok((StatusCode::OK, Json(view)));
        }
        return Err(ApiError::Conflict("request_id_conflict"));
    }

    if status != "open" {
        return Err(ApiError::Conflict("case_closed"));
    }

    let assignee_id = current_assignee_id.ok_or(ApiError::Conflict("case_unassigned"))?;

    let assignee_active: Option<bool> = sqlx::query_scalar(
        "SELECT active FROM members WHERE id = $1 AND team_id = $2 FOR SHARE",
    )
    .bind(assignee_id)
    .bind(user.team_id)
    .fetch_optional(&mut *tx)
    .await?;
    if assignee_active != Some(true) {
        return Err(ApiError::Conflict("assignee_inactive"));
    }

    if body.recipient_id != assignee_id {
        return Err(ApiError::Conflict("recipient_mismatch"));
    }

    let latest_rev: i32 = sqlx::query_scalar(
        "SELECT COALESCE(MAX(revision), 0) FROM handoff_revisions WHERE case_id = $1",
    )
    .bind(case_id)
    .fetch_one(&mut *tx)
    .await?;

    if latest_rev != body.expected_revision {
        return Err(ApiError::Conflict("stale_revision"));
    }

    let linked = load_linked_findings_map(&mut tx, user.team_id, case_id).await?;
    let linked_ids: HashSet<Uuid> = linked.keys().copied().collect();
    for c in &payload.citations {
        if !linked_ids.contains(&c.finding_id) {
            return Err(ApiError::Unprocessable(format!(
                "cited finding {} is not linked to this case",
                c.finding_id
            )));
        }
    }

    let next_rev = latest_rev + 1;
    let payload_json = serde_json::to_value(&payload).map_err(|_| ApiError::Internal)?;

    let published_at: DateTime<Utc> = sqlx::query_scalar(
        r#"
        INSERT INTO handoff_revisions (
            case_id, team_id, revision, request_id, request_digest,
            author_id, recipient_id, published_at, payload
        )
        VALUES ($1, $2, $3, $4, $5, $6, $7, NOW(), $8)
        RETURNING published_at
        "#,
    )
    .bind(case_id)
    .bind(user.team_id)
    .bind(next_rev)
    .bind(body.request_id)
    .bind(&request_digest)
    .bind(user.member_id)
    .bind(body.recipient_id)
    .bind(&payload_json)
    .fetch_one(&mut *tx)
    .await?;

    sqlx::query("UPDATE cases SET updated_at = $1 WHERE id = $2")
        .bind(published_at)
        .bind(case_id)
        .execute(&mut *tx)
        .await?;

    sqlx::query(
        r#"
        INSERT INTO case_events (id, team_id, case_id, actor_id, revision, event_type, details, created_at)
        VALUES ($1, $2, $3, $4, $5, 'handoff_published', $6, $7)
        "#,
    )
    .bind(Uuid::new_v4())
    .bind(user.team_id)
    .bind(case_id)
    .bind(user.member_id)
    .bind(next_rev)
    .bind(json!({ "recipient_id": body.recipient_id }))
    .bind(published_at)
    .execute(&mut *tx)
    .await?;

    let view = load_revision_view(
        &mut tx,
        user.team_id,
        case_id,
        next_rev,
        current_assignee_id,
        &linked,
    )
    .await?;

    tx.commit().await?;
    Ok((StatusCode::CREATED, Json(view)))
}

async fn acknowledge_handoff(
    State(state): State<AppState>,
    CsrfAuthUser(user): CsrfAuthUser,
    ApiPath((case_id, revision)): ApiPath<(Uuid, i32)>,
) -> Result<Json<AcknowledgmentResponse>, ApiError> {
    let mut tx = state.db.begin().await?;

    let case_row = sqlx::query(
        r#"
        SELECT status, current_assignee_id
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

    let status: String = case_row.try_get("status")?;
    let current_assignee_id: Option<Uuid> = case_row.try_get("current_assignee_id")?;

    let rev_row = sqlx::query(
        r#"
        SELECT recipient_id, acknowledged_by, acknowledged_at
        FROM handoff_revisions
        WHERE team_id = $1 AND case_id = $2 AND revision = $3
        "#,
    )
    .bind(user.team_id)
    .bind(case_id)
    .bind(revision)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(ApiError::NotFound)?;

    let recipient_id: Uuid = rev_row.try_get("recipient_id")?;
    let acknowledged_by: Option<Uuid> = rev_row.try_get("acknowledged_by")?;
    let acknowledged_at: Option<DateTime<Utc>> = rev_row.try_get("acknowledged_at")?;

    let latest_rev: i32 = sqlx::query_scalar(
        "SELECT COALESCE(MAX(revision), 0) FROM handoff_revisions WHERE case_id = $1",
    )
    .bind(case_id)
    .fetch_one(&mut *tx)
    .await?;

    match evaluate_ack_rules(
        user.member_id,
        recipient_id,
        acknowledged_by,
        &status,
        current_assignee_id,
        revision,
        latest_rev,
    )? {
        AckDecision::AlreadyAcknowledgedByActor => {
            tx.commit().await?;
            Ok(Json(AcknowledgmentResponse {
                case_id,
                revision,
                acknowledged_by: acknowledged_by.ok_or(ApiError::Internal)?,
                acknowledged_at: acknowledged_at.ok_or(ApiError::Internal)?,
            }))
        }
        AckDecision::RecordNewReceipt => {
            let stored_ack_at: DateTime<Utc> = sqlx::query_scalar(
                r#"
                UPDATE handoff_revisions
                SET acknowledged_by = $1, acknowledged_at = NOW()
                WHERE team_id = $2 AND case_id = $3 AND revision = $4 AND acknowledged_by IS NULL
                RETURNING acknowledged_at
                "#,
            )
            .bind(user.member_id)
            .bind(user.team_id)
            .bind(case_id)
            .bind(revision)
            .fetch_optional(&mut *tx)
            .await?
            .ok_or(ApiError::Conflict("already_acknowledged"))?;

            sqlx::query("UPDATE cases SET updated_at = $1 WHERE id = $2")
                .bind(stored_ack_at)
                .bind(case_id)
                .execute(&mut *tx)
                .await?;

            sqlx::query(
                r#"
                INSERT INTO case_events (id, team_id, case_id, actor_id, revision, event_type, details, created_at)
                VALUES ($1, $2, $3, $4, $5, 'handoff_acknowledged', '{}'::jsonb, $6)
                "#,
            )
            .bind(Uuid::new_v4())
            .bind(user.team_id)
            .bind(case_id)
            .bind(user.member_id)
            .bind(revision)
            .bind(stored_ack_at)
            .execute(&mut *tx)
            .await?;

            tx.commit().await?;
            Ok(Json(AcknowledgmentResponse {
                case_id,
                revision,
                acknowledged_by: user.member_id,
                acknowledged_at: stored_ack_at,
            }))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ack_precedence_covers_all_edge_cases() {
        let alice = Uuid::new_v4();
        let bob = Uuid::new_v4();
        let carol = Uuid::new_v4();

        // Happy path
        assert_eq!(
            evaluate_ack_rules(bob, bob, None, "open", Some(bob), 2, 2).unwrap(),
            AckDecision::RecordNewReceipt
        );

        // Existing receipt owner gets 200 even after superseded, reassigned, and closed
        assert_eq!(
            evaluate_ack_rules(bob, bob, Some(bob), "closed", Some(alice), 1, 3).unwrap(),
            AckDecision::AlreadyAcknowledgedByActor
        );

        // Non-recipient gets 403
        assert!(matches!(
            evaluate_ack_rules(alice, bob, None, "open", Some(bob), 1, 1),
            Err(ApiError::Forbidden("not_addressed_recipient"))
        ));

        // Defense-in-depth: if acknowledged_by is already set to someone else, reject with 409
        assert!(matches!(
            evaluate_ack_rules(bob, bob, Some(carol), "open", Some(bob), 1, 1),
            Err(ApiError::Conflict("already_acknowledged"))
        ));

        // Closed case gets 409
        assert!(matches!(
            evaluate_ack_rules(bob, bob, None, "closed", Some(bob), 1, 1),
            Err(ApiError::Conflict("case_closed"))
        ));

        // Reassigned case gets 409
        assert!(matches!(
            evaluate_ack_rules(bob, bob, None, "open", Some(alice), 1, 1),
            Err(ApiError::Conflict("recipient_changed"))
        ));

        // Superseded revision gets 409
        assert!(matches!(
            evaluate_ack_rules(bob, bob, None, "open", Some(bob), 1, 2),
            Err(ApiError::Conflict("revision_superseded"))
        ));
    }

    #[test]
    fn detached_citations_mask_metadata_but_preserve_observation() {
        let linked_id = Uuid::new_v4();
        let detached_id = Uuid::new_v4();
        let mut map = HashMap::new();
        map.insert(
            linked_id,
            FindingView {
                id: linked_id,
                source_label: "SIEM Alert".into(),
                observed_at: Utc::now(),
                summary: "Unusual sign-in".into(),
                source_reference: Some("EVT-101".into()),
                cve_id: None,
                created_by: Uuid::new_v4(),
                created_at: Utc::now(),
            },
        );

        let hydrated = hydrate_citations(
            &[
                CitationInput {
                    finding_id: linked_id,
                    observation: "Confirmed anomalous IP".into(),
                },
                CitationInput {
                    finding_id: detached_id,
                    observation: "Earlier observation before detach".into(),
                },
            ],
            &map,
        );

        assert_eq!(hydrated.len(), 2);
        assert!(hydrated[0].available);
        assert_eq!(hydrated[0].source_label.as_deref(), Some("SIEM Alert"));
        assert!(!hydrated[1].available);
        assert_eq!(hydrated[1].source_label, None);
        assert_eq!(hydrated[1].summary, None);
        assert_eq!(hydrated[1].source_reference, None);
        assert_eq!(
            hydrated[1].observation,
            "Earlier observation before detach"
        );
    }
}
