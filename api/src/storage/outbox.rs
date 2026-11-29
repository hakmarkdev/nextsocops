use crate::error::{sanitize_sqlx_error, ParseEnumError};
use crate::storage::clickhouse::{
    ChCaseEventRow, ChFindingRow, ChInvestigationMetricRow, ChSourceRow, ClickHouseClient,
    ClickHouseError,
};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::postgres::PgListener;
use sqlx::{PgConnection, PgPool, Row};
use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;
use std::time::Duration;
use uuid::Uuid;

pub const OUTBOX_NOTIFY_CHANNEL: &str = "clickhouse_outbox";
pub const DEFAULT_OUTBOX_BATCH_SIZE: i64 = 200;
const VISIBILITY_TIMEOUT_SECS: i64 = 30;
const MAX_BACKOFF_SECS: i64 = 300;
const RELAY_POLL_INTERVAL: Duration = Duration::from_secs(2);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Ord, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OutboxTopic {
    Finding,
    CaseEvent,
    InvestigationSource,
    InvestigationMetric,
}

impl OutboxTopic {
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            OutboxTopic::Finding => "finding",
            OutboxTopic::CaseEvent => "case_event",
            OutboxTopic::InvestigationSource => "investigation_source",
            OutboxTopic::InvestigationMetric => "investigation_metric",
        }
    }

    #[must_use]
    pub const fn table_name(&self) -> &'static str {
        match self {
            OutboxTopic::Finding => "findings",
            OutboxTopic::CaseEvent => "case_events",
            OutboxTopic::InvestigationSource => "investigation_sources",
            OutboxTopic::InvestigationMetric => "investigation_metrics",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        raw.parse().ok()
    }
}

impl fmt::Display for OutboxTopic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for OutboxTopic {
    type Err = ParseEnumError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim() {
            "finding" => Ok(OutboxTopic::Finding),
            "case_event" => Ok(OutboxTopic::CaseEvent),
            "investigation_source" => Ok(OutboxTopic::InvestigationSource),
            "investigation_metric" => Ok(OutboxTopic::InvestigationMetric),
            other => Err(ParseEnumError {
                kind: "outbox_topic",
                value: other.to_string(),
            }),
        }
    }
}

/// Sanitized error type returned by ClickHouse outbox relay operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum OutboxError {
    #[error("outbox_begin:{0}")]
    Begin(&'static str),
    #[error("outbox_claim:{0}")]
    Claim(&'static str),
    #[error("outbox_claim_commit:{0}")]
    ClaimCommit(&'static str),
    #[error("outbox_decode:{0}")]
    Decode(&'static str),
    #[error("outbox_delete:{0}")]
    Delete(&'static str),
    #[error("clickhouse:http_{0}")]
    ClickHouseHttp(u16),
    #[error("clickhouse:{0}")]
    ClickHouse(&'static str),
}

impl OutboxError {
    #[must_use]
    pub fn from_clickhouse(err: &ClickHouseError) -> Self {
        match err {
            ClickHouseError::HttpStatus(code) => Self::ClickHouseHttp(*code),
            _ => Self::ClickHouse(err.category()),
        }
    }
}

#[derive(Debug, Clone)]
pub struct ClaimedOutboxRow {
    pub seq: i64,
    pub topic: OutboxTopic,
    pub payload: Value,
    pub attempts: i32,
}

pub fn finding_outbox_payload(row: &ChFindingRow) -> Value {
    serde_json::to_value(row).expect("serializable ChFindingRow")
}

pub fn case_event_outbox_payload(row: &ChCaseEventRow) -> Value {
    serde_json::to_value(row).expect("serializable ChCaseEventRow")
}

pub fn source_outbox_payload(row: &ChSourceRow) -> Value {
    serde_json::to_value(row).expect("serializable ChSourceRow")
}

pub fn metric_outbox_payload(row: &ChInvestigationMetricRow) -> Value {
    serde_json::to_value(row).expect("serializable ChInvestigationMetricRow")
}

#[must_use]
pub fn compute_backoff_secs(attempts: i32) -> i64 {
    let exp = attempts.clamp(1, 10) as u32;
    2_i64.saturating_pow(exp).min(MAX_BACKOFF_SECS)
}

#[must_use]
pub fn sanitize_outbox_error(err: &ClickHouseError) -> String {
    OutboxError::from_clickhouse(err).to_string()
}

pub fn group_rows_by_topic(
    rows: Vec<ClaimedOutboxRow>,
) -> BTreeMap<OutboxTopic, Vec<ClaimedOutboxRow>> {
    let mut grouped: BTreeMap<OutboxTopic, Vec<ClaimedOutboxRow>> = BTreeMap::new();
    for row in rows {
        grouped.entry(row.topic).or_default().push(row);
    }
    grouped
}

/// Enqueues a ClickHouse replication record inside an open PostgreSQL transaction
/// and signals `pg_notify('clickhouse_outbox', ...)` on commit.
pub async fn enqueue_outbox_tx(
    tx: &mut PgConnection,
    topic: OutboxTopic,
    team_id: Uuid,
    entity_id: Uuid,
    payload: &Value,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        r#"
        INSERT INTO clickhouse_outbox (topic, team_id, entity_id, payload)
        VALUES ($1, $2, $3, $4)
        "#,
    )
    .bind(topic.as_str())
    .bind(team_id)
    .bind(entity_id)
    .bind(payload)
    .execute(&mut *tx)
    .await?;

    sqlx::query("SELECT pg_notify($1, $2)")
        .bind(OUTBOX_NOTIFY_CHANNEL)
        .bind(topic.as_str())
        .execute(&mut *tx)
        .await?;

    Ok(())
}

/// Inserts a row into `case_events` and atomically enqueues its `case_event` ClickHouse outbox
/// record in the same PostgreSQL transaction so timestamps and details stay identical.
#[allow(clippy::too_many_arguments)]
pub async fn insert_case_event_with_outbox_tx(
    tx: &mut PgConnection,
    team_id: Uuid,
    case_id: Uuid,
    actor_id: Uuid,
    revision: Option<i32>,
    event_type: &str,
    details: &Value,
    created_at: Option<chrono::DateTime<chrono::Utc>>,
) -> Result<Uuid, sqlx::Error> {
    let event_id = Uuid::new_v4();
    let stored_created_at: chrono::DateTime<chrono::Utc> = sqlx::query_scalar(
        r#"
        INSERT INTO case_events (id, team_id, case_id, actor_id, revision, event_type, details, created_at)
        VALUES ($1, $2, $3, $4, $5, $6, $7, COALESCE($8, NOW()))
        RETURNING created_at
        "#,
    )
    .bind(event_id)
    .bind(team_id)
    .bind(case_id)
    .bind(actor_id)
    .bind(revision)
    .bind(event_type)
    .bind(details)
    .bind(created_at)
    .fetch_one(&mut *tx)
    .await?;

    enqueue_outbox_tx(
        tx,
        OutboxTopic::CaseEvent,
        team_id,
        event_id,
        &case_event_outbox_payload(&ChCaseEventRow {
            team_id,
            case_id,
            created_at: stored_created_at,
            id: event_id,
            actor_id,
            revision,
            event_type: event_type.to_string(),
            details: details.to_string(),
        }),
    )
    .await?;

    Ok(event_id)
}

const TOPIC_FLUSH_ORDER: [OutboxTopic; 4] = [
    OutboxTopic::Finding,
    OutboxTopic::CaseEvent,
    OutboxTopic::InvestigationSource,
    OutboxTopic::InvestigationMetric,
];

/// Claims a batch of due outbox rows under `FOR UPDATE SKIP LOCKED` with a 30s visibility timeout,
/// releases the PostgreSQL transaction before performing ClickHouse HTTP writes, and deletes
/// succeeded rows or schedules exponential backoff on failure.
pub async fn flush_outbox_batch(
    pool: &PgPool,
    ch: &ClickHouseClient,
    batch_size: i64,
) -> Result<usize, OutboxError> {
    let clamped_batch = batch_size.clamp(1, 1000);
    let mut tx = pool
        .begin()
        .await
        .map_err(|e| OutboxError::Begin(sanitize_sqlx_error(&e).0))?;

    let rows = sqlx::query(
        r#"
        WITH due AS (
            SELECT seq
            FROM clickhouse_outbox
            WHERE next_attempt_at <= NOW()
            ORDER BY next_attempt_at ASC, seq ASC
            LIMIT $1
            FOR UPDATE SKIP LOCKED
        )
        UPDATE clickhouse_outbox o
        SET next_attempt_at = NOW() + make_interval(secs => $2)
        FROM due
        WHERE o.seq = due.seq
        RETURNING o.seq, o.topic, o.payload, o.attempts
        "#,
    )
    .bind(clamped_batch)
    .bind(VISIBILITY_TIMEOUT_SECS as f64)
    .fetch_all(&mut *tx)
    .await
    .map_err(|e| OutboxError::Claim(sanitize_sqlx_error(&e).0))?;

    tx.commit()
        .await
        .map_err(|e| OutboxError::ClaimCommit(sanitize_sqlx_error(&e).0))?;

    if rows.is_empty() {
        return Ok(0);
    }

    let mut claimed = Vec::with_capacity(rows.len());
    let mut invalid_topic_rows: Vec<(i64, i32)> = Vec::new();
    for r in rows {
        let seq: i64 = r
            .try_get("seq")
            .map_err(|e| OutboxError::Decode(sanitize_sqlx_error(&e).0))?;
        let topic_str: String = r
            .try_get("topic")
            .map_err(|e| OutboxError::Decode(sanitize_sqlx_error(&e).0))?;
        let payload: Value = r
            .try_get("payload")
            .map_err(|e| OutboxError::Decode(sanitize_sqlx_error(&e).0))?;
        let attempts: i32 = r
            .try_get("attempts")
            .map_err(|e| OutboxError::Decode(sanitize_sqlx_error(&e).0))?;

        match OutboxTopic::parse(&topic_str) {
            Some(topic) => claimed.push(ClaimedOutboxRow {
                seq,
                topic,
                payload,
                attempts,
            }),
            None => invalid_topic_rows.push((seq, attempts)),
        }
    }

    for (seq, attempts) in invalid_topic_rows {
        mark_row_failed(pool, seq, attempts, "invalid_outbox_topic").await;
    }

    let grouped = group_rows_by_topic(claimed);
    flush_claimed_grouped(Some(pool), ch, grouped).await
}

/// Flushes a grouped batch of claimed outbox rows deterministically by topic, isolating
/// per-topic ClickHouse failures so healthy topics still succeed.
pub async fn flush_claimed_grouped(
    pool: Option<&PgPool>,
    ch: &ClickHouseClient,
    mut grouped: BTreeMap<OutboxTopic, Vec<ClaimedOutboxRow>>,
) -> Result<usize, OutboxError> {
    let mut total_flushed = 0usize;
    let mut first_err: Option<OutboxError> = None;

    for topic in TOPIC_FLUSH_ORDER {
        let Some(entries) = grouped.remove(&topic) else {
            continue;
        };
        if entries.is_empty() {
            continue;
        }
        let res = match topic {
            OutboxTopic::Finding => {
                flush_typed_topic::<ChFindingRow>(pool, ch, topic, entries).await
            }
            OutboxTopic::CaseEvent => {
                flush_typed_topic::<ChCaseEventRow>(pool, ch, topic, entries).await
            }
            OutboxTopic::InvestigationSource => {
                flush_typed_topic::<ChSourceRow>(pool, ch, topic, entries).await
            }
            OutboxTopic::InvestigationMetric => {
                flush_typed_topic::<ChInvestigationMetricRow>(pool, ch, topic, entries).await
            }
        };
        match res {
            Ok(flushed) => total_flushed += flushed,
            Err(err) => {
                first_err.get_or_insert(err);
            }
        }
    }

    if let Some(err) = first_err {
        if total_flushed == 0 {
            return Err(err);
        }
        tracing::warn!(
            error = %err,
            total_flushed,
            "partial outbox flush succeeded; failed topic queued for retry"
        );
    }

    Ok(total_flushed)
}

/// Best-effort immediate outbox flush after committing a PostgreSQL transaction.
pub async fn try_flush_outbox_now(pool: &PgPool, ch: Option<&ClickHouseClient>) {
    let Some(ch) = ch else {
        return;
    };
    if let Err(err) = flush_outbox_batch(pool, ch, 50).await {
        tracing::warn!(error = %err, "immediate clickhouse outbox flush failed; background relay will retry");
    }
}

async fn flush_typed_topic<T>(
    pool: Option<&PgPool>,
    ch: &ClickHouseClient,
    topic: OutboxTopic,
    entries: Vec<ClaimedOutboxRow>,
) -> Result<usize, OutboxError>
where
    T: Serialize + DeserializeOwned,
{
    let mut valid_seqs = Vec::with_capacity(entries.len());
    let mut valid_attempts = Vec::with_capacity(entries.len());
    let mut typed_rows = Vec::with_capacity(entries.len());

    for entry in entries {
        match serde_json::from_value::<T>(entry.payload) {
            Ok(row) => {
                valid_seqs.push(entry.seq);
                valid_attempts.push(entry.attempts);
                typed_rows.push(row);
            }
            Err(_) => {
                if let Some(pool) = pool {
                    mark_row_failed(pool, entry.seq, entry.attempts, "invalid_outbox_payload")
                        .await;
                }
            }
        }
    }

    if typed_rows.is_empty() {
        return Ok(0);
    }

    match ch
        .insert_json_each_row(topic.table_name(), &typed_rows)
        .await
    {
        Ok(()) => {
            if let Some(pool) = pool {
                sqlx::query("DELETE FROM clickhouse_outbox WHERE seq = ANY($1)")
                    .bind(&valid_seqs)
                    .execute(pool)
                    .await
                    .map_err(|e| OutboxError::Delete(sanitize_sqlx_error(&e).0))?;
            }
            Ok(valid_seqs.len())
        }
        Err(err) => {
            let outbox_err = OutboxError::from_clickhouse(&err);
            let reason = outbox_err.to_string();
            if let Some(pool) = pool {
                for (seq, attempts) in valid_seqs.into_iter().zip(valid_attempts.into_iter()) {
                    mark_row_failed(pool, seq, attempts, &reason).await;
                }
            }
            Err(outbox_err)
        }
    }
}

async fn mark_row_failed(pool: &PgPool, seq: i64, prev_attempts: i32, reason: &str) {
    let next_attempts = prev_attempts.saturating_add(1);
    let backoff_secs = compute_backoff_secs(next_attempts) as f64;
    let _ = sqlx::query(
        r#"
        UPDATE clickhouse_outbox
        SET attempts = $1,
            last_error = $2,
            next_attempt_at = NOW() + make_interval(secs => $3)
        WHERE seq = $4
        "#,
    )
    .bind(next_attempts)
    .bind(reason)
    .bind(backoff_secs)
    .bind(seq)
    .execute(pool)
    .await;
}

/// Independent background relay loop draining `clickhouse_outbox` into ClickHouse.
pub async fn run_outbox_relay_loop(pool: PgPool, ch: ClickHouseClient) {
    tracing::info!(database = %ch.database(), "clickhouse outbox relay loop started");
    let mut listener = connect_outbox_listener(&pool).await;

    loop {
        loop {
            match flush_outbox_batch(&pool, &ch, DEFAULT_OUTBOX_BATCH_SIZE).await {
                Ok(n) if n >= DEFAULT_OUTBOX_BATCH_SIZE as usize => continue,
                Ok(_) => break,
                Err(err) => {
                    tracing::warn!(error = %err, "clickhouse outbox batch flush failed; backing off");
                    break;
                }
            }
        }

        if let Some(ref mut pg_listener) = listener {
            match tokio::time::timeout(RELAY_POLL_INTERVAL, pg_listener.recv()).await {
                Ok(Ok(_)) => {}
                Ok(Err(err)) => {
                    tracing::warn!(error = %err, "outbox pg listener disconnected; will reconnect");
                    listener = None;
                }
                Err(_) => {}
            }
        } else {
            tokio::time::sleep(RELAY_POLL_INTERVAL).await;
            listener = connect_outbox_listener(&pool).await;
        }
    }
}

async fn connect_outbox_listener(pool: &PgPool) -> Option<PgListener> {
    match PgListener::connect_with(pool).await {
        Ok(mut l) => match l.listen(OUTBOX_NOTIFY_CHANNEL).await {
            Ok(()) => Some(l),
            Err(err) => {
                tracing::warn!(error = %err, "failed to LISTEN on outbox channel");
                None
            }
        },
        Err(err) => {
            tracing::warn!(error = %err, "failed to connect outbox pg listener; using poll fallback");
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::extract::Query;
    use axum::http::StatusCode;
    use axum::routing::post;
    use axum::Router;
    use chrono::Utc;
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};
    use tokio::net::TcpListener;

    #[test]
    fn backoff_exponential_caps_at_300_seconds() {
        assert_eq!(compute_backoff_secs(0), 2);
        assert_eq!(compute_backoff_secs(1), 2);
        assert_eq!(compute_backoff_secs(2), 4);
        assert_eq!(compute_backoff_secs(3), 8);
        assert_eq!(compute_backoff_secs(5), 32);
        assert_eq!(compute_backoff_secs(8), 256);
        assert_eq!(compute_backoff_secs(9), 300);
        assert_eq!(compute_backoff_secs(50), 300);
    }

    #[test]
    fn error_sanitization_never_leaks_urls_or_secrets() {
        assert_eq!(
            sanitize_outbox_error(&ClickHouseError::HttpStatus(503)),
            "clickhouse:http_503"
        );
        assert_eq!(
            sanitize_outbox_error(&ClickHouseError::RequestFailed("timeout")),
            "clickhouse:timeout"
        );
        assert_eq!(
            sanitize_outbox_error(&ClickHouseError::RequestFailed("connect")),
            "clickhouse:connect"
        );
    }

    #[tokio::test]
    async fn groups_rows_by_topic_and_flushes_all_4_topics_to_mock_clickhouse() {
        let team_id = Uuid::new_v4();
        let now = Utc::now();

        let finding = ChFindingRow {
            team_id,
            id: Uuid::new_v4(),
            source_label: "SIEM".into(),
            observed_at: now,
            summary: "Test finding".into(),
            source_reference: None,
            cve_id: Some("CVE-2024-6387".into()),
            created_by: Uuid::new_v4(),
            created_at: now,
        };
        let event = ChCaseEventRow {
            team_id,
            case_id: Uuid::new_v4(),
            created_at: now,
            id: Uuid::new_v4(),
            actor_id: Uuid::new_v4(),
            revision: Some(1),
            event_type: "handoff_published".into(),
            details: r#"{"recipient_id":"x"}"#.into(),
        };
        let source = ChSourceRow {
            team_id,
            run_id: Uuid::new_v4(),
            source_id: "V1".into(),
            url: "https://nvd.nist.gov/vuln/detail/CVE-2024-6387".into(),
            title: "NVD".into(),
            excerpt: "Details".into(),
            retrieved_at: now,
            advisory_class: "nvd_cve".into(),
        };
        let metric = ChInvestigationMetricRow {
            team_id,
            run_id: Uuid::new_v4(),
            case_id: Uuid::new_v4(),
            status: "complete".into(),
            review_recommendation: Some("show_draft".into()),
            kev_status: "listed".into(),
            applicability: Some("affected".into()),
            source_count: 2,
            duration_ms: 1450,
            model_version: Some("nextsocops-4b".into()),
            finished_at: now,
        };

        let p_finding = finding_outbox_payload(&finding);
        let p_event = case_event_outbox_payload(&event);
        let p_source = source_outbox_payload(&source);
        let p_metric = metric_outbox_payload(&metric);

        let grouped = group_rows_by_topic(vec![
            ClaimedOutboxRow {
                seq: 1,
                topic: OutboxTopic::Finding,
                payload: p_finding.clone(),
                attempts: 0,
            },
            ClaimedOutboxRow {
                seq: 2,
                topic: OutboxTopic::CaseEvent,
                payload: p_event.clone(),
                attempts: 0,
            },
            ClaimedOutboxRow {
                seq: 3,
                topic: OutboxTopic::InvestigationSource,
                payload: p_source.clone(),
                attempts: 0,
            },
            ClaimedOutboxRow {
                seq: 4,
                topic: OutboxTopic::InvestigationMetric,
                payload: p_metric.clone(),
                attempts: 0,
            },
            ClaimedOutboxRow {
                seq: 5,
                topic: OutboxTopic::Finding,
                payload: p_finding,
                attempts: 0,
            },
        ]);

        assert_eq!(grouped.get(&OutboxTopic::Finding).unwrap().len(), 2);
        assert_eq!(grouped.get(&OutboxTopic::CaseEvent).unwrap().len(), 1);
        assert_eq!(
            grouped
                .get(&OutboxTopic::InvestigationSource)
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            grouped
                .get(&OutboxTopic::InvestigationMetric)
                .unwrap()
                .len(),
            1
        );

        let recorded: Arc<Mutex<Vec<(String, usize)>>> = Arc::new(Mutex::new(Vec::new()));
        let app = Router::new().route(
            "/",
            post({
                let recorded = recorded.clone();
                move |Query(q): Query<HashMap<String, String>>, body: String| {
                    let recorded = recorded.clone();
                    async move {
                        let sql = q.get("query").cloned().unwrap_or_default();
                        let line_count = body.lines().filter(|l| !l.trim().is_empty()).count();
                        recorded.lock().unwrap().push((sql, line_count));
                        StatusCode::OK
                    }
                }
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let ch = ClickHouseClient::new(&format!("http://{addr}"), "nextsocops", "nextsocops", None)
            .unwrap();

        for (topic, entries) in grouped {
            match topic {
                OutboxTopic::Finding => {
                    let rows: Vec<ChFindingRow> = entries
                        .into_iter()
                        .map(|e| serde_json::from_value(e.payload).unwrap())
                        .collect();
                    ch.insert_json_each_row(topic.table_name(), &rows)
                        .await
                        .unwrap();
                }
                OutboxTopic::CaseEvent => {
                    let rows: Vec<ChCaseEventRow> = entries
                        .into_iter()
                        .map(|e| serde_json::from_value(e.payload).unwrap())
                        .collect();
                    ch.insert_json_each_row(topic.table_name(), &rows)
                        .await
                        .unwrap();
                }
                OutboxTopic::InvestigationSource => {
                    let rows: Vec<ChSourceRow> = entries
                        .into_iter()
                        .map(|e| serde_json::from_value(e.payload).unwrap())
                        .collect();
                    ch.insert_json_each_row(topic.table_name(), &rows)
                        .await
                        .unwrap();
                }
                OutboxTopic::InvestigationMetric => {
                    let rows: Vec<ChInvestigationMetricRow> = entries
                        .into_iter()
                        .map(|e| serde_json::from_value(e.payload).unwrap())
                        .collect();
                    ch.insert_json_each_row(topic.table_name(), &rows)
                        .await
                        .unwrap();
                }
            }
        }

        let calls = recorded.lock().unwrap();
        assert_eq!(calls.len(), 4);
        assert_eq!(
            calls[0],
            ("INSERT INTO findings FORMAT JSONEachRow".to_string(), 2)
        );
        assert_eq!(
            calls[1],
            ("INSERT INTO case_events FORMAT JSONEachRow".to_string(), 1)
        );
        assert_eq!(
            calls[2],
            (
                "INSERT INTO investigation_sources FORMAT JSONEachRow".to_string(),
                1
            )
        );
        assert_eq!(
            calls[3],
            (
                "INSERT INTO investigation_metrics FORMAT JSONEachRow".to_string(),
                1
            )
        );
    }

    #[tokio::test]
    async fn partial_topic_failure_still_flushes_healthy_topics() {
        let team_id = Uuid::new_v4();
        let now = Utc::now();

        let finding = ChFindingRow {
            team_id,
            id: Uuid::new_v4(),
            source_label: "SIEM".into(),
            observed_at: now,
            summary: "Failing finding batch".into(),
            source_reference: None,
            cve_id: Some("CVE-2024-6387".into()),
            created_by: Uuid::new_v4(),
            created_at: now,
        };
        let event = ChCaseEventRow {
            team_id,
            case_id: Uuid::new_v4(),
            created_at: now,
            id: Uuid::new_v4(),
            actor_id: Uuid::new_v4(),
            revision: Some(1),
            event_type: "case_created".into(),
            details: r#"{"priority":"high"}"#.into(),
        };

        let recorded: Arc<Mutex<Vec<(String, usize)>>> = Arc::new(Mutex::new(Vec::new()));
        let app = Router::new().route(
            "/",
            post({
                let recorded = recorded.clone();
                move |Query(q): Query<HashMap<String, String>>, body: String| {
                    let recorded = recorded.clone();
                    async move {
                        let sql = q.get("query").cloned().unwrap_or_default();
                        let line_count = body.lines().filter(|l| !l.trim().is_empty()).count();
                        recorded.lock().unwrap().push((sql.clone(), line_count));
                        if sql.contains("INSERT INTO findings") {
                            (StatusCode::INTERNAL_SERVER_ERROR, "mock findings error")
                        } else if sql.contains("INSERT INTO case_events") {
                            (StatusCode::OK, "")
                        } else {
                            (StatusCode::BAD_REQUEST, "unexpected query")
                        }
                    }
                }
            }),
        );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let ch = ClickHouseClient::new(&format!("http://{addr}"), "nextsocops", "nextsocops", None)
            .unwrap();

        let grouped = group_rows_by_topic(vec![
            ClaimedOutboxRow {
                seq: 1,
                topic: OutboxTopic::Finding,
                payload: finding_outbox_payload(&finding),
                attempts: 0,
            },
            ClaimedOutboxRow {
                seq: 2,
                topic: OutboxTopic::CaseEvent,
                payload: case_event_outbox_payload(&event),
                attempts: 0,
            },
        ]);

        let flushed = flush_claimed_grouped(None, &ch, grouped)
            .await
            .expect("partial failure should return Ok with healthy topic count");
        assert_eq!(flushed, 1);

        let calls = recorded.lock().unwrap().clone();
        assert_eq!(calls.len(), 2);
        assert_eq!(
            calls[0],
            ("INSERT INTO findings FORMAT JSONEachRow".to_string(), 1)
        );
        assert_eq!(
            calls[1],
            ("INSERT INTO case_events FORMAT JSONEachRow".to_string(), 1)
        );

        // When all topics fail (0 rows flushed), flush_claimed_grouped returns Err.
        let only_failing = group_rows_by_topic(vec![ClaimedOutboxRow {
            seq: 3,
            topic: OutboxTopic::Finding,
            payload: finding_outbox_payload(&finding),
            attempts: 0,
        }]);
        let err = flush_claimed_grouped(None, &ch, only_failing)
            .await
            .unwrap_err();
        assert_eq!(err, OutboxError::ClickHouseHttp(500));
        assert_eq!(err.to_string(), "clickhouse:http_500");
    }

    #[test]
    fn outbox_topic_display_and_from_str_roundtrip() {
        for topic in [
            OutboxTopic::Finding,
            OutboxTopic::CaseEvent,
            OutboxTopic::InvestigationSource,
            OutboxTopic::InvestigationMetric,
        ] {
            let s = topic.to_string();
            assert_eq!(s.parse::<OutboxTopic>().unwrap(), topic);
        }
        assert!("unknown".parse::<OutboxTopic>().is_err());
    }
}
