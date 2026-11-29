use crate::auth::AuthUser;
use crate::error::ApiError;
use crate::storage::clickhouse::{deserialize_u64_flexible, ClickHouseClient, ClickHouseError};
use crate::AppState;
use axum::extract::State;
use axum::routing::get;
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use sqlx::{PgPool, Row};
use uuid::Uuid;

pub fn router() -> Router<AppState> {
    Router::new().route("/api/analytics/summary", get(get_summary))
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CveCount {
    pub cve_id: String,
    #[serde(deserialize_with = "deserialize_u64_flexible")]
    pub count: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AnalyticsSummaryResponse {
    pub storage_mode: String,
    pub findings_total: u64,
    pub findings_last_24h: u64,
    pub top_cves: Vec<CveCount>,
    pub handoffs_acknowledged: u64,
    pub p50_handoff_ack_seconds: Option<f64>,
    pub p95_handoff_ack_seconds: Option<f64>,
    pub investigations_total: u64,
    pub investigations_kev_listed: u64,
    pub p50_investigation_ms: Option<f64>,
}

#[derive(Debug, Deserialize, Default)]
struct ChFindingsStatsRow {
    #[serde(default, deserialize_with = "deserialize_u64_flexible")]
    findings_total: u64,
    #[serde(default, deserialize_with = "deserialize_u64_flexible")]
    findings_last_24h: u64,
}

#[derive(Debug, Deserialize, Default)]
struct ChHandoffStatsRow {
    #[serde(default, deserialize_with = "deserialize_u64_flexible")]
    handoffs_acknowledged: u64,
    #[serde(default)]
    p50_handoff_ack_seconds: Option<f64>,
    #[serde(default)]
    p95_handoff_ack_seconds: Option<f64>,
}

#[derive(Debug, Deserialize, Default)]
struct ChInvestigationStatsRow {
    #[serde(default, deserialize_with = "deserialize_u64_flexible")]
    investigations_total: u64,
    #[serde(default, deserialize_with = "deserialize_u64_flexible")]
    investigations_kev_listed: u64,
    #[serde(default)]
    p50_investigation_ms: Option<f64>,
}

fn sanitize_finite(val: Option<f64>) -> Option<f64> {
    val.filter(|v| v.is_finite())
}

async fn get_summary(
    State(state): State<AppState>,
    user: AuthUser,
) -> Result<Json<AnalyticsSummaryResponse>, ApiError> {
    if let Some(ref ch) = state.clickhouse {
        match query_clickhouse_summary(ch, user.team_id).await {
            Ok(summary) => return Ok(Json(summary)),
            Err(err) => {
                tracing::warn!(
                    error_category = err.category(),
                    "clickhouse analytics summary failed; falling back to postgres"
                );
                let fallback =
                    query_postgres_summary(&state.db, user.team_id, "postgres_fallback").await?;
                return Ok(Json(fallback));
            }
        }
    }

    let summary = query_postgres_summary(&state.db, user.team_id, "postgres_only").await?;
    Ok(Json(summary))
}

pub async fn query_clickhouse_summary(
    ch: &ClickHouseClient,
    team_id: Uuid,
) -> Result<AnalyticsSummaryResponse, ClickHouseError> {
    let team_str = team_id.to_string();
    let params = [("team_id", team_str.as_str())];

    let findings_sql = "SELECT \
        count() AS findings_total, \
        countIf(observed_at >= now64(6, 'UTC') - INTERVAL 24 HOUR) AS findings_last_24h \
        FROM findings FINAL \
        WHERE team_id = {team_id: UUID} \
        FORMAT JSONEachRow";

    let top_cves_sql = "SELECT cve_id, count() AS count \
        FROM findings FINAL \
        WHERE team_id = {team_id: UUID} AND cve_id IS NOT NULL AND cve_id != '' \
        GROUP BY cve_id \
        ORDER BY count DESC, cve_id ASC \
        LIMIT 5 \
        FORMAT JSONEachRow";

    let handoffs_sql = "SELECT \
        count() AS handoffs_acknowledged, \
        if(count() > 0, quantile(0.5)(ack_secs), NULL) AS p50_handoff_ack_seconds, \
        if(count() > 0, quantile(0.95)(ack_secs), NULL) AS p95_handoff_ack_seconds \
        FROM ( \
            SELECT \
                case_id, \
                revision, \
                greatest(0.0, dateDiff('millisecond', minIf(created_at, event_type = 'handoff_published'), maxIf(created_at, event_type = 'handoff_acknowledged')) / 1000.0) AS ack_secs \
            FROM case_events FINAL \
            WHERE team_id = {team_id: UUID} \
              AND revision IS NOT NULL \
              AND event_type IN ('handoff_published', 'handoff_acknowledged') \
            GROUP BY case_id, revision \
            HAVING countIf(event_type = 'handoff_published') > 0 \
               AND countIf(event_type = 'handoff_acknowledged') > 0 \
        ) \
        FORMAT JSONEachRow";

    let investigations_sql = "SELECT \
        count() AS investigations_total, \
        countIf(kev_status = 'listed') AS investigations_kev_listed, \
        if(count() > 0, quantile(0.5)(toFloat64(duration_ms)), NULL) AS p50_investigation_ms \
        FROM investigation_metrics FINAL \
        WHERE team_id = {team_id: UUID} \
        FORMAT JSONEachRow";

    let (findings_rows, top_cves, handoff_rows, inv_rows) = tokio::try_join!(
        ch.query_json_each_row::<ChFindingsStatsRow>(findings_sql, &params),
        ch.query_json_each_row::<CveCount>(top_cves_sql, &params),
        ch.query_json_each_row::<ChHandoffStatsRow>(handoffs_sql, &params),
        ch.query_json_each_row::<ChInvestigationStatsRow>(investigations_sql, &params),
    )?;

    let f = findings_rows.into_iter().next().unwrap_or_default();
    let h = handoff_rows.into_iter().next().unwrap_or_default();
    let inv = inv_rows.into_iter().next().unwrap_or_default();

    Ok(AnalyticsSummaryResponse {
        storage_mode: "hybrid_clickhouse".to_string(),
        findings_total: f.findings_total,
        findings_last_24h: f.findings_last_24h,
        top_cves,
        handoffs_acknowledged: h.handoffs_acknowledged,
        p50_handoff_ack_seconds: sanitize_finite(h.p50_handoff_ack_seconds),
        p95_handoff_ack_seconds: sanitize_finite(h.p95_handoff_ack_seconds),
        investigations_total: inv.investigations_total,
        investigations_kev_listed: inv.investigations_kev_listed,
        p50_investigation_ms: sanitize_finite(inv.p50_investigation_ms),
    })
}

pub async fn query_postgres_summary(
    pool: &PgPool,
    team_id: Uuid,
    storage_mode: &'static str,
) -> Result<AnalyticsSummaryResponse, ApiError> {
    let findings_row = sqlx::query(
        r#"
        SELECT
            COUNT(*)::bigint AS findings_total,
            COUNT(*) FILTER (WHERE observed_at >= NOW() - INTERVAL '24 hours')::bigint AS findings_last_24h
        FROM findings
        WHERE team_id = $1
        "#,
    )
    .bind(team_id)
    .fetch_one(pool)
    .await?;

    let cve_rows = sqlx::query(
        r#"
        SELECT cve_id, COUNT(*)::bigint AS cnt
        FROM findings
        WHERE team_id = $1 AND cve_id IS NOT NULL AND cve_id <> ''
        GROUP BY cve_id
        ORDER BY cnt DESC, cve_id ASC
        LIMIT 5
        "#,
    )
    .bind(team_id)
    .fetch_all(pool)
    .await?;

    let mut top_cves = Vec::with_capacity(cve_rows.len());
    for r in cve_rows {
        let cnt: i64 = r.try_get("cnt")?;
        top_cves.push(CveCount {
            cve_id: r.try_get("cve_id")?,
            count: cnt.max(0) as u64,
        });
    }

    let handoff_row = sqlx::query(
        r#"
        SELECT
            COUNT(*)::bigint AS handoffs_acknowledged,
            percentile_cont(0.5) WITHIN GROUP (
                ORDER BY GREATEST(0.0, EXTRACT(EPOCH FROM (acknowledged_at - published_at)))
            )::float8 AS p50_handoff_ack_seconds,
            percentile_cont(0.95) WITHIN GROUP (
                ORDER BY GREATEST(0.0, EXTRACT(EPOCH FROM (acknowledged_at - published_at)))
            )::float8 AS p95_handoff_ack_seconds
        FROM handoff_revisions
        WHERE team_id = $1 AND acknowledged_at IS NOT NULL
        "#,
    )
    .bind(team_id)
    .fetch_one(pool)
    .await?;

    let inv_row = sqlx::query(
        r#"
        SELECT
            COUNT(*)::bigint AS investigations_total,
            COUNT(*) FILTER (WHERE enrichment->>'kev_status' = 'listed')::bigint AS investigations_kev_listed,
            percentile_cont(0.5) WITHIN GROUP (
                ORDER BY GREATEST(0.0, EXTRACT(EPOCH FROM (finished_at - COALESCE(started_at, created_at))) * 1000.0)
            )::float8 AS p50_investigation_ms
        FROM investigation_runs
        WHERE team_id = $1 AND finished_at IS NOT NULL
        "#,
    )
    .bind(team_id)
    .fetch_one(pool)
    .await?;

    let findings_total: i64 = findings_row.try_get("findings_total")?;
    let findings_last_24h: i64 = findings_row.try_get("findings_last_24h")?;
    let handoffs_acknowledged: i64 = handoff_row.try_get("handoffs_acknowledged")?;
    let p50_handoff_ack_seconds: Option<f64> = handoff_row.try_get("p50_handoff_ack_seconds")?;
    let p95_handoff_ack_seconds: Option<f64> = handoff_row.try_get("p95_handoff_ack_seconds")?;
    let investigations_total: i64 = inv_row.try_get("investigations_total")?;
    let investigations_kev_listed: i64 = inv_row.try_get("investigations_kev_listed")?;
    let p50_investigation_ms: Option<f64> = inv_row.try_get("p50_investigation_ms")?;

    Ok(AnalyticsSummaryResponse {
        storage_mode: storage_mode.to_string(),
        findings_total: findings_total.max(0) as u64,
        findings_last_24h: findings_last_24h.max(0) as u64,
        top_cves,
        handoffs_acknowledged: handoffs_acknowledged.max(0) as u64,
        p50_handoff_ack_seconds: sanitize_finite(p50_handoff_ack_seconds),
        p95_handoff_ack_seconds: sanitize_finite(p95_handoff_ack_seconds),
        investigations_total: investigations_total.max(0) as u64,
        investigations_kev_listed: investigations_kev_listed.max(0) as u64,
        p50_investigation_ms: sanitize_finite(p50_investigation_ms),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::extract::Query;
    use axum::http::StatusCode;
    use axum::routing::post;
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use tokio::net::TcpListener;

    #[test]
    fn sanitize_finite_filters_nan_and_inf() {
        assert_eq!(sanitize_finite(Some(12.5)), Some(12.5));
        assert_eq!(sanitize_finite(Some(f64::NAN)), None);
        assert_eq!(sanitize_finite(Some(f64::INFINITY)), None);
        assert_eq!(sanitize_finite(None), None);
    }

    #[tokio::test]
    async fn query_clickhouse_summary_aggregates_all_kpis_and_handles_empty_nulls() {
        let fail_flag = Arc::new(AtomicBool::new(false));
        let empty_flag = Arc::new(AtomicBool::new(false));

        let app = Router::new().route(
            "/",
            post({
                let fail_flag = fail_flag.clone();
                let empty_flag = empty_flag.clone();
                move |Query(q): Query<HashMap<String, String>>, body: String| {
                    let fail_flag = fail_flag.clone();
                    let empty_flag = empty_flag.clone();
                    async move {
                        assert!(q.contains_key("param_team_id"));
                        if fail_flag.load(Ordering::SeqCst) {
                            return (StatusCode::INTERNAL_SERVER_ERROR, "ch_error".to_string());
                        }
                        if empty_flag.load(Ordering::SeqCst) {
                            if body.contains("GROUP BY cve_id") {
                                return (StatusCode::OK, String::new());
                            }
                            if body.contains("findings_total") {
                                return (
                                    StatusCode::OK,
                                    "{\"findings_total\":\"0\",\"findings_last_24h\":\"0\"}\n"
                                        .to_string(),
                                );
                            }
                            if body.contains("handoffs_acknowledged") {
                                return (
                                    StatusCode::OK,
                                    "{\"handoffs_acknowledged\":\"0\",\"p50_handoff_ack_seconds\":null,\"p95_handoff_ack_seconds\":null}\n"
                                        .to_string(),
                                );
                            }
                            return (
                                StatusCode::OK,
                                "{\"investigations_total\":\"0\",\"investigations_kev_listed\":\"0\",\"p50_investigation_ms\":null}\n"
                                    .to_string(),
                            );
                        }

                        if body.contains("GROUP BY cve_id") {
                            return (
                                StatusCode::OK,
                                "{\"cve_id\":\"CVE-2024-6387\",\"count\":\"12\"}\n\
                                 {\"cve_id\":\"CVE-2024-21887\",\"count\":\"5\"}\n"
                                    .to_string(),
                            );
                        }
                        if body.contains("findings_total") {
                            return (
                                StatusCode::OK,
                                "{\"findings_total\":\"48\",\"findings_last_24h\":\"17\"}\n"
                                    .to_string(),
                            );
                        }
                        if body.contains("handoffs_acknowledged") {
                            return (
                                StatusCode::OK,
                                "{\"handoffs_acknowledged\":\"9\",\"p50_handoff_ack_seconds\":142.5,\"p95_handoff_ack_seconds\":410.0}\n"
                                    .to_string(),
                            );
                        }
                        (
                            StatusCode::OK,
                            "{\"investigations_total\":\"6\",\"investigations_kev_listed\":\"2\",\"p50_investigation_ms\":1605.0}\n"
                                .to_string(),
                        )
                    }
                }
            }),
        );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let ch = ClickHouseClient::new(
            &format!("http://{addr}"),
            "nextsocops",
            "nextsocops",
            None,
        )
        .unwrap();

        let team_id = Uuid::new_v4();
        let summary = query_clickhouse_summary(&ch, team_id).await.unwrap();
        assert_eq!(summary.storage_mode, "hybrid_clickhouse");
        assert_eq!(summary.findings_total, 48);
        assert_eq!(summary.findings_last_24h, 17);
        assert_eq!(summary.top_cves.len(), 2);
        assert_eq!(summary.top_cves[0].cve_id, "CVE-2024-6387");
        assert_eq!(summary.top_cves[0].count, 12);
        assert_eq!(summary.handoffs_acknowledged, 9);
        assert_eq!(summary.p50_handoff_ack_seconds, Some(142.5));
        assert_eq!(summary.p95_handoff_ack_seconds, Some(410.0));
        assert_eq!(summary.investigations_total, 6);
        assert_eq!(summary.investigations_kev_listed, 2);
        assert_eq!(summary.p50_investigation_ms, Some(1605.0));

        // Empty dataset handles null quantiles cleanly
        empty_flag.store(true, Ordering::SeqCst);
        let empty = query_clickhouse_summary(&ch, team_id).await.unwrap();
        assert_eq!(empty.findings_total, 0);
        assert!(empty.top_cves.is_empty());
        assert_eq!(empty.p50_handoff_ack_seconds, None);
        assert_eq!(empty.p50_investigation_ms, None);

        // HTTP 500 surfaces sanitized ClickHouseError
        fail_flag.store(true, Ordering::SeqCst);
        let err = query_clickhouse_summary(&ch, team_id).await.unwrap_err();
        assert_eq!(err, ClickHouseError::HttpStatus(500));
    }
}
