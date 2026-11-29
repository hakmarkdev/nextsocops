mod common;

use axum::extract::Query;
use axum::http::{Method, StatusCode};
use axum::routing::post;
use axum::Router;
use chrono::{Duration, Utc};
use common::{
    create_member_in_team, create_team_and_member, maybe_test_pool, send_json, send_request_raw,
    test_config, TEST_ORIGIN,
};
use nextsocops_api::domain::{BulkIngestFindingsRequest, FindingView, MAX_BULK_INGEST_ITEMS};
use nextsocops_api::routes::analytics::AnalyticsSummaryResponse;
use nextsocops_api::routes::findings::{
    ch_finding_to_view, escape_like_pattern, BulkIngestFindingsResponse,
};
use nextsocops_api::storage::clickhouse::{ChFindingRow, ClickHouseClient, ClickHouseError};
use nextsocops_api::{build_router, AppState};
use serde_json::{json, Value};
use sqlx::postgres::PgPoolOptions;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use tokio::net::TcpListener;
use uuid::Uuid;

type RecordedBatch = (String, Vec<ChFindingRow>);
type RecordedQuery = (HashMap<String, String>, String);

#[derive(Clone, Default)]
struct MockChState {
    fail_queries: Arc<AtomicBool>,
    inserted_batches: Arc<Mutex<Vec<RecordedBatch>>>,
    query_calls: Arc<Mutex<Vec<RecordedQuery>>>,
    stored_findings: Arc<Mutex<Vec<ChFindingRow>>>,
}

async fn spawn_mock_clickhouse(state: MockChState) -> String {
    let app = Router::new().route(
        "/",
        post({
            let state = state.clone();
            move |Query(q): Query<HashMap<String, String>>, body: String| {
                let state = state.clone();
                async move {
                    if let Some(sql) = q.get("query") {
                        if sql.starts_with("INSERT INTO findings") {
                            let mut rows = Vec::new();
                            for line in body.lines().filter(|l| !l.trim().is_empty()) {
                                let row: ChFindingRow = serde_json::from_str(line).unwrap();
                                rows.push(row);
                            }
                            state
                                .stored_findings
                                .lock()
                                .unwrap()
                                .extend(rows.clone());
                            state
                                .inserted_batches
                                .lock()
                                .unwrap()
                                .push((sql.clone(), rows));
                            return (StatusCode::OK, String::new());
                        }
                    }

                    state
                        .query_calls
                        .lock()
                        .unwrap()
                        .push((q.clone(), body.clone()));

                    if state.fail_queries.load(Ordering::SeqCst) {
                        return (StatusCode::INTERNAL_SERVER_ERROR, "ch_down".to_string());
                    }

                    if body.contains("GROUP BY cve_id") {
                        return (
                            StatusCode::OK,
                            "{\"cve_id\":\"CVE-2024-6387\",\"count\":\"3\"}\n".to_string(),
                        );
                    }
                    if body.contains("findings_total") {
                        return (
                            StatusCode::OK,
                            "{\"findings_total\":\"5\",\"findings_last_24h\":\"2\"}\n"
                                .to_string(),
                        );
                    }
                    if body.contains("handoffs_acknowledged") {
                        return (
                            StatusCode::OK,
                            "{\"handoffs_acknowledged\":\"4\",\"p50_handoff_ack_seconds\":95.0,\"p95_handoff_ack_seconds\":210.5}\n"
                                .to_string(),
                        );
                    }
                    if body.contains("investigations_total") {
                        return (
                            StatusCode::OK,
                            "{\"investigations_total\":\"2\",\"investigations_kev_listed\":\"1\",\"p50_investigation_ms\":1250.0}\n"
                                .to_string(),
                        );
                    }

                    let team_filter = q
                        .get("param_team_id")
                        .and_then(|s| Uuid::parse_str(s).ok());
                    let id_filter = q
                        .get("param_finding_id")
                        .and_then(|s| Uuid::parse_str(s).ok());
                    let q_filter = q.get("param_q").map(|s| s.to_ascii_lowercase());
                    let cve_filter = q.get("param_cve_id").cloned();
                    let label_filter = q.get("param_source_label").cloned();

                    let rows = state.stored_findings.lock().unwrap().clone();
                    let mut filtered: Vec<ChFindingRow> = rows
                        .into_iter()
                        .filter(|r| team_filter.is_none_or(|t| r.team_id == t))
                        .filter(|r| id_filter.is_none_or(|id| r.id == id))
                        .filter(|r| {
                            q_filter
                                .as_ref()
                                .is_none_or(|needle| r.summary.to_ascii_lowercase().contains(needle))
                        })
                        .filter(|r| {
                            cve_filter
                                .as_ref()
                                .is_none_or(|cve| r.cve_id.as_deref() == Some(cve.as_str()))
                        })
                        .filter(|r| {
                            label_filter
                                .as_ref()
                                .is_none_or(|lbl| r.source_label == *lbl)
                        })
                        .collect();
                    filtered.sort_by(|a, b| {
                        b.observed_at
                            .cmp(&a.observed_at)
                            .then_with(|| b.id.cmp(&a.id))
                    });

                    let ndjson = filtered
                        .into_iter()
                        .map(|r| serde_json::to_string(&r).unwrap())
                        .collect::<Vec<_>>()
                        .join("\n");
                    (StatusCode::OK, format!("{ndjson}\n"))
                }
            }
        }),
    );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    format!("http://{addr}")
}

#[test]
fn bulk_ingest_schema_validates_bounds_and_like_escape() {
    let empty: BulkIngestFindingsRequest = serde_json::from_value(json!({ "items": [] })).unwrap();
    assert!(empty.validate().is_err());

    let mut too_many = Vec::with_capacity(MAX_BULK_INGEST_ITEMS + 1);
    let now = Utc::now();
    for i in 0..=MAX_BULK_INGEST_ITEMS {
        too_many.push(json!({
            "source_label": "SIEM",
            "observed_at": now,
            "summary": format!("Alert {i}")
        }));
    }
    let over: BulkIngestFindingsRequest =
        serde_json::from_value(json!({ "items": too_many })).unwrap();
    assert!(over.validate().is_err());

    let partial_bad: BulkIngestFindingsRequest = serde_json::from_value(json!({
        "items": [
            {
                "source_label": "SIEM",
                "observed_at": now,
                "summary": "Valid item"
            },
            {
                "source_label": "SIEM",
                "observed_at": now,
                "summary": "Invalid CVE",
                "cve_id": "BAD-CVE"
            }
        ]
    }))
    .unwrap();
    assert!(partial_bad.validate().is_err());

    assert_eq!(escape_like_pattern("100%_test\\x"), r"100\%\_test\\x");
}

#[tokio::test]
async fn findings_ingest_enforces_auth_before_json_and_roundtrips_mock_ch() {
    let ch_state = MockChState::default();
    let ch_url = spawn_mock_clickhouse(ch_state.clone()).await;
    let ch_client = ClickHouseClient::new(&ch_url, "nextsocops", "nextsocops", None).unwrap();

    let lazy_pool = PgPoolOptions::new()
        .connect_lazy("postgres://nextsocops:nextsocops@127.0.0.1:5432/nextsocops")
        .unwrap();
    let mut cfg = test_config("postgres://localhost/nextsocops".into());
    cfg.enable_clickhouse = true;
    cfg.clickhouse_url = ch_url.clone();

    let app = build_router(AppState::with_clickhouse(
        cfg,
        lazy_pool,
        Some(ch_client.clone()),
    ));

    // Unauthenticated request with invalid JSON gets 401 (auth extractor runs before ApiJson)
    let (st, _, _) = send_request_raw(
        &app,
        Method::POST,
        "/api/findings/ingest",
        None,
        false,
        Some("{not-json".into()),
        &[("origin", TEST_ORIGIN)],
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // Unauthenticated GET /api/findings?cve_id=bad gets 401
    let (st, _) = send_json(
        &app,
        Method::GET,
        "/api/findings?cve_id=not-a-cve",
        None,
        false,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // Direct ClickHouse batch insert, filtered query, single-row lookup, and 500 error category
    let team_id = Uuid::new_v4();
    let member_id = Uuid::new_v4();
    let now = Utc::now();

    let f1 = ChFindingRow {
        team_id,
        id: Uuid::new_v4(),
        source_label: "SIEM".into(),
        observed_at: now - Duration::minutes(5),
        summary: "OpenSSH regreSSHion probe detected".into(),
        source_reference: Some("EVT-1".into()),
        cve_id: Some("CVE-2024-6387".into()),
        created_by: member_id,
        created_at: now,
    };
    let f2 = ChFindingRow {
        team_id,
        id: Uuid::new_v4(),
        source_label: "EDR".into(),
        observed_at: now,
        summary: "Routine backup job finished".into(),
        source_reference: None,
        cve_id: None,
        created_by: member_id,
        created_at: now,
    };
    ch_client
        .insert_json_each_row("findings", &[f1.clone(), f2.clone()])
        .await
        .unwrap();

    let hits = ch_client
        .query_findings(
            team_id,
            Some("regreSSHion"),
            Some("CVE-2024-6387"),
            Some("SIEM"),
            None,
            10,
        )
        .await
        .unwrap();
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].id, f1.id);
    let view = ch_finding_to_view(hits[0].clone());
    assert_eq!(view.summary, f1.summary);

    let promoted_candidate = ch_client
        .fetch_finding_by_id(team_id, f1.id)
        .await
        .unwrap()
        .expect("finding must be present in mock ClickHouse");
    assert_eq!(promoted_candidate.id, f1.id);

    // Cross-team fetch returns None
    assert!(ch_client
        .fetch_finding_by_id(Uuid::new_v4(), f1.id)
        .await
        .unwrap()
        .is_none());

    // Verify param_ query params were encoded cleanly
    {
        let q_calls = ch_state.query_calls.lock().unwrap();
        let search_q = &q_calls[0].0;
        assert_eq!(
            search_q.get("param_team_id").map(String::as_str),
            Some(team_id.to_string().as_str())
        );
        assert_eq!(
            search_q.get("param_q").map(String::as_str),
            Some("regreSSHion")
        );
        assert_eq!(
            search_q.get("param_cve_id").map(String::as_str),
            Some("CVE-2024-6387")
        );
        assert_eq!(
            search_q.get("param_source_label").map(String::as_str),
            Some("SIEM")
        );
    }

    // Mock ClickHouse 500 surfaces sanitized HttpStatus(500)
    ch_state.fail_queries.store(true, Ordering::SeqCst);
    let err = ch_client
        .query_findings(team_id, None, None, None, None, 10)
        .await
        .unwrap_err();
    assert_eq!(err, ClickHouseError::HttpStatus(500));

    // Unauthenticated GET /api/analytics/summary -> 401
    let (st, _) = send_json(
        &app,
        Method::GET,
        "/api/analytics/summary",
        None,
        false,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn analytics_summary_supports_hybrid_postgres_only_and_fallback() {
    let Some((pool, db_url)) = maybe_test_pool().await else {
        return;
    };

    let ch_state = MockChState::default();
    let ch_url = spawn_mock_clickhouse(ch_state.clone()).await;
    let ch_client = ClickHouseClient::new(&ch_url, "nextsocops", "nextsocops", None).unwrap();

    let analyst = create_team_and_member(&pool, "Analytics Team", "Alice", "analyst", true).await;
    let reader = create_member_in_team(&pool, analyst.team_id, "Carol", "reader", true).await;

    // 1. Postgres-only mode (ENABLE_CLICKHOUSE=false)
    let pg_app = build_router(AppState::new(test_config(db_url.clone()), pool.clone()));
    let (st, _) = send_json(
        &pg_app,
        Method::POST,
        "/api/findings",
        Some(&analyst),
        true,
        Some(json!({
            "source_label": "SIEM",
            "observed_at": Utc::now(),
            "summary": "Tracked CVE finding",
            "cve_id": "CVE-2024-6387"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);

    let (st, pg_body) = send_json(
        &pg_app,
        Method::GET,
        "/api/analytics/summary",
        Some(&reader),
        false,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let pg_summary: AnalyticsSummaryResponse = serde_json::from_value(pg_body).unwrap();
    assert_eq!(pg_summary.storage_mode, "postgres_only");
    assert_eq!(pg_summary.findings_total, 1);
    assert_eq!(pg_summary.findings_last_24h, 1);
    assert_eq!(pg_summary.top_cves.len(), 1);
    assert_eq!(pg_summary.top_cves[0].cve_id, "CVE-2024-6387");

    // 2. Hybrid ClickHouse mode
    let mut cfg = test_config(db_url);
    cfg.enable_clickhouse = true;
    cfg.clickhouse_url = ch_url;
    let hybrid_app = build_router(AppState::with_clickhouse(
        cfg,
        pool.clone(),
        Some(ch_client),
    ));

    let (st, ch_body) = send_json(
        &hybrid_app,
        Method::GET,
        "/api/analytics/summary",
        Some(&reader),
        false,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let ch_summary: AnalyticsSummaryResponse = serde_json::from_value(ch_body).unwrap();
    assert_eq!(ch_summary.storage_mode, "hybrid_clickhouse");
    assert_eq!(ch_summary.findings_total, 5);
    assert_eq!(ch_summary.handoffs_acknowledged, 4);
    assert_eq!(ch_summary.investigations_kev_listed, 1);

    // 3. ClickHouse 500 -> clean fallback to Postgres with storage_mode = "postgres_fallback"
    ch_state.fail_queries.store(true, Ordering::SeqCst);
    let (st, fb_body) = send_json(
        &hybrid_app,
        Method::GET,
        "/api/analytics/summary",
        Some(&analyst),
        false,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let fb_summary: AnalyticsSummaryResponse = serde_json::from_value(fb_body).unwrap();
    assert_eq!(fb_summary.storage_mode, "postgres_fallback");
    assert_eq!(fb_summary.findings_total, 1);
}

#[tokio::test]
async fn hybrid_findings_ingest_search_fallback_and_case_promotion_e2e() {
    let Some((pool, db_url)) = maybe_test_pool().await else {
        return;
    };

    let ch_state = MockChState::default();
    let ch_url = spawn_mock_clickhouse(ch_state.clone()).await;
    let ch_client = ClickHouseClient::new(&ch_url, "nextsocops", "nextsocops", None).unwrap();

    let mut cfg = test_config(db_url);
    cfg.enable_clickhouse = true;
    cfg.clickhouse_url = ch_url;
    let app = build_router(AppState::with_clickhouse(
        cfg,
        pool.clone(),
        Some(ch_client),
    ));

    let analyst = create_team_and_member(&pool, "CH Hybrid Team", "Alice", "analyst", true).await;
    let reader = create_member_in_team(&pool, analyst.team_id, "Carol", "reader", true).await;

    // Reader forbidden even with invalid JSON
    let (st, _, _) = send_request_raw(
        &app,
        Method::POST,
        "/api/findings/ingest",
        Some(&reader),
        true,
        Some("{bad-json".into()),
        &[],
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // Missing CSRF rejected
    let (st, _) = send_json(
        &app,
        Method::POST,
        "/api/findings/ingest",
        Some(&analyst),
        false,
        Some(json!({ "items": [] })),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // Bulk ingest 2 findings -> stored in ClickHouse only
    let now = Utc::now();
    let (st, body) = send_json(
        &app,
        Method::POST,
        "/api/findings/ingest",
        Some(&analyst),
        true,
        Some(json!({
            "items": [
                {
                    "source_label": "SIEM",
                    "observed_at": now - Duration::minutes(10),
                    "summary": "OpenSSH regreSSHion signal on bastion-01",
                    "source_reference": "SIEM-9001",
                    "cve_id": "CVE-2024-6387"
                },
                {
                    "source_label": "EDR",
                    "observed_at": now,
                    "summary": "Routine cron job executed",
                    "cve_id": null
                }
            ]
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let ingest_resp: BulkIngestFindingsResponse = serde_json::from_value(body).unwrap();
    assert_eq!(ingest_resp.ingested, 2);
    assert_eq!(ingest_resp.storage, "clickhouse");
    assert_eq!(ingest_resp.ids.len(), 2);
    let target_finding_id = ingest_resp.ids[0];

    // Confirm NOT in Postgres findings yet
    let in_pg: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM findings WHERE id = $1)")
        .bind(target_finding_id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(!in_pg);

    // Invalid cve_id filter -> 422
    let (st, _) = send_json(
        &app,
        Method::GET,
        "/api/findings?cve_id=not-a-cve",
        Some(&analyst),
        false,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY);

    // Filtered GET /api/findings hits ClickHouse and returns matching finding
    let (st, hits_val) = send_json(
        &app,
        Method::GET,
        "/api/findings?q=regreSSHion&cve_id=CVE-2024-6387",
        Some(&analyst),
        false,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let hits: Vec<FindingView> = serde_json::from_value(hits_val).unwrap();
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].id, target_finding_id);

    // Create case and link the ClickHouse-only finding -> promotes to Postgres and links
    let (st, case_val) = send_json(
        &app,
        Method::POST,
        "/api/cases",
        Some(&analyst),
        true,
        Some(json!({ "title": "Hybrid promotion case", "priority": "high" })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let case_id = Uuid::parse_str(case_val["id"].as_str().unwrap()).unwrap();

    let (st, _) = send_json(
        &app,
        Method::PUT,
        &format!("/api/cases/{case_id}/findings/{target_finding_id}"),
        Some(&analyst),
        true,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let promoted_in_pg: bool =
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM findings WHERE id = $1 AND team_id = $2)")
            .bind(target_finding_id)
            .bind(analyst.team_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(promoted_in_pg);

    // Missing finding in both ClickHouse and Postgres -> 404
    let (st, _) = send_json(
        &app,
        Method::PUT,
        &format!("/api/cases/{case_id}/findings/{}", Uuid::new_v4()),
        Some(&analyst),
        true,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);

    // When ClickHouse returns 500, GET /api/findings falls back to Postgres cleanly
    ch_state.fail_queries.store(true, Ordering::SeqCst);
    let (st, fallback_val) = send_json(
        &app,
        Method::GET,
        "/api/findings?q=regreSSHion&cve_id=CVE-2024-6387",
        Some(&analyst),
        false,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let fallback_hits: Vec<FindingView> = serde_json::from_value(fallback_val).unwrap();
    assert_eq!(fallback_hits.len(), 1);
    assert_eq!(fallback_hits[0].id, target_finding_id);
    let _ = Value::Null;
}
