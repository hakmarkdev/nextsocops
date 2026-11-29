mod common;

use axum::http::{Method, StatusCode};
use common::{build_test_app, create_member_in_team, create_team_and_member, maybe_test_pool, send_json};
use serde_json::json;
use sqlx::postgres::PgPoolOptions;
use uuid::Uuid;

#[tokio::test]
async fn healthz_and_unknown_api_404_work_without_database() {
    let lazy_pool = PgPoolOptions::new()
        .connect_lazy("postgres://nextsocops:nextsocops@127.0.0.1:5432/nextsocops")
        .unwrap();
    let app = build_test_app(
        lazy_pool,
        "postgres://nextsocops:nextsocops@127.0.0.1:5432/nextsocops".to_string(),
    );

    let (status, body) = send_json(&app, Method::GET, "/healthz", None, false, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, json!({ "status": "ok" }));

    let (status, body) = send_json(&app, Method::GET, "/api/does-not-exist", None, false, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body, json!({ "error": "not_found" }));
}

#[tokio::test]
async fn auth_csrf_tenant_isolation_and_case_lifecycle() {
    let Some((pool, url)) = maybe_test_pool().await else {
        eprintln!("skipping DB-backed test_auth_cases (set TEST_DATABASE_URL or DATABASE_URL)");
        return;
    };
    let app = build_test_app(pool.clone(), url);

    let analyst_a = create_team_and_member(&pool, "SOC-Alpha", "Alice", "analyst", true).await;
    let reader = create_member_in_team(&pool, analyst_a.team_id, "Carol", "reader", true).await;
    let inactive = create_member_in_team(&pool, analyst_a.team_id, "Dan", "analyst", false).await;
    let other_team = create_team_and_member(&pool, "SOC-Beta", "Eve", "analyst", true).await;

    // Inactive member rejected with 401
    let (status, _) = send_json(&app, Method::GET, "/api/session", Some(&inactive), false, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Missing CSRF/Origin rejected with 403
    let (status, _) = send_json(
        &app,
        Method::POST,
        "/api/cases",
        Some(&analyst_a),
        false,
        Some(json!({ "title": "Blocked", "priority": "high" })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Reader cannot create case (403)
    let (status, _) = send_json(
        &app,
        Method::POST,
        "/api/cases",
        Some(&reader),
        true,
        Some(json!({ "title": "Reader blocked", "priority": "low" })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Analyst creates case (201)
    let (status, created) = send_json(
        &app,
        Method::POST,
        "/api/cases",
        Some(&analyst_a),
        true,
        Some(json!({ "title": "Tenant A Case", "priority": "critical" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let case_id = Uuid::parse_str(created["id"].as_str().unwrap()).unwrap();

    // Cross-team access returns 404 (not 403)
    let (status, _) = send_json(
        &app,
        Method::GET,
        &format!("/api/cases/{case_id}"),
        Some(&other_team),
        false,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Create finding & link to case
    let (status, finding) = send_json(
        &app,
        Method::POST,
        "/api/findings",
        Some(&analyst_a),
        true,
        Some(json!({
            "source_label": "Asset Scanner",
            "observed_at": "2026-11-28T20:00:00Z",
            "summary": "OpenSSH 9.6p1 observed",
            "cve_id": "CVE-2024-6387"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let finding_id = finding["id"].as_str().unwrap();

    let (status, _) = send_json(
        &app,
        Method::PUT,
        &format!("/api/cases/{case_id}/findings/{finding_id}"),
        Some(&analyst_a),
        true,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
}
