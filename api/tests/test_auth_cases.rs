mod common;

use axum::http::{Method, StatusCode};
use common::{
    build_test_app, create_member_in_team, create_team_and_member, extract_cookie_pair,
    maybe_test_pool, parse_set_cookies, send_json, send_request_raw, test_config, MockOidcServer,
    MockTokenMode, TEST_ORIGIN,
};
use nextsocops_api::auth::{OIDC_FLOW_COOKIE_NAME, SESSION_COOKIE_NAME};
use nextsocops_api::{build_router, AppState};
use serde_json::{json, Value};
use sqlx::postgres::PgPoolOptions;
use url::Url;
use uuid::Uuid;

fn parse_login_redirect(headers: &axum::http::HeaderMap) -> (String, String, String, String) {
    let location = headers
        .get("location")
        .expect("redirect location")
        .to_str()
        .unwrap();
    let parsed = Url::parse(location).unwrap();
    let mut state = String::new();
    let mut nonce = String::new();
    let mut code_challenge = String::new();
    let mut method = String::new();
    for (k, v) in parsed.query_pairs() {
        match k.as_ref() {
            "state" => state = v.into_owned(),
            "nonce" => nonce = v.into_owned(),
            "code_challenge" => code_challenge = v.into_owned(),
            "code_challenge_method" => method = v.into_owned(),
            _ => {}
        }
    }
    assert_eq!(method, "S256");
    let cookies = parse_set_cookies(headers);
    let flow_set = cookies
        .get(OIDC_FLOW_COOKIE_NAME)
        .expect("oidc flow cookie set");
    (state, nonce, code_challenge, extract_cookie_pair(flow_set))
}

fn assert_flow_cookie_cleared(headers: &axum::http::HeaderMap) {
    let cookies = parse_set_cookies(headers);
    let flow_clear = cookies
        .get(OIDC_FLOW_COOKIE_NAME)
        .expect("callback must clear OIDC flow cookie");
    assert!(
        flow_clear.contains("Max-Age=0"),
        "expected Max-Age=0 in {flow_clear}"
    );
}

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

    for path in ["/api", "/api/", "/api/does-not-exist"] {
        let (status, body) = send_json(&app, Method::GET, path, None, false, None).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "path={path}");
        assert_eq!(body, json!({ "error": "not_found" }), "path={path}");
    }
}

#[tokio::test]
async fn oidc_discovery_jwks_claims_and_redirect_hardening_without_database() {
    let lazy_pool = PgPoolOptions::new()
        .connect_lazy("postgres://nextsocops:nextsocops@127.0.0.1:5432/nextsocops")
        .unwrap();

    // 1. Discovery issuer mismatch is rejected with 502
    let mismatched_idp = MockOidcServer::start(Some("https://wrong-issuer.example".into())).await;
    let mut bad_cfg = test_config("postgres://localhost/nextsocops".into());
    bad_cfg.oidc_issuer_url = mismatched_idp.issuer.clone();
    let bad_app = build_router(AppState::new(bad_cfg, lazy_pool.clone()));

    let (st, _, _) = send_request_raw(
        &bad_app,
        Method::GET,
        "/api/auth/login",
        None,
        false,
        None,
        &[],
    )
    .await;
    assert_eq!(st, StatusCode::BAD_GATEWAY);

    // 2. Valid discovery server for testing callback error cases + flow cookie clearing
    let idp = MockOidcServer::start(None).await;
    let mut cfg = test_config("postgres://localhost/nextsocops".into());
    cfg.oidc_issuer_url = idp.issuer.clone();
    let app = build_router(AppState::new(cfg, lazy_pool));

    let (login_st, login_headers, _) =
        send_request_raw(&app, Method::GET, "/api/auth/login", None, false, None, &[]).await;
    assert_eq!(login_st, StatusCode::TEMPORARY_REDIRECT);
    let (state, nonce, code_challenge, flow_cookie) = parse_login_redirect(&login_headers);

    // 2a. State mismatch -> 400 + clears flow cookie
    let (st, hdrs, _) = send_request_raw(
        &app,
        Method::GET,
        "/api/auth/callback?code=valid-auth-code&state=wrong-state",
        None,
        false,
        None,
        &[("cookie", &flow_cookie)],
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert_flow_cookie_cleared(&hdrs);

    // 2b. Token endpoint 307 redirect is NOT followed -> 401 + clears flow cookie
    idp.set_mode(MockTokenMode::Redirect307).await;
    let cb_uri = format!("/api/auth/callback?code=valid-auth-code&state={state}");
    let (st, hdrs, _) = send_request_raw(
        &app,
        Method::GET,
        &cb_uri,
        None,
        false,
        None,
        &[("cookie", &flow_cookie)],
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    assert_flow_cookie_cleared(&hdrs);

    // 2c. Nonce mismatch -> 401 + clears flow cookie
    idp.set_mode(MockTokenMode::Valid {
        subject: "sub-1".into(),
        expected_code_challenge: code_challenge.clone(),
        nonce: "wrong-nonce".into(),
        aud: json!("nextsocops-web"),
        azp: None,
        nbf_offset_secs: 0,
    })
    .await;
    let (st, hdrs, _) = send_request_raw(
        &app,
        Method::GET,
        &cb_uri,
        None,
        false,
        None,
        &[("cookie", &flow_cookie)],
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    assert_flow_cookie_cleared(&hdrs);

    // 2d. Wrong audience -> 401 + clears flow cookie
    idp.set_mode(MockTokenMode::Valid {
        subject: "sub-1".into(),
        expected_code_challenge: code_challenge.clone(),
        nonce: nonce.clone(),
        aud: json!("other-client"),
        azp: None,
        nbf_offset_secs: 0,
    })
    .await;
    let (st, hdrs, _) = send_request_raw(
        &app,
        Method::GET,
        &cb_uri,
        None,
        false,
        None,
        &[("cookie", &flow_cookie)],
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    assert_flow_cookie_cleared(&hdrs);

    // 2e. Multi-audience without azp -> 401 + clears flow cookie
    idp.set_mode(MockTokenMode::Valid {
        subject: "sub-1".into(),
        expected_code_challenge: code_challenge.clone(),
        nonce: nonce.clone(),
        aud: json!(["nextsocops-web", "another-aud"]),
        azp: None,
        nbf_offset_secs: 0,
    })
    .await;
    let (st, hdrs, _) = send_request_raw(
        &app,
        Method::GET,
        &cb_uri,
        None,
        false,
        None,
        &[("cookie", &flow_cookie)],
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    assert_flow_cookie_cleared(&hdrs);

    // 2f. Future nbf (> leeway) -> 401 + clears flow cookie
    idp.set_mode(MockTokenMode::Valid {
        subject: "sub-1".into(),
        expected_code_challenge: code_challenge,
        nonce,
        aud: json!("nextsocops-web"),
        azp: Some("nextsocops-web".into()),
        nbf_offset_secs: 600,
    })
    .await;
    let (st, hdrs, _) = send_request_raw(
        &app,
        Method::GET,
        &cb_uri,
        None,
        false,
        None,
        &[("cookie", &flow_cookie)],
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    assert_flow_cookie_cleared(&hdrs);
}

#[tokio::test]
async fn oidc_full_login_callback_session_and_logout_with_db() {
    let Some((pool, url)) = maybe_test_pool().await else {
        eprintln!("skipping DB-backed oidc test (set TEST_DATABASE_URL or DATABASE_URL)");
        return;
    };

    let idp = MockOidcServer::start(None).await;
    let mut cfg = test_config(url);
    cfg.oidc_issuer_url = idp.issuer.clone();
    let app = build_router(AppState::new(cfg, pool.clone()));

    let team_id = Uuid::new_v4();
    sqlx::query("INSERT INTO teams (id, name) VALUES ($1, $2)")
        .bind(team_id)
        .bind(format!("OIDC-Team-{}", Uuid::new_v4()))
        .execute(&pool)
        .await
        .unwrap();

    let active_sub = format!("active-sub-{}", Uuid::new_v4());
    let inactive_sub = format!("inactive-sub-{}", Uuid::new_v4());
    let active_member_id = Uuid::new_v4();
    sqlx::query(
        r#"
        INSERT INTO members (id, team_id, issuer, subject, display_name, role, active)
        VALUES ($1, $2, $3, $4, 'OIDC Alice', 'analyst', TRUE),
               ($5, $2, $3, $6, 'OIDC Inactive', 'analyst', FALSE)
        "#,
    )
    .bind(active_member_id)
    .bind(team_id)
    .bind(&idp.issuer)
    .bind(&active_sub)
    .bind(Uuid::new_v4())
    .bind(&inactive_sub)
    .execute(&pool)
    .await
    .unwrap();

    // Start login
    let (login_st, login_hdrs, _) =
        send_request_raw(&app, Method::GET, "/api/auth/login", None, false, None, &[]).await;
    assert_eq!(login_st, StatusCode::TEMPORARY_REDIRECT);
    let (state, nonce, code_challenge, flow_cookie) = parse_login_redirect(&login_hdrs);
    let cb_uri = format!("/api/auth/callback?code=valid-auth-code&state={state}");

    // Unprovisioned subject -> 403 + clears flow cookie
    idp.set_mode(MockTokenMode::Valid {
        subject: "unknown-sub".into(),
        expected_code_challenge: code_challenge.clone(),
        nonce: nonce.clone(),
        aud: json!(["nextsocops-web", "extra-aud"]),
        azp: Some("nextsocops-web".into()),
        nbf_offset_secs: 0,
    })
    .await;
    let (st, hdrs, _) = send_request_raw(
        &app,
        Method::GET,
        &cb_uri,
        None,
        false,
        None,
        &[("cookie", &flow_cookie)],
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert_flow_cookie_cleared(&hdrs);

    // Inactive member -> 403 + clears flow cookie
    idp.set_mode(MockTokenMode::Valid {
        subject: inactive_sub,
        expected_code_challenge: code_challenge.clone(),
        nonce: nonce.clone(),
        aud: json!("nextsocops-web"),
        azp: Some("nextsocops-web".into()),
        nbf_offset_secs: 0,
    })
    .await;
    let (st, hdrs, _) = send_request_raw(
        &app,
        Method::GET,
        &cb_uri,
        None,
        false,
        None,
        &[("cookie", &flow_cookie)],
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert_flow_cookie_cleared(&hdrs);

    // Provisioned active member with multi-aud + matching azp -> 307 /, sets session & clears flow
    idp.set_mode(MockTokenMode::Valid {
        subject: active_sub,
        expected_code_challenge: code_challenge,
        nonce,
        aud: json!(["nextsocops-web", "extra-aud"]),
        azp: Some("nextsocops-web".into()),
        nbf_offset_secs: 0,
    })
    .await;
    let (st, hdrs, _) = send_request_raw(
        &app,
        Method::GET,
        &cb_uri,
        None,
        false,
        None,
        &[("cookie", &flow_cookie)],
    )
    .await;
    assert_eq!(st, StatusCode::TEMPORARY_REDIRECT);
    assert_eq!(hdrs.get("location").unwrap().to_str().unwrap(), "/");
    assert_flow_cookie_cleared(&hdrs);

    let cookies = parse_set_cookies(&hdrs);
    let session_set = cookies
        .get(SESSION_COOKIE_NAME)
        .expect("session cookie must be set");
    let session_cookie = extract_cookie_pair(session_set);

    // GET /api/session returns active member & CSRF token
    let (sess_st, _, sess_bytes) = send_request_raw(
        &app,
        Method::GET,
        "/api/session",
        None,
        false,
        None,
        &[("cookie", &session_cookie)],
    )
    .await;
    assert_eq!(sess_st, StatusCode::OK);
    let sess_json: Value = serde_json::from_slice(&sess_bytes).unwrap();
    assert_eq!(sess_json["member_id"], json!(active_member_id));
    let csrf = sess_json["csrf_token"].as_str().unwrap().to_string();

    // POST /api/auth/logout returns 204 with NO Content-Type header and revokes session
    let (logout_st, logout_hdrs, logout_bytes) = send_request_raw(
        &app,
        Method::POST,
        "/api/auth/logout",
        None,
        false,
        None,
        &[
            ("cookie", &session_cookie),
            ("origin", TEST_ORIGIN),
            ("x-csrf-token", &csrf),
        ],
    )
    .await;
    assert_eq!(logout_st, StatusCode::NO_CONTENT);
    assert!(logout_bytes.is_empty());
    assert!(
        logout_hdrs.get("content-type").is_none(),
        "204 logout must not include Content-Type header"
    );

    // Revoked session is rejected with 401
    let (after_st, _, _) = send_request_raw(
        &app,
        Method::GET,
        "/api/session",
        None,
        false,
        None,
        &[("cookie", &session_cookie)],
    )
    .await;
    assert_eq!(after_st, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn auth_csrf_tenant_isolation_and_case_lifecycle() {
    let Some((pool, url)) = maybe_test_pool().await else {
        eprintln!("skipping DB-backed test_auth_cases (set TEST_DATABASE_URL or DATABASE_URL)");
        return;
    };
    let app = build_test_app(pool.clone(), url);

    let analyst_a = create_team_and_member(&pool, "SOC-Alpha", "Alice", "analyst", true).await;
    let analyst_b = create_member_in_team(&pool, analyst_a.team_id, "Bob", "analyst", true).await;
    let reader = create_member_in_team(&pool, analyst_a.team_id, "Carol", "reader", true).await;
    let inactive = create_member_in_team(&pool, analyst_a.team_id, "Dan", "analyst", false).await;
    let other_team = create_team_and_member(&pool, "SOC-Beta", "Eve", "analyst", true).await;

    // Inactive member rejected with 401
    let (status, _) = send_json(
        &app,
        Method::GET,
        "/api/session",
        Some(&inactive),
        false,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // CSRF Origin-only (missing token) -> 403 csrf_mismatch
    let (status, _, bytes) = send_request_raw(
        &app,
        Method::POST,
        "/api/cases",
        Some(&analyst_a),
        false,
        Some(json!({ "title": "Blocked", "priority": "high" }).to_string()),
        &[("origin", TEST_ORIGIN)],
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(
        serde_json::from_slice::<Value>(&bytes).unwrap()["error"],
        json!("csrf_mismatch")
    );

    // CSRF Token-only (missing origin) -> 403 origin_mismatch
    let (status, _, bytes) = send_request_raw(
        &app,
        Method::POST,
        "/api/cases",
        Some(&analyst_a),
        false,
        Some(json!({ "title": "Blocked", "priority": "high" }).to_string()),
        &[("x-csrf-token", &analyst_a.csrf)],
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(
        serde_json::from_slice::<Value>(&bytes).unwrap()["error"],
        json!("origin_mismatch")
    );

    // CSRF/role runs BEFORE JSON parsing: malformed JSON without CSRF -> 403 (NOT 400/422)
    let (status, _, _) = send_request_raw(
        &app,
        Method::POST,
        "/api/cases",
        Some(&analyst_a),
        false,
        Some("{invalid-json".to_string()),
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Reader with malformed JSON -> 403 (NOT 400/422)
    let (status, _, _) = send_request_raw(
        &app,
        Method::POST,
        "/api/cases",
        Some(&reader),
        true,
        Some("{invalid-json".to_string()),
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Analyst with valid CSRF and malformed JSON -> 422 JSON (NOT plain-text 400)
    let (status, _, bytes) = send_request_raw(
        &app,
        Method::POST,
        "/api/cases",
        Some(&analyst_a),
        true,
        Some("{invalid-json".to_string()),
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        serde_json::from_slice::<Value>(&bytes).unwrap()["error"],
        json!("validation_error")
    );

    // Invalid UUID path parameter -> 422 JSON
    let (status, body) = send_json(
        &app,
        Method::GET,
        "/api/cases/not-a-uuid",
        Some(&analyst_a),
        false,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(body["error"], json!("validation_error"));

    // Invalid query parameter -> 422 JSON
    let (status, body) = send_json(
        &app,
        Method::GET,
        "/api/cases?limit=abc",
        Some(&analyst_a),
        false,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(body["error"], json!("validation_error"));

    // Unicode digits in CVE ID -> 422 JSON (never 500)
    let (status, _) = send_json(
        &app,
        Method::POST,
        "/api/findings",
        Some(&analyst_a),
        true,
        Some(json!({
            "source_label": "Scanner",
            "observed_at": "2026-11-28T20:00:00Z",
            "summary": "Unicode CVE test",
            "cve_id": "CVE-٢٠٢٤-٦٣٨٧"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);

    // Analyst creates 3 cases for filtering & cursor pagination tests
    let (status, created) = send_json(
        &app,
        Method::POST,
        "/api/cases",
        Some(&analyst_a),
        true,
        Some(json!({ "title": "Tenant A Case 1", "priority": "critical" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let case_id = Uuid::parse_str(created["id"].as_str().unwrap()).unwrap();

    let (st2, c2) = send_json(
        &app,
        Method::POST,
        "/api/cases",
        Some(&analyst_a),
        true,
        Some(json!({ "title": "Tenant A Case 2", "priority": "high" })),
    )
    .await;
    assert_eq!(st2, StatusCode::CREATED);
    let case_id_2 = Uuid::parse_str(c2["id"].as_str().unwrap()).unwrap();

    let (st3, _c3) = send_json(
        &app,
        Method::POST,
        "/api/cases",
        Some(&analyst_a),
        true,
        Some(json!({ "title": "Tenant A Case 3", "priority": "low" })),
    )
    .await;
    assert_eq!(st3, StatusCode::CREATED);

    // Cross-team read & writes return 404 (not 403)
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

    let (status, _) = send_json(
        &app,
        Method::PATCH,
        &format!("/api/cases/{case_id}"),
        Some(&other_team),
        true,
        Some(json!({ "status": "closed" })),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let (status, _) = send_json(
        &app,
        Method::PATCH,
        &format!("/api/cases/{case_id}/assignee"),
        Some(&other_team),
        true,
        Some(json!({ "assignee_id": other_team.member_id, "expected_assignee_id": null })),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Omitted fields on PATCH /assignee return 422
    let (status, _) = send_json(
        &app,
        Method::PATCH,
        &format!("/api/cases/{case_id}/assignee"),
        Some(&analyst_a),
        true,
        Some(json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);

    let (status, _) = send_json(
        &app,
        Method::PATCH,
        &format!("/api/cases/{case_id}/assignee"),
        Some(&analyst_a),
        true,
        Some(json!({ "assignee_id": analyst_b.member_id })),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);

    // Inactive & cross-team assignee rejected with 422
    let (status, _) = send_json(
        &app,
        Method::PATCH,
        &format!("/api/cases/{case_id}/assignee"),
        Some(&analyst_a),
        true,
        Some(json!({ "assignee_id": inactive.member_id, "expected_assignee_id": null })),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);

    let (status, _) = send_json(
        &app,
        Method::PATCH,
        &format!("/api/cases/{case_id}/assignee"),
        Some(&analyst_a),
        true,
        Some(json!({ "assignee_id": other_team.member_id, "expected_assignee_id": null })),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);

    // Valid assignment + optimistic lock 409 + no-op preserves updated_at & event count
    let (status, assign_resp) = send_json(
        &app,
        Method::PATCH,
        &format!("/api/cases/{case_id}/assignee"),
        Some(&analyst_a),
        true,
        Some(json!({ "assignee_id": analyst_b.member_id, "expected_assignee_id": null })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let assigned_at = assign_resp["updated_at"].clone();

    // Stale expected_assignee_id -> 409
    let (status, _) = send_json(
        &app,
        Method::PATCH,
        &format!("/api/cases/{case_id}/assignee"),
        Some(&analyst_a),
        true,
        Some(json!({ "assignee_id": analyst_a.member_id, "expected_assignee_id": null })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);

    // No-op assignment (same assignee_id == expected_assignee_id) preserves updated_at & emits no extra event
    let (status, noop_assign) = send_json(
        &app,
        Method::PATCH,
        &format!("/api/cases/{case_id}/assignee"),
        Some(&analyst_a),
        true,
        Some(json!({ "assignee_id": analyst_b.member_id, "expected_assignee_id": analyst_b.member_id })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(noop_assign["updated_at"], assigned_at);

    let assign_event_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM case_events WHERE case_id = $1 AND event_type = 'case_assigned'",
    )
    .bind(case_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(assign_event_count, 1);

    // Create findings (3 in team A, 1 in team B)
    let mut finding_ids = Vec::new();
    for i in 0..3 {
        let (st, f) = send_json(
            &app,
            Method::POST,
            "/api/findings",
            Some(&analyst_a),
            true,
            Some(json!({
                "source_label": format!("Asset Scanner {i}"),
                "observed_at": format!("2026-11-28T20:0{i}:00Z"),
                "summary": format!("OpenSSH 9.6p1 observed #{i}"),
                "cve_id": "CVE-2024-6387"
            })),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED);
        finding_ids.push(f["id"].as_str().unwrap().to_string());
    }

    let (_, other_finding) = send_json(
        &app,
        Method::POST,
        "/api/findings",
        Some(&other_team),
        true,
        Some(json!({
            "source_label": "Other Team",
            "observed_at": "2026-11-28T20:10:00Z",
            "summary": "Isolated finding"
        })),
    )
    .await;
    let other_finding_id = other_finding["id"].as_str().unwrap();

    // Linking another team's finding -> 404
    let (status, _) = send_json(
        &app,
        Method::PUT,
        &format!("/api/cases/{case_id}/findings/{other_finding_id}"),
        Some(&analyst_a),
        true,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Link valid finding
    let finding_id = &finding_ids[0];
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

    // Close case -> 200; no-op re-close preserves updated_at & event count
    let (status, closed_resp) = send_json(
        &app,
        Method::PATCH,
        &format!("/api/cases/{case_id}"),
        Some(&analyst_a),
        true,
        Some(json!({ "status": "closed" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let closed_at = closed_resp["updated_at"].clone();

    let (status, reclosed_resp) = send_json(
        &app,
        Method::PATCH,
        &format!("/api/cases/{case_id}"),
        Some(&analyst_a),
        true,
        Some(json!({ "status": "closed" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(reclosed_resp["updated_at"], closed_at);

    let close_events: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM case_events WHERE case_id = $1 AND event_type = 'case_closed'",
    )
    .bind(case_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(close_events, 1);

    // Mutations while closed return 409
    let (st, _) = send_json(
        &app,
        Method::PATCH,
        &format!("/api/cases/{case_id}/assignee"),
        Some(&analyst_a),
        true,
        Some(json!({ "assignee_id": analyst_a.member_id, "expected_assignee_id": analyst_b.member_id })),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT);

    let (st, _) = send_json(
        &app,
        Method::PUT,
        &format!("/api/cases/{case_id}/findings/{}", finding_ids[1]),
        Some(&analyst_a),
        true,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT);

    let (st, _) = send_json(
        &app,
        Method::DELETE,
        &format!("/api/cases/{case_id}/findings/{finding_id}"),
        Some(&analyst_a),
        true,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT);

    // GET /api/cases filters (status=closed, assignee=me for Bob, unassigned) & cursor pagination
    let (st, closed_list) = send_json(
        &app,
        Method::GET,
        "/api/cases?status=closed",
        Some(&analyst_a),
        false,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(closed_list["items"].as_array().unwrap().len(), 1);
    assert_eq!(closed_list["items"][0]["id"], json!(case_id));

    let (st, bob_list) = send_json(
        &app,
        Method::GET,
        "/api/cases?assignee=me",
        Some(&analyst_b),
        false,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(bob_list["items"].as_array().unwrap().len(), 1);
    assert_eq!(bob_list["items"][0]["id"], json!(case_id));

    let (st, un_list) = send_json(
        &app,
        Method::GET,
        "/api/cases?assignee=unassigned",
        Some(&analyst_a),
        false,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(un_list["items"].as_array().unwrap().len(), 2);

    // Paginate all 3 cases with limit=2
    let (st, page1) = send_json(
        &app,
        Method::GET,
        "/api/cases?limit=2",
        Some(&analyst_a),
        false,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(page1["items"].as_array().unwrap().len(), 2);
    let cursor = page1["next_cursor"].as_str().expect("next_cursor expected");

    let (st, page2) = send_json(
        &app,
        Method::GET,
        &format!("/api/cases?limit=2&cursor={cursor}"),
        Some(&analyst_a),
        false,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(page2["items"].as_array().unwrap().len(), 1);
    assert!(page2["next_cursor"].is_null());

    // Paginate findings with limit=2 via X-Next-Cursor header
    let (st, hdrs1, bytes1) = send_request_raw(
        &app,
        Method::GET,
        "/api/findings?limit=2",
        Some(&analyst_a),
        false,
        None,
        &[],
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let fpage1: Vec<Value> = serde_json::from_slice(&bytes1).unwrap();
    assert_eq!(fpage1.len(), 2);
    let fcursor = hdrs1
        .get("x-next-cursor")
        .expect("x-next-cursor header expected")
        .to_str()
        .unwrap();

    let (st, hdrs2, bytes2) = send_request_raw(
        &app,
        Method::GET,
        &format!("/api/findings?limit=2&cursor={fcursor}"),
        Some(&analyst_a),
        false,
        None,
        &[],
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let fpage2: Vec<Value> = serde_json::from_slice(&bytes2).unwrap();
    assert_eq!(fpage2.len(), 1);
    assert!(hdrs2.get("x-next-cursor").is_none());

    // Reopen case_id and confirm link works again
    let (st, _) = send_json(
        &app,
        Method::PATCH,
        &format!("/api/cases/{case_id}"),
        Some(&analyst_a),
        true,
        Some(json!({ "status": "open" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, _) = send_json(
        &app,
        Method::PUT,
        &format!("/api/cases/{case_id}/findings/{}", finding_ids[1]),
        Some(&analyst_a),
        true,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let _ = case_id_2;
}
