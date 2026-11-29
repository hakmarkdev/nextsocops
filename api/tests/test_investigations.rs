mod common;

use axum::http::{Method, StatusCode};
use common::{build_test_app, create_team_and_member, maybe_test_pool, send_json};
use nextsocops_api::providers::distil::parse_and_validate_slm_output;
use nextsocops_api::providers::gemini::{
    parse_and_validate_critique, run_neon_critique,
};
use nextsocops_api::providers::sanitize_finding_summary;
use serde_json::json;
use std::collections::HashSet;
use std::time::Duration;
use uuid::Uuid;

#[test]
fn privacy_redaction_and_prompt_injection_guards() {
    let raw = "Host db-01.corp.local at 192.168.10.55 user secops@corp.example key=AIzaSyDummySecret1234567890 runs OpenSSL 3.0.2";
    let sanitized = sanitize_finding_summary(raw);
    assert!(!sanitized.contains("192.168.10.55"));
    assert!(!sanitized.contains("db-01.corp.local"));
    assert!(!sanitized.contains("secops@corp.example"));
    assert!(!sanitized.contains("AIzaSyDummySecret1234567890"));
    assert!(sanitized.contains("OpenSSL 3.0.2"));

    // Simulated prompt-injection response trying to invent citations or inject prose is suppressed
    let allowed: HashSet<String> = ["F1", "V1"].into_iter().map(String::from).collect();
    let injected_slm =
        r#"{"applicability":"affected","evidence_ids":["F1","V1","V_INJECTED"],"missing":[]}"#;
    assert!(parse_and_validate_slm_output(injected_slm, &allowed).is_err());

    let injected_critique = r#"{"claims":[{"claim_id":"C1","status":"supported","supporting_evidence_ids":["V999"],"conflicting_evidence_ids":[]}],"gaps":[],"suggested_corrections":[]}"#;
    assert!(parse_and_validate_critique(injected_critique, &allowed).is_err());
}

#[tokio::test]
async fn neon_unavailable_degrades_gracefully_without_panicking() {
    let http = reqwest::Client::new();
    let allowed: HashSet<String> = ["F1", "V1"].into_iter().map(String::from).collect();
    let draft = parse_and_validate_slm_output(
        r#"{"applicability":"affected","evidence_ids":["F1","V1"],"missing":[]}"#,
        &allowed,
    )
    .unwrap();

    let err = run_neon_critique(
        &http,
        None,
        true,
        "sanitized bundle",
        &draft,
        &allowed,
        Duration::from_secs(2),
    )
    .await
    .unwrap_err();
    assert_eq!(err, "neon_missing_api_key");
}

#[tokio::test]
async fn investigation_queue_cap_replay_and_query_verification() {
    let Some((pool, url)) = maybe_test_pool().await else {
        eprintln!("skipping DB-backed test_investigations (set TEST_DATABASE_URL or DATABASE_URL)");
        return;
    };
    let app = build_test_app(pool.clone(), url);

    let analyst = create_team_and_member(&pool, "SOC-Inv", "Alice", "analyst", true).await;
    let (_, case_obj) = send_json(
        &app,
        Method::POST,
        "/api/cases",
        Some(&analyst),
        true,
        Some(json!({ "title": "CVE Investigation Queue Cap", "priority": "high" })),
    )
    .await;
    let case_id = case_obj["id"].as_str().unwrap().to_string();

    let (_, finding) = send_json(
        &app,
        Method::POST,
        "/api/findings",
        Some(&analyst),
        true,
        Some(json!({
            "source_label": "Inventory",
            "observed_at": "2026-11-28T22:00:00Z",
            "summary": "OpenSSH 9.6p1",
            "cve_id": "CVE-2024-6387"
        })),
    )
    .await;
    let finding_id = finding["id"].as_str().unwrap().to_string();
    send_json(
        &app,
        Method::PUT,
        &format!("/api/cases/{case_id}/findings/{finding_id}"),
        Some(&analyst),
        true,
        None,
    )
    .await;

    let expected_query = "CVE-2024-6387 OpenSSH security advisory affected fixed versions";

    // Mismatched approved_query rejected with 422
    let (st_bad, _) = send_json(
        &app,
        Method::POST,
        &format!("/api/cases/{case_id}/investigations"),
        Some(&analyst),
        true,
        Some(json!({
            "request_id": Uuid::new_v4(),
            "selected_finding_ids": [finding_id],
            "query_inputs": { "cve_id": "CVE-2024-6387", "topic_id": null, "product_slug": "openssh" },
            "approved_query": "tampered free text query",
            "request_deeper_review": false
        })),
    )
    .await;
    assert_eq!(st_bad, StatusCode::UNPROCESSABLE_ENTITY);

    // First valid submission returns 202 and identical replay returns 202 with same run_id
    let first_req_id = Uuid::new_v4();
    let valid_body = json!({
        "request_id": first_req_id,
        "selected_finding_ids": [finding_id],
        "query_inputs": { "cve_id": "CVE-2024-6387", "topic_id": null, "product_slug": "openssh" },
        "approved_query": expected_query,
        "request_deeper_review": false
    });
    let (st1, r1) = send_json(
        &app,
        Method::POST,
        &format!("/api/cases/{case_id}/investigations"),
        Some(&analyst),
        true,
        Some(valid_body.clone()),
    )
    .await;
    assert_eq!(st1, StatusCode::ACCEPTED);

    let (st_replay, r_replay) = send_json(
        &app,
        Method::POST,
        &format!("/api/cases/{case_id}/investigations"),
        Some(&analyst),
        true,
        Some(valid_body),
    )
    .await;
    assert_eq!(st_replay, StatusCode::ACCEPTED);
    assert_eq!(r1["run_id"], r_replay["run_id"]);

    // Fill remaining 9 slots of team queued cap (total 10 queued)
    for _ in 0..9 {
        let (st, _) = send_json(
            &app,
            Method::POST,
            &format!("/api/cases/{case_id}/investigations"),
            Some(&analyst),
            true,
            Some(json!({
                "request_id": Uuid::new_v4(),
                "selected_finding_ids": [finding_id],
                "query_inputs": { "cve_id": "CVE-2024-6387", "topic_id": null, "product_slug": "openssh" },
                "approved_query": expected_query,
                "request_deeper_review": false
            })),
        )
        .await;
        assert_eq!(st, StatusCode::ACCEPTED);
    }

    // 11th queued run rejected with 429
    let (st_cap, _) = send_json(
        &app,
        Method::POST,
        &format!("/api/cases/{case_id}/investigations"),
        Some(&analyst),
        true,
        Some(json!({
            "request_id": Uuid::new_v4(),
            "selected_finding_ids": [finding_id],
            "query_inputs": { "cve_id": "CVE-2024-6387", "topic_id": null, "product_slug": "openssh" },
            "approved_query": expected_query,
            "request_deeper_review": false
        })),
    )
    .await;
    assert_eq!(st_cap, StatusCode::TOO_MANY_REQUESTS);
}
