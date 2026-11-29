mod common;

use axum::http::{Method, StatusCode};
use common::{build_test_app, create_member_in_team, create_team_and_member, maybe_test_pool, send_json};
use serde_json::json;
use uuid::Uuid;

#[tokio::test]
async fn handoff_concurrency_idempotency_receipts_and_detached_masking() {
    let Some((pool, url)) = maybe_test_pool().await else {
        eprintln!("skipping DB-backed test_handoffs (set TEST_DATABASE_URL or DATABASE_URL)");
        return;
    };
    let app = build_test_app(pool.clone(), url);

    let analyst_a = create_team_and_member(&pool, "SOC-Handoff", "Alice", "analyst", true).await;
    let analyst_b =
        create_member_in_team(&pool, analyst_a.team_id, "Bob", "analyst", true).await;

    // Create case, assign to Bob, create & link finding
    let (_, case_obj) = send_json(
        &app,
        Method::POST,
        "/api/cases",
        Some(&analyst_a),
        true,
        Some(json!({ "title": "Handoff race case", "priority": "high" })),
    )
    .await;
    let case_id = case_obj["id"].as_str().unwrap().to_string();

    let (st, _) = send_json(
        &app,
        Method::PATCH,
        &format!("/api/cases/{case_id}/assignee"),
        Some(&analyst_a),
        true,
        Some(json!({ "assignee_id": analyst_b.member_id, "expected_assignee_id": null })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (_, finding) = send_json(
        &app,
        Method::POST,
        "/api/findings",
        Some(&analyst_a),
        true,
        Some(json!({
            "source_label": "IdP Audit",
            "observed_at": "2026-11-28T21:00:00Z",
            "summary": "Unusual sign-in from new ASN"
        })),
    )
    .await;
    let finding_id = finding["id"].as_str().unwrap().to_string();

    send_json(
        &app,
        Method::PUT,
        &format!("/api/cases/{case_id}/findings/{finding_id}"),
        Some(&analyst_a),
        true,
        None,
    )
    .await;

    // Concurrent publish race: two distinct request_ids both targeting expected_revision=0
    let req_id_1 = Uuid::new_v4();
    let req_id_2 = Uuid::new_v4();
    let payload_1 = json!({
        "request_id": req_id_1,
        "expected_revision": 0,
        "recipient_id": analyst_b.member_id,
        "assessment": "Likely account takeover",
        "confidence_level": "medium",
        "confidence_rationale": "Correlated IdP alert",
        "next_action": "Verify sign-in with user",
        "open_questions": ["Was MFA prompt approved by user?"],
        "citations": [{ "finding_id": finding_id, "observation": "New ASN sign-in" }]
    });
    let payload_2 = json!({
        "request_id": req_id_2,
        "expected_revision": 0,
        "recipient_id": analyst_b.member_id,
        "assessment": "Competing revision 1",
        "confidence_level": "low",
        "confidence_rationale": "Second writer",
        "next_action": "Review",
        "open_questions": [],
        "citations": [{ "finding_id": finding_id, "observation": "Competing" }]
    });

    let handoff_path = format!("/api/cases/{case_id}/handoff");
    let ((s1, _), (s2, _)) = tokio::join!(
        send_json(
            &app,
            Method::POST,
            &handoff_path,
            Some(&analyst_a),
            true,
            Some(payload_1.clone())
        ),
        send_json(
            &app,
            Method::POST,
            &handoff_path,
            Some(&analyst_b),
            true,
            Some(payload_2)
        )
    );
    let statuses = [s1, s2];
    assert!(statuses.contains(&StatusCode::CREATED));
    assert!(statuses.contains(&StatusCode::CONFLICT));

    // If req_id_1 won, identical author retry returns 200 and modified reuse returns 409
    if s1 == StatusCode::CREATED {
        let (retry_st, _) = send_json(
            &app,
            Method::POST,
            &format!("/api/cases/{case_id}/handoff"),
            Some(&analyst_a),
            true,
            Some(payload_1.clone()),
        )
        .await;
        assert_eq!(retry_st, StatusCode::OK);

        let mut modified = payload_1.clone();
        modified["assessment"] = json!("Tampered retry body");
        let (conflict_st, _) = send_json(
            &app,
            Method::POST,
            &format!("/api/cases/{case_id}/handoff"),
            Some(&analyst_a),
            true,
            Some(modified),
        )
        .await;
        assert_eq!(conflict_st, StatusCode::CONFLICT);
    }

    // Non-recipient Alice gets 403 on acknowledgment; recipient Bob gets 200
    let (st_alice, _) = send_json(
        &app,
        Method::PUT,
        &format!("/api/cases/{case_id}/handoff/1/acknowledgment"),
        Some(&analyst_a),
        true,
        None,
    )
    .await;
    assert_eq!(st_alice, StatusCode::FORBIDDEN);

    let (st_bob, _) = send_json(
        &app,
        Method::PUT,
        &format!("/api/cases/{case_id}/handoff/1/acknowledgment"),
        Some(&analyst_b),
        true,
        None,
    )
    .await;
    assert_eq!(st_bob, StatusCode::OK);

    // Detaching finding masks metadata while preserving author's observation
    let (st_del, _) = send_json(
        &app,
        Method::DELETE,
        &format!("/api/cases/{case_id}/findings/{finding_id}"),
        Some(&analyst_a),
        true,
        None,
    )
    .await;
    assert_eq!(st_del, StatusCode::NO_CONTENT);

    let (st_cur, cur) = send_json(
        &app,
        Method::GET,
        &format!("/api/cases/{case_id}/handoff"),
        Some(&analyst_b),
        false,
        None,
    )
    .await;
    assert_eq!(st_cur, StatusCode::OK);
    assert_eq!(cur["citations"][0]["available"], json!(false));
    assert!(cur["citations"][0]["summary"].is_null());
    assert!(cur["citations"][0]["observation"].as_str().unwrap().len() > 0);
}
