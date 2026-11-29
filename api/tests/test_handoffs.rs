mod common;

use axum::http::{Method, StatusCode};
use common::{
    build_test_app, create_member_in_team, create_team_and_member, maybe_test_pool, send_json,
};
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
    let analyst_b = create_member_in_team(&pool, analyst_a.team_id, "Bob", "analyst", true).await;
    let other_team = create_team_and_member(&pool, "SOC-Other", "Eve", "analyst", true).await;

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
    let case_uuid = Uuid::parse_str(&case_id).unwrap();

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
            Some(payload_2.clone())
        )
    );
    assert!(
        (s1 == StatusCode::CREATED && s2 == StatusCode::CONFLICT)
            || (s2 == StatusCode::CREATED && s1 == StatusCode::CONFLICT),
        "expected exactly one 201 and one 409, got ({s1}, {s2})"
    );

    // Deterministically run idempotent-retry, tampered-retry, and cross-actor reuse against whichever writer won
    let (winner_session, winner_payload, other_session) = if s1 == StatusCode::CREATED {
        (&analyst_a, payload_1, &analyst_b)
    } else {
        (&analyst_b, payload_2, &analyst_a)
    };

    // Identical author retry returns 200 and appends zero duplicate handoff_published events
    let (retry_st, retry_body) = send_json(
        &app,
        Method::POST,
        &handoff_path,
        Some(winner_session),
        true,
        Some(winner_payload.clone()),
    )
    .await;
    assert_eq!(retry_st, StatusCode::OK);
    assert_eq!(retry_body["revision"], json!(1));

    let pub_event_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM case_events WHERE case_id = $1 AND event_type = 'handoff_published'",
    )
    .bind(case_uuid)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(pub_event_count, 1);

    // Same author + same request_id + modified body -> 409
    let mut modified = winner_payload.clone();
    modified["assessment"] = json!("Tampered retry body");
    let (conflict_st, _) = send_json(
        &app,
        Method::POST,
        &handoff_path,
        Some(winner_session),
        true,
        Some(modified),
    )
    .await;
    assert_eq!(conflict_st, StatusCode::CONFLICT);

    // Different actor reusing winner's request_id (even with identical body) -> 409
    let (cross_actor_st, _) = send_json(
        &app,
        Method::POST,
        &handoff_path,
        Some(other_session),
        true,
        Some(winner_payload.clone()),
    )
    .await;
    assert_eq!(cross_actor_st, StatusCode::CONFLICT);

    // Cross-team publish and acknowledge return 404
    let (other_pub_st, _) = send_json(
        &app,
        Method::POST,
        &handoff_path,
        Some(&other_team),
        true,
        Some(winner_payload),
    )
    .await;
    assert_eq!(other_pub_st, StatusCode::NOT_FOUND);

    let (other_ack_st, _) = send_json(
        &app,
        Method::PUT,
        &format!("/api/cases/{case_id}/handoff/1/acknowledgment"),
        Some(&other_team),
        true,
        None,
    )
    .await;
    assert_eq!(other_ack_st, StatusCode::NOT_FOUND);

    // Non-recipient Alice gets 403 on acknowledgment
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

    // Concurrent acknowledgment race by Bob: both return 200 with exact same acknowledged_at and 1 event
    let ack_path = format!("/api/cases/{case_id}/handoff/1/acknowledgment");
    let ((st_bob_1, ack_1), (st_bob_2, ack_2)) = tokio::join!(
        send_json(&app, Method::PUT, &ack_path, Some(&analyst_b), true, None),
        send_json(&app, Method::PUT, &ack_path, Some(&analyst_b), true, None)
    );
    assert_eq!(st_bob_1, StatusCode::OK);
    assert_eq!(st_bob_2, StatusCode::OK);
    assert_eq!(ack_1["acknowledged_at"], ack_2["acknowledged_at"]);

    let ack_event_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM case_events WHERE case_id = $1 AND event_type = 'handoff_acknowledged'",
    )
    .bind(case_uuid)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(ack_event_count, 1);

    // DB defense-in-depth trigger prevents mutating publication columns or overwriting receipt
    let tamper_res = sqlx::query(
        "UPDATE handoff_revisions SET request_digest = 'tampered' WHERE case_id = $1 AND revision = 1",
    )
    .bind(case_uuid)
    .execute(&pool)
    .await;
    assert!(
        tamper_res.is_err(),
        "DB trigger must reject publication column mutation"
    );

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
    assert!(!cur["citations"][0]["observation"]
        .as_str()
        .unwrap()
        .is_empty());
}

#[tokio::test]
async fn handoff_history_pagination_reader_ack_and_state_precedence() {
    let Some((pool, url)) = maybe_test_pool().await else {
        eprintln!(
            "skipping DB-backed handoff history test (set TEST_DATABASE_URL or DATABASE_URL)"
        );
        return;
    };
    let app = build_test_app(pool.clone(), url);

    let analyst_a = create_team_and_member(&pool, "SOC-Hist", "Alice", "analyst", true).await;
    let analyst_b = create_member_in_team(&pool, analyst_a.team_id, "Bob", "analyst", true).await;
    let reader = create_member_in_team(&pool, analyst_a.team_id, "Carol", "reader", true).await;

    let (_, case_obj) = send_json(
        &app,
        Method::POST,
        "/api/cases",
        Some(&analyst_a),
        true,
        Some(json!({ "title": "State precedence & history", "priority": "medium" })),
    )
    .await;
    let case_id = case_obj["id"].as_str().unwrap().to_string();
    let case_uuid = Uuid::parse_str(&case_id).unwrap();

    let (_, finding) = send_json(
        &app,
        Method::POST,
        "/api/findings",
        Some(&analyst_a),
        true,
        Some(json!({
            "source_label": "SIEM",
            "observed_at": "2026-11-28T22:00:00Z",
            "summary": "Suspicious lateral movement"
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

    // Assign to active reader and publish revision 1
    let (st, _) = send_json(
        &app,
        Method::PATCH,
        &format!("/api/cases/{case_id}/assignee"),
        Some(&analyst_a),
        true,
        Some(json!({ "assignee_id": reader.member_id, "expected_assignee_id": null })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, rev1) = send_json(
        &app,
        Method::POST,
        &format!("/api/cases/{case_id}/handoff"),
        Some(&analyst_a),
        true,
        Some(json!({
            "request_id": Uuid::new_v4(),
            "expected_revision": 0,
            "recipient_id": reader.member_id,
            "assessment": "Rev 1 for reader",
            "confidence_level": "medium",
            "confidence_rationale": "Initial triage",
            "next_action": "Review evidence",
            "open_questions": [],
            "citations": [{ "finding_id": finding_id, "observation": "Rev 1 obs" }]
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    assert_eq!(rev1["state"], json!("awaiting_acknowledgment"));

    // Active assigned reader CAN acknowledge their addressed handoff
    let (st, ack1) = send_json(
        &app,
        Method::PUT,
        &format!("/api/cases/{case_id}/handoff/1/acknowledgment"),
        Some(&reader),
        true,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let original_ack_at = ack1["acknowledged_at"].clone();

    let (_, cur_after_ack) = send_json(
        &app,
        Method::GET,
        &format!("/api/cases/{case_id}/handoff"),
        Some(&reader),
        false,
        None,
    )
    .await;
    assert_eq!(cur_after_ack["state"], json!("acknowledged"));

    // Reassign case from reader -> Bob: state precedence MUST become recipient_changed
    let (st, _) = send_json(
        &app,
        Method::PATCH,
        &format!("/api/cases/{case_id}/assignee"),
        Some(&analyst_a),
        true,
        Some(
            json!({ "assignee_id": analyst_b.member_id, "expected_assignee_id": reader.member_id }),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (_, cur_after_reassign) = send_json(
        &app,
        Method::GET,
        &format!("/api/cases/{case_id}/handoff"),
        Some(&analyst_a),
        false,
        None,
    )
    .await;
    assert_eq!(cur_after_reassign["state"], json!("recipient_changed"));

    let (_, cases_list) = send_json(
        &app,
        Method::GET,
        "/api/cases",
        Some(&analyst_a),
        false,
        None,
    )
    .await;
    let listed = cases_list["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == json!(case_id))
        .unwrap();
    assert_eq!(listed["handoff_state"], json!("recipient_changed"));

    // Publish rev 2 and rev 3 addressed to Bob
    for expected_rev in [1, 2] {
        let (st, _) = send_json(
            &app,
            Method::POST,
            &format!("/api/cases/{case_id}/handoff"),
            Some(&analyst_a),
            true,
            Some(json!({
                "request_id": Uuid::new_v4(),
                "expected_revision": expected_rev,
                "recipient_id": analyst_b.member_id,
                "assessment": format!("Rev {} for Bob", expected_rev + 1),
                "confidence_level": "high",
                "confidence_rationale": "Updated",
                "next_action": "Contain host",
                "open_questions": [],
                "citations": [{ "finding_id": finding_id, "observation": "Updated obs" }]
            })),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED);
    }

    // Close the case
    let (st, _) = send_json(
        &app,
        Method::PATCH,
        &format!("/api/cases/{case_id}"),
        Some(&analyst_a),
        true,
        Some(json!({ "status": "closed" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // Publishing on a closed case returns 409
    let (st, _) = send_json(
        &app,
        Method::POST,
        &format!("/api/cases/{case_id}/handoff"),
        Some(&analyst_a),
        true,
        Some(json!({
            "request_id": Uuid::new_v4(),
            "expected_revision": 3,
            "recipient_id": analyst_b.member_id,
            "assessment": "Closed case publish",
            "confidence_level": "low",
            "confidence_rationale": "Blocked",
            "next_action": "None",
            "open_questions": [],
            "citations": [{ "finding_id": finding_id, "observation": "Blocked" }]
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT);

    // Reader retries rev 1 ack AFTER reassignment, superseding (rev 3), AND case closure:
    // MUST still return 200 with identical microsecond-exact acknowledged_at and 0 duplicate events!
    let (st, ack_retry) = send_json(
        &app,
        Method::PUT,
        &format!("/api/cases/{case_id}/handoff/1/acknowledgment"),
        Some(&reader),
        true,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(ack_retry["acknowledged_at"], original_ack_at);

    let ack_events: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM case_events WHERE case_id = $1 AND revision = 1 AND event_type = 'handoff_acknowledged'",
    )
    .bind(case_uuid)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(ack_events, 1);

    // Handoff history cursor pagination (limit=2 across revisions 3, 2, 1)
    let (st, h1) = send_json(
        &app,
        Method::GET,
        &format!("/api/cases/{case_id}/handoff/history?limit=2"),
        Some(&analyst_a),
        false,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let items1 = h1["items"].as_array().unwrap();
    assert_eq!(items1.len(), 2);
    assert_eq!(items1[0]["revision"], json!(3));
    assert_eq!(items1[1]["revision"], json!(2));
    assert_eq!(h1["next_before_revision"], json!(2));

    let (st, h2) = send_json(
        &app,
        Method::GET,
        &format!("/api/cases/{case_id}/handoff/history?before_revision=2&limit=2"),
        Some(&analyst_a),
        false,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let items2 = h2["items"].as_array().unwrap();
    assert_eq!(items2.len(), 1);
    assert_eq!(items2[0]["revision"], json!(1));
    assert_eq!(items2[0]["state"], json!("recipient_changed"));
    assert!(h2["next_before_revision"].is_null());
}
