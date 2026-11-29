use crate::config::Config;
use crate::providers::advisories::{KevCache, KevStatus};
use crate::providers::distil::{run_slm_draft, PROMPT_VERSION};
use crate::providers::gemini::{
    apply_hard_escalation_rules, route_decision_with_endpoint, run_neon_critique_with_endpoint,
    ReviewRecommendation,
};
use crate::providers::tavily::{search_advisories_with_url, RetrievedSource};
use crate::storage::clickhouse::{ChInvestigationMetricRow, ChSourceRow};
use crate::storage::outbox::{
    enqueue_outbox_tx, metric_outbox_payload, source_outbox_payload, OutboxTopic,
};
use crate::worker::enrichment::{
    assemble_bundle_text, build_finding_map, build_structured_enrichment,
    find_tavily_kev_confirmation, load_selected_findings,
};
use crate::worker::{ClaimedJob, WorkerEndpoints, DECISION_CAP, NEON_CAP, SLM_CAP, TAVILY_CAP};
use chrono::{DateTime, Utc};
use serde_json::{json, Map, Value};
use sqlx::PgPool;
use std::time::{Duration, Instant};
use uuid::Uuid;

pub async fn execute_job_with_endpoints(
    pool: &PgPool,
    http: &reqwest::Client,
    config: &Config,
    kev_cache: &KevCache,
    endpoints: &WorkerEndpoints,
    job: ClaimedJob,
    total_budget: Duration,
) {
    let run_started = Instant::now();
    let deadline = run_started + total_budget;
    let mut stage_outcomes = Map::new();

    // 1. Recheck requester active status before any provider call
    let requester_active: Option<bool> =
        sqlx::query_scalar("SELECT active FROM members WHERE id = $1 AND team_id = $2")
            .bind(job.requester_id)
            .bind(job.team_id)
            .fetch_optional(pool)
            .await
            .ok()
            .flatten();

    if requester_active != Some(true) {
        stage_outcomes.insert("auth_recheck".into(), json!("requester_inactive"));
        log_stage_telemetry(
            job.run_id,
            "auth_recheck",
            "requester_inactive",
            run_started.elapsed(),
            None,
            0,
            Some("requester_inactive"),
        );
        finish_run(
            pool,
            &job,
            "failed",
            "failed",
            Some("requester_inactive"),
            &stage_outcomes,
            RunMetricContext::early(run_started),
        )
        .await;
        return;
    }

    // 2. Load and sanitize selected findings (verifying case_findings linkage)
    let findings =
        match load_selected_findings(pool, job.team_id, job.case_id, &job.selected_finding_ids)
            .await
        {
            Ok(f) => f,
            Err(err) => {
                tracing::error!(run_id = %job.run_id, error = %err, "failed to load findings");
                stage_outcomes.insert("load_findings".into(), json!("db_error"));
                finish_run(
                    pool,
                    &job,
                    "failed",
                    "failed",
                    Some("findings_load_error"),
                    &stage_outcomes,
                    RunMetricContext::early(run_started),
                )
                .await;
                return;
            }
        };

    if findings.is_empty() {
        stage_outcomes.insert("load_findings".into(), json!("no_linked_findings"));
        finish_run(
            pool,
            &job,
            "failed",
            "failed",
            Some("no_linked_findings"),
            &stage_outcomes,
            RunMetricContext::early(run_started),
        )
        .await;
        return;
    }

    // 3. Stage: Concurrent Tavily search + CISA KEV lookup bounded by TAVILY_CAP (10s)
    let Some(retrieval_timeout) = remaining_stage_timeout(deadline, TAVILY_CAP) else {
        stage_outcomes.insert("tavily".into(), json!("budget_exhausted"));
        finish_run(
            pool,
            &job,
            "failed",
            "failed",
            Some("budget_exhausted"),
            &stage_outcomes,
            RunMetricContext::early(run_started),
        )
        .await;
        return;
    };

    let retrieval_started = Instant::now();
    let normalized_cve = job
        .query_inputs
        .cve_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let tavily_fut = async {
        match config.tavily_api_key.as_deref() {
            Some(tavily_key) => Some(
                search_advisories_with_url(
                    http,
                    &endpoints.tavily_search_url,
                    tavily_key,
                    &job.approved_query,
                    normalized_cve,
                    retrieval_timeout,
                )
                .await,
            ),
            None => None,
        }
    };

    let kev_fut = async {
        match normalized_cve {
            Some(cve) => Some(kev_cache.lookup(http, cve, None, retrieval_timeout).await),
            None => None,
        }
    };

    let (tavily_res, mut kev_result) = tokio::join!(tavily_fut, kev_fut);
    let retrieval_elapsed = retrieval_started.elapsed();

    let mut sources: Vec<RetrievedSource> = Vec::new();
    match tavily_res {
        Some(Ok(report)) => {
            let outcome = report.outcome_label();
            stage_outcomes.insert("tavily".into(), json!(outcome));
            log_stage_telemetry(
                job.run_id,
                "retrieve_sources",
                outcome,
                retrieval_elapsed,
                None,
                report.total_requests,
                if report.failed_requests > 0 {
                    Some("tavily_partial_failure")
                } else {
                    None
                },
            );
            sources = report.sources;
        }
        Some(Err(err)) => {
            let err_category = err.code();
            stage_outcomes.insert("tavily".into(), json!("degraded"));
            log_stage_telemetry(
                job.run_id,
                "retrieve_sources",
                "degraded",
                retrieval_elapsed,
                None,
                if normalized_cve.is_some() { 3 } else { 1 },
                Some(err_category),
            );
        }
        None => {
            stage_outcomes.insert("tavily".into(), json!("skipped_no_key"));
            log_stage_telemetry(
                job.run_id,
                "retrieve_sources",
                "skipped_no_key",
                retrieval_elapsed,
                None,
                0,
                None,
            );
        }
    }

    // Fallback: if direct KEV feed was unavailable (Unverified) and an authoritative
    // CISA KEV Tavily result explicitly confirms the CVE, mark KEV Listed citing that URL.
    if let (Some(cve), Some(ref mut kev)) = (normalized_cve, &mut kev_result) {
        if kev.status == KevStatus::Unverified {
            if let Some(confirming_url) = find_tavily_kev_confirmation(&sources, cve) {
                kev.status = KevStatus::Listed;
                kev.source_url = confirming_url.to_string();
            }
        }
    }

    let finding_map = build_finding_map(&findings);
    let structured_enrichment =
        build_structured_enrichment(normalized_cve, kev_result.as_ref(), &sources, finding_map);
    let has_source_conflict = !structured_enrichment.disagreements.is_empty();
    let has_useful_enrichment = !sources.is_empty()
        || kev_result
            .as_ref()
            .is_some_and(|k| k.status != KevStatus::Unverified);

    let enrichment_val = serde_json::to_value(&structured_enrichment).unwrap_or(Value::Null);

    match persist_sources_and_enrichment(
        pool,
        job.run_id,
        job.lease_token,
        &sources,
        &enrichment_val,
        &stage_outcomes,
    )
    .await
    {
        Ok(true) => {}
        Ok(false) => {
            tracing::warn!(
                run_id = %job.run_id,
                stage = "retrieve_sources",
                "lease lost before persisting sources; aborting cleanly"
            );
            return;
        }
        Err(err) => {
            tracing::error!(
                run_id = %job.run_id,
                error = %err,
                "database error persisting sources and enrichment"
            );
            stage_outcomes.insert("persist_sources".into(), json!("db_error"));
            finish_run(
                pool,
                &job,
                "failed",
                "failed",
                Some("persistence_error"),
                &stage_outcomes,
                RunMetricContext {
                    kev_status: structured_enrichment.kev_status.as_str(),
                    applicability: None,
                    source_count: sources.len() as u16,
                    duration_ms: run_started.elapsed().as_millis() as u64,
                    model_version: None,
                },
            )
            .await;
            return;
        }
    }

    // 4. Stage: distil SLM draft
    let (bundle_text, allowed_ids) = assemble_bundle_text(&findings, &sources);
    let Some(slm_timeout) = remaining_stage_timeout(deadline, SLM_CAP) else {
        stage_outcomes.insert("slm".into(), json!("budget_exhausted"));
        let (final_status, final_stage) = if has_useful_enrichment {
            ("needs_review", "slm_draft")
        } else {
            ("failed", "failed")
        };
        finish_run(
            pool,
            &job,
            final_status,
            final_stage,
            Some("budget_exhausted"),
            &stage_outcomes,
            RunMetricContext {
                kev_status: structured_enrichment.kev_status.as_str(),
                applicability: None,
                source_count: sources.len() as u16,
                duration_ms: run_started.elapsed().as_millis() as u64,
                model_version: None,
            },
        )
        .await;
        return;
    };

    let slm_started = Instant::now();
    let draft = match run_slm_draft(
        http,
        &config.slm_base_url,
        &config.slm_model,
        config.slm_api_key.as_deref(),
        &bundle_text,
        &allowed_ids,
        slm_timeout,
    )
    .await
    {
        Ok(d) => {
            stage_outcomes.insert("slm".into(), json!("ok"));
            log_stage_telemetry(
                job.run_id,
                "slm_draft",
                "ok",
                slm_started.elapsed(),
                Some(&config.slm_model),
                1,
                None,
            );
            d
        }
        Err(err) => {
            let err_category = err.code();
            stage_outcomes.insert("slm".into(), json!(err_category));
            log_stage_telemetry(
                job.run_id,
                "slm_draft",
                "failed",
                slm_started.elapsed(),
                Some(&config.slm_model),
                1,
                Some(err_category),
            );
            let (final_status, final_stage, reason) = if has_useful_enrichment {
                ("needs_review", "slm_draft", "slm_unavailable_or_invalid")
            } else {
                ("failed", "failed", "all_providers_failed")
            };
            finish_run(
                pool,
                &job,
                final_status,
                final_stage,
                Some(reason),
                &stage_outcomes,
                RunMetricContext {
                    kev_status: structured_enrichment.kev_status.as_str(),
                    applicability: None,
                    source_count: sources.len() as u16,
                    duration_ms: run_started.elapsed().as_millis() as u64,
                    model_version: Some(&config.slm_model),
                },
            )
            .await;
            return;
        }
    };

    let draft_json = serde_json::to_value(&draft).unwrap_or(Value::Null);
    match persist_draft(
        pool,
        job.run_id,
        job.lease_token,
        &draft_json,
        &config.slm_model,
        PROMPT_VERSION,
        &stage_outcomes,
    )
    .await
    {
        Ok(true) => {}
        Ok(false) => {
            tracing::warn!(
                run_id = %job.run_id,
                stage = "slm_draft",
                "lease lost while persisting draft; aborting cleanly"
            );
            return;
        }
        Err(err) => {
            tracing::error!(run_id = %job.run_id, error = %err, "database error persisting draft");
            finish_run(
                pool,
                &job,
                "failed",
                "failed",
                Some("persistence_error"),
                &stage_outcomes,
                RunMetricContext {
                    kev_status: structured_enrichment.kev_status.as_str(),
                    applicability: Some(draft.applicability.as_str()),
                    source_count: sources.len() as u16,
                    duration_ms: run_started.elapsed().as_millis() as u64,
                    model_version: Some(&config.slm_model),
                },
            )
            .await;
            return;
        }
    }

    // 5. Stage: Gemini Decision 1 routing + deterministic hard escalation rules
    let decision_started = Instant::now();
    let (recommendation, decision_outcome, decision_reqs, decision_err) =
        match remaining_stage_timeout(deadline, DECISION_CAP) {
            None => {
                // Do not issue an external call after the 60s execution budget is exhausted.
                let rec = apply_hard_escalation_rules(
                    ReviewRecommendation::RequestDeeperReview,
                    &draft,
                    has_source_conflict,
                    job.request_deeper_review,
                );
                (rec, "budget_exhausted", 0, Some("budget_exhausted"))
            }
            Some(decision_timeout) => {
                let (rec, outcome) = route_decision_with_endpoint(
                    http,
                    &endpoints.gemini_api_base,
                    &endpoints.gemini_decision_model,
                    config.gemini_api_key.as_deref(),
                    &bundle_text,
                    &draft,
                    has_source_conflict,
                    job.request_deeper_review,
                    decision_timeout,
                )
                .await;
                let reqs = usize::from(config.gemini_api_key.is_some());
                let err_cat = if outcome == "ok" || outcome == "rules_fallback_no_key" {
                    None
                } else {
                    Some(outcome)
                };
                (rec, outcome, reqs, err_cat)
            }
        };
    stage_outcomes.insert("decision_1".into(), json!(decision_outcome));
    log_stage_telemetry(
        job.run_id,
        "decision_1",
        decision_outcome,
        decision_started.elapsed(),
        Some(&endpoints.gemini_decision_model),
        decision_reqs,
        decision_err,
    );

    // 6. Stage: Optional Gemini 4 Neon critique when escalated
    let neon_started = Instant::now();
    let (final_status, critique_val, failure_reason) = match recommendation {
        ReviewRecommendation::ShowDraft => {
            stage_outcomes.insert("neon".into(), json!("skipped_not_escalated"));
            ("complete", None, None)
        }
        ReviewRecommendation::InsufficientEvidence => {
            stage_outcomes.insert("neon".into(), json!("skipped_insufficient_evidence"));
            ("needs_review", None, None)
        }
        ReviewRecommendation::RequestDeeperReview => {
            match remaining_stage_timeout(deadline, NEON_CAP) {
                None => {
                    stage_outcomes.insert("neon".into(), json!("budget_exhausted"));
                    log_stage_telemetry(
                        job.run_id,
                        "neon",
                        "budget_exhausted",
                        neon_started.elapsed(),
                        Some(&endpoints.gemini_neon_model),
                        0,
                        Some("neon_budget_exhausted"),
                    );
                    ("needs_review", None, Some("neon_budget_exhausted"))
                }
                Some(neon_timeout) => match run_neon_critique_with_endpoint(
                    http,
                    &endpoints.gemini_api_base,
                    &endpoints.gemini_neon_model,
                    config.gemini_api_key.as_deref(),
                    config.enable_neon,
                    &bundle_text,
                    &draft,
                    &allowed_ids,
                    neon_timeout,
                )
                .await
                {
                    Ok(critique) => {
                        stage_outcomes.insert("neon".into(), json!("ok"));
                        log_stage_telemetry(
                            job.run_id,
                            "neon",
                            "ok",
                            neon_started.elapsed(),
                            Some(&endpoints.gemini_neon_model),
                            1,
                            None,
                        );
                        (
                            "complete",
                            Some(serde_json::to_value(&critique).unwrap_or(Value::Null)),
                            None,
                        )
                    }
                    Err(err) => {
                        let err_category = err.code();
                        stage_outcomes.insert("neon".into(), json!(err_category));
                        log_stage_telemetry(
                            job.run_id,
                            "neon",
                            "degraded",
                            neon_started.elapsed(),
                            Some(&endpoints.gemini_neon_model),
                            usize::from(config.enable_neon && config.gemini_api_key.is_some()),
                            Some(err_category),
                        );
                        ("needs_review", None, None)
                    }
                },
            }
        }
    };

    let metric_ctx = RunMetricContext {
        kev_status: structured_enrichment.kev_status.as_str(),
        applicability: Some(draft.applicability.as_str()),
        source_count: sources.len() as u16,
        duration_ms: run_started.elapsed().as_millis() as u64,
        model_version: Some(&config.slm_model),
    };

    if finalize_run_tx(
        pool,
        &job,
        final_status,
        "finished",
        Some(recommendation.as_str()),
        critique_val,
        failure_reason,
        &stage_outcomes,
        metric_ctx,
    )
    .await
    {
        log_stage_telemetry(
            job.run_id,
            "finished",
            final_status,
            run_started.elapsed(),
            Some(&config.slm_model),
            0,
            failure_reason,
        );
    }
}

fn log_stage_telemetry(
    run_id: Uuid,
    stage: &str,
    outcome: &str,
    duration: Duration,
    model_version: Option<&str>,
    request_count: usize,
    error_category: Option<&str>,
) {
    tracing::info!(
        run_id = %run_id,
        stage = stage,
        outcome = outcome,
        duration_ms = duration.as_millis() as u64,
        model_version = model_version.unwrap_or("none"),
        request_count = request_count,
        error_category = error_category.unwrap_or("none"),
        "investigation stage telemetry"
    );
}

pub async fn persist_sources_and_enrichment(
    pool: &PgPool,
    run_id: Uuid,
    lease_token: Uuid,
    sources: &[RetrievedSource],
    enrichment: &Value,
    stage_outcomes: &Map<String, Value>,
) -> Result<bool, sqlx::Error> {
    let mut tx = pool.begin().await?;

    let team_id: Option<Uuid> = sqlx::query_scalar(
        r#"
        UPDATE investigation_runs
        SET stage = 'slm_draft',
            enrichment = $1,
            stage_outcomes = $2
        WHERE id = $3 AND lease_token = $4 AND status = 'running'
        RETURNING team_id
        "#,
    )
    .bind(enrichment)
    .bind(Value::Object(stage_outcomes.clone()))
    .bind(run_id)
    .bind(lease_token)
    .fetch_optional(&mut *tx)
    .await?;

    let Some(team_id) = team_id else {
        tx.rollback().await?;
        return Ok(false);
    };

    for s in sources {
        let res = sqlx::query(
            r#"
            INSERT INTO investigation_sources (run_id, source_id, url, title, excerpt, retrieved_at, advisory_class)
            VALUES ($1, $2, $3, $4, $5, $6, $7)
            ON CONFLICT (run_id, source_id) DO NOTHING
            "#,
        )
        .bind(run_id)
        .bind(&s.source_id)
        .bind(&s.url)
        .bind(&s.title)
        .bind(&s.excerpt)
        .bind(s.retrieved_at)
        .bind(&s.advisory_class)
        .execute(&mut *tx)
        .await?;

        if res.rows_affected() > 0 {
            enqueue_outbox_tx(
                &mut tx,
                OutboxTopic::InvestigationSource,
                team_id,
                run_id,
                &source_outbox_payload(&ChSourceRow {
                    team_id,
                    run_id,
                    source_id: s.source_id.clone(),
                    url: s.url.clone(),
                    title: s.title.clone(),
                    excerpt: s.excerpt.clone(),
                    retrieved_at: s.retrieved_at,
                    advisory_class: s.advisory_class.clone(),
                }),
            )
            .await?;
        }
    }

    tx.commit().await?;
    Ok(true)
}

async fn persist_draft(
    pool: &PgPool,
    run_id: Uuid,
    lease_token: Uuid,
    draft: &Value,
    model_version: &str,
    prompt_version: &str,
    stage_outcomes: &Map<String, Value>,
) -> Result<bool, sqlx::Error> {
    let res = sqlx::query(
        r#"
        UPDATE investigation_runs
        SET stage = 'route_and_critique',
            draft = $1,
            model_version = $2,
            prompt_version = $3,
            stage_outcomes = $4
        WHERE id = $5 AND lease_token = $6 AND status = 'running'
        "#,
    )
    .bind(draft)
    .bind(model_version)
    .bind(prompt_version)
    .bind(Value::Object(stage_outcomes.clone()))
    .bind(run_id)
    .bind(lease_token)
    .execute(pool)
    .await?;
    Ok(res.rows_affected() > 0)
}

struct RunMetricContext<'a> {
    kev_status: &'a str,
    applicability: Option<&'a str>,
    source_count: u16,
    duration_ms: u64,
    model_version: Option<&'a str>,
}

impl<'a> RunMetricContext<'a> {
    fn early(run_started: Instant) -> Self {
        Self {
            kev_status: "unverified",
            applicability: None,
            source_count: 0,
            duration_ms: run_started.elapsed().as_millis() as u64,
            model_version: None,
        }
    }
}

async fn finish_run(
    pool: &PgPool,
    job: &ClaimedJob,
    status: &str,
    stage: &str,
    failure_reason: Option<&str>,
    stage_outcomes: &Map<String, Value>,
    metric: RunMetricContext<'_>,
) -> bool {
    finalize_run_tx(
        pool,
        job,
        status,
        stage,
        None,
        None,
        failure_reason,
        stage_outcomes,
        metric,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn finalize_run_tx(
    pool: &PgPool,
    job: &ClaimedJob,
    status: &str,
    stage: &str,
    review_recommendation: Option<&str>,
    critique: Option<Value>,
    failure_reason: Option<&str>,
    stage_outcomes: &Map<String, Value>,
    metric: RunMetricContext<'_>,
) -> bool {
    let mut tx = match pool.begin().await {
        Ok(tx) => tx,
        Err(err) => {
            tracing::error!(
                run_id = %job.run_id,
                stage = stage,
                error = %err,
                "database error starting finalize_run_tx"
            );
            return false;
        }
    };

    let finished_at: Option<DateTime<Utc>> = match sqlx::query_scalar(
        r#"
        UPDATE investigation_runs
        SET status = $1,
            stage = $2,
            review_recommendation = COALESCE($3, review_recommendation),
            critique = COALESCE($4, critique),
            stage_outcomes = $5,
            failure_reason = $6,
            finished_at = NOW()
        WHERE id = $7 AND lease_token = $8 AND status = 'running'
        RETURNING finished_at
        "#,
    )
    .bind(status)
    .bind(stage)
    .bind(review_recommendation)
    .bind(critique)
    .bind(Value::Object(stage_outcomes.clone()))
    .bind(failure_reason)
    .bind(job.run_id)
    .bind(job.lease_token)
    .fetch_optional(&mut *tx)
    .await
    {
        Ok(ts) => ts,
        Err(err) => {
            tracing::error!(
                run_id = %job.run_id,
                stage = stage,
                error = %err,
                "database error in finalize_run_tx"
            );
            return false;
        }
    };

    let Some(finished_at) = finished_at else {
        tracing::warn!(
            run_id = %job.run_id,
            stage = stage,
            "lease lost before finalize_run_tx update"
        );
        return false;
    };

    if let Err(err) = enqueue_outbox_tx(
        &mut tx,
        OutboxTopic::InvestigationMetric,
        job.team_id,
        job.run_id,
        &metric_outbox_payload(&ChInvestigationMetricRow {
            team_id: job.team_id,
            run_id: job.run_id,
            case_id: job.case_id,
            status: status.to_string(),
            review_recommendation: review_recommendation.map(ToString::to_string),
            kev_status: metric.kev_status.to_string(),
            applicability: metric.applicability.map(ToString::to_string),
            source_count: metric.source_count,
            duration_ms: metric.duration_ms,
            model_version: metric.model_version.map(ToString::to_string),
            finished_at,
        }),
    )
    .await
    {
        tracing::error!(
            run_id = %job.run_id,
            stage = stage,
            error = %err,
            "database error enqueueing investigation metric outbox"
        );
        return false;
    }

    if let Err(err) = tx.commit().await {
        tracing::error!(
            run_id = %job.run_id,
            stage = stage,
            error = %err,
            "database error committing finalize_run_tx"
        );
        return false;
    }

    true
}

pub fn remaining_stage_timeout(deadline: Instant, stage_cap: Duration) -> Option<Duration> {
    let now = Instant::now();
    if now >= deadline {
        return None;
    }
    Some(stage_cap.min(deadline - now))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stage_budget_caps_at_remaining_deadline() {
        let far = Instant::now() + Duration::from_secs(50);
        let d = remaining_stage_timeout(far, Duration::from_secs(10)).unwrap();
        assert!(d <= Duration::from_secs(10));

        let near = Instant::now() + Duration::from_secs(3);
        let d2 = remaining_stage_timeout(near, Duration::from_secs(20)).unwrap();
        assert!(d2 <= Duration::from_secs(3));

        let past = Instant::now() - Duration::from_secs(1);
        assert!(remaining_stage_timeout(past, Duration::from_secs(10)).is_none());
    }
}
