use chrono::{Duration as ChronoDuration, Utc};
use nextsocops_api::advisories::{KevCache, KevStatus};
use nextsocops_api::config::Config;
use nextsocops_api::db;
use nextsocops_api::investigations::{
    StructuredQueryInputs, INVESTIGATION_NOTIFY_CHANNEL, MAX_RUNNING_PER_TEAM,
};
use nextsocops_api::providers::distil::{run_slm_draft, Applicability, PROMPT_VERSION};
use nextsocops_api::providers::gemini::{
    route_decision, run_neon_critique, ReviewRecommendation,
};
use nextsocops_api::providers::sanitize_finding_summary;
use nextsocops_api::providers::tavily::{search_advisories, RetrievedSource};
use serde_json::{json, Map, Value};
use sqlx::postgres::PgListener;
use sqlx::{PgPool, Row};
use std::collections::HashSet;
use std::time::{Duration, Instant};
use tracing_subscriber::EnvFilter;
use uuid::Uuid;

const TOTAL_BUDGET: Duration = Duration::from_secs(60);
const LEASE_SECONDS: i64 = 75;
const TAVILY_CAP: Duration = Duration::from_secs(10);
const SLM_CAP: Duration = Duration::from_secs(20);
const DECISION_CAP: Duration = Duration::from_secs(10);
const NEON_CAP: Duration = Duration::from_secs(20);
const POLL_FALLBACK: Duration = Duration::from_secs(2);

struct ClaimedJob {
    run_id: Uuid,
    team_id: Uuid,
    case_id: Uuid,
    requester_id: Uuid,
    lease_token: Uuid,
    approved_query: String,
    query_inputs: StructuredQueryInputs,
    selected_finding_ids: Vec<Uuid>,
    request_deeper_review: bool,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let _ = dotenvy::dotenv();
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| EnvFilter::new("info,worker=debug,nextsocops_api=debug")),
        )
        .json()
        .init();

    let config = Config::from_env()?;
    tracing::info!(?config, "starting nextsocops investigation worker");

    let pool = db::connect_pool(&config.database_url).await?;
    let http = reqwest::Client::builder()
        .timeout(Duration::from_secs(25))
        .build()?;
    let kev_cache = KevCache::default();

    let mut listener = PgListener::connect_with(&pool).await?;
    listener.listen(INVESTIGATION_NOTIFY_CHANNEL).await?;

    loop {
        if let Err(err) = reconcile_expired_leases(&pool).await {
            tracing::warn!(error = %err, "lease reconciler failed");
        }

        while let Some(job) = claim_next_job(&pool).await? {
            tracing::info!(run_id = %job.run_id, case_id = %job.case_id, "claimed investigation run");
            execute_job(&pool, &http, &config, &kev_cache, job).await;
        }

        let _ = tokio::time::timeout(POLL_FALLBACK, listener.recv()).await;
    }
}

async fn reconcile_expired_leases(pool: &PgPool) -> Result<u64, sqlx::Error> {
    let res = sqlx::query(
        r#"
        UPDATE investigation_runs
        SET status = 'failed',
            stage = 'failed',
            failure_reason = 'lease_expired',
            finished_at = NOW()
        WHERE status = 'running'
          AND lease_expires_at < NOW()
        "#,
    )
    .execute(pool)
    .await?;
    if res.rows_affected() > 0 {
        tracing::warn!(expired = res.rows_affected(), "reconciled expired leases");
    }
    Ok(res.rows_affected())
}

async fn claim_next_job(pool: &PgPool) -> Result<Option<ClaimedJob>, sqlx::Error> {
    let candidate_team: Option<Uuid> = sqlx::query_scalar(
        r#"
        SELECT team_id
        FROM investigation_runs
        WHERE status = 'queued'
        ORDER BY created_at ASC
        LIMIT 1
        "#,
    )
    .fetch_optional(pool)
    .await?;

    let Some(team_id) = candidate_team else {
        return Ok(None);
    };

    let mut tx = pool.begin().await?;
    sqlx::query("SELECT id FROM teams WHERE id = $1 FOR UPDATE")
        .bind(team_id)
        .fetch_one(&mut *tx)
        .await?;

    let active_running: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM investigation_runs WHERE team_id = $1 AND status = 'running'",
    )
    .bind(team_id)
    .fetch_one(&mut *tx)
    .await?;
    if active_running >= MAX_RUNNING_PER_TEAM {
        tx.commit().await?;
        return Ok(None);
    }

    let row = sqlx::query(
        r#"
        SELECT id, team_id, case_id, requester_id, approved_query, query_inputs,
               selected_finding_ids, request_deeper_review
        FROM investigation_runs
        WHERE team_id = $1 AND status = 'queued'
        ORDER BY created_at ASC
        FOR UPDATE SKIP LOCKED
        LIMIT 1
        "#,
    )
    .bind(team_id)
    .fetch_optional(&mut *tx)
    .await?;

    let Some(row) = row else {
        tx.commit().await?;
        return Ok(None);
    };

    let run_id: Uuid = row.try_get("id")?;
    let lease_token = Uuid::new_v4();
    let now = Utc::now();
    let lease_expires_at = now + ChronoDuration::seconds(LEASE_SECONDS);

    sqlx::query(
        r#"
        UPDATE investigation_runs
        SET status = 'running',
            stage = 'retrieve_sources',
            lease_token = $1,
            lease_expires_at = $2,
            started_at = $3
        WHERE id = $4
        "#,
    )
    .bind(lease_token)
    .bind(lease_expires_at)
    .bind(now)
    .bind(run_id)
    .execute(&mut *tx)
    .await?;

    tx.commit().await?;

    let inputs_val: Value = row.try_get("query_inputs")?;
    let query_inputs: StructuredQueryInputs = serde_json::from_value(inputs_val).unwrap_or(
        StructuredQueryInputs {
            cve_id: None,
            topic_id: None,
            product_slug: None,
        },
    );

    Ok(Some(ClaimedJob {
        run_id,
        team_id,
        case_id: row.try_get("case_id")?,
        requester_id: row.try_get("requester_id")?,
        lease_token,
        approved_query: row.try_get("approved_query")?,
        query_inputs,
        selected_finding_ids: row.try_get("selected_finding_ids")?,
        request_deeper_review: row.try_get("request_deeper_review")?,
    }))
}

async fn execute_job(
    pool: &PgPool,
    http: &reqwest::Client,
    config: &Config,
    kev_cache: &KevCache,
    job: ClaimedJob,
) {
    let deadline = Instant::now() + TOTAL_BUDGET;
    let mut stage_outcomes = Map::new();

    // 1. Recheck requester active status before any provider call
    let requester_active: Option<bool> = sqlx::query_scalar(
        "SELECT active FROM members WHERE id = $1 AND team_id = $2",
    )
    .bind(job.requester_id)
    .bind(job.team_id)
    .fetch_optional(pool)
    .await
    .ok()
    .flatten();

    if requester_active != Some(true) {
        stage_outcomes.insert("auth_recheck".into(), json!("requester_inactive"));
        let _ = finish_run(
            pool,
            job.run_id,
            job.lease_token,
            "failed",
            "failed",
            Some("requester_inactive"),
            &stage_outcomes,
        )
        .await;
        return;
    }

    // 2. Load and sanitize selected findings
    let findings = match load_selected_findings(pool, job.team_id, &job.selected_finding_ids).await
    {
        Ok(f) => f,
        Err(err) => {
            tracing::error!(run_id = %job.run_id, error = %err, "failed to load findings");
            let _ = finish_run(
                pool,
                job.run_id,
                job.lease_token,
                "failed",
                "failed",
                Some("findings_load_error"),
                &stage_outcomes,
            )
            .await;
            return;
        }
    };

    // 3. Stage: Tavily search + CISA KEV lookup
    let mut sources: Vec<RetrievedSource> = Vec::new();
    let Some(tavily_timeout) = remaining_stage_timeout(deadline, TAVILY_CAP) else {
        let _ = finish_run(
            pool,
            job.run_id,
            job.lease_token,
            "failed",
            "failed",
            Some("budget_exhausted"),
            &stage_outcomes,
        )
        .await;
        return;
    };

    if let Some(tavily_key) = config.tavily_api_key.as_deref() {
        match search_advisories(
            http,
            tavily_key,
            &job.approved_query,
            job.query_inputs.cve_id.as_deref(),
            tavily_timeout,
        )
        .await
        {
            Ok(retrieved) => {
                stage_outcomes.insert("tavily".into(), json!("ok"));
                sources = retrieved;
            }
            Err(err) => {
                tracing::warn!(run_id = %job.run_id, error = %err, "tavily stage degraded");
                stage_outcomes.insert("tavily".into(), json!("degraded"));
            }
        }
    } else {
        stage_outcomes.insert("tavily".into(), json!("skipped_no_key"));
    }

    let tavily_has_cisa_kev = sources.iter().any(|s| s.advisory_class == "cisa_kev");
    let kev_result = match job.query_inputs.cve_id.as_deref() {
        Some(cve) => Some(kev_cache.lookup(http, cve, tavily_has_cisa_kev).await),
        None => None,
    };

    let enrichment = json!({
        "cve_id": job.query_inputs.cve_id,
        "kev_status": kev_result.as_ref().map(|k| k.status).unwrap_or(KevStatus::Unverified),
        "kev_checked_at": kev_result.as_ref().map(|k| k.checked_at),
        "kev_date_added": kev_result.as_ref().and_then(|k| k.date_added.clone()),
        "source_count": sources.len(),
        "local_exploitation_note": "KEV status reflects public exploitation only; verify local compromise separately."
    });

    if !persist_sources_and_enrichment(
        pool,
        job.run_id,
        job.lease_token,
        &sources,
        &enrichment,
        &stage_outcomes,
    )
    .await
    {
        tracing::warn!(run_id = %job.run_id, "lost lease before persisting sources");
        return;
    }

    // 4. Stage: distil SLM draft
    let (bundle_text, allowed_ids) = assemble_bundle_text(&findings, &sources);
    let Some(slm_timeout) = remaining_stage_timeout(deadline, SLM_CAP) else {
        let _ = finish_run(
            pool,
            job.run_id,
            job.lease_token,
            "needs_review",
            "slm_draft",
            Some("budget_exhausted"),
            &stage_outcomes,
        )
        .await;
        return;
    };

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
            d
        }
        Err(err) => {
            tracing::warn!(run_id = %job.run_id, error = %err, "slm stage failed or invalid");
            stage_outcomes.insert("slm".into(), json!("invalid_or_failed"));
            let _ = finish_run(
                pool,
                job.run_id,
                job.lease_token,
                "needs_review",
                "slm_draft",
                Some("slm_unavailable_or_invalid"),
                &stage_outcomes,
            )
            .await;
            return;
        }
    };

    let draft_json = serde_json::to_value(&draft).unwrap_or(Value::Null);
    if !persist_draft(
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
        return;
    }

    // 5. Stage: Gemini Decision 1 routing + hard escalation rules
    let has_source_conflict =
        draft.applicability == Applicability::Unknown && draft.missing.is_empty();
    let decision_timeout = remaining_stage_timeout(deadline, DECISION_CAP)
        .unwrap_or_else(|| Duration::from_secs(1));

    let (recommendation, decision_outcome) = route_decision(
        http,
        config.gemini_api_key.as_deref(),
        &bundle_text,
        &draft,
        has_source_conflict,
        job.request_deeper_review,
        decision_timeout,
    )
    .await;
    stage_outcomes.insert("decision_1".into(), json!(decision_outcome));

    // 6. Stage: Optional Gemini 4 Neon critique when escalated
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
                    ("needs_review", None, Some("neon_budget_exhausted"))
                }
                Some(neon_timeout) => match run_neon_critique(
                    http,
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
                        (
                            "complete",
                            Some(serde_json::to_value(&critique).unwrap_or(Value::Null)),
                            None,
                        )
                    }
                    Err(err) => {
                        tracing::info!(run_id = %job.run_id, reason = %err, "neon review unavailable; routing to analyst review");
                        stage_outcomes.insert("neon".into(), json!(err));
                        ("needs_review", None, None)
                    }
                },
            }
        }
    };

    let _ = sqlx::query(
        r#"
        UPDATE investigation_runs
        SET status = $1,
            stage = 'finished',
            review_recommendation = $2,
            critique = $3,
            stage_outcomes = $4,
            failure_reason = $5,
            finished_at = NOW()
        WHERE id = $6 AND lease_token = $7 AND status = 'running'
        "#,
    )
    .bind(final_status)
    .bind(recommendation.as_str())
    .bind(critique_val)
    .bind(Value::Object(stage_outcomes))
    .bind(failure_reason)
    .bind(job.run_id)
    .bind(job.lease_token)
    .execute(pool)
    .await;
}

async fn load_selected_findings(
    pool: &PgPool,
    team_id: Uuid,
    ids: &[Uuid],
) -> Result<Vec<(String, String)>, sqlx::Error> {
    let rows = sqlx::query(
        r#"
        SELECT source_label, summary
        FROM findings
        WHERE team_id = $1 AND id = ANY($2)
        ORDER BY observed_at ASC, id ASC
        "#,
    )
    .bind(team_id)
    .bind(ids)
    .fetch_all(pool)
    .await?;

    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        let label: String = r.try_get("source_label")?;
        let summary: String = r.try_get("summary")?;
        out.push((label, sanitize_finding_summary(&summary)));
    }
    Ok(out)
}

async fn persist_sources_and_enrichment(
    pool: &PgPool,
    run_id: Uuid,
    lease_token: Uuid,
    sources: &[RetrievedSource],
    enrichment: &Value,
    stage_outcomes: &Map<String, Value>,
) -> bool {
    let Ok(mut tx) = pool.begin().await else {
        return false;
    };

    let updated = sqlx::query(
        r#"
        UPDATE investigation_runs
        SET stage = 'slm_draft',
            enrichment = $1,
            stage_outcomes = $2
        WHERE id = $3 AND lease_token = $4 AND status = 'running'
        "#,
    )
    .bind(enrichment)
    .bind(Value::Object(stage_outcomes.clone()))
    .bind(run_id)
    .bind(lease_token)
    .execute(&mut *tx)
    .await;

    let Ok(res) = updated else {
        return false;
    };
    if res.rows_affected() == 0 {
        return false;
    }

    for s in sources {
        let _ = sqlx::query(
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
        .await;
    }

    tx.commit().await.is_ok()
}

async fn persist_draft(
    pool: &PgPool,
    run_id: Uuid,
    lease_token: Uuid,
    draft: &Value,
    model_version: &str,
    prompt_version: &str,
    stage_outcomes: &Map<String, Value>,
) -> bool {
    sqlx::query(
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
    .await
    .map(|r| r.rows_affected() > 0)
    .unwrap_or(false)
}

async fn finish_run(
    pool: &PgPool,
    run_id: Uuid,
    lease_token: Uuid,
    status: &str,
    stage: &str,
    failure_reason: Option<&str>,
    stage_outcomes: &Map<String, Value>,
) -> bool {
    sqlx::query(
        r#"
        UPDATE investigation_runs
        SET status = $1,
            stage = $2,
            failure_reason = $3,
            stage_outcomes = $4,
            finished_at = NOW()
        WHERE id = $5 AND lease_token = $6 AND status = 'running'
        "#,
    )
    .bind(status)
    .bind(stage)
    .bind(failure_reason)
    .bind(Value::Object(stage_outcomes.clone()))
    .bind(run_id)
    .bind(lease_token)
    .execute(pool)
    .await
    .map(|r| r.rows_affected() > 0)
    .unwrap_or(false)
}

pub fn remaining_stage_timeout(deadline: Instant, stage_cap: Duration) -> Option<Duration> {
    let now = Instant::now();
    if now >= deadline {
        return None;
    }
    Some(stage_cap.min(deadline - now))
}

pub fn assemble_bundle_text(
    findings: &[(String, String)],
    sources: &[RetrievedSource],
) -> (String, HashSet<String>) {
    let mut lines = Vec::new();
    let mut allowed = HashSet::new();

    for (idx, (label, summary)) in findings.iter().enumerate() {
        let id = format!("F{}", idx + 1);
        allowed.insert(id.clone());
        lines.push(format!("[{id}] ({label}) {summary}"));
    }
    for s in sources {
        allowed.insert(s.source_id.clone());
        lines.push(format!(
            "[{}] ({}) {} — {}",
            s.source_id, s.advisory_class, s.title, s.excerpt
        ));
    }

    (lines.join("\n"), allowed)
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

    #[test]
    fn bundle_assembly_assigns_stable_ids() {
        let findings = vec![("Inventory".into(), "OpenSSH 9.6p1".into())];
        let sources = vec![RetrievedSource {
            source_id: "V1".into(),
            url: "https://nvd.nist.gov/vuln/detail/CVE-2024-6387".into(),
            title: "NVD CVE-2024-6387".into(),
            excerpt: "Affects 8.5p1 to 9.7p1".into(),
            retrieved_at: Utc::now(),
            advisory_class: "nvd_cve".into(),
        }];
        let (text, ids) = assemble_bundle_text(&findings, &sources);
        assert!(text.contains("[F1]"));
        assert!(text.contains("[V1]"));
        assert!(ids.contains("F1"));
        assert!(ids.contains("V1"));
    }
}
