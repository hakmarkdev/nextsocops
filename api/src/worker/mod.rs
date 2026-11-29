pub mod enrichment;
pub mod executor;

pub use enrichment::{
    assemble_bundle_text, build_finding_map, build_structured_enrichment,
    find_tavily_kev_confirmation, neutralize_untrusted_text, EnrichmentClaim,
    EnrichmentDisagreement, LoadedFinding, StructuredEnrichment,
};
pub use executor::{
    execute_job_with_endpoints, persist_sources_and_enrichment, remaining_stage_timeout,
};

use crate::config::Config;
use crate::providers::advisories::KevCache;
use crate::providers::gemini::{
    configured_decision_model, configured_gemini_api_base, configured_neon_model,
};
use crate::providers::tavily::TAVILY_SEARCH_URL;
use crate::routes::investigations::{
    StructuredQueryInputs, INVESTIGATION_NOTIFY_CHANNEL, MAX_RUNNING_PER_TEAM,
};
use crate::storage::clickhouse::ClickHouseClient;
use crate::storage::outbox::run_outbox_relay_loop;
use serde_json::Value;
use sqlx::postgres::PgListener;
use sqlx::{PgPool, Row};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Semaphore;
use uuid::Uuid;

pub const TOTAL_BUDGET: Duration = Duration::from_secs(60);
pub const LEASE_SECONDS: f64 = 75.0;
pub const TAVILY_CAP: Duration = Duration::from_secs(10);
pub const SLM_CAP: Duration = Duration::from_secs(20);
pub const DECISION_CAP: Duration = Duration::from_secs(10);
pub const NEON_CAP: Duration = Duration::from_secs(20);
pub const POLL_FALLBACK: Duration = Duration::from_secs(2);
pub const RECONCILE_INTERVAL: Duration = Duration::from_secs(5);
const DEFAULT_MAX_CONCURRENCY: usize = 8;

#[derive(Debug, Clone)]
pub struct WorkerEndpoints {
    pub tavily_search_url: String,
    pub gemini_api_base: String,
    pub gemini_decision_model: String,
    pub gemini_neon_model: String,
}

impl WorkerEndpoints {
    pub fn from_env() -> Self {
        Self {
            tavily_search_url: std::env::var("TAVILY_SEARCH_URL")
                .ok()
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
                .unwrap_or_else(|| TAVILY_SEARCH_URL.to_string()),
            gemini_api_base: configured_gemini_api_base(),
            gemini_decision_model: configured_decision_model(),
            gemini_neon_model: configured_neon_model(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct ClaimedJob {
    pub run_id: Uuid,
    pub team_id: Uuid,
    pub case_id: Uuid,
    pub requester_id: Uuid,
    pub lease_token: Uuid,
    pub approved_query: String,
    pub query_inputs: StructuredQueryInputs,
    pub selected_finding_ids: Vec<Uuid>,
    pub request_deeper_review: bool,
}

/// Builds the worker HTTP client with HTTP redirects disabled (`Policy::none()`)
/// so pinned CISA KEV and provider requests cannot be redirected to arbitrary hosts or schemes.
pub fn build_worker_http_client() -> Result<reqwest::Client, reqwest::Error> {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(25))
        .redirect(reqwest::redirect::Policy::none())
        .build()
}

pub fn configured_worker_concurrency() -> usize {
    std::env::var("WORKER_MAX_CONCURRENCY")
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
        .map(|n| n.clamp(2, 64))
        .unwrap_or(DEFAULT_MAX_CONCURRENCY)
}

/// Runs the production investigation worker loop until [`std::future::pending()`].
pub async fn run_worker_loop(
    pool: PgPool,
    http: reqwest::Client,
    config: Arc<Config>,
    kev_cache: KevCache,
    endpoints: Arc<WorkerEndpoints>,
) {
    run_worker_until(
        pool,
        http,
        config,
        kev_cache,
        endpoints,
        std::future::pending(),
    )
    .await;
}

/// Runs the production investigation worker loop until `shutdown` resolves:
/// - Background lease reconciler on an independent `tokio::time::interval`
/// - Bounded concurrent job execution via `Semaphore` + `tokio::spawn`
/// - Resilient error logging and backoff on transient DB / `PgListener` errors
/// - Stops claiming new jobs cleanly on `SIGINT`/`SIGTERM`
pub async fn run_worker_until<F>(
    pool: PgPool,
    http: reqwest::Client,
    config: Arc<Config>,
    kev_cache: KevCache,
    endpoints: Arc<WorkerEndpoints>,
    shutdown: F,
) where
    F: std::future::Future<Output = ()> + Send,
{
    tokio::pin!(shutdown);
    let max_concurrency = configured_worker_concurrency();
    tracing::info!(
        max_concurrency,
        decision_model = %endpoints.gemini_decision_model,
        neon_model = %endpoints.gemini_neon_model,
        "investigation worker loop ready"
    );

    // Independent lease reconciler task (never blocked by running jobs).
    let reconcile_pool = pool.clone();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(RECONCILE_INTERVAL);
        loop {
            interval.tick().await;
            if let Err(err) = reconcile_expired_leases(&reconcile_pool).await {
                tracing::warn!(error = %err, "lease reconciler failed");
            }
        }
    });

    // Independent ClickHouse outbox relay task when ClickHouse is enabled.
    if config.enable_clickhouse {
        match ClickHouseClient::from_config(&config) {
            Ok(ch) => {
                let outbox_pool = pool.clone();
                tokio::spawn(async move {
                    run_outbox_relay_loop(outbox_pool, ch).await;
                });
            }
            Err(err) => {
                tracing::error!(
                    error_category = err.category(),
                    "failed to initialize ClickHouse client for outbox relay"
                );
            }
        }
    }

    let semaphore = Arc::new(Semaphore::new(max_concurrency));
    let mut listener: Option<PgListener> = tokio::select! {
        biased;
        _ = &mut shutdown => {
            tracing::info!("worker shutdown signal received; exiting before listener init");
            return;
        }
        l = connect_listener(&pool) => l,
    };

    loop {
        // Acquire a concurrency slot before claiming from PostgreSQL.
        let permit = tokio::select! {
            biased;
            _ = &mut shutdown => {
                tracing::info!("worker shutdown signal received; stopping new job claims");
                return;
            }
            res = semaphore.clone().acquire_owned() => match res {
                Ok(p) => p,
                Err(_) => {
                    tracing::error!("worker semaphore closed; stopping");
                    return;
                }
            }
        };

        let claim_result = tokio::select! {
            biased;
            _ = &mut shutdown => {
                drop(permit);
                tracing::info!("worker shutdown signal received; stopping worker loop");
                return;
            }
            res = claim_next_job(&pool) => res,
        };

        match claim_result {
            Ok(Some(job)) => {
                tracing::info!(
                    run_id = %job.run_id,
                    case_id = %job.case_id,
                    team_id = %job.team_id,
                    "claimed investigation run"
                );
                let job_pool = pool.clone();
                let job_http = http.clone();
                let job_cfg = config.clone();
                let job_kev = kev_cache.clone();
                let job_endpoints = endpoints.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    execute_job_with_endpoints(
                        &job_pool,
                        &job_http,
                        &job_cfg,
                        &job_kev,
                        &job_endpoints,
                        job,
                        TOTAL_BUDGET,
                    )
                    .await;
                });
                // Immediately check for more queued work while concurrency slots remain.
                continue;
            }
            Ok(None) => {
                drop(permit);
            }
            Err(err) => {
                drop(permit);
                tracing::error!(error = %err, "claim_next_job failed; backing off");
                tokio::select! {
                    biased;
                    _ = &mut shutdown => {
                        tracing::info!("worker shutdown signal received during backoff");
                        return;
                    }
                    _ = tokio::time::sleep(POLL_FALLBACK) => continue,
                }
            }
        }

        // Wait for PG NOTIFY wake-up, 2-second poll fallback, or shutdown signal.
        if let Some(ref mut pg_listener) = listener {
            tokio::select! {
                biased;
                _ = &mut shutdown => {
                    tracing::info!("worker shutdown signal received; exiting worker loop");
                    return;
                }
                res = tokio::time::timeout(POLL_FALLBACK, pg_listener.recv()) => match res {
                    Ok(Ok(_)) => {}
                    Ok(Err(err)) => {
                        tracing::warn!(error = %err, "pg listener disconnected; will reconnect");
                        listener = None;
                    }
                    Err(_) => {}
                }
            }
        } else {
            tokio::select! {
                biased;
                _ = &mut shutdown => {
                    tracing::info!("worker shutdown signal received; exiting worker loop");
                    return;
                }
                _ = tokio::time::sleep(POLL_FALLBACK) => {
                    listener = connect_listener(&pool).await;
                }
            }
        }
    }
}

async fn connect_listener(pool: &PgPool) -> Option<PgListener> {
    match PgListener::connect_with(pool).await {
        Ok(mut l) => match l.listen(INVESTIGATION_NOTIFY_CHANNEL).await {
            Ok(()) => Some(l),
            Err(err) => {
                tracing::warn!(error = %err, "failed to LISTEN on investigation channel");
                None
            }
        },
        Err(err) => {
            tracing::warn!(error = %err, "failed to connect pg listener; using poll fallback");
            None
        }
    }
}

pub async fn reconcile_expired_leases(pool: &PgPool) -> Result<u64, sqlx::Error> {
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

/// Claims the oldest eligible queued job across all teams without multi-team starvation:
/// selects candidate teams whose current running count is `< MAX_RUNNING_PER_TEAM` ordered by
/// oldest queued job, then iterates candidates under `SELECT ... FROM teams WHERE id = $1 FOR UPDATE`.
/// Lease timestamps (`started_at`, `lease_expires_at`) are computed strictly with PostgreSQL `NOW()`.
pub async fn claim_next_job(pool: &PgPool) -> Result<Option<ClaimedJob>, sqlx::Error> {
    let candidate_teams: Vec<Uuid> = sqlx::query_scalar(
        r#"
        SELECT q.team_id
        FROM investigation_runs q
        WHERE q.status = 'queued'
          AND (
            SELECT COUNT(*)
            FROM investigation_runs r
            WHERE r.team_id = q.team_id AND r.status = 'running'
          ) < $1
        GROUP BY q.team_id
        ORDER BY MIN(q.created_at) ASC
        "#,
    )
    .bind(MAX_RUNNING_PER_TEAM)
    .fetch_all(pool)
    .await?;

    for team_id in candidate_teams {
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
            tx.rollback().await?;
            continue;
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
            tx.rollback().await?;
            continue;
        };

        let run_id: Uuid = row.try_get("id")?;
        let lease_token = Uuid::new_v4();

        sqlx::query(
            r#"
            UPDATE investigation_runs
            SET status = 'running',
                stage = 'retrieve_sources',
                lease_token = $1,
                lease_expires_at = NOW() + make_interval(secs => $2),
                started_at = NOW()
            WHERE id = $3
            "#,
        )
        .bind(lease_token)
        .bind(LEASE_SECONDS)
        .bind(run_id)
        .execute(&mut *tx)
        .await?;

        tx.commit().await?;

        let inputs_val: Value = row.try_get("query_inputs")?;
        let query_inputs = serde_json::from_value::<StructuredQueryInputs>(inputs_val)
            .unwrap_or(StructuredQueryInputs {
                cve_id: None,
                topic_id: None,
                product_slug: None,
            })
            .normalize();

        return Ok(Some(ClaimedJob {
            run_id,
            team_id,
            case_id: row.try_get("case_id")?,
            requester_id: row.try_get("requester_id")?,
            lease_token,
            approved_query: row.try_get("approved_query")?,
            query_inputs,
            selected_finding_ids: row.try_get("selected_finding_ids")?,
            request_deeper_review: row.try_get("request_deeper_review")?,
        }));
    }

    Ok(None)
}

pub async fn execute_job(
    pool: &PgPool,
    http: &reqwest::Client,
    config: &Config,
    kev_cache: &KevCache,
    job: ClaimedJob,
) {
    let endpoints = WorkerEndpoints::from_env();
    execute_job_with_endpoints(pool, http, config, kev_cache, &endpoints, job, TOTAL_BUDGET).await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use sqlx::postgres::PgPoolOptions;

    #[tokio::test]
    async fn run_worker_until_exits_cleanly_on_shutdown() {
        let pool = PgPoolOptions::new()
            .connect_lazy("postgres://nextsocops:nextsocops@127.0.0.1:1/unused")
            .unwrap();
        let http = build_worker_http_client().unwrap();
        let config = Arc::new(Config {
            app_origin: "http://127.0.0.1:3000".into(),
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            session_cookie_secure: false,
            database_url: "postgres://nextsocops:nextsocops@127.0.0.1:1/unused".into(),
            oidc_issuer_url: "http://127.0.0.1:8081/realms/nextsocops".into(),
            oidc_discovery_url: None,
            oidc_client_id: "nextsocops-web".into(),
            oidc_client_secret: "nextsocops-dev-secret".into(),
            oidc_redirect_uri: "http://127.0.0.1:3000/api/auth/callback".into(),
            tavily_api_key: None,
            gemini_api_key: None,
            slm_base_url: "http://127.0.0.1:8080/v1".into(),
            slm_model: "distil".into(),
            slm_api_key: None,
            enable_investigations: true,
            enable_neon: false,
            enable_clickhouse: false,
            clickhouse_url: "http://127.0.0.1:8123".into(),
            clickhouse_database: "nextsocops".into(),
            clickhouse_user: "nextsocops".into(),
            clickhouse_password: Some("nextsocops".into()),
            web_build_dir: None,
        });
        let kev_cache = KevCache::default();
        let endpoints = Arc::new(WorkerEndpoints::from_env());

        tokio::time::timeout(
            Duration::from_secs(1),
            run_worker_until(
                pool,
                http,
                config,
                kev_cache,
                endpoints,
                std::future::ready(()),
            ),
        )
        .await
        .expect("worker loop should return immediately on shutdown signal");
    }
}
