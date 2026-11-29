use nextsocops_api::config::Config;
use nextsocops_api::providers::advisories::KevCache;
use nextsocops_api::shutdown::shutdown_signal;
use nextsocops_api::storage::postgres as db;
use nextsocops_api::worker::{build_worker_http_client, run_worker_until, WorkerEndpoints};
use std::sync::Arc;
use tracing_subscriber::EnvFilter;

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

    let config = Arc::new(Config::from_env()?);
    tracing::info!(?config, "starting nextsocops investigation worker");

    let pool = db::connect_pool(&config.database_url).await?;
    let http = build_worker_http_client()?;
    let kev_cache = KevCache::default();
    let endpoints = Arc::new(WorkerEndpoints::from_env());

    run_worker_until(pool, http, config, kev_cache, endpoints, shutdown_signal()).await;
    Ok(())
}
