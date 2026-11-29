use nextsocops_api::config::Config;
use nextsocops_api::{build_router, db, AppState};
use tokio::net::TcpListener;
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let _ = dotenvy::dotenv();

    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| EnvFilter::new("info,nextsocops_api=debug")),
        )
        .json()
        .init();

    let config = Config::from_env()?;
    tracing::info!(?config, "starting nextsocops-api");

    let pool = db::connect_pool(&config.database_url).await?;
    db::run_migrations(&pool).await?;
    tracing::info!("database migrations applied");

    // Periodically prune expired sessions in the background
    let prune_pool = pool.clone();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(900));
        interval.tick().await; // skip immediate first tick or run after 15m
        loop {
            interval.tick().await;
            nextsocops_api::auth::prune_expired_sessions(&prune_pool).await;
        }
    });

    let bind_addr = config.bind_addr;
    let relay_pool = pool.clone();
    let state = AppState::new(config, pool);
    if let Some(ref ch) = state.clickhouse {
        ch.ensure_schema().await?;
        tracing::info!(database = %ch.database(), "clickhouse schema ensured");
        tokio::spawn(nextsocops_api::outbox::run_outbox_relay_loop(
            relay_pool,
            ch.clone(),
        ));
    }
    let app = build_router(state);

    let listener = TcpListener::bind(bind_addr).await?;
    tracing::info!(%bind_addr, "listening");
    axum::serve(listener, app).await?;

    Ok(())
}
