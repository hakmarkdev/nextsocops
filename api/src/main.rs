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
    let bind_addr = config.bind_addr;
    let state = AppState::new(config, pool);
    let app = build_router(state);

    let listener = TcpListener::bind(bind_addr).await?;
    tracing::info!(%bind_addr, "listening");
    axum::serve(listener, app).await?;

    Ok(())
}
