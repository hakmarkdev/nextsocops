pub mod config;
pub mod db;

use axum::Router;
use config::Config;
use sqlx::PgPool;
use std::sync::Arc;

#[derive(Clone)]
pub struct AppState {
    pub config: Arc<Config>,
    pub db: PgPool,
    pub http: reqwest::Client,
}

impl AppState {
    pub fn new(config: Config, db: PgPool) -> Self {
        let http = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(15))
            .build()
            .expect("failed to build reqwest client");
        Self {
            config: Arc::new(config),
            db,
            http,
        }
    }
}

pub fn build_router(state: AppState) -> Router {
    Router::new().with_state(state)
}
