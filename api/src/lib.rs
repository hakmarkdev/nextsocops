pub mod advisories;
pub mod auth;
pub mod cases;
pub mod config;
pub mod db;
pub mod handoffs;
pub mod investigations;
pub mod models;
pub mod providers;
pub mod schemas;

use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::{any, get};
use axum::{Json, Router};
use config::Config;
use serde_json::{json, Value};
use sqlx::PgPool;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tower_http::services::{ServeDir, ServeFile};

#[derive(Clone)]
pub struct AppState {
    pub config: Arc<Config>,
    pub db: PgPool,
    pub http: reqwest::Client,
    pub oidc: auth::OidcCache,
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
            oidc: auth::OidcCache::default(),
        }
    }
}

pub fn resolve_web_build_dir(configured: Option<&str>) -> Option<PathBuf> {
    let candidate = configured
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("../web/build"));
    if is_valid_spa_dir(&candidate) {
        Some(candidate)
    } else {
        None
    }
}

fn is_valid_spa_dir(dir: &Path) -> bool {
    dir.is_dir() && dir.join("index.html").is_file()
}

pub fn build_router(state: AppState) -> Router {
    let web_dir = resolve_web_build_dir(state.config.web_build_dir.as_deref());

    let router = Router::new()
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .merge(auth::router())
        .merge(cases::router())
        .merge(handoffs::router())
        .merge(investigations::router())
        .route("/api/{*rest}", any(api_not_found))
        .with_state(state);

    if let Some(dir) = web_dir {
        let index_file = dir.join("index.html");
        tracing::info!(dir = %dir.display(), "serving static SvelteKit SPA bundle");
        let spa = ServeDir::new(dir).not_found_service(ServeFile::new(index_file));
        router.fallback_service(spa)
    } else {
        router
    }
}

async fn api_not_found() -> (StatusCode, Json<Value>) {
    (StatusCode::NOT_FOUND, Json(json!({ "error": "not_found" })))
}

async fn healthz() -> (StatusCode, Json<Value>) {
    (StatusCode::OK, Json(json!({ "status": "ok" })))
}

async fn readyz(State(state): State<AppState>) -> (StatusCode, Json<Value>) {
    match db::check_ready(&state.db).await {
        Ok(()) => (StatusCode::OK, Json(json!({ "status": "ready" }))),
        Err(err) => {
            tracing::warn!(error = %err, "readiness check failed");
            (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(json!({ "status": "unavailable" })),
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn healthz_returns_ok() {
        let (status, Json(body)) = healthz().await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, json!({ "status": "ok" }));
    }

    #[tokio::test]
    async fn api_not_found_returns_json_404() {
        let (status, Json(body)) = api_not_found().await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(body, json!({ "error": "not_found" }));
    }

    #[test]
    fn resolve_web_build_dir_rejects_missing_dir() {
        assert_eq!(
            resolve_web_build_dir(Some("/tmp/nextsocops-nonexistent-spa-dir")),
            None
        );
    }
}
