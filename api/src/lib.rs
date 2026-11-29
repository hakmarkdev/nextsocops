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
use axum::routing::{any, get, get_service};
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
            .redirect(reqwest::redirect::Policy::none())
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
        .route("/api", any(api_not_found))
        .route("/api/", any(api_not_found))
        .route("/api/{*rest}", any(api_not_found))
        .with_state(state);

    if let Some(dir) = web_dir {
        let index_file = dir.join("index.html");
        tracing::info!(dir = %dir.display(), "serving static SvelteKit SPA bundle");
        let spa = ServeDir::new(dir).fallback(ServeFile::new(index_file));
        router.fallback_service(get_service(spa))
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
            let (kind, sqlstate) = models::sanitize_sqlx_error(&err);
            tracing::warn!(error_kind = kind, sqlstate = ?sqlstate, "readiness check failed");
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

    #[tokio::test]
    async fn api_root_and_spa_fallback_methods() {
        use axum::body::Body;
        use axum::http::{Method, Request};
        use http_body_util::BodyExt;
        use sqlx::postgres::PgPoolOptions;
        use tower::ServiceExt;

        let tmp_dir = PathBuf::from(format!("/tmp/nextsocops-spa-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&tmp_dir).unwrap();
        std::fs::write(tmp_dir.join("index.html"), "<!doctype html><title>SPA</title>").unwrap();

        let cfg = Config {
            app_origin: "http://localhost:3000".into(),
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            session_cookie_secure: false,
            database_url: "postgres://localhost/nextsocops".into(),
            oidc_issuer_url: "http://localhost:8081/realms/nextsocops".into(),
            oidc_client_id: "nextsocops-web".into(),
            oidc_client_secret: "secret".into(),
            oidc_redirect_uri: "http://localhost:3000/api/auth/callback".into(),
            tavily_api_key: None,
            gemini_api_key: None,
            slm_base_url: "http://127.0.0.1:8080/v1".into(),
            slm_model: "m".into(),
            slm_api_key: None,
            enable_investigations: true,
            enable_neon: false,
            web_build_dir: Some(tmp_dir.to_string_lossy().into_owned()),
        };
        let pool = PgPoolOptions::new()
            .connect_lazy("postgres://localhost/nextsocops")
            .unwrap();
        let app = build_router(AppState::new(cfg, pool));

        // /api, /api/, and /api/missing all return JSON 404 (never SPA HTML)
        for path in ["/api", "/api/", "/api/does-not-exist"] {
            let resp = app
                .clone()
                .oneshot(Request::builder().method(Method::GET).uri(path).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::NOT_FOUND, "path={path}");
            let bytes = resp.into_body().collect().await.unwrap().to_bytes();
            let v: Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(v, json!({ "error": "not_found" }), "path={path}");
        }

        // Non-API GET deep link returns SPA index.html
        let spa_get = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/cases/deep-link")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(spa_get.status(), StatusCode::OK);
        let html = String::from_utf8(
            spa_get.into_body().collect().await.unwrap().to_bytes().to_vec(),
        )
        .unwrap();
        assert!(html.contains("<title>SPA</title>"));

        // Non-API POST does NOT serve index.html (returns 405)
        let spa_post = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/cases/deep-link")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(spa_post.status(), StatusCode::METHOD_NOT_ALLOWED);

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }
}
