pub mod auth;
pub mod config;
pub mod domain;
pub mod error;
pub mod extractors;
pub mod providers;
pub mod routes;
pub mod shutdown;
pub mod storage;
pub mod worker;

use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::{any, get, get_service};
use axum::{Json, Router};
use config::Config;
use error::AppStateError;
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
    pub clickhouse: Option<storage::clickhouse::ClickHouseClient>,
}

impl AppState {
    /// Builds application state fallibly, validating optional ClickHouse settings and TLS client construction.
    pub fn try_new(config: Config, db: PgPool) -> Result<Self, AppStateError> {
        let clickhouse = if config.enable_clickhouse {
            Some(storage::clickhouse::ClickHouseClient::from_config(&config)?)
        } else {
            None
        };
        let http = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(15))
            .redirect(reqwest::redirect::Policy::none())
            .build()?;
        Ok(Self {
            config: Arc::new(config),
            db,
            http,
            oidc: auth::OidcCache::default(),
            clickhouse,
        })
    }

    pub fn new(config: Config, db: PgPool) -> Self {
        Self::try_new(config, db).expect("valid AppState configuration")
    }

    pub fn with_clickhouse(
        config: Config,
        db: PgPool,
        clickhouse: Option<storage::clickhouse::ClickHouseClient>,
    ) -> Self {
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
            clickhouse,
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
        .merge(routes::api_router())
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
    evaluate_ready(
        storage::postgres::check_ready(&state.db),
        state.clickhouse.as_ref(),
    )
    .await
}

async fn evaluate_ready<F>(
    pg_fut: F,
    ch: Option<&storage::clickhouse::ClickHouseClient>,
) -> (StatusCode, Json<Value>)
where
    F: std::future::Future<Output = Result<(), sqlx::Error>>,
{
    let (pg_res, ch_res) = tokio::join!(pg_fut, async {
        match ch {
            Some(client) => client.ping().await,
            None => Ok(()),
        }
    });

    if let Err(ref err) = pg_res {
        let (kind, sqlstate) = error::sanitize_sqlx_error(err);
        tracing::warn!(error_kind = kind, sqlstate = ?sqlstate, "postgres readiness check failed");
    }
    if let Err(ref err) = ch_res {
        tracing::warn!(
            error_category = err.category(),
            "clickhouse readiness check failed"
        );
    }

    if pg_res.is_ok() && ch_res.is_ok() {
        (StatusCode::OK, Json(json!({ "status": "ready" })))
    } else {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "status": "unavailable" })),
        )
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
        std::fs::write(
            tmp_dir.join("index.html"),
            "<!doctype html><title>SPA</title>",
        )
        .unwrap();

        let cfg = Config {
            app_origin: "http://localhost:3000".into(),
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            session_cookie_secure: false,
            database_url: "postgres://localhost/nextsocops".into(),
            oidc_issuer_url: "http://localhost:8081/realms/nextsocops".into(),
            oidc_discovery_url: None,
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
            enable_clickhouse: false,
            clickhouse_url: "http://127.0.0.1:8123".into(),
            clickhouse_database: "nextsocops".into(),
            clickhouse_user: "nextsocops".into(),
            clickhouse_password: None,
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
                .oneshot(
                    Request::builder()
                        .method(Method::GET)
                        .uri(path)
                        .body(Body::empty())
                        .unwrap(),
                )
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
            spa_get
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .to_vec(),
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

    #[tokio::test]
    async fn readyz_checks_clickhouse_concurrently_and_returns_503_when_down() {
        use axum::routing::get;
        use std::sync::atomic::{AtomicBool, Ordering};
        use tokio::net::TcpListener;

        let healthy = Arc::new(AtomicBool::new(true));
        let ch_app = Router::new().route(
            "/ping",
            get({
                let healthy = healthy.clone();
                move || {
                    let healthy = healthy.clone();
                    async move {
                        if healthy.load(Ordering::SeqCst) {
                            (StatusCode::OK, "Ok.\n")
                        } else {
                            (StatusCode::SERVICE_UNAVAILABLE, "down")
                        }
                    }
                }
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, ch_app).await;
        });

        let ch = storage::clickhouse::ClickHouseClient::new(
            &format!("http://{addr}"),
            "nextsocops",
            "nextsocops",
            None,
        )
        .unwrap();

        // Both Postgres and ClickHouse healthy -> 200 ready
        let (st, Json(body)) = evaluate_ready(async { Ok(()) }, Some(&ch)).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(body, json!({ "status": "ready" }));

        // Mock ClickHouse returns 503 -> 503 unavailable
        healthy.store(false, Ordering::SeqCst);
        let (st, Json(body)) = evaluate_ready(async { Ok(()) }, Some(&ch)).await;
        assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(body, json!({ "status": "unavailable" }));

        // Postgres down even when ClickHouse healthy -> 503 unavailable
        healthy.store(true, Ordering::SeqCst);
        let (st, Json(body)) =
            evaluate_ready(async { Err(sqlx::Error::PoolTimedOut) }, Some(&ch)).await;
        assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(body, json!({ "status": "unavailable" }));

        // ClickHouse disabled (None) with healthy Postgres -> 200 ready
        let (st, Json(body)) = evaluate_ready(async { Ok(()) }, None).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(body, json!({ "status": "ready" }));
    }
}
