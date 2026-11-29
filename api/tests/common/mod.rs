#![allow(dead_code)]

use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use axum::Router;
use chrono::{Duration, Utc};
use http_body_util::BodyExt;
use nextsocops_api::auth::{hash_token, random_urlsafe_token, SESSION_COOKIE_NAME};
use nextsocops_api::config::Config;
use nextsocops_api::{build_router, db, AppState};
use serde_json::Value;
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;

pub const TEST_ORIGIN: &str = "http://localhost:3000";

pub fn test_config(database_url: String) -> Config {
    Config {
        app_origin: TEST_ORIGIN.to_string(),
        bind_addr: "127.0.0.1:0".parse().unwrap(),
        session_cookie_secure: false,
        database_url,
        oidc_issuer_url: "http://localhost:8081/realms/nextsocops".to_string(),
        oidc_client_id: "nextsocops-web".to_string(),
        oidc_client_secret: "test-secret".to_string(),
        oidc_redirect_uri: "http://localhost:3000/api/auth/callback".to_string(),
        tavily_api_key: None,
        gemini_api_key: None,
        slm_base_url: "http://127.0.0.1:8080/v1".to_string(),
        slm_model: "nextsocops-4b-it2.gguf".to_string(),
        slm_api_key: None,
        enable_investigations: true,
        enable_neon: false,
        web_build_dir: None,
    }
}

/// Connects to TEST_DATABASE_URL (or DATABASE_URL) and runs migrations.
/// Returns None if no live test Postgres is configured so offline unit/router checks still pass.
pub async fn maybe_test_pool() -> Option<(PgPool, String)> {
    let url = std::env::var("TEST_DATABASE_URL")
        .or_else(|_| std::env::var("DATABASE_URL"))
        .ok()?;
    let pool = db::connect_pool(&url).await.ok()?;
    db::run_migrations(&pool)
        .await
        .expect("migrations must apply cleanly");
    Some((pool, url))
}

pub fn build_test_app(pool: PgPool, url: String) -> Router {
    let cfg = test_config(url);
    build_router(AppState::new(cfg, pool))
}

pub struct TestSession {
    pub team_id: Uuid,
    pub member_id: Uuid,
    pub cookie: String,
    pub csrf: String,
}

pub async fn create_team_and_member(
    pool: &PgPool,
    team_name: &str,
    display_name: &str,
    role: &str,
    active: bool,
) -> TestSession {
    let team_id = Uuid::new_v4();
    sqlx::query("INSERT INTO teams (id, name) VALUES ($1, $2)")
        .bind(team_id)
        .bind(format!("{team_name}-{}", Uuid::new_v4()))
        .execute(pool)
        .await
        .unwrap();

    create_member_in_team(pool, team_id, display_name, role, active).await
}

pub async fn create_member_in_team(
    pool: &PgPool,
    team_id: Uuid,
    display_name: &str,
    role: &str,
    active: bool,
) -> TestSession {
    let member_id = Uuid::new_v4();
    sqlx::query(
        r#"
        INSERT INTO members (id, team_id, issuer, subject, display_name, role, active)
        VALUES ($1, $2, 'http://test-issuer', $3, $4, $5, $6)
        "#,
    )
    .bind(member_id)
    .bind(team_id)
    .bind(Uuid::new_v4().to_string())
    .bind(display_name)
    .bind(role)
    .bind(active)
    .execute(pool)
    .await
    .unwrap();

    let raw_token = random_urlsafe_token(32);
    let token_hash = hash_token(&raw_token);
    let csrf = random_urlsafe_token(24);
    sqlx::query(
        r#"
        INSERT INTO sessions (token_hash, member_id, csrf_token, expires_at)
        VALUES ($1, $2, $3, $4)
        "#,
    )
    .bind(token_hash)
    .bind(member_id)
    .bind(&csrf)
    .bind(Utc::now() + Duration::hours(2))
    .execute(pool)
    .await
    .unwrap();

    TestSession {
        team_id,
        member_id,
        cookie: format!("{SESSION_COOKIE_NAME}={raw_token}"),
        csrf,
    }
}

pub async fn send_json(
    app: &Router,
    method: Method,
    uri: &str,
    session: Option<&TestSession>,
    include_csrf: bool,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(s) = session {
        builder = builder.header("cookie", &s.cookie);
        if include_csrf {
            builder = builder
                .header("origin", TEST_ORIGIN)
                .header("x-csrf-token", &s.csrf);
        }
    }
    let req_body = match body {
        Some(v) => {
            builder = builder.header("content-type", "application/json");
            Body::from(v.to_string())
        }
        None => Body::empty(),
    };
    let req = builder.body(req_body).unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let json_val = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap_or(Value::Null)
    };
    (status, json_val)
}
