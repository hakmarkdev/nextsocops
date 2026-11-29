#![allow(dead_code)]

use axum::body::Body;
use axum::extract::State;
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, Request, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::{Form, Json, Router};
use chrono::{Duration, Utc};
use http_body_util::BodyExt;
use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
use nextsocops_api::auth::{
    hash_token, pkce_s256_challenge, random_urlsafe_token, SESSION_COOKIE_NAME,
};
use nextsocops_api::config::Config;
use nextsocops_api::storage::postgres as db;
use nextsocops_api::{build_router, AppState};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::PgPool;
use std::collections::HashMap;
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio::sync::Mutex;
use tower::ServiceExt;
use uuid::Uuid;

pub const TEST_ORIGIN: &str = "http://localhost:3000";

// Test-only ES256 (P-256) keypair used solely by MockOidcServer in integration tests.
const TEST_ES256_PRIVATE_PEM: &str = "-----BEGIN PRIVATE KEY-----\n\
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgai6tq9cyIjDCrsPD\n\
hWTVOLC43kApzsk5nGIeddYAC7mhRANCAAT/7REm8Fpo4viuSIXJroDjTXzCzy88\n\
mtkR71MLjQPLoeYr0zkuZTUBbJUAtQtuCCKdlTB0psziVv5ArFEJnAfz\n\
-----END PRIVATE KEY-----\n";
const TEST_ES256_JWK_X: &str = "_-0RJvBaaOL4rkiFya6A4018ws8vPJrZEe9TC40Dy6E";
const TEST_ES256_JWK_Y: &str = "5ivTOS5lNQFslQC1C24IIp2VMHSmzOJW_kCsUQmcB_M";
const TEST_ES256_KID: &str = "mock-es256-sig-1";

pub fn test_config(database_url: String) -> Config {
    Config {
        app_origin: TEST_ORIGIN.to_string(),
        bind_addr: "127.0.0.1:0".parse().unwrap(),
        session_cookie_secure: false,
        database_url,
        oidc_issuer_url: "http://localhost:8081/realms/nextsocops".to_string(),
        oidc_discovery_url: None,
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
        enable_clickhouse: false,
        clickhouse_url: "http://127.0.0.1:8123".to_string(),
        clickhouse_database: "nextsocops".to_string(),
        clickhouse_user: "nextsocops".to_string(),
        clickhouse_password: None,
        web_build_dir: None,
    }
}

/// Connects to TEST_DATABASE_URL (panicking if configured but unreachable) or falls back
/// to DATABASE_URL (returning None if unreachable so offline unit/router tests still pass).
pub async fn maybe_test_pool() -> Option<(PgPool, String)> {
    if let Ok(url) = std::env::var("TEST_DATABASE_URL") {
        let trimmed = url.trim().to_string();
        if !trimmed.is_empty() {
            let pool = db::connect_pool(&trimmed)
                .await
                .expect("TEST_DATABASE_URL is set but PostgreSQL connection failed");
            db::run_migrations(&pool)
                .await
                .expect("migrations must apply cleanly");
            return Some((pool, trimmed));
        }
    }

    let url = std::env::var("DATABASE_URL")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())?;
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
    let (status, _, bytes) = send_request_raw(
        app,
        method,
        uri,
        session,
        include_csrf,
        body.map(|v| v.to_string()),
        &[],
    )
    .await;
    let json_val = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap_or(Value::Null)
    };
    (status, json_val)
}

pub async fn send_request_raw(
    app: &Router,
    method: Method,
    uri: &str,
    session: Option<&TestSession>,
    include_csrf: bool,
    raw_json_body: Option<String>,
    extra_headers: &[(&str, &str)],
) -> (StatusCode, HeaderMap, Vec<u8>) {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(s) = session {
        builder = builder.header("cookie", &s.cookie);
        if include_csrf {
            builder = builder
                .header("origin", TEST_ORIGIN)
                .header("x-csrf-token", &s.csrf);
        }
    }
    for (k, v) in extra_headers {
        let name = HeaderName::from_bytes(k.as_bytes()).unwrap();
        let val = HeaderValue::from_str(v).unwrap();
        builder = builder.header(name, val);
    }
    let req_body = match raw_json_body {
        Some(raw) => {
            builder = builder.header("content-type", "application/json");
            Body::from(raw)
        }
        None => Body::empty(),
    };
    let req = builder.body(req_body).unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = resp
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes()
        .to_vec();
    (status, headers, bytes)
}

#[derive(Clone)]
pub enum MockTokenMode {
    Valid {
        subject: String,
        expected_code_challenge: String,
        nonce: String,
        aud: Value,
        azp: Option<String>,
        nbf_offset_secs: i64,
    },
    Redirect307,
}

#[derive(Clone)]
pub struct MockOidcState {
    pub issuer: String,
    pub discovery_issuer_override: Option<String>,
    pub mode: Arc<Mutex<MockTokenMode>>,
}

pub struct MockOidcServer {
    pub issuer: String,
    pub state: MockOidcState,
    _handle: tokio::task::JoinHandle<()>,
}

#[derive(Serialize)]
struct MockIdClaims {
    iss: String,
    sub: String,
    aud: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    azp: Option<String>,
    nonce: String,
    iat: i64,
    nbf: i64,
    exp: i64,
}

#[derive(Deserialize)]
struct MockTokenForm {
    code: String,
    code_verifier: String,
    client_id: String,
    client_secret: String,
    redirect_uri: String,
}

impl MockOidcServer {
    pub async fn start(discovery_issuer_override: Option<String>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let issuer = format!("http://{addr}/realms/test");

        let state = MockOidcState {
            issuer: issuer.clone(),
            discovery_issuer_override,
            mode: Arc::new(Mutex::new(MockTokenMode::Redirect307)),
        };

        let app = Router::new()
            .route(
                "/realms/test/.well-known/openid-configuration",
                get(mock_discovery),
            )
            .route("/realms/test/jwks", get(mock_jwks))
            .route("/realms/test/token", post(mock_token))
            .with_state(state.clone());

        let handle = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        Self {
            issuer,
            state,
            _handle: handle,
        }
    }

    pub async fn set_mode(&self, mode: MockTokenMode) {
        *self.state.mode.lock().await = mode;
    }
}

async fn mock_discovery(State(state): State<MockOidcState>) -> Json<Value> {
    let iss = state
        .discovery_issuer_override
        .clone()
        .unwrap_or_else(|| state.issuer.clone());
    Json(json!({
        "issuer": iss,
        "authorization_endpoint": format!("{}/auth", state.issuer),
        "token_endpoint": format!("{}/token", state.issuer),
        "jwks_uri": format!("{}/jwks", state.issuer),
    }))
}

async fn mock_jwks() -> Json<Value> {
    // Include decoy encryption key + wrong-curve key alongside the valid ES256 signing key
    Json(json!({
        "keys": [
            {
                "kid": "decoy-enc-key",
                "kty": "RSA",
                "use": "enc",
                "alg": "RSA-OAEP",
                "n": "AQAB",
                "e": "AQAB"
            },
            {
                "kid": "decoy-p384-key",
                "kty": "EC",
                "use": "sig",
                "alg": "ES384",
                "crv": "P-384",
                "x": TEST_ES256_JWK_X,
                "y": TEST_ES256_JWK_Y
            },
            {
                "kid": TEST_ES256_KID,
                "kty": "EC",
                "use": "sig",
                "alg": "ES256",
                "crv": "P-256",
                "x": TEST_ES256_JWK_X,
                "y": TEST_ES256_JWK_Y
            }
        ]
    }))
}

async fn mock_token(
    State(state): State<MockOidcState>,
    Form(form): Form<MockTokenForm>,
) -> Response {
    let mode = state.mode.lock().await.clone();
    match mode {
        MockTokenMode::Redirect307 => {
            Redirect::temporary("http://127.0.0.1:9/leak").into_response()
        }
        MockTokenMode::Valid {
            subject,
            expected_code_challenge,
            nonce,
            aud,
            azp,
            nbf_offset_secs,
        } => {
            if form.code != "valid-auth-code"
                || form.client_id != "nextsocops-web"
                || form.client_secret != "test-secret"
                || form.redirect_uri != "http://localhost:3000/api/auth/callback"
                || pkce_s256_challenge(&form.code_verifier) != expected_code_challenge
            {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "error": "invalid_grant" })),
                )
                    .into_response();
            }

            let now = Utc::now().timestamp();
            let claims = MockIdClaims {
                iss: state.issuer.clone(),
                sub: subject,
                aud,
                azp,
                nonce,
                iat: now,
                nbf: now + nbf_offset_secs,
                exp: now + 300,
            };
            let mut header = Header::new(Algorithm::ES256);
            header.kid = Some(TEST_ES256_KID.to_string());
            let key = EncodingKey::from_ec_pem(TEST_ES256_PRIVATE_PEM.as_bytes()).unwrap();
            let id_token = encode(&header, &claims, &key).unwrap();
            Json(json!({
                "access_token": "mock-access",
                "token_type": "Bearer",
                "id_token": id_token
            }))
            .into_response()
        }
    }
}

pub fn parse_set_cookies(headers: &HeaderMap) -> HashMap<String, String> {
    let mut out = HashMap::new();
    for val in headers.get_all("set-cookie") {
        if let Ok(s) = val.to_str() {
            if let Some(first_part) = s.split(';').next() {
                if let Some((k, v)) = first_part.split_once('=') {
                    out.insert(k.trim().to_string(), s.to_string());
                    let _ = v;
                }
            }
        }
    }
    out
}

pub fn extract_cookie_pair(set_cookie_header: &str) -> String {
    set_cookie_header
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_string()
}
