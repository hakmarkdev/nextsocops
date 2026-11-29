use crate::AppState;
use axum::extract::{FromRequestParts, Query, State};
use axum::http::header::{COOKIE, ORIGIN, SET_COOKIE};
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chrono::{DateTime, Duration, Utc};
use hmac::{Hmac, Mac};
use jsonwebtoken::{decode, decode_header, Algorithm, DecodingKey, Validation};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sqlx::Row;
use std::collections::HashSet;
use std::sync::Arc;
use tokio::sync::RwLock;
use uuid::Uuid;

type HmacSha256 = Hmac<Sha256>;

pub const SESSION_COOKIE_NAME: &str = "nextsocops_session";
pub const OIDC_FLOW_COOKIE_NAME: &str = "nextsocops_oidc_flow";
const SESSION_TTL_HOURS: i64 = 12;
const FLOW_TTL_SECONDS: i64 = 300;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MemberRole {
    Analyst,
    Reader,
}

impl MemberRole {
    pub fn as_str(&self) -> &'static str {
        match self {
            MemberRole::Analyst => "analyst",
            MemberRole::Reader => "reader",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "analyst" => Some(MemberRole::Analyst),
            "reader" => Some(MemberRole::Reader),
            _ => None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct AuthUser {
    pub member_id: Uuid,
    pub team_id: Uuid,
    pub display_name: String,
    pub role: MemberRole,
    pub csrf_token: String,
    pub session_token_hash: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct SessionResponse {
    pub member_id: Uuid,
    pub team_id: Uuid,
    pub display_name: String,
    pub role: MemberRole,
    pub csrf_token: String,
}

#[derive(Debug, Clone, Default)]
pub struct OidcCache {
    discovery: Arc<RwLock<Option<OidcDiscovery>>>,
    jwks: Arc<RwLock<Option<JwksDocument>>>,
}

#[derive(Debug, Clone, Deserialize)]
struct OidcDiscovery {
    issuer: String,
    authorization_endpoint: String,
    token_endpoint: String,
    jwks_uri: String,
}

#[derive(Debug, Clone, Deserialize)]
struct JwksDocument {
    keys: Vec<JwkKey>,
}

#[derive(Debug, Clone, Deserialize)]
struct JwkKey {
    kid: Option<String>,
    kty: String,
    n: Option<String>,
    e: Option<String>,
    x: Option<String>,
    y: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
struct OidcFlowCookie {
    state: String,
    nonce: String,
    code_verifier: String,
    expires_at: i64,
}

#[derive(Debug, Deserialize)]
pub struct CallbackQuery {
    pub code: Option<String>,
    pub state: Option<String>,
    pub error: Option<String>,
}

#[derive(Debug, Deserialize)]
struct TokenResponse {
    id_token: String,
}

#[derive(Debug, Deserialize)]
struct IdTokenClaims {
    iss: String,
    sub: String,
    nonce: Option<String>,
}

#[derive(Debug)]
pub struct AuthError {
    pub status: StatusCode,
    pub message: &'static str,
}

impl AuthError {
    pub fn unauthorized() -> Self {
        Self {
            status: StatusCode::UNAUTHORIZED,
            message: "unauthorized",
        }
    }

    pub fn forbidden(message: &'static str) -> Self {
        Self {
            status: StatusCode::FORBIDDEN,
            message,
        }
    }

    pub fn bad_request(message: &'static str) -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            message,
        }
    }

    pub fn bad_gateway(message: &'static str) -> Self {
        Self {
            status: StatusCode::BAD_GATEWAY,
            message,
        }
    }

    pub fn internal() -> Self {
        Self {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            message: "internal_error",
        }
    }
}

impl IntoResponse for AuthError {
    fn into_response(self) -> Response {
        (self.status, Json(json!({ "error": self.message }))).into_response()
    }
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/auth/login", get(login))
        .route("/api/auth/callback", get(callback))
        .route("/api/auth/logout", post(logout))
        .route("/api/session", get(get_session))
}

impl FromRequestParts<AppState> for AuthUser {
    type Rejection = AuthError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let token = extract_cookie(&parts.headers, SESSION_COOKIE_NAME)
            .ok_or_else(AuthError::unauthorized)?;
        let token_hash = hash_token(&token);

        let row = sqlx::query(
            r#"
            SELECT
                m.id AS member_id,
                m.team_id AS team_id,
                m.display_name AS display_name,
                m.role AS role,
                m.active AS active,
                s.csrf_token AS csrf_token,
                s.expires_at AS expires_at
            FROM sessions s
            INNER JOIN members m ON m.id = s.member_id
            WHERE s.token_hash = $1
            "#,
        )
        .bind(&token_hash)
        .fetch_optional(&state.db)
        .await
        .map_err(|err| {
            tracing::error!(error = %err, "failed to load session");
            AuthError::internal()
        })?
        .ok_or_else(AuthError::unauthorized)?;

        let expires_at: DateTime<Utc> = row.try_get("expires_at").map_err(|_| AuthError::internal())?;
        let active: bool = row.try_get("active").map_err(|_| AuthError::internal())?;
        if !active || expires_at <= Utc::now() {
            return Err(AuthError::unauthorized());
        }

        let role_str: String = row.try_get("role").map_err(|_| AuthError::internal())?;
        let role = MemberRole::parse(&role_str).ok_or_else(AuthError::unauthorized)?;

        Ok(AuthUser {
            member_id: row.try_get("member_id").map_err(|_| AuthError::internal())?,
            team_id: row.try_get("team_id").map_err(|_| AuthError::internal())?,
            display_name: row
                .try_get("display_name")
                .map_err(|_| AuthError::internal())?,
            role,
            csrf_token: row
                .try_get("csrf_token")
                .map_err(|_| AuthError::internal())?,
            session_token_hash: token_hash,
        })
    }
}

pub fn require_csrf_and_origin(
    headers: &HeaderMap,
    expected_origin: &str,
    expected_csrf: &str,
) -> Result<(), AuthError> {
    let origin = headers
        .get(ORIGIN)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim_end_matches('/'))
        .ok_or_else(|| AuthError::forbidden("origin_mismatch"))?;

    if origin != expected_origin.trim_end_matches('/') {
        return Err(AuthError::forbidden("origin_mismatch"));
    }

    let provided_csrf = headers
        .get("x-csrf-token")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| AuthError::forbidden("csrf_mismatch"))?;

    if !constant_time_eq(provided_csrf.as_bytes(), expected_csrf.as_bytes()) {
        return Err(AuthError::forbidden("csrf_mismatch"));
    }

    Ok(())
}

pub fn require_analyst(user: &AuthUser) -> Result<(), AuthError> {
    if user.role != MemberRole::Analyst {
        return Err(AuthError::forbidden("analyst_role_required"));
    }
    Ok(())
}

async fn get_session(user: AuthUser) -> Json<SessionResponse> {
    Json(SessionResponse {
        member_id: user.member_id,
        team_id: user.team_id,
        display_name: user.display_name,
        role: user.role,
        csrf_token: user.csrf_token,
    })
}

async fn login(State(state): State<AppState>) -> Result<Response, AuthError> {
    let discovery = fetch_discovery(&state).await?;
    let state_param = random_urlsafe_token(24);
    let nonce = random_urlsafe_token(24);
    let code_verifier = random_urlsafe_token(32);
    let code_challenge = pkce_s256_challenge(&code_verifier);

    let flow = OidcFlowCookie {
        state: state_param.clone(),
        nonce: nonce.clone(),
        code_verifier,
        expires_at: (Utc::now() + Duration::seconds(FLOW_TTL_SECONDS)).timestamp(),
    };
    let signed_cookie = sign_flow_cookie(&flow, &state.config.oidc_client_secret)?;

    let mut auth_url = url::Url::parse(&discovery.authorization_endpoint)
        .map_err(|_| AuthError::bad_gateway("invalid_oidc_authorization_endpoint"))?;
    auth_url
        .query_pairs_mut()
        .append_pair("response_type", "code")
        .append_pair("client_id", &state.config.oidc_client_id)
        .append_pair("redirect_uri", &state.config.oidc_redirect_uri)
        .append_pair("scope", "openid profile email")
        .append_pair("state", &state_param)
        .append_pair("nonce", &nonce)
        .append_pair("code_challenge", &code_challenge)
        .append_pair("code_challenge_method", "S256");

    let cookie_header = build_cookie_header(
        OIDC_FLOW_COOKIE_NAME,
        &signed_cookie,
        "/api/auth",
        FLOW_TTL_SECONDS,
        state.config.session_cookie_secure,
    );

    let mut resp = Redirect::temporary(auth_url.as_str()).into_response();
    resp.headers_mut().append(
        SET_COOKIE,
        HeaderValue::from_str(&cookie_header).map_err(|_| AuthError::internal())?,
    );
    Ok(resp)
}

async fn callback(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<CallbackQuery>,
) -> Result<Response, AuthError> {
    if query.error.is_some() {
        return Err(AuthError::unauthorized());
    }
    let code = query
        .code
        .filter(|s| !s.is_empty())
        .ok_or_else(|| AuthError::bad_request("missing_code"))?;
    let returned_state = query
        .state
        .filter(|s| !s.is_empty())
        .ok_or_else(|| AuthError::bad_request("missing_state"))?;

    let raw_flow = extract_cookie(&headers, OIDC_FLOW_COOKIE_NAME)
        .ok_or_else(|| AuthError::bad_request("missing_oidc_flow"))?;
    let flow = verify_flow_cookie(&raw_flow, &state.config.oidc_client_secret)?;

    if !constant_time_eq(returned_state.as_bytes(), flow.state.as_bytes()) {
        return Err(AuthError::bad_request("state_mismatch"));
    }

    let discovery = fetch_discovery(&state).await?;
    let token_res = state
        .http
        .post(&discovery.token_endpoint)
        .form(&[
            ("grant_type", "authorization_code"),
            ("code", code.as_str()),
            ("redirect_uri", state.config.oidc_redirect_uri.as_str()),
            ("client_id", state.config.oidc_client_id.as_str()),
            ("client_secret", state.config.oidc_client_secret.as_str()),
            ("code_verifier", flow.code_verifier.as_str()),
        ])
        .send()
        .await
        .map_err(|err| {
            tracing::warn!(error = %err, "oidc token exchange failed");
            AuthError::bad_gateway("oidc_token_exchange_failed")
        })?;

    if !token_res.status().is_success() {
        tracing::warn!(status = %token_res.status(), "oidc token endpoint rejected code");
        return Err(AuthError::unauthorized());
    }

    let token_body: TokenResponse = token_res
        .json()
        .await
        .map_err(|_| AuthError::bad_gateway("invalid_oidc_token_response"))?;

    let claims = verify_id_token(&state, &discovery, &token_body.id_token, &flow.nonce).await?;

    let member_row = sqlx::query(
        r#"
        SELECT id, active
        FROM members
        WHERE issuer = $1 AND subject = $2
        "#,
    )
    .bind(&claims.iss)
    .bind(&claims.sub)
    .fetch_optional(&state.db)
    .await
    .map_err(|err| {
        tracing::error!(error = %err, "failed to look up member");
        AuthError::internal()
    })?
    .ok_or_else(|| AuthError::forbidden("member_not_provisioned"))?;

    let member_id: Uuid = member_row.try_get("id").map_err(|_| AuthError::internal())?;
    let active: bool = member_row
        .try_get("active")
        .map_err(|_| AuthError::internal())?;
    if !active {
        return Err(AuthError::forbidden("member_inactive"));
    }

    let session_token = random_urlsafe_token(32);
    let session_hash = hash_token(&session_token);
    let csrf_token = random_urlsafe_token(32);
    let expires_at = Utc::now() + Duration::hours(SESSION_TTL_HOURS);

    sqlx::query(
        r#"
        INSERT INTO sessions (token_hash, member_id, csrf_token, expires_at)
        VALUES ($1, $2, $3, $4)
        "#,
    )
    .bind(&session_hash)
    .bind(member_id)
    .bind(&csrf_token)
    .bind(expires_at)
    .execute(&state.db)
    .await
    .map_err(|err| {
        tracing::error!(error = %err, "failed to insert session");
        AuthError::internal()
    })?;

    let clear_flow = build_cookie_header(
        OIDC_FLOW_COOKIE_NAME,
        "",
        "/api/auth",
        0,
        state.config.session_cookie_secure,
    );
    let set_session = build_cookie_header(
        SESSION_COOKIE_NAME,
        &session_token,
        "/",
        SESSION_TTL_HOURS * 3600,
        state.config.session_cookie_secure,
    );

    let mut resp = Redirect::temporary("/").into_response();
    resp.headers_mut().append(
        SET_COOKIE,
        HeaderValue::from_str(&clear_flow).map_err(|_| AuthError::internal())?,
    );
    resp.headers_mut().append(
        SET_COOKIE,
        HeaderValue::from_str(&set_session).map_err(|_| AuthError::internal())?,
    );
    Ok(resp)
}

async fn logout(
    State(state): State<AppState>,
    headers: HeaderMap,
    user: AuthUser,
) -> Result<Response, AuthError> {
    require_csrf_and_origin(&headers, &state.config.app_origin, &user.csrf_token)?;

    sqlx::query("DELETE FROM sessions WHERE token_hash = $1")
        .bind(&user.session_token_hash)
        .execute(&state.db)
        .await
        .map_err(|err| {
            tracing::error!(error = %err, "failed to revoke session");
            AuthError::internal()
        })?;

    let clear_session = build_cookie_header(
        SESSION_COOKIE_NAME,
        "",
        "/",
        0,
        state.config.session_cookie_secure,
    );

    let mut resp = (StatusCode::NO_CONTENT, Json(Value::Null)).into_response();
    *resp.body_mut() = axum::body::Body::empty();
    resp.headers_mut().append(
        SET_COOKIE,
        HeaderValue::from_str(&clear_session).map_err(|_| AuthError::internal())?,
    );
    Ok(resp)
}

async fn fetch_discovery(state: &AppState) -> Result<OidcDiscovery, AuthError> {
    {
        let guard = state.oidc.discovery.read().await;
        if let Some(doc) = guard.as_ref() {
            return Ok(doc.clone());
        }
    }

    let url = format!(
        "{}/.well-known/openid-configuration",
        state.config.oidc_issuer_url.trim_end_matches('/')
    );
    let res = state.http.get(&url).send().await.map_err(|err| {
        tracing::warn!(error = %err, "oidc discovery fetch failed");
        AuthError::bad_gateway("oidc_discovery_failed")
    })?;
    if !res.status().is_success() {
        return Err(AuthError::bad_gateway("oidc_discovery_failed"));
    }
    let doc: OidcDiscovery = res
        .json()
        .await
        .map_err(|_| AuthError::bad_gateway("invalid_oidc_discovery"))?;

    let mut guard = state.oidc.discovery.write().await;
    *guard = Some(doc.clone());
    Ok(doc)
}

async fn fetch_jwks(state: &AppState, jwks_uri: &str, force_refresh: bool) -> Result<JwksDocument, AuthError> {
    if !force_refresh {
        let guard = state.oidc.jwks.read().await;
        if let Some(doc) = guard.as_ref() {
            return Ok(doc.clone());
        }
    }

    let res = state.http.get(jwks_uri).send().await.map_err(|err| {
        tracing::warn!(error = %err, "oidc jwks fetch failed");
        AuthError::bad_gateway("oidc_jwks_failed")
    })?;
    if !res.status().is_success() {
        return Err(AuthError::bad_gateway("oidc_jwks_failed"));
    }
    let doc: JwksDocument = res
        .json()
        .await
        .map_err(|_| AuthError::bad_gateway("invalid_oidc_jwks"))?;

    let mut guard = state.oidc.jwks.write().await;
    *guard = Some(doc.clone());
    Ok(doc)
}

async fn verify_id_token(
    state: &AppState,
    discovery: &OidcDiscovery,
    id_token: &str,
    expected_nonce: &str,
) -> Result<IdTokenClaims, AuthError> {
    let header = decode_header(id_token).map_err(|_| AuthError::unauthorized())?;
    let alg = match header.alg {
        Algorithm::RS256
        | Algorithm::RS384
        | Algorithm::RS512
        | Algorithm::ES256
        | Algorithm::ES384 => header.alg,
        _ => return Err(AuthError::unauthorized()),
    };

    let mut jwks = fetch_jwks(state, &discovery.jwks_uri, false).await?;
    let mut jwk = find_jwk(&jwks, header.kid.as_deref());
    if jwk.is_none() {
        jwks = fetch_jwks(state, &discovery.jwks_uri, true).await?;
        jwk = find_jwk(&jwks, header.kid.as_deref());
    }
    let jwk = jwk.ok_or_else(AuthError::unauthorized)?;
    let decoding_key = jwk_to_decoding_key(jwk)?;

    let mut validation = Validation::new(alg);
    let mut issuers = HashSet::new();
    issuers.insert(discovery.issuer.clone());
    issuers.insert(state.config.oidc_issuer_url.clone());
    validation.iss = Some(issuers);
    validation.set_audience(&[state.config.oidc_client_id.as_str()]);

    let data = decode::<IdTokenClaims>(id_token, &decoding_key, &validation)
        .map_err(|_| AuthError::unauthorized())?;

    let token_nonce = data
        .claims
        .nonce
        .as_deref()
        .ok_or_else(AuthError::unauthorized)?;
    if !constant_time_eq(token_nonce.as_bytes(), expected_nonce.as_bytes()) {
        return Err(AuthError::unauthorized());
    }

    Ok(data.claims)
}

fn find_jwk<'a>(jwks: &'a JwksDocument, kid: Option<&str>) -> Option<&'a JwkKey> {
    if let Some(kid) = kid {
        jwks.keys
            .iter()
            .find(|k| k.kid.as_deref() == Some(kid))
    } else {
        jwks.keys.first()
    }
}

fn jwk_to_decoding_key(jwk: &JwkKey) -> Result<DecodingKey, AuthError> {
    match jwk.kty.as_str() {
        "RSA" => {
            let n = jwk.n.as_deref().ok_or_else(AuthError::unauthorized)?;
            let e = jwk.e.as_deref().ok_or_else(AuthError::unauthorized)?;
            DecodingKey::from_rsa_components(n, e).map_err(|_| AuthError::unauthorized())
        }
        "EC" => {
            let x = jwk.x.as_deref().ok_or_else(AuthError::unauthorized)?;
            let y = jwk.y.as_deref().ok_or_else(AuthError::unauthorized)?;
            DecodingKey::from_ec_components(x, y).map_err(|_| AuthError::unauthorized())
        }
        _ => Err(AuthError::unauthorized()),
    }
}

pub fn hash_token(raw: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(raw.as_bytes());
    hex::encode(hasher.finalize())
}

pub fn random_urlsafe_token(num_bytes: usize) -> String {
    let mut buf = vec![0u8; num_bytes];
    rand::rng().fill_bytes(&mut buf);
    URL_SAFE_NO_PAD.encode(&buf)
}

pub fn pkce_s256_challenge(verifier: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(verifier.as_bytes());
    URL_SAFE_NO_PAD.encode(hasher.finalize())
}

fn sign_flow_cookie(flow: &OidcFlowCookie, secret: &str) -> Result<String, AuthError> {
    let payload = serde_json::to_vec(flow).map_err(|_| AuthError::internal())?;
    let payload_b64 = URL_SAFE_NO_PAD.encode(&payload);
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).map_err(|_| AuthError::internal())?;
    mac.update(payload_b64.as_bytes());
    let sig_b64 = URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes());
    Ok(format!("{payload_b64}.{sig_b64}"))
}

fn verify_flow_cookie(raw: &str, secret: &str) -> Result<OidcFlowCookie, AuthError> {
    let (payload_b64, sig_b64) = raw
        .split_once('.')
        .ok_or_else(|| AuthError::bad_request("invalid_oidc_flow"))?;
    let sig_bytes = URL_SAFE_NO_PAD
        .decode(sig_b64)
        .map_err(|_| AuthError::bad_request("invalid_oidc_flow"))?;
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).map_err(|_| AuthError::internal())?;
    mac.update(payload_b64.as_bytes());
    mac.verify_slice(&sig_bytes)
        .map_err(|_| AuthError::bad_request("invalid_oidc_flow"))?;

    let payload_bytes = URL_SAFE_NO_PAD
        .decode(payload_b64)
        .map_err(|_| AuthError::bad_request("invalid_oidc_flow"))?;
    let flow: OidcFlowCookie = serde_json::from_slice(&payload_bytes)
        .map_err(|_| AuthError::bad_request("invalid_oidc_flow"))?;
    if flow.expires_at <= Utc::now().timestamp() {
        return Err(AuthError::bad_request("expired_oidc_flow"));
    }
    Ok(flow)
}

fn extract_cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    for val in headers.get_all(COOKIE) {
        if let Ok(s) = val.to_str() {
            for part in s.split(';') {
                let trimmed = part.trim();
                if let Some((k, v)) = trimmed.split_once('=') {
                    if k.trim() == name {
                        return Some(v.trim().to_string());
                    }
                }
            }
        }
    }
    None
}

fn build_cookie_header(name: &str, value: &str, path: &str, max_age: i64, secure: bool) -> String {
    let mut cookie = format!(
        "{name}={value}; Path={path}; HttpOnly; SameSite=Lax; Max-Age={max_age}"
    );
    if secure {
        cookie.push_str("; Secure");
    }
    cookie
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pkce_rfc7636_vector() {
        // RFC 7636 Appendix B test vector
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let expected = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
        assert_eq!(pkce_s256_challenge(verifier), expected);
    }

    #[test]
    fn flow_cookie_roundtrip_and_tamper() {
        let flow = OidcFlowCookie {
            state: "st-1".into(),
            nonce: "nc-1".into(),
            code_verifier: "cv-1".into(),
            expires_at: (Utc::now() + Duration::seconds(60)).timestamp(),
        };
        let signed = sign_flow_cookie(&flow, "secret-key").unwrap();
        let parsed = verify_flow_cookie(&signed, "secret-key").unwrap();
        assert_eq!(parsed.state, "st-1");
        assert_eq!(parsed.nonce, "nc-1");

        assert!(verify_flow_cookie(&signed, "wrong-key").is_err());
        let tampered = format!("{signed}x");
        assert!(verify_flow_cookie(&tampered, "secret-key").is_err());
    }

    #[test]
    fn csrf_and_origin_enforcement() {
        let mut headers = HeaderMap::new();
        assert!(require_csrf_and_origin(&headers, "http://localhost:3000", "tok").is_err());

        headers.insert(ORIGIN, HeaderValue::from_static("http://evil.example"));
        headers.insert("x-csrf-token", HeaderValue::from_static("tok"));
        assert!(require_csrf_and_origin(&headers, "http://localhost:3000", "tok").is_err());

        headers.insert(ORIGIN, HeaderValue::from_static("http://localhost:3000"));
        headers.insert("x-csrf-token", HeaderValue::from_static("wrong"));
        assert!(require_csrf_and_origin(&headers, "http://localhost:3000", "tok").is_err());

        headers.insert("x-csrf-token", HeaderValue::from_static("tok"));
        assert!(require_csrf_and_origin(&headers, "http://localhost:3000", "tok").is_ok());
        assert!(require_csrf_and_origin(&headers, "http://localhost:3000/", "tok").is_ok());
    }

    #[test]
    fn expired_flow_cookie_is_rejected() {
        let flow = OidcFlowCookie {
            state: "st-expired".into(),
            nonce: "nc-expired".into(),
            code_verifier: "cv-expired".into(),
            expires_at: (Utc::now() - Duration::seconds(5)).timestamp(),
        };
        let signed = sign_flow_cookie(&flow, "secret-key").unwrap();
        let err = verify_flow_cookie(&signed, "secret-key").unwrap_err();
        assert_eq!(err.status, StatusCode::BAD_REQUEST);
        assert_eq!(err.message, "expired_oidc_flow");
    }

    #[test]
    fn cookie_extraction_and_builder() {
        let mut headers = HeaderMap::new();
        headers.append(COOKIE, HeaderValue::from_static("other=1; nextsocops_session=abc123; trailing=2"));
        assert_eq!(
            extract_cookie(&headers, SESSION_COOKIE_NAME).as_deref(),
            Some("abc123")
        );
        assert_eq!(extract_cookie(&headers, "missing"), None);

        let insecure = build_cookie_header("c", "v", "/", 60, false);
        assert!(insecure.contains("HttpOnly"));
        assert!(insecure.contains("SameSite=Lax"));
        assert!(!insecure.contains("; Secure"));

        let secure = build_cookie_header("c", "v", "/", 60, true);
        assert!(secure.contains("; Secure"));
    }

    #[test]
    fn token_hashing_and_role_checks() {
        let h1 = hash_token("opaque-token");
        let h2 = hash_token("opaque-token");
        assert_eq!(h1, h2);
        assert_eq!(h1.len(), 64);
        assert_ne!(h1, hash_token("other-token"));

        assert_eq!(MemberRole::parse("analyst"), Some(MemberRole::Analyst));
        assert_eq!(MemberRole::parse("reader"), Some(MemberRole::Reader));
        assert_eq!(MemberRole::parse("admin"), None);

        let reader = AuthUser {
            member_id: Uuid::new_v4(),
            team_id: Uuid::new_v4(),
            display_name: "Carol".into(),
            role: MemberRole::Reader,
            csrf_token: "t".into(),
            session_token_hash: h1.clone(),
        };
        assert_eq!(require_analyst(&reader).unwrap_err().status, StatusCode::FORBIDDEN);

        let analyst = AuthUser {
            role: MemberRole::Analyst,
            ..reader
        };
        assert!(require_analyst(&analyst).is_ok());
    }
}
