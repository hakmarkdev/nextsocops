use crate::models::sanitize_sqlx_error;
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
use serde_json::json;
use sha2::{Digest, Sha256};
use sqlx::{PgPool, Row};
use std::collections::HashSet;
use std::fmt;
use std::sync::{Arc, OnceLock};
use std::time::{Duration as StdDuration, Instant};
use tokio::sync::RwLock;
use url::Url;
use uuid::Uuid;

type HmacSha256 = Hmac<Sha256>;

pub const SESSION_COOKIE_NAME: &str = "nextsocops_session";
pub const OIDC_FLOW_COOKIE_NAME: &str = "nextsocops_oidc_flow";
const SESSION_TTL_HOURS: i64 = 12;
const FLOW_TTL_SECONDS: i64 = 300;
const DISCOVERY_CACHE_TTL: StdDuration = StdDuration::from_secs(3600);
const JWKS_CACHE_TTL: StdDuration = StdDuration::from_secs(300);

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

#[derive(Clone)]
pub struct AuthUser {
    pub member_id: Uuid,
    pub team_id: Uuid,
    pub display_name: String,
    pub role: MemberRole,
    pub csrf_token: String,
    pub session_token_hash: String,
}

impl fmt::Debug for AuthUser {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthUser")
            .field("member_id", &self.member_id)
            .field("team_id", &self.team_id)
            .field("display_name", &self.display_name)
            .field("role", &self.role)
            .field("csrf_token", &"<redacted>")
            .field("session_token_hash", &"<redacted>")
            .finish()
    }
}

/// Authenticated user whose Origin and X-CSRF-Token headers have been validated
/// during request-parts extraction (prior to body parsing).
#[derive(Debug, Clone)]
pub struct CsrfAuthUser(pub AuthUser);

/// Authenticated analyst user whose Origin, X-CSRF-Token, and analyst role have been
/// validated during request-parts extraction (prior to body parsing).
#[derive(Debug, Clone)]
pub struct AnalystCsrfUser(pub AuthUser);

#[derive(Debug, Clone, Serialize)]
pub struct SessionResponse {
    pub member_id: Uuid,
    pub team_id: Uuid,
    pub display_name: String,
    pub role: MemberRole,
    pub csrf_token: String,
}

#[derive(Debug, Clone)]
struct CachedEntry<T> {
    value: T,
    fetched_at: Instant,
}

#[derive(Debug, Clone, Default)]
pub struct OidcCache {
    discovery: Arc<RwLock<Option<CachedEntry<OidcDiscovery>>>>,
    jwks: Arc<RwLock<Option<CachedEntry<JwksDocument>>>>,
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
    #[serde(rename = "use")]
    key_use: Option<String>,
    alg: Option<String>,
    crv: Option<String>,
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
#[serde(untagged)]
enum AudClaim {
    Single(String),
    Multiple(Vec<String>),
}

impl AudClaim {
    fn len(&self) -> usize {
        match self {
            AudClaim::Single(_) => 1,
            AudClaim::Multiple(v) => v.len(),
        }
    }

    fn contains(&self, target: &str) -> bool {
        match self {
            AudClaim::Single(s) => s == target,
            AudClaim::Multiple(v) => v.iter().any(|s| s == target),
        }
    }
}

#[derive(Debug, Deserialize)]
struct IdTokenClaims {
    iss: String,
    sub: String,
    aud: AudClaim,
    azp: Option<String>,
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
            let (kind, sqlstate) = sanitize_sqlx_error(&err);
            tracing::error!(error_kind = kind, sqlstate = ?sqlstate, "failed to load session");
            AuthError::internal()
        })?
        .ok_or_else(AuthError::unauthorized)?;

        let expires_at: DateTime<Utc> =
            row.try_get("expires_at").map_err(|_| AuthError::internal())?;
        let active: bool = row.try_get("active").map_err(|_| AuthError::internal())?;
        if expires_at <= Utc::now() {
            let _ = sqlx::query(
                "DELETE FROM sessions WHERE token_hash = $1 AND expires_at <= NOW()",
            )
            .bind(&token_hash)
            .execute(&state.db)
            .await;
            return Err(AuthError::unauthorized());
        }
        if !active {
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

impl FromRequestParts<AppState> for CsrfAuthUser {
    type Rejection = AuthError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let user = AuthUser::from_request_parts(parts, state).await?;
        require_csrf_and_origin(&parts.headers, &state.config.app_origin, &user.csrf_token)?;
        Ok(CsrfAuthUser(user))
    }
}

impl FromRequestParts<AppState> for AnalystCsrfUser {
    type Rejection = AuthError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let CsrfAuthUser(user) = CsrfAuthUser::from_request_parts(parts, state).await?;
        require_analyst(&user)?;
        Ok(AnalystCsrfUser(user))
    }
}

pub async fn prune_expired_sessions(pool: &PgPool) {
    if let Err(err) = sqlx::query("DELETE FROM sessions WHERE expires_at <= NOW()")
        .execute(pool)
        .await
    {
        let (kind, sqlstate) = sanitize_sqlx_error(&err);
        tracing::warn!(error_kind = kind, sqlstate = ?sqlstate, "failed to prune expired sessions");
    }
}

pub fn require_csrf_and_origin(
    headers: &HeaderMap,
    expected_origin: &str,
    expected_csrf: &str,
) -> Result<(), AuthError> {
    let origin = single_header_str(headers, ORIGIN.as_str())
        .map(|s| s.trim_end_matches('/'))
        .ok_or_else(|| AuthError::forbidden("origin_mismatch"))?;

    if origin != expected_origin.trim_end_matches('/') {
        return Err(AuthError::forbidden("origin_mismatch"));
    }

    let provided_csrf = single_header_str(headers, "x-csrf-token")
        .ok_or_else(|| AuthError::forbidden("csrf_mismatch"))?;

    if !constant_time_eq(provided_csrf.as_bytes(), expected_csrf.as_bytes()) {
        return Err(AuthError::forbidden("csrf_mismatch"));
    }

    Ok(())
}

fn single_header_str<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    let mut iter = headers.get_all(name).iter();
    let first = iter.next()?;
    if iter.next().is_some() {
        return None;
    }
    first.to_str().ok()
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
    let hmac_key = state.config.oidc_flow_hmac_key();
    let signed_cookie = sign_flow_cookie(&flow, &hmac_key)?;

    let mut auth_url = Url::parse(&discovery.authorization_endpoint)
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
) -> Response {
    match callback_inner(&state, &headers, query).await {
        Ok(resp) => resp,
        Err(err) => {
            let mut resp = err.into_response();
            let clear_flow = build_cookie_header(
                OIDC_FLOW_COOKIE_NAME,
                "",
                "/api/auth",
                0,
                state.config.session_cookie_secure,
            );
            if let Ok(val) = HeaderValue::from_str(&clear_flow) {
                resp.headers_mut().append(SET_COOKIE, val);
            }
            resp
        }
    }
}

async fn callback_inner(
    state: &AppState,
    headers: &HeaderMap,
    query: CallbackQuery,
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

    let raw_flow = extract_cookie(headers, OIDC_FLOW_COOKIE_NAME)
        .ok_or_else(|| AuthError::bad_request("missing_oidc_flow"))?;
    let hmac_key = state.config.oidc_flow_hmac_key();
    let flow = verify_flow_cookie(&raw_flow, &hmac_key)?;

    if !constant_time_eq(returned_state.as_bytes(), flow.state.as_bytes()) {
        return Err(AuthError::bad_request("state_mismatch"));
    }

    let discovery = fetch_discovery(state).await?;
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
            tracing::warn!(status = ?err.status(), is_timeout = err.is_timeout(), "oidc token exchange failed");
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

    let claims = verify_id_token(state, &discovery, &token_body.id_token, &flow.nonce).await?;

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
        let (kind, sqlstate) = sanitize_sqlx_error(&err);
        tracing::error!(error_kind = kind, sqlstate = ?sqlstate, "failed to look up member");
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

    // Best-effort cleanup of expired sessions for this member
    let _ = sqlx::query("DELETE FROM sessions WHERE member_id = $1 AND expires_at <= NOW()")
        .bind(member_id)
        .execute(&state.db)
        .await;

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
        let (kind, sqlstate) = sanitize_sqlx_error(&err);
        tracing::error!(error_kind = kind, sqlstate = ?sqlstate, "failed to insert session");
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
    CsrfAuthUser(user): CsrfAuthUser,
) -> Result<Response, AuthError> {
    sqlx::query("DELETE FROM sessions WHERE token_hash = $1")
        .bind(&user.session_token_hash)
        .execute(&state.db)
        .await
        .map_err(|err| {
            let (kind, sqlstate) = sanitize_sqlx_error(&err);
            tracing::error!(error_kind = kind, sqlstate = ?sqlstate, "failed to revoke session");
            AuthError::internal()
        })?;

    let clear_session = build_cookie_header(
        SESSION_COOKIE_NAME,
        "",
        "/",
        0,
        state.config.session_cookie_secure,
    );

    let mut resp = StatusCode::NO_CONTENT.into_response();
    resp.headers_mut().append(
        SET_COOKIE,
        HeaderValue::from_str(&clear_session).map_err(|_| AuthError::internal())?,
    );
    Ok(resp)
}

async fn fetch_discovery(state: &AppState) -> Result<OidcDiscovery, AuthError> {
    {
        let guard = state.oidc.discovery.read().await;
        if let Some(entry) = guard.as_ref() {
            if entry.fetched_at.elapsed() < DISCOVERY_CACHE_TTL {
                return Ok(entry.value.clone());
            }
        }
    }

    let url = state.config.oidc_discovery_url.clone().unwrap_or_else(|| {
        format!(
            "{}/.well-known/openid-configuration",
            state.config.oidc_issuer_url.trim_end_matches('/')
        )
    });
    let res = state.http.get(&url).send().await.map_err(|err| {
        tracing::warn!(status = ?err.status(), is_timeout = err.is_timeout(), "oidc discovery fetch failed");
        AuthError::bad_gateway("oidc_discovery_failed")
    })?;
    if !res.status().is_success() {
        return Err(AuthError::bad_gateway("oidc_discovery_failed"));
    }
    let doc: OidcDiscovery = res
        .json()
        .await
        .map_err(|_| AuthError::bad_gateway("invalid_oidc_discovery"))?;

    // OIDC Discovery §4.3: returned issuer MUST exactly match configured issuer URL
    if doc.issuer != state.config.oidc_issuer_url {
        tracing::warn!("oidc discovery issuer mismatch");
        return Err(AuthError::bad_gateway("oidc_issuer_mismatch"));
    }

    let require_https = state.config.oidc_issuer_url.starts_with("https://");
    for endpoint in [
        &doc.authorization_endpoint,
        &doc.token_endpoint,
        &doc.jwks_uri,
    ] {
        validate_oidc_endpoint_url(endpoint, require_https)?;
    }

    let mut guard = state.oidc.discovery.write().await;
    *guard = Some(CachedEntry {
        value: doc.clone(),
        fetched_at: Instant::now(),
    });
    Ok(doc)
}

fn validate_oidc_endpoint_url(raw: &str, require_https: bool) -> Result<(), AuthError> {
    let parsed = Url::parse(raw).map_err(|_| AuthError::bad_gateway("invalid_oidc_discovery"))?;
    let scheme_ok = if require_https {
        parsed.scheme() == "https"
    } else {
        matches!(parsed.scheme(), "http" | "https")
    };
    if !scheme_ok || parsed.host().is_none() {
        return Err(AuthError::bad_gateway("invalid_oidc_discovery"));
    }
    Ok(())
}

async fn fetch_jwks(
    state: &AppState,
    jwks_uri: &str,
    force_refresh: bool,
) -> Result<JwksDocument, AuthError> {
    if !force_refresh {
        let guard = state.oidc.jwks.read().await;
        if let Some(entry) = guard.as_ref() {
            if entry.fetched_at.elapsed() < JWKS_CACHE_TTL {
                return Ok(entry.value.clone());
            }
        }
    }

    let res = state.http.get(jwks_uri).send().await.map_err(|err| {
        tracing::warn!(status = ?err.status(), is_timeout = err.is_timeout(), "oidc jwks fetch failed");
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
    *guard = Some(CachedEntry {
        value: doc.clone(),
        fetched_at: Instant::now(),
    });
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
    let mut jwk = find_jwk(&jwks, header.kid.as_deref(), alg);
    if jwk.is_none() {
        jwks = fetch_jwks(state, &discovery.jwks_uri, true).await?;
        jwk = find_jwk(&jwks, header.kid.as_deref(), alg);
    }
    let jwk = jwk.ok_or_else(AuthError::unauthorized)?;
    let decoding_key = jwk_to_decoding_key(jwk)?;

    let mut validation = Validation::new(alg);
    let mut issuers = HashSet::new();
    issuers.insert(state.config.oidc_issuer_url.clone());
    validation.iss = Some(issuers);
    validation.validate_exp = true;
    validation.validate_nbf = true;
    validation.set_audience(&[state.config.oidc_client_id.as_str()]);

    let data = decode::<IdTokenClaims>(id_token, &decoding_key, &validation)
        .map_err(|_| AuthError::unauthorized())?;

    validate_azp_and_aud(
        &data.claims.aud,
        data.claims.azp.as_deref(),
        &state.config.oidc_client_id,
    )?;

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

/// OIDC Core §3.1.3.7 items 4 & 5:
/// - If the ID Token contains multiple audiences, it MUST contain an `azp` claim.
/// - If an `azp` claim is present, it MUST equal the client_id.
fn validate_azp_and_aud(
    aud: &AudClaim,
    azp: Option<&str>,
    client_id: &str,
) -> Result<(), AuthError> {
    if !aud.contains(client_id) {
        return Err(AuthError::unauthorized());
    }
    if aud.len() > 1 && azp.is_none() {
        return Err(AuthError::unauthorized());
    }
    if let Some(azp_val) = azp {
        if azp_val != client_id {
            return Err(AuthError::unauthorized());
        }
    }
    Ok(())
}

fn alg_name(alg: Algorithm) -> Option<&'static str> {
    match alg {
        Algorithm::RS256 => Some("RS256"),
        Algorithm::RS384 => Some("RS384"),
        Algorithm::RS512 => Some("RS512"),
        Algorithm::ES256 => Some("ES256"),
        Algorithm::ES384 => Some("ES384"),
        _ => None,
    }
}

fn jwk_matches_alg(jwk: &JwkKey, alg: Algorithm) -> bool {
    let Some(expected_alg) = alg_name(alg) else {
        return false;
    };
    if let Some(ref key_use) = jwk.key_use {
        if key_use != "sig" {
            return false;
        }
    }
    if let Some(ref key_alg) = jwk.alg {
        if key_alg != expected_alg {
            return false;
        }
    }
    match alg {
        Algorithm::RS256 | Algorithm::RS384 | Algorithm::RS512 => jwk.kty == "RSA",
        Algorithm::ES256 => jwk.kty == "EC" && jwk.crv.as_deref() == Some("P-256"),
        Algorithm::ES384 => jwk.kty == "EC" && jwk.crv.as_deref() == Some("P-384"),
        _ => false,
    }
}

fn find_jwk<'a>(jwks: &'a JwksDocument, kid: Option<&str>, alg: Algorithm) -> Option<&'a JwkKey> {
    let mut candidates = jwks.keys.iter().filter(|k| jwk_matches_alg(k, alg));
    if let Some(kid) = kid {
        candidates.find(|k| k.kid.as_deref() == Some(kid))
    } else {
        let first = candidates.next()?;
        if candidates.next().is_some() {
            // Ambiguous when multiple compatible signing keys exist and token omits kid
            None
        } else {
            Some(first)
        }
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

fn sign_flow_cookie(flow: &OidcFlowCookie, hmac_key: &[u8]) -> Result<String, AuthError> {
    let payload = serde_json::to_vec(flow).map_err(|_| AuthError::internal())?;
    let payload_b64 = URL_SAFE_NO_PAD.encode(&payload);
    let mut mac = HmacSha256::new_from_slice(hmac_key).map_err(|_| AuthError::internal())?;
    mac.update(payload_b64.as_bytes());
    let sig_b64 = URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes());
    Ok(format!("{payload_b64}.{sig_b64}"))
}

fn verify_flow_cookie(raw: &str, hmac_key: &[u8]) -> Result<OidcFlowCookie, AuthError> {
    let (payload_b64, sig_b64) = raw
        .split_once('.')
        .ok_or_else(|| AuthError::bad_request("invalid_oidc_flow"))?;
    let sig_bytes = URL_SAFE_NO_PAD
        .decode(sig_b64)
        .map_err(|_| AuthError::bad_request("invalid_oidc_flow"))?;
    let mut mac = HmacSha256::new_from_slice(hmac_key).map_err(|_| AuthError::internal())?;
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

/// Hardened constant-time byte-slice equality using double-HMAC with a per-process
/// random 256-bit key and `hmac::Mac::verify_slice` (backed by `subtle::ConstantTimeEq`).
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    static COMPARE_KEY: OnceLock<[u8; 32]> = OnceLock::new();
    let key = COMPARE_KEY.get_or_init(|| {
        let mut buf = [0u8; 32];
        rand::rng().fill_bytes(&mut buf);
        buf
    });

    let mut mac_a = HmacSha256::new_from_slice(key).expect("HMAC key is 32 bytes");
    mac_a.update(a);
    let tag_a = mac_a.finalize().into_bytes();

    let mut mac_b = HmacSha256::new_from_slice(key).expect("HMAC key is 32 bytes");
    mac_b.update(b);
    mac_b.verify_slice(&tag_a).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::derive_oidc_flow_hmac_key;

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
        let key = derive_oidc_flow_hmac_key("secret-key");
        let wrong_key = derive_oidc_flow_hmac_key("wrong-key");
        let signed = sign_flow_cookie(&flow, &key).unwrap();
        let parsed = verify_flow_cookie(&signed, &key).unwrap();
        assert_eq!(parsed.state, "st-1");
        assert_eq!(parsed.nonce, "nc-1");

        // Signing with raw secret string must NOT verify with derived key
        assert!(verify_flow_cookie(&signed, b"secret-key").is_err());
        assert!(verify_flow_cookie(&signed, &wrong_key).is_err());
        let tampered = format!("{signed}x");
        assert!(verify_flow_cookie(&tampered, &key).is_err());
    }

    #[test]
    fn csrf_and_origin_enforcement_including_duplicates() {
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

        // Duplicate Origin header must be rejected
        let mut dup_origin = headers.clone();
        dup_origin.append(ORIGIN, HeaderValue::from_static("http://evil.example"));
        assert_eq!(
            require_csrf_and_origin(&dup_origin, "http://localhost:3000", "tok")
                .unwrap_err()
                .message,
            "origin_mismatch"
        );

        // Duplicate X-CSRF-Token header must be rejected
        let mut dup_csrf = headers;
        dup_csrf.append("x-csrf-token", HeaderValue::from_static("tok"));
        assert_eq!(
            require_csrf_and_origin(&dup_csrf, "http://localhost:3000", "tok")
                .unwrap_err()
                .message,
            "csrf_mismatch"
        );
    }

    #[test]
    fn expired_flow_cookie_is_rejected() {
        let flow = OidcFlowCookie {
            state: "st-expired".into(),
            nonce: "nc-expired".into(),
            code_verifier: "cv-expired".into(),
            expires_at: (Utc::now() - Duration::seconds(5)).timestamp(),
        };
        let key = derive_oidc_flow_hmac_key("secret-key");
        let signed = sign_flow_cookie(&flow, &key).unwrap();
        let err = verify_flow_cookie(&signed, &key).unwrap_err();
        assert_eq!(err.status, StatusCode::BAD_REQUEST);
        assert_eq!(err.message, "expired_oidc_flow");
    }

    #[test]
    fn jwk_filtering_enforces_use_alg_crv_and_ambiguous_kid() {
        let enc_key = JwkKey {
            kid: Some("k-enc".into()),
            kty: "RSA".into(),
            key_use: Some("enc".into()),
            alg: Some("RS256".into()),
            crv: None,
            n: Some("n".into()),
            e: Some("e".into()),
            x: None,
            y: None,
        };
        let wrong_curve = JwkKey {
            kid: Some("k-p384".into()),
            kty: "EC".into(),
            key_use: Some("sig".into()),
            alg: Some("ES384".into()),
            crv: Some("P-384".into()),
            n: None,
            e: None,
            x: Some("x".into()),
            y: Some("y".into()),
        };
        let good_ec = JwkKey {
            kid: Some("k-p256".into()),
            kty: "EC".into(),
            key_use: Some("sig".into()),
            alg: Some("ES256".into()),
            crv: Some("P-256".into()),
            n: None,
            e: None,
            x: Some("x".into()),
            y: Some("y".into()),
        };
        let doc = JwksDocument {
            keys: vec![enc_key, wrong_curve, good_ec.clone()],
        };

        assert!(find_jwk(&doc, Some("k-enc"), Algorithm::RS256).is_none());
        assert!(find_jwk(&doc, Some("k-p384"), Algorithm::ES256).is_none());
        assert_eq!(
            find_jwk(&doc, Some("k-p256"), Algorithm::ES256)
                .and_then(|k| k.kid.as_deref()),
            Some("k-p256")
        );
        // Unique compatible signing key succeeds when kid is omitted
        assert_eq!(
            find_jwk(&doc, None, Algorithm::ES256).and_then(|k| k.kid.as_deref()),
            Some("k-p256")
        );

        // Multiple compatible keys with missing kid must be rejected
        let ambiguous = JwksDocument {
            keys: vec![
                good_ec.clone(),
                JwkKey {
                    kid: Some("k-p256-2".into()),
                    ..good_ec
                },
            ],
        };
        assert!(find_jwk(&ambiguous, None, Algorithm::ES256).is_none());
    }

    #[test]
    fn azp_and_multi_aud_validation() {
        let single = AudClaim::Single("client-a".into());
        assert!(validate_azp_and_aud(&single, None, "client-a").is_ok());
        assert!(validate_azp_and_aud(&single, Some("client-a"), "client-a").is_ok());
        assert!(validate_azp_and_aud(&single, Some("other"), "client-a").is_err());

        let multi = AudClaim::Multiple(vec!["client-a".into(), "client-b".into()]);
        assert!(validate_azp_and_aud(&multi, None, "client-a").is_err());
        assert!(validate_azp_and_aud(&multi, Some("client-b"), "client-a").is_err());
        assert!(validate_azp_and_aud(&multi, Some("client-a"), "client-a").is_ok());
    }

    #[test]
    fn cookie_extraction_and_builder() {
        let mut headers = HeaderMap::new();
        headers.append(
            COOKIE,
            HeaderValue::from_static("other=1; nextsocops_session=abc123; trailing=2"),
        );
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
    fn token_hashing_role_checks_and_debug_redaction() {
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
            csrf_token: "super-secret-csrf".into(),
            session_token_hash: "super-secret-session-hash".into(),
        };
        let dbg = format!("{reader:?}");
        assert!(!dbg.contains("super-secret-csrf"));
        assert!(!dbg.contains("super-secret-session-hash"));
        assert!(dbg.contains("<redacted>"));

        assert_eq!(
            require_analyst(&reader).unwrap_err().status,
            StatusCode::FORBIDDEN
        );

        let analyst = AuthUser {
            role: MemberRole::Analyst,
            ..reader
        };
        assert!(require_analyst(&analyst).is_ok());
    }
}
