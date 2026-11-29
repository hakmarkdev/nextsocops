pub mod cookies;
pub mod extractors;
pub mod oidc;

pub use crate::error::AuthError;
pub use cookies::{
    hash_token, pkce_s256_challenge, random_urlsafe_token, OIDC_FLOW_COOKIE_NAME,
    SESSION_COOKIE_NAME,
};
pub use extractors::{
    require_analyst, require_csrf_and_origin, AnalystCsrfUser, AuthUser, CsrfAuthUser,
};
pub use oidc::OidcCache;

use crate::error::{sanitize_sqlx_error, ParseEnumError};
use crate::AppState;
use axum::extract::{Query, State};
use axum::http::header::SET_COOKIE;
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::{Duration, Utc};
use cookies::{
    build_cookie_header, constant_time_eq, extract_cookie, sign_flow_cookie, verify_flow_cookie,
    OidcFlowCookie,
};
use oidc::{fetch_discovery, verify_id_token};
use serde::{Deserialize, Serialize};
use sqlx::{PgPool, Row};
use std::fmt;
use std::str::FromStr;
use url::Url;
use uuid::Uuid;

const SESSION_TTL_HOURS: i64 = 12;
const FLOW_TTL_SECONDS: i64 = 300;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MemberRole {
    Analyst,
    Reader,
}

impl MemberRole {
    pub const fn as_str(&self) -> &'static str {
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

impl fmt::Display for MemberRole {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for MemberRole {
    type Err = ParseEnumError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s).ok_or_else(|| ParseEnumError {
            kind: "member_role",
            value: s.to_string(),
        })
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct SessionResponse {
    pub member_id: Uuid,
    pub team_id: Uuid,
    pub display_name: String,
    pub role: MemberRole,
    pub csrf_token: String,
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

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/auth/login", get(login))
        .route("/api/auth/callback", get(callback))
        .route("/api/auth/logout", post(logout))
        .route("/api/session", get(get_session))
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

    let member_id: Uuid = member_row
        .try_get("id")
        .map_err(|_| AuthError::internal())?;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn member_role_parsing() {
        assert_eq!(MemberRole::parse("analyst"), Some(MemberRole::Analyst));
        assert_eq!(MemberRole::parse("reader"), Some(MemberRole::Reader));
        assert_eq!(MemberRole::parse("admin"), None);
        assert_eq!(
            "analyst".parse::<MemberRole>().unwrap().to_string(),
            "analyst"
        );
        assert!("admin".parse::<MemberRole>().is_err());
    }
}
