use crate::auth::cookies::{constant_time_eq, extract_cookie, hash_token, SESSION_COOKIE_NAME};
use crate::auth::MemberRole;
use crate::error::{sanitize_sqlx_error, AuthError};
use crate::AppState;
use axum::extract::FromRequestParts;
use axum::http::header::ORIGIN;
use axum::http::request::Parts;
use axum::http::HeaderMap;
use chrono::{DateTime, Utc};
use sqlx::Row;
use std::fmt;
use uuid::Uuid;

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

        let expires_at: DateTime<Utc> = row
            .try_get("expires_at")
            .map_err(|_| AuthError::internal())?;
        let active: bool = row.try_get("active").map_err(|_| AuthError::internal())?;
        if expires_at <= Utc::now() {
            let _ =
                sqlx::query("DELETE FROM sessions WHERE token_hash = $1 AND expires_at <= NOW()")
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
            member_id: row
                .try_get("member_id")
                .map_err(|_| AuthError::internal())?,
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

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::{HeaderValue, StatusCode};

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
    fn role_checks_and_debug_redaction() {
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
