use crate::auth::{AuthError, MemberRole};
use axum::extract::rejection::{JsonRejection, PathRejection, QueryRejection};
use axum::extract::{FromRequest, FromRequestParts, Path, Query, Request};
use axum::http::request::Parts;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use chrono::{DateTime, Utc};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::json;
use uuid::Uuid;

#[derive(Debug)]
pub enum ApiError {
    Unauthorized,
    Forbidden(&'static str),
    NotFound,
    Conflict(&'static str),
    Unprocessable(String),
    TooManyRequests(&'static str),
    Internal,
}

impl From<AuthError> for ApiError {
    fn from(err: AuthError) -> Self {
        match err.status {
            StatusCode::UNAUTHORIZED => ApiError::Unauthorized,
            StatusCode::FORBIDDEN => ApiError::Forbidden(err.message),
            _ => ApiError::Internal,
        }
    }
}

pub fn sanitize_sqlx_error(err: &sqlx::Error) -> (&'static str, Option<String>) {
    match err {
        sqlx::Error::Database(db_err) => ("database", db_err.code().map(|c| c.into_owned())),
        sqlx::Error::PoolTimedOut => ("pool_timed_out", None),
        sqlx::Error::PoolClosed => ("pool_closed", None),
        sqlx::Error::RowNotFound => ("row_not_found", None),
        sqlx::Error::Io(_) => ("io", None),
        sqlx::Error::Tls(_) => ("tls", None),
        sqlx::Error::Protocol(_) => ("protocol", None),
        sqlx::Error::ColumnNotFound(_) => ("column_not_found", None),
        sqlx::Error::ColumnDecode { .. } => ("column_decode", None),
        sqlx::Error::Decode(_) => ("decode", None),
        sqlx::Error::Migrate(_) => ("migrate", None),
        _ => ("other", None),
    }
}

impl From<sqlx::Error> for ApiError {
    fn from(err: sqlx::Error) -> Self {
        let (kind, sqlstate) = sanitize_sqlx_error(&err);
        tracing::error!(error_kind = kind, sqlstate = ?sqlstate, "database error");
        ApiError::Internal
    }
}

/// JSON body extractor that formats parse/schema rejections as JSON 422 Unprocessable Entity.
pub struct ApiJson<T>(pub T);

impl<S, T> FromRequest<S> for ApiJson<T>
where
    S: Send + Sync,
    T: DeserializeOwned,
{
    type Rejection = ApiError;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        match Json::<T>::from_request(req, state).await {
            Ok(Json(value)) => Ok(ApiJson(value)),
            Err(rejection) => Err(map_json_rejection(rejection)),
        }
    }
}

fn map_json_rejection(rejection: JsonRejection) -> ApiError {
    match rejection {
        JsonRejection::JsonDataError(err) => ApiError::Unprocessable(err.body_text()),
        JsonRejection::JsonSyntaxError(_) => {
            ApiError::Unprocessable("invalid JSON syntax".to_string())
        }
        JsonRejection::MissingJsonContentType(_) => {
            ApiError::Unprocessable("missing Content-Type: application/json header".to_string())
        }
        JsonRejection::BytesRejection(_) => {
            ApiError::Unprocessable("failed to read request body".to_string())
        }
        _ => ApiError::Unprocessable("invalid JSON request body".to_string()),
    }
}

/// Query extractor that formats invalid query parameter rejections as JSON 422.
pub struct ApiQuery<T>(pub T);

impl<S, T> FromRequestParts<S> for ApiQuery<T>
where
    S: Send + Sync,
    T: DeserializeOwned,
{
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        match Query::<T>::from_request_parts(parts, state).await {
            Ok(Query(value)) => Ok(ApiQuery(value)),
            Err(rejection) => Err(map_query_rejection(rejection)),
        }
    }
}

fn map_query_rejection(rejection: QueryRejection) -> ApiError {
    ApiError::Unprocessable(rejection.body_text())
}

/// Path extractor that formats invalid path parameter rejections as JSON 422.
pub struct ApiPath<T>(pub T);

impl<S, T> FromRequestParts<S> for ApiPath<T>
where
    S: Send + Sync,
    T: DeserializeOwned + Send,
{
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        match Path::<T>::from_request_parts(parts, state).await {
            Ok(Path(value)) => Ok(ApiPath(value)),
            Err(rejection) => Err(map_path_rejection(rejection)),
        }
    }
}

fn map_path_rejection(rejection: PathRejection) -> ApiError {
    match rejection {
        PathRejection::FailedToDeserializePathParams(err) => {
            ApiError::Unprocessable(err.body_text())
        }
        _ => ApiError::Unprocessable("invalid path parameter".to_string()),
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, code, detail): (StatusCode, &str, Option<String>) = match self {
            ApiError::Unauthorized => (StatusCode::UNAUTHORIZED, "unauthorized", None),
            ApiError::Forbidden(msg) => (StatusCode::FORBIDDEN, msg, None),
            ApiError::NotFound => (StatusCode::NOT_FOUND, "not_found", None),
            ApiError::Conflict(msg) => (StatusCode::CONFLICT, msg, None),
            ApiError::Unprocessable(msg) => {
                (StatusCode::UNPROCESSABLE_ENTITY, "validation_error", Some(msg))
            }
            ApiError::TooManyRequests(msg) => (StatusCode::TOO_MANY_REQUESTS, msg, None),
            ApiError::Internal => (StatusCode::INTERNAL_SERVER_ERROR, "internal_error", None),
        };

        let body = match detail {
            Some(d) => json!({ "error": code, "detail": d }),
            None => json!({ "error": code }),
        };
        (status, Json(body)).into_response()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Priority {
    Low,
    Medium,
    High,
    Critical,
}

impl Priority {
    pub fn as_str(&self) -> &'static str {
        match self {
            Priority::Low => "low",
            Priority::Medium => "medium",
            Priority::High => "high",
            Priority::Critical => "critical",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "low" => Some(Priority::Low),
            "medium" => Some(Priority::Medium),
            "high" => Some(Priority::High),
            "critical" => Some(Priority::Critical),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CaseStatus {
    Open,
    Closed,
}

impl CaseStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            CaseStatus::Open => "open",
            CaseStatus::Closed => "closed",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "open" => Some(CaseStatus::Open),
            "closed" => Some(CaseStatus::Closed),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConfidenceLevel {
    Low,
    Medium,
    High,
}

impl ConfidenceLevel {
    pub fn as_str(&self) -> &'static str {
        match self {
            ConfidenceLevel::Low => "low",
            ConfidenceLevel::Medium => "medium",
            ConfidenceLevel::High => "high",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HandoffState {
    AwaitingAcknowledgment,
    Acknowledged,
    RecipientChanged,
}

/// Computes the display state for a handoff revision.
/// Reassignment takes precedence over acknowledgment status per design spec.
pub fn compute_handoff_state(
    recipient_id: Uuid,
    current_assignee_id: Option<Uuid>,
    acknowledged_at: Option<DateTime<Utc>>,
) -> HandoffState {
    if current_assignee_id != Some(recipient_id) {
        HandoffState::RecipientChanged
    } else if acknowledged_at.is_some() {
        HandoffState::Acknowledged
    } else {
        HandoffState::AwaitingAcknowledgment
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemberSummary {
    pub id: Uuid,
    pub display_name: String,
    pub role: MemberRole,
    pub active: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CaseListItem {
    pub id: Uuid,
    pub title: String,
    pub priority: Priority,
    pub status: CaseStatus,
    pub created_by: Uuid,
    pub current_assignee_id: Option<Uuid>,
    pub current_assignee_name: Option<String>,
    pub latest_revision: Option<i32>,
    pub handoff_state: Option<HandoffState>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FindingView {
    pub id: Uuid,
    pub source_label: String,
    pub observed_at: DateTime<Utc>,
    pub summary: String,
    pub source_reference: Option<String>,
    pub cve_id: Option<String>,
    pub created_by: Uuid,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CaseEventView {
    pub id: Uuid,
    pub actor_id: Uuid,
    pub actor_name: String,
    pub revision: Option<i32>,
    pub event_type: String,
    pub details: serde_json::Value,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CaseDetailResponse {
    pub id: Uuid,
    pub title: String,
    pub priority: Priority,
    pub status: CaseStatus,
    pub created_by: Uuid,
    pub current_assignee_id: Option<Uuid>,
    pub current_assignee_name: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub findings: Vec<FindingView>,
    pub events: Vec<CaseEventView>,
    pub team_members: Vec<MemberSummary>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HandoffCitationView {
    pub finding_id: Uuid,
    pub observation: String,
    pub available: bool,
    pub source_label: Option<String>,
    pub summary: Option<String>,
    pub source_reference: Option<String>,
    pub cve_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HandoffRevisionView {
    pub case_id: Uuid,
    pub revision: i32,
    pub request_id: Uuid,
    pub author_id: Uuid,
    pub author_name: String,
    pub recipient_id: Uuid,
    pub recipient_name: String,
    pub published_at: DateTime<Utc>,
    pub assessment: String,
    pub confidence_level: ConfidenceLevel,
    pub confidence_rationale: String,
    pub next_action: String,
    pub open_questions: Vec<String>,
    pub citations: Vec<HandoffCitationView>,
    pub acknowledged_by: Option<Uuid>,
    pub acknowledged_by_name: Option<String>,
    pub acknowledged_at: Option<DateTime<Utc>>,
    pub state: HandoffState,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AcknowledgmentResponse {
    pub case_id: Uuid,
    pub revision: i32,
    pub acknowledged_by: Uuid,
    pub acknowledged_at: DateTime<Utc>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handoff_state_precedence_rules() {
        let recipient = Uuid::new_v4();
        let other = Uuid::new_v4();
        let now = Utc::now();

        assert_eq!(
            compute_handoff_state(recipient, Some(recipient), None),
            HandoffState::AwaitingAcknowledgment
        );
        assert_eq!(
            compute_handoff_state(recipient, Some(recipient), Some(now)),
            HandoffState::Acknowledged
        );
        // Reassignment takes precedence even when previously acknowledged
        assert_eq!(
            compute_handoff_state(recipient, Some(other), Some(now)),
            HandoffState::RecipientChanged
        );
        assert_eq!(
            compute_handoff_state(recipient, None, None),
            HandoffState::RecipientChanged
        );
    }

    #[test]
    fn enum_parsers_validate_values() {
        assert_eq!(Priority::parse("critical"), Some(Priority::Critical));
        assert_eq!(Priority::parse("urgent"), None);
        assert_eq!(CaseStatus::parse("open"), Some(CaseStatus::Open));
        assert_eq!(CaseStatus::parse("archived"), None);
    }
}
