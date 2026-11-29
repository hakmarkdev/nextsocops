use crate::error::ApiError;
use axum::extract::rejection::{JsonRejection, PathRejection, QueryRejection};
use axum::extract::{FromRequest, FromRequestParts, Path, Query, Request};
use axum::http::request::Parts;
use axum::Json;
use serde::de::DeserializeOwned;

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

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::{Method, Request, StatusCode};
    use axum::routing::{get, post};
    use axum::Router;
    use http_body_util::BodyExt;
    use serde::Deserialize;
    use serde_json::{json, Value};
    use tower::ServiceExt;
    use uuid::Uuid;

    #[derive(Deserialize)]
    struct BodyPayload {
        _name: String,
    }

    #[derive(Deserialize)]
    struct QueryPayload {
        _limit: i64,
    }

    async fn json_handler(ApiJson(_b): ApiJson<BodyPayload>) -> StatusCode {
        StatusCode::OK
    }

    async fn query_handler(ApiQuery(_q): ApiQuery<QueryPayload>) -> StatusCode {
        StatusCode::OK
    }

    async fn path_handler(ApiPath(_id): ApiPath<Uuid>) -> StatusCode {
        StatusCode::OK
    }

    #[tokio::test]
    async fn api_extractors_return_422_json_on_invalid_inputs() {
        let app = Router::new()
            .route("/json", post(json_handler))
            .route("/query", get(query_handler))
            .route("/items/{id}", get(path_handler));

        // Invalid JSON syntax -> 422 JSON
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/json")
                    .header("content-type", "application/json")
                    .body(Body::from("{broken"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNPROCESSABLE_ENTITY);
        let v: Value =
            serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
        assert_eq!(v["error"], json!("validation_error"));

        // Invalid query integer -> 422 JSON
        let q_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/query?_limit=notanumber")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(q_resp.status(), StatusCode::UNPROCESSABLE_ENTITY);

        // Invalid path UUID -> 422 JSON
        let p_resp = app
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/items/not-a-uuid")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(p_resp.status(), StatusCode::UNPROCESSABLE_ENTITY);
    }
}
