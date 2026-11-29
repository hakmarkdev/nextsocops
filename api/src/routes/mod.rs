pub mod analytics;
pub mod cases;
pub mod findings;
pub mod handoffs;
pub mod investigations;

use crate::AppState;
use axum::Router;

pub const DEFAULT_PAGE_LIMIT: i64 = 20;
pub const MAX_PAGE_LIMIT: i64 = 100;

pub fn clamp_limit(limit: Option<i64>) -> i64 {
    limit.unwrap_or(DEFAULT_PAGE_LIMIT).clamp(1, MAX_PAGE_LIMIT)
}

pub fn api_router() -> Router<AppState> {
    Router::new()
        .merge(crate::auth::router())
        .merge(analytics::router())
        .merge(cases::router())
        .merge(findings::router())
        .merge(handoffs::router())
        .merge(investigations::router())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clamp_limit_enforces_bounds() {
        assert_eq!(clamp_limit(None), DEFAULT_PAGE_LIMIT);
        assert_eq!(clamp_limit(Some(0)), 1);
        assert_eq!(clamp_limit(Some(500)), MAX_PAGE_LIMIT);
        assert_eq!(clamp_limit(Some(35)), 35);
    }
}
