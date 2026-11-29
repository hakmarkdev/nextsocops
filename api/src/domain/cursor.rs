use crate::error::ApiError;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Serialize, Deserialize)]
struct CaseCursor {
    updated_at: DateTime<Utc>,
    id: Uuid,
}

pub fn encode_case_cursor(updated_at: DateTime<Utc>, id: Uuid) -> String {
    let bytes = serde_json::to_vec(&CaseCursor { updated_at, id }).expect("cursor serialize");
    URL_SAFE_NO_PAD.encode(bytes)
}

pub fn decode_case_cursor(raw: &str) -> Result<(DateTime<Utc>, Uuid), ApiError> {
    let bytes = URL_SAFE_NO_PAD
        .decode(raw)
        .map_err(|_| ApiError::Unprocessable("invalid cursor".to_string()))?;
    let c: CaseCursor = serde_json::from_slice(&bytes)
        .map_err(|_| ApiError::Unprocessable("invalid cursor".to_string()))?;
    Ok((c.updated_at, c.id))
}

#[derive(Debug, Serialize, Deserialize)]
struct FindingCursor {
    observed_at: DateTime<Utc>,
    id: Uuid,
}

pub fn encode_finding_cursor(observed_at: DateTime<Utc>, id: Uuid) -> String {
    let bytes =
        serde_json::to_vec(&FindingCursor { observed_at, id }).expect("finding cursor serialize");
    URL_SAFE_NO_PAD.encode(bytes)
}

pub fn decode_finding_cursor(raw: &str) -> Result<(DateTime<Utc>, Uuid), ApiError> {
    let bytes = URL_SAFE_NO_PAD
        .decode(raw)
        .map_err(|_| ApiError::Unprocessable("invalid cursor".to_string()))?;
    let c: FindingCursor = serde_json::from_slice(&bytes)
        .map_err(|_| ApiError::Unprocessable("invalid cursor".to_string()))?;
    Ok((c.observed_at, c.id))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn case_cursor_roundtrip() {
        let now = Utc::now();
        let id = Uuid::new_v4();
        let enc = encode_case_cursor(now, id);
        let (dec_ts, dec_id) = decode_case_cursor(&enc).unwrap();
        assert_eq!(dec_ts, now);
        assert_eq!(dec_id, id);
        assert!(decode_case_cursor("not-valid-base64!!!").is_err());
    }

    #[test]
    fn finding_cursor_roundtrip() {
        let now = Utc::now();
        let id = Uuid::new_v4();
        let enc = encode_finding_cursor(now, id);
        let (dec_ts, dec_id) = decode_finding_cursor(&enc).unwrap();
        assert_eq!(dec_ts, now);
        assert_eq!(dec_id, id);
        assert!(decode_finding_cursor("not-valid-base64!!!").is_err());
    }
}
