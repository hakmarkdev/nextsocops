use crate::error::AuthError;
use axum::http::header::COOKIE;
use axum::http::HeaderMap;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chrono::Utc;
use hmac::{Hmac, Mac};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::sync::OnceLock;

type HmacSha256 = Hmac<Sha256>;

pub const SESSION_COOKIE_NAME: &str = "nextsocops_session";
pub const OIDC_FLOW_COOKIE_NAME: &str = "nextsocops_oidc_flow";

#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct OidcFlowCookie {
    pub(crate) state: String,
    pub(crate) nonce: String,
    pub(crate) code_verifier: String,
    pub(crate) expires_at: i64,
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

pub(crate) fn sign_flow_cookie(
    flow: &OidcFlowCookie,
    hmac_key: &[u8],
) -> Result<String, AuthError> {
    let payload = serde_json::to_vec(flow).map_err(|_| AuthError::internal())?;
    let payload_b64 = URL_SAFE_NO_PAD.encode(&payload);
    let mut mac = HmacSha256::new_from_slice(hmac_key).map_err(|_| AuthError::internal())?;
    mac.update(payload_b64.as_bytes());
    let sig_b64 = URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes());
    Ok(format!("{payload_b64}.{sig_b64}"))
}

pub(crate) fn verify_flow_cookie(
    raw: &str,
    hmac_key: &[u8],
) -> Result<OidcFlowCookie, AuthError> {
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

pub(crate) fn extract_cookie(headers: &HeaderMap, name: &str) -> Option<String> {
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

pub(crate) fn build_cookie_header(
    name: &str,
    value: &str,
    path: &str,
    max_age: i64,
    secure: bool,
) -> String {
    let mut cookie =
        format!("{name}={value}; Path={path}; HttpOnly; SameSite=Lax; Max-Age={max_age}");
    if secure {
        cookie.push_str("; Secure");
    }
    cookie
}

/// Hardened constant-time byte-slice equality using double-HMAC with a per-process
/// random 256-bit key and `hmac::Mac::verify_slice` (backed by `subtle::ConstantTimeEq`).
pub(crate) fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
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
    use axum::http::{HeaderValue, StatusCode};
    use chrono::Duration;

    #[test]
    fn pkce_rfc7636_vector() {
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
    fn token_hashing_determinism() {
        let h1 = hash_token("opaque-token");
        let h2 = hash_token("opaque-token");
        assert_eq!(h1, h2);
        assert_eq!(h1.len(), 64);
        assert_ne!(h1, hash_token("other-token"));
    }
}
