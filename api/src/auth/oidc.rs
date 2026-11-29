use crate::error::AuthError;
use crate::AppState;
use jsonwebtoken::{decode, decode_header, Algorithm, DecodingKey, Validation};
use serde::Deserialize;
use std::collections::HashSet;
use std::sync::Arc;
use std::time::{Duration as StdDuration, Instant};
use tokio::sync::RwLock;
use url::Url;

const DISCOVERY_CACHE_TTL: StdDuration = StdDuration::from_secs(3600);
const JWKS_CACHE_TTL: StdDuration = StdDuration::from_secs(300);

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
pub(crate) struct OidcDiscovery {
    pub(crate) issuer: String,
    pub(crate) authorization_endpoint: String,
    pub(crate) token_endpoint: String,
    pub(crate) jwks_uri: String,
}

#[derive(Debug, Clone, Deserialize)]
pub(crate) struct JwksDocument {
    pub(crate) keys: Vec<JwkKey>,
}

#[derive(Debug, Clone, Deserialize)]
pub(crate) struct JwkKey {
    pub(crate) kid: Option<String>,
    pub(crate) kty: String,
    #[serde(rename = "use")]
    pub(crate) key_use: Option<String>,
    pub(crate) alg: Option<String>,
    pub(crate) crv: Option<String>,
    pub(crate) n: Option<String>,
    pub(crate) e: Option<String>,
    pub(crate) x: Option<String>,
    pub(crate) y: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
pub(crate) enum AudClaim {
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
pub(crate) struct IdTokenClaims {
    pub(crate) iss: String,
    pub(crate) sub: String,
    pub(crate) aud: AudClaim,
    pub(crate) azp: Option<String>,
    pub(crate) nonce: Option<String>,
}

pub(crate) async fn fetch_discovery(state: &AppState) -> Result<OidcDiscovery, AuthError> {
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

pub(crate) async fn verify_id_token(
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
    if !crate::auth::cookies::constant_time_eq(token_nonce.as_bytes(), expected_nonce.as_bytes()) {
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

#[cfg(test)]
mod tests {
    use super::*;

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
            find_jwk(&doc, Some("k-p256"), Algorithm::ES256).and_then(|k| k.kid.as_deref()),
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
}
