use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::fmt;
use std::net::SocketAddr;
use url::{Host, Url};

type HmacSha256 = Hmac<Sha256>;

const DEV_LOOPBACK_OIDC_SECRET: &str = "nextsocops-dev-secret";
const OIDC_FLOW_KEY_CONTEXT: &[u8] = b"nextsocops:oidc-flow-cookie:v1";

#[derive(Clone)]
pub struct Config {
    pub app_origin: String,
    pub bind_addr: SocketAddr,
    pub session_cookie_secure: bool,
    pub database_url: String,
    pub oidc_issuer_url: String,
    pub oidc_discovery_url: Option<String>,
    pub oidc_client_id: String,
    pub oidc_client_secret: String,
    pub oidc_redirect_uri: String,
    pub tavily_api_key: Option<String>,
    pub gemini_api_key: Option<String>,
    pub slm_base_url: String,
    pub slm_model: String,
    pub slm_api_key: Option<String>,
    pub enable_investigations: bool,
    pub enable_neon: bool,
    pub enable_clickhouse: bool,
    pub clickhouse_url: String,
    pub clickhouse_database: String,
    pub clickhouse_user: String,
    pub clickhouse_password: Option<String>,
    pub web_build_dir: Option<String>,
}

impl fmt::Debug for Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Config")
            .field("app_origin", &self.app_origin)
            .field("bind_addr", &self.bind_addr)
            .field("session_cookie_secure", &self.session_cookie_secure)
            .field("database_url", &"<redacted>")
            .field("oidc_issuer_url", &self.oidc_issuer_url)
            .field("oidc_client_id", &self.oidc_client_id)
            .field("oidc_client_secret", &"<redacted>")
            .field("oidc_redirect_uri", &self.oidc_redirect_uri)
            .field("tavily_api_key_set", &self.tavily_api_key.is_some())
            .field("gemini_api_key_set", &self.gemini_api_key.is_some())
            .field("slm_base_url", &self.slm_base_url)
            .field("slm_model", &self.slm_model)
            .field("slm_api_key_set", &self.slm_api_key.is_some())
            .field("enable_investigations", &self.enable_investigations)
            .field("enable_neon", &self.enable_neon)
            .field("enable_clickhouse", &self.enable_clickhouse)
            .field("clickhouse_url", &self.clickhouse_url)
            .field("clickhouse_database", &self.clickhouse_database)
            .field("clickhouse_user", &self.clickhouse_user)
            .field(
                "clickhouse_password_set",
                &self.clickhouse_password.is_some(),
            )
            .field("web_build_dir", &self.web_build_dir)
            .finish()
    }
}

#[derive(Debug, Clone)]
pub struct ClickHouseSettings {
    pub enable_clickhouse: bool,
    pub url: String,
    pub database: String,
    pub user: String,
    pub password: Option<String>,
}

impl ClickHouseSettings {
    pub fn from_env() -> Result<Self, ConfigError> {
        Self::from_lookup(|k| std::env::var(k).ok())
    }

    pub fn from_lookup<F>(lookup: F) -> Result<Self, ConfigError>
    where
        F: Fn(&str) -> Option<String>,
    {
        let enable_clickhouse = env_bool(&lookup, "ENABLE_CLICKHOUSE", false)?;
        let raw_ch_url = env_or(&lookup, "CLICKHOUSE_URL", "http://127.0.0.1:8123");
        let url = validate_clickhouse_url(&raw_ch_url)?;
        let database = env_or(&lookup, "CLICKHOUSE_DB", "nextsocops");
        validate_clickhouse_database(&database)?;
        let user = env_or(&lookup, "CLICKHOUSE_USER", "nextsocops");
        let password = env_opt(&lookup, "CLICKHOUSE_PASSWORD");

        Ok(Self {
            enable_clickhouse,
            url,
            database,
            user,
            password,
        })
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("missing required environment variable: {0}")]
    Missing(&'static str),
    #[error("invalid environment variable {0}: {1}")]
    Invalid(&'static str, String),
}

impl Config {
    pub fn from_env() -> Result<Self, ConfigError> {
        Self::from_lookup(|k| std::env::var(k).ok())
    }

    pub fn from_lookup<F>(lookup: F) -> Result<Self, ConfigError>
    where
        F: Fn(&str) -> Option<String>,
    {
        let raw_origin = env_or(&lookup, "APP_ORIGIN", "http://localhost:3000");
        let (app_origin, parsed_origin) = validate_app_origin(&raw_origin)?;
        let is_https = parsed_origin.scheme() == "https";
        let is_loopback = is_loopback_url(&parsed_origin);

        let bind_raw = env_or(&lookup, "API_BIND_ADDR", "127.0.0.1:3000");
        let bind_addr: SocketAddr = bind_raw
            .parse()
            .map_err(|e| ConfigError::Invalid("API_BIND_ADDR", format!("{e}")))?;

        let session_cookie_secure = env_bool(&lookup, "SESSION_COOKIE_SECURE", is_https)?;
        if is_https && !session_cookie_secure {
            return Err(ConfigError::Invalid(
                "SESSION_COOKIE_SECURE",
                "must be true when APP_ORIGIN uses https://".to_string(),
            ));
        }

        let database_url = env_required(&lookup, "DATABASE_URL")?;
        let oidc_issuer_url = env_or(
            &lookup,
            "OIDC_ISSUER_URL",
            "http://localhost:8081/realms/nextsocops",
        );
        let issuer = validate_http_url("OIDC_ISSUER_URL", &oidc_issuer_url)?;

        let oidc_discovery_url = env_opt(&lookup, "OIDC_DISCOVERY_URL");
        if let Some(url) = &oidc_discovery_url {
            let discovery = validate_http_url("OIDC_DISCOVERY_URL", url)?;
            if issuer.scheme() == "https" && discovery.scheme() != "https" {
                return Err(ConfigError::Invalid(
                    "OIDC_DISCOVERY_URL",
                    "must use https when the issuer uses https".to_string(),
                ));
            }
        }
        let oidc_client_id = env_or(&lookup, "OIDC_CLIENT_ID", "nextsocops-web");
        let oidc_client_secret = match env_opt(&lookup, "OIDC_CLIENT_SECRET") {
            Some(secret) => secret,
            None if !is_https && is_loopback => DEV_LOOPBACK_OIDC_SECRET.to_string(),
            None => return Err(ConfigError::Missing("OIDC_CLIENT_SECRET")),
        };
        let oidc_redirect_uri = env_or(
            &lookup,
            "OIDC_REDIRECT_URI",
            &format!("{app_origin}/api/auth/callback"),
        );
        validate_http_url("OIDC_REDIRECT_URI", &oidc_redirect_uri)?;

        let tavily_api_key = env_opt(&lookup, "TAVILY_API_KEY");
        let gemini_api_key =
            env_opt(&lookup, "GCP_GEMINI_API_KEY").or_else(|| env_opt(&lookup, "GEMINI_API_KEY"));
        let slm_base_url = env_or(&lookup, "SLM_BASE_URL", "http://127.0.0.1:8080/v1")
            .trim_end_matches('/')
            .to_string();
        let slm_model = env_or(&lookup, "SLM_MODEL", "nextsocops-4b-it2.gguf");
        let slm_api_key = env_opt(&lookup, "SLM_API_KEY");

        let enable_investigations = env_bool(&lookup, "ENABLE_INVESTIGATIONS", true)?;
        let enable_neon = env_bool(&lookup, "ENABLE_NEON", false)?;
        let ch = ClickHouseSettings::from_lookup(&lookup)?;
        let web_build_dir = env_opt(&lookup, "WEB_BUILD_DIR");

        Ok(Self {
            app_origin,
            bind_addr,
            session_cookie_secure,
            database_url,
            oidc_issuer_url,
            oidc_discovery_url,
            oidc_client_id,
            oidc_client_secret,
            oidc_redirect_uri,
            tavily_api_key,
            gemini_api_key,
            slm_base_url,
            slm_model,
            slm_api_key,
            enable_investigations,
            enable_neon,
            enable_clickhouse: ch.enable_clickhouse,
            clickhouse_url: ch.url,
            clickhouse_database: ch.database,
            clickhouse_user: ch.user,
            clickhouse_password: ch.password,
            web_build_dir,
        })
    }

    /// Derives a dedicated domain-separated HMAC-SHA256 key for signing `nextsocops_oidc_flow`
    /// cookies so the raw OIDC client secret is never reused directly as a cookie signing key.
    #[must_use]
    pub fn oidc_flow_hmac_key(&self) -> [u8; 32] {
        derive_oidc_flow_hmac_key(&self.oidc_client_secret)
    }
}

pub fn derive_oidc_flow_hmac_key(client_secret: &str) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(client_secret.as_bytes())
        .expect("HMAC-SHA256 accepts any key length");
    mac.update(OIDC_FLOW_KEY_CONTEXT);
    mac.finalize().into_bytes().into()
}

pub fn validate_app_origin(raw: &str) -> Result<(String, Url), ConfigError> {
    let trimmed = raw.trim();
    let parsed = Url::parse(trimmed)
        .map_err(|e| ConfigError::Invalid("APP_ORIGIN", format!("invalid URL: {e}")))?;

    match parsed.scheme() {
        "http" | "https" => {}
        other => {
            return Err(ConfigError::Invalid(
                "APP_ORIGIN",
                format!("scheme must be http or https, got '{other}'"),
            ));
        }
    }

    if parsed.host().is_none() {
        return Err(ConfigError::Invalid(
            "APP_ORIGIN",
            "must include a host".to_string(),
        ));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(ConfigError::Invalid(
            "APP_ORIGIN",
            "must not contain userinfo".to_string(),
        ));
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(ConfigError::Invalid(
            "APP_ORIGIN",
            "must not contain query or fragment".to_string(),
        ));
    }
    if parsed.path() != "/" && !parsed.path().is_empty() {
        return Err(ConfigError::Invalid(
            "APP_ORIGIN",
            "must be an origin (scheme://host[:port]) without a path".to_string(),
        ));
    }

    let canonical = parsed.origin().ascii_serialization();
    Ok((canonical, parsed))
}

pub fn validate_clickhouse_url(raw: &str) -> Result<String, ConfigError> {
    let trimmed = raw.trim();
    let parsed = Url::parse(trimmed)
        .map_err(|e| ConfigError::Invalid("CLICKHOUSE_URL", format!("invalid URL: {e}")))?;

    match parsed.scheme() {
        "http" | "https" => {}
        other => {
            return Err(ConfigError::Invalid(
                "CLICKHOUSE_URL",
                format!("scheme must be http or https, got '{other}'"),
            ));
        }
    }

    if parsed.host().is_none() {
        return Err(ConfigError::Invalid(
            "CLICKHOUSE_URL",
            "must include a host".to_string(),
        ));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(ConfigError::Invalid(
            "CLICKHOUSE_URL",
            "must not contain userinfo".to_string(),
        ));
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(ConfigError::Invalid(
            "CLICKHOUSE_URL",
            "must not contain query or fragment".to_string(),
        ));
    }

    Ok(parsed.as_str().trim_end_matches('/').to_string())
}

pub fn validate_clickhouse_database(raw: &str) -> Result<(), ConfigError> {
    let bytes = raw.as_bytes();
    if bytes.is_empty() || bytes.len() > 63 {
        return Err(ConfigError::Invalid(
            "CLICKHOUSE_DB",
            "must be 1..=63 ASCII identifier characters".to_string(),
        ));
    }
    let first = bytes[0];
    if !(first.is_ascii_alphabetic() || first == b'_') {
        return Err(ConfigError::Invalid(
            "CLICKHOUSE_DB",
            "must start with an ASCII letter or underscore".to_string(),
        ));
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || *b == b'_')
    {
        return Err(ConfigError::Invalid(
            "CLICKHOUSE_DB",
            "must match ^[A-Za-z_][A-Za-z0-9_]{0,62}$".to_string(),
        ));
    }
    Ok(())
}

fn validate_http_url(key: &'static str, raw: &str) -> Result<Url, ConfigError> {
    let parsed = Url::parse(raw.trim())
        .map_err(|e| ConfigError::Invalid(key, format!("invalid URL: {e}")))?;
    match parsed.scheme() {
        "http" | "https" if parsed.host().is_some() => Ok(parsed),
        _ => Err(ConfigError::Invalid(
            key,
            "must be a valid http:// or https:// URL".to_string(),
        )),
    }
}

fn is_loopback_url(url: &Url) -> bool {
    match url.host() {
        Some(Host::Domain(d)) => d.eq_ignore_ascii_case("localhost"),
        Some(Host::Ipv4(ip)) => ip.is_loopback(),
        Some(Host::Ipv6(ip)) => ip.is_loopback(),
        None => false,
    }
}

fn env_required<F>(lookup: &F, key: &'static str) -> Result<String, ConfigError>
where
    F: Fn(&str) -> Option<String>,
{
    env_opt(lookup, key).ok_or(ConfigError::Missing(key))
}

fn env_or<F>(lookup: &F, key: &'static str, default: &str) -> String
where
    F: Fn(&str) -> Option<String>,
{
    env_opt(lookup, key).unwrap_or_else(|| default.to_string())
}

fn env_opt<F>(lookup: &F, key: &'static str) -> Option<String>
where
    F: Fn(&str) -> Option<String>,
{
    lookup(key)
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

fn env_bool<F>(lookup: &F, key: &'static str, default: bool) -> Result<bool, ConfigError>
where
    F: Fn(&str) -> Option<String>,
{
    match env_opt(lookup, key) {
        None => Ok(default),
        Some(v) => match v.to_ascii_lowercase().as_str() {
            "1" | "true" | "yes" => Ok(true),
            "0" | "false" | "no" => Ok(false),
            _ => Err(ConfigError::Invalid(
                key,
                format!("expected boolean (true/false), got '{v}'"),
            )),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_config() -> Config {
        Config {
            app_origin: "http://localhost:3000".into(),
            bind_addr: "127.0.0.1:3000".parse().unwrap(),
            session_cookie_secure: false,
            database_url: "postgres://user:super-secret-pw@localhost/db".into(),
            oidc_issuer_url: "http://localhost:8081/realms/nextsocops".into(),
            oidc_discovery_url: None,
            oidc_client_id: "nextsocops-web".into(),
            oidc_client_secret: "oidc-super-secret".into(),
            oidc_redirect_uri: "http://localhost:3000/api/auth/callback".into(),
            tavily_api_key: Some("tvly-secret-token".into()),
            gemini_api_key: Some("AIza-secret-token".into()),
            slm_base_url: "http://127.0.0.1:8080/v1".into(),
            slm_model: "nextsocops-4b-it2.gguf".into(),
            slm_api_key: Some("slm-secret".into()),
            enable_investigations: true,
            enable_neon: false,
            enable_clickhouse: false,
            clickhouse_url: "http://127.0.0.1:8123".into(),
            clickhouse_database: "nextsocops".into(),
            clickhouse_user: "nextsocops".into(),
            clickhouse_password: Some("ch-secret-pw".into()),
            web_build_dir: None,
        }
    }

    #[test]
    fn internal_discovery_preserves_public_issuer_and_tls() {
        let configure = |issuer: &str| {
            Config::from_lookup(|key| match key {
                "DATABASE_URL" => Some("postgres://postgres/test".into()),
                "OIDC_ISSUER_URL" => Some(issuer.into()),
                "OIDC_DISCOVERY_URL" => Some("http://keycloak:8080/discovery".into()),
                _ => None,
            })
        };
        let issuer = "http://localhost:8081/realms/nextsocops";
        let config = configure(issuer).unwrap();
        assert_eq!(config.oidc_issuer_url, issuer);
        assert_eq!(
            config.oidc_discovery_url.as_deref(),
            Some("http://keycloak:8080/discovery")
        );
        assert!(matches!(
            configure("https://id.example.com"),
            Err(ConfigError::Invalid("OIDC_DISCOVERY_URL", _))
        ));
    }

    #[test]
    fn debug_redacts_all_secrets() {
        let cfg = sample_config();
        let rendered = format!("{cfg:?}");
        assert!(!rendered.contains("super-secret-pw"));
        assert!(!rendered.contains("oidc-super-secret"));
        assert!(!rendered.contains("tvly-secret-token"));
        assert!(!rendered.contains("AIza-secret-token"));
        assert!(!rendered.contains("slm-secret"));
        assert!(!rendered.contains("ch-secret-pw"));
        assert!(rendered.contains("tavily_api_key_set: true"));
        assert!(rendered.contains("clickhouse_password_set: true"));
        assert!(rendered.contains("enable_neon: false"));
        assert!(rendered.contains("enable_clickhouse: false"));
    }

    #[test]
    fn parse_bool_variants() {
        assert!(parse_bool_str("TEST_FLAG", "true").unwrap());
        assert!(parse_bool_str("TEST_FLAG", "YES").unwrap());
        assert!(parse_bool_str("TEST_FLAG", "1").unwrap());
        assert!(!parse_bool_str("TEST_FLAG", "false").unwrap());
        assert!(!parse_bool_str("TEST_FLAG", "0").unwrap());
        assert!(!parse_bool_str("TEST_FLAG", "no").unwrap());
        assert!(parse_bool_str("TEST_FLAG", "maybe").is_err());
    }

    #[test]
    fn config_security_defaults_and_origin_validation() {
        let lookup_from = |pairs: &[(&str, &str)]| {
            let map: std::collections::HashMap<String, String> = pairs
                .iter()
                .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
                .collect();
            Config::from_lookup(move |k| map.get(k).cloned())
        };

        // Loopback HTTP dev default works without explicit OIDC_CLIENT_SECRET
        let dev = lookup_from(&[("DATABASE_URL", "postgres://localhost/nextsocops")]).unwrap();
        assert_eq!(dev.app_origin, "http://localhost:3000");
        assert!(!dev.session_cookie_secure);
        assert_eq!(dev.oidc_client_secret, DEV_LOOPBACK_OIDC_SECRET);

        // Derived flow cookie key differs from raw secret and is deterministic
        let k1 = dev.oidc_flow_hmac_key();
        let k2 = dev.oidc_flow_hmac_key();
        assert_eq!(k1, k2);
        assert_ne!(k1.as_slice(), dev.oidc_client_secret.as_bytes());

        // Non-loopback origin requires explicit OIDC_CLIENT_SECRET
        let missing_secret = lookup_from(&[
            ("DATABASE_URL", "postgres://localhost/nextsocops"),
            ("APP_ORIGIN", "https://soc.example.com"),
        ]);
        assert!(matches!(
            missing_secret,
            Err(ConfigError::Missing("OIDC_CLIENT_SECRET"))
        ));

        // HTTPS defaults session_cookie_secure = true
        let prod = lookup_from(&[
            ("DATABASE_URL", "postgres://localhost/nextsocops"),
            ("APP_ORIGIN", "https://soc.example.com/"),
            ("OIDC_CLIENT_SECRET", "prod-secret"),
            ("OIDC_ISSUER_URL", "https://idp.example.com/"),
        ])
        .unwrap();
        assert_eq!(prod.app_origin, "https://soc.example.com");
        assert!(prod.session_cookie_secure);
        // Trailing slash on OIDC_ISSUER_URL is preserved verbatim
        assert_eq!(prod.oidc_issuer_url, "https://idp.example.com/");

        // HTTPS rejects SESSION_COOKIE_SECURE=false
        let insecure_https = lookup_from(&[
            ("DATABASE_URL", "postgres://localhost/nextsocops"),
            ("APP_ORIGIN", "https://soc.example.com"),
            ("OIDC_CLIENT_SECRET", "prod-secret"),
            ("SESSION_COOKIE_SECURE", "false"),
        ]);
        assert!(matches!(
            insecure_https,
            Err(ConfigError::Invalid("SESSION_COOKIE_SECURE", _))
        ));

        // Invalid APP_ORIGIN rejected (path, query, userinfo, non-http scheme)
        for bad in [
            "https://soc.example.com/subpath",
            "https://soc.example.com?x=1",
            "https://user:pass@soc.example.com",
            "ftp://soc.example.com",
            "not-a-url",
        ] {
            assert!(
                validate_app_origin(bad).is_err(),
                "expected invalid APP_ORIGIN for {bad}"
            );
        }
    }

    #[test]
    fn clickhouse_config_defaults_and_validation() {
        let lookup_from = |pairs: &[(&str, &str)]| {
            let map: std::collections::HashMap<String, String> = pairs
                .iter()
                .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
                .collect();
            Config::from_lookup(move |k| map.get(k).cloned())
        };

        let def = lookup_from(&[("DATABASE_URL", "postgres://localhost/nextsocops")]).unwrap();
        assert!(!def.enable_clickhouse);
        assert_eq!(def.clickhouse_url, "http://127.0.0.1:8123");
        assert_eq!(def.clickhouse_database, "nextsocops");
        assert_eq!(def.clickhouse_user, "nextsocops");
        assert_eq!(def.clickhouse_password, None);

        let enabled = lookup_from(&[
            ("DATABASE_URL", "postgres://localhost/nextsocops"),
            ("ENABLE_CLICKHOUSE", "true"),
            ("CLICKHOUSE_URL", "https://ch.internal:8443/"),
            ("CLICKHOUSE_DB", "soc_lake_01"),
            ("CLICKHOUSE_USER", "ingest"),
            ("CLICKHOUSE_PASSWORD", "pw-123"),
        ])
        .unwrap();
        assert!(enabled.enable_clickhouse);
        assert_eq!(enabled.clickhouse_url, "https://ch.internal:8443");
        assert_eq!(enabled.clickhouse_database, "soc_lake_01");
        assert_eq!(enabled.clickhouse_user, "ingest");
        assert_eq!(enabled.clickhouse_password.as_deref(), Some("pw-123"));

        for bad_url in [
            "http://user:pass@127.0.0.1:8123",
            "http://user@127.0.0.1:8123",
            "ftp://127.0.0.1:8123",
            "http://127.0.0.1:8123?query=1",
            "http://127.0.0.1:8123#frag",
            "not-a-url",
        ] {
            let err = lookup_from(&[
                ("DATABASE_URL", "postgres://localhost/nextsocops"),
                ("CLICKHOUSE_URL", bad_url),
            ]);
            assert!(
                matches!(err, Err(ConfigError::Invalid("CLICKHOUSE_URL", _))),
                "expected invalid CLICKHOUSE_URL for {bad_url}"
            );
        }

        for bad_db in [
            "nextsocops; DROP TABLE findings",
            "1starts_with_digit",
            "bad-hyphen",
            "bad.dot",
            &"a".repeat(64),
        ] {
            let err = lookup_from(&[
                ("DATABASE_URL", "postgres://localhost/nextsocops"),
                ("CLICKHOUSE_DB", bad_db),
            ]);
            assert!(
                matches!(err, Err(ConfigError::Invalid("CLICKHOUSE_DB", _))),
                "expected invalid CLICKHOUSE_DB for {bad_db}"
            );
        }
    }

    fn parse_bool_str(key: &'static str, v: &str) -> Result<bool, ConfigError> {
        match v.to_ascii_lowercase().as_str() {
            "1" | "true" | "yes" => Ok(true),
            "0" | "false" | "no" => Ok(false),
            _ => Err(ConfigError::Invalid(
                key,
                format!("expected boolean (true/false), got '{v}'"),
            )),
        }
    }
}
