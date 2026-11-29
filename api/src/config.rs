use std::fmt;
use std::net::SocketAddr;

#[derive(Clone)]
pub struct Config {
    pub app_origin: String,
    pub bind_addr: SocketAddr,
    pub session_cookie_secure: bool,
    pub database_url: String,
    pub oidc_issuer_url: String,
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
            .field("web_build_dir", &self.web_build_dir)
            .finish()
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
        let app_origin = env_or("APP_ORIGIN", "http://localhost:3000")
            .trim_end_matches('/')
            .to_string();
        let bind_raw = env_or("API_BIND_ADDR", "127.0.0.1:3000");
        let bind_addr: SocketAddr = bind_raw
            .parse()
            .map_err(|e| ConfigError::Invalid("API_BIND_ADDR", format!("{e}")))?;

        let session_cookie_secure = env_bool("SESSION_COOKIE_SECURE", false)?;
        let database_url = env_required("DATABASE_URL")?;
        let oidc_issuer_url = env_or("OIDC_ISSUER_URL", "http://localhost:8081/realms/nextsocops")
            .trim_end_matches('/')
            .to_string();
        let oidc_client_id = env_or("OIDC_CLIENT_ID", "nextsocops-web");
        let oidc_client_secret = env_or("OIDC_CLIENT_SECRET", "nextsocops-dev-secret");
        let oidc_redirect_uri = env_or(
            "OIDC_REDIRECT_URI",
            &format!("{app_origin}/api/auth/callback"),
        );

        let tavily_api_key = env_opt("TAVILY_API_KEY");
        let gemini_api_key = env_opt("GCP_GEMINI_API_KEY").or_else(|| env_opt("GEMINI_API_KEY"));
        let slm_base_url = env_or("SLM_BASE_URL", "http://127.0.0.1:8080/v1")
            .trim_end_matches('/')
            .to_string();
        let slm_model = env_or("SLM_MODEL", "nextsocops-4b-it2.gguf");
        let slm_api_key = env_opt("SLM_API_KEY");

        let enable_investigations = env_bool("ENABLE_INVESTIGATIONS", true)?;
        let enable_neon = env_bool("ENABLE_NEON", false)?;
        let web_build_dir = env_opt("WEB_BUILD_DIR");

        Ok(Self {
            app_origin,
            bind_addr,
            session_cookie_secure,
            database_url,
            oidc_issuer_url,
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
            web_build_dir,
        })
    }
}

fn env_required(key: &'static str) -> Result<String, ConfigError> {
    std::env::var(key)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .ok_or(ConfigError::Missing(key))
}

fn env_or(key: &'static str, default: &str) -> String {
    env_opt(key).unwrap_or_else(|| default.to_string())
}

fn env_opt(key: &'static str) -> Option<String> {
    std::env::var(key)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

fn env_bool(key: &'static str, default: bool) -> Result<bool, ConfigError> {
    match env_opt(key) {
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
            web_build_dir: None,
        }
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
        assert!(rendered.contains("tavily_api_key_set: true"));
        assert!(rendered.contains("enable_neon: false"));
    }

    #[test]
    fn parse_bool_variants() {
        assert_eq!(parse_bool_str("TEST_FLAG", "true").unwrap(), true);
        assert_eq!(parse_bool_str("TEST_FLAG", "YES").unwrap(), true);
        assert_eq!(parse_bool_str("TEST_FLAG", "1").unwrap(), true);
        assert_eq!(parse_bool_str("TEST_FLAG", "false").unwrap(), false);
        assert_eq!(parse_bool_str("TEST_FLAG", "0").unwrap(), false);
        assert_eq!(parse_bool_str("TEST_FLAG", "no").unwrap(), false);
        assert!(parse_bool_str("TEST_FLAG", "maybe").is_err());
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
