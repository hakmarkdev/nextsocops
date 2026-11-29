use crate::config::{validate_clickhouse_database, validate_clickhouse_url, Config};
use chrono::{DateTime, NaiveDateTime, Utc};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Deserializer, Serialize};
use std::fmt;
use std::time::Duration;
use url::Url;
use uuid::Uuid;

const ALLOWED_TABLES: &[&str] = &[
    "findings",
    "case_events",
    "investigation_sources",
    "investigation_metrics",
];

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ClickHouseError {
    #[error("clickhouse invalid configuration ({0})")]
    InvalidConfig(&'static str),
    #[error("clickhouse disallowed table identifier")]
    DisallowedTable,
    #[error("clickhouse request failed ({0})")]
    RequestFailed(&'static str),
    #[error("clickhouse returned HTTP {0}")]
    HttpStatus(u16),
    #[error("clickhouse json serialization failed")]
    JsonSerialize,
    #[error("clickhouse json deserialization failed")]
    JsonDeserialize,
}

impl ClickHouseError {
    pub fn category(&self) -> &'static str {
        match self {
            ClickHouseError::InvalidConfig(c) => c,
            ClickHouseError::DisallowedTable => "disallowed_table",
            ClickHouseError::RequestFailed(c) => c,
            ClickHouseError::HttpStatus(_) => "http_status",
            ClickHouseError::JsonSerialize => "json_serialize",
            ClickHouseError::JsonDeserialize => "json_deserialize",
        }
    }
}

#[derive(Clone)]
pub struct ClickHouseClient {
    http: reqwest::Client,
    base_url: String,
    database: String,
    user: String,
    password: Option<String>,
}

impl fmt::Debug for ClickHouseClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClickHouseClient")
            .field("base_url", &self.base_url)
            .field("database", &self.database)
            .field("user", &self.user)
            .field("password_set", &self.password.is_some())
            .finish()
    }
}

impl ClickHouseClient {
    pub fn new(
        base_url: &str,
        database: &str,
        user: &str,
        password: Option<String>,
    ) -> Result<Self, ClickHouseError> {
        let normalized_url =
            validate_clickhouse_url(base_url).map_err(|_| ClickHouseError::InvalidConfig("url"))?;
        validate_clickhouse_database(database)
            .map_err(|_| ClickHouseError::InvalidConfig("database"))?;
        let trimmed_user = user.trim();
        if trimmed_user.is_empty() {
            return Err(ClickHouseError::InvalidConfig("user"));
        }

        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(10))
            .build()
            .map_err(|_| ClickHouseError::RequestFailed("client_build"))?;

        Ok(Self {
            http,
            base_url: normalized_url,
            database: database.to_string(),
            user: trimmed_user.to_string(),
            password: password.filter(|p| !p.is_empty()),
        })
    }

    pub fn from_config(config: &Config) -> Result<Self, ClickHouseError> {
        Self::new(
            &config.clickhouse_url,
            &config.clickhouse_database,
            &config.clickhouse_user,
            config.clickhouse_password.clone(),
        )
    }

    pub fn database(&self) -> &str {
        &self.database
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    fn apply_auth(
        &self,
        mut req: reqwest::RequestBuilder,
        include_database: bool,
    ) -> reqwest::RequestBuilder {
        req = req.header("X-ClickHouse-User", &self.user);
        if let Some(ref pw) = self.password {
            req = req.header("X-ClickHouse-Key", pw);
        }
        if include_database {
            req = req.header("X-ClickHouse-Database", &self.database);
        }
        req
    }

    pub async fn ping(&self) -> Result<(), ClickHouseError> {
        let url = format!("{}/ping", self.base_url);
        let resp = self
            .apply_auth(self.http.get(&url), false)
            .send()
            .await
            .map_err(map_reqwest_error)?;
        if !resp.status().is_success() {
            return Err(ClickHouseError::HttpStatus(resp.status().as_u16()));
        }
        Ok(())
    }

    pub async fn ensure_schema(&self) -> Result<(), ClickHouseError> {
        let db = &self.database;
        let create_db = format!("CREATE DATABASE IF NOT EXISTS {db}");
        self.execute_ddl(&create_db, false).await?;

        let stmts = [
            format!(
                "CREATE TABLE IF NOT EXISTS {db}.findings (
                    team_id UUID,
                    id UUID,
                    source_label LowCardinality(String),
                    observed_at DateTime64(6, 'UTC'),
                    summary String CODEC(ZSTD(3)),
                    source_reference Nullable(String),
                    cve_id Nullable(String),
                    created_by UUID,
                    created_at DateTime64(6, 'UTC'),
                    INDEX idx_findings_summary_tokens summary TYPE tokenbf_v1(32768, 3, 0) GRANULARITY 4,
                    INDEX idx_findings_cve_id cve_id TYPE bloom_filter(0.01) GRANULARITY 4
                )
                ENGINE = ReplacingMergeTree(created_at)
                PARTITION BY toYYYYMM(observed_at)
                ORDER BY (team_id, observed_at, id)"
            ),
            format!(
                "CREATE TABLE IF NOT EXISTS {db}.case_events (
                    team_id UUID,
                    case_id UUID,
                    created_at DateTime64(6, 'UTC'),
                    id UUID,
                    actor_id UUID,
                    revision Nullable(Int32),
                    event_type LowCardinality(String),
                    details String DEFAULT '{{}}' CODEC(ZSTD(3))
                )
                ENGINE = ReplacingMergeTree(created_at)
                PARTITION BY toYYYYMM(created_at)
                ORDER BY (team_id, case_id, created_at, id)"
            ),
            format!(
                "CREATE TABLE IF NOT EXISTS {db}.investigation_sources (
                    team_id UUID,
                    run_id UUID,
                    source_id String,
                    url String,
                    title String,
                    excerpt String CODEC(ZSTD(3)),
                    retrieved_at DateTime64(6, 'UTC'),
                    advisory_class LowCardinality(String)
                )
                ENGINE = ReplacingMergeTree(retrieved_at)
                PARTITION BY toYYYYMM(retrieved_at)
                ORDER BY (team_id, run_id, source_id)"
            ),
            format!(
                "CREATE TABLE IF NOT EXISTS {db}.investigation_metrics (
                    team_id UUID,
                    run_id UUID,
                    case_id UUID,
                    status LowCardinality(String),
                    review_recommendation Nullable(String),
                    kev_status LowCardinality(String),
                    applicability Nullable(String),
                    source_count UInt16,
                    duration_ms UInt64,
                    model_version Nullable(String),
                    finished_at DateTime64(6, 'UTC')
                )
                ENGINE = ReplacingMergeTree(finished_at)
                PARTITION BY toYYYYMM(finished_at)
                ORDER BY (team_id, run_id)"
            ),
        ];

        for stmt in &stmts {
            self.execute_ddl(stmt, true).await?;
        }
        Ok(())
    }

    async fn execute_ddl(&self, sql: &str, include_database: bool) -> Result<(), ClickHouseError> {
        let url = format!("{}/", self.base_url);
        let resp = self
            .apply_auth(self.http.post(&url), include_database)
            .body(sql.to_string())
            .send()
            .await
            .map_err(map_reqwest_error)?;
        if !resp.status().is_success() {
            return Err(ClickHouseError::HttpStatus(resp.status().as_u16()));
        }
        Ok(())
    }

    pub async fn insert_json_each_row<T: Serialize>(
        &self,
        table: &str,
        rows: &[T],
    ) -> Result<(), ClickHouseError> {
        validate_allowed_table(table)?;
        if rows.is_empty() {
            return Ok(());
        }

        let mut body = String::new();
        for row in rows {
            let line = serde_json::to_string(row).map_err(|_| ClickHouseError::JsonSerialize)?;
            body.push_str(&line);
            body.push('\n');
        }

        let mut url = Url::parse(&format!("{}/", self.base_url))
            .map_err(|_| ClickHouseError::InvalidConfig("url"))?;
        url.query_pairs_mut()
            .append_pair("query", &format!("INSERT INTO {table} FORMAT JSONEachRow"))
            .append_pair("wait_end_of_query", "1");

        let resp = self
            .apply_auth(self.http.post(url), true)
            .header("Content-Type", "application/x-ndjson")
            .body(body)
            .send()
            .await
            .map_err(map_reqwest_error)?;

        if !resp.status().is_success() {
            return Err(ClickHouseError::HttpStatus(resp.status().as_u16()));
        }
        Ok(())
    }

    pub async fn query_json_each_row<T: DeserializeOwned>(
        &self,
        sql_with_format: &str,
        params: &[(&str, &str)],
    ) -> Result<Vec<T>, ClickHouseError> {
        let mut url = Url::parse(&format!("{}/", self.base_url))
            .map_err(|_| ClickHouseError::InvalidConfig("url"))?;
        {
            let mut pairs = url.query_pairs_mut();
            for (k, v) in params {
                pairs.append_pair(&format!("param_{k}"), v);
            }
        }

        let resp = self
            .apply_auth(self.http.post(url), true)
            .body(sql_with_format.to_string())
            .send()
            .await
            .map_err(map_reqwest_error)?;

        if !resp.status().is_success() {
            return Err(ClickHouseError::HttpStatus(resp.status().as_u16()));
        }

        let text = resp
            .text()
            .await
            .map_err(|e| map_reqwest_error(e.without_url()))?;

        let mut out = Vec::new();
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let item: T =
                serde_json::from_str(trimmed).map_err(|_| ClickHouseError::JsonDeserialize)?;
            out.push(item);
        }
        Ok(out)
    }

    pub async fn query_findings(
        &self,
        team_id: Uuid,
        q: Option<&str>,
        cve_id: Option<&str>,
        source_label: Option<&str>,
        cursor: Option<(DateTime<Utc>, Uuid)>,
        limit: i64,
    ) -> Result<Vec<ChFindingRow>, ClickHouseError> {
        let mut sql = String::from(
            "SELECT team_id, id, source_label, observed_at, summary, source_reference, cve_id, created_by, created_at \
             FROM findings FINAL \
             WHERE team_id = {team_id: UUID}",
        );
        let team_id_str = team_id.to_string();
        let mut params: Vec<(&str, String)> = vec![("team_id", team_id_str)];

        if let Some(q_val) = q {
            sql.push_str(" AND positionCaseInsensitive(summary, {q: String}) > 0");
            params.push(("q", q_val.to_string()));
        }
        if let Some(cve_val) = cve_id {
            sql.push_str(" AND cve_id = {cve_id: String}");
            params.push(("cve_id", cve_val.to_string()));
        }
        if let Some(label_val) = source_label {
            sql.push_str(" AND source_label = {source_label: String}");
            params.push(("source_label", label_val.to_string()));
        }
        if let Some((cursor_ts, cursor_id)) = cursor {
            sql.push_str(
                " AND (observed_at, id) < (toDateTime64({cursor_ts: String}, 6, 'UTC'), {cursor_id: UUID})",
            );
            params.push(("cursor_ts", format_ch_datetime64(cursor_ts)));
            params.push(("cursor_id", cursor_id.to_string()));
        }

        sql.push_str(
            " ORDER BY observed_at DESC, id DESC LIMIT {limit: UInt64} FORMAT JSONEachRow",
        );
        params.push(("limit", limit.max(1).to_string()));

        let param_refs: Vec<(&str, &str)> = params.iter().map(|(k, v)| (*k, v.as_str())).collect();
        self.query_json_each_row(&sql, &param_refs).await
    }

    pub async fn fetch_finding_by_id(
        &self,
        team_id: Uuid,
        finding_id: Uuid,
    ) -> Result<Option<ChFindingRow>, ClickHouseError> {
        let team_str = team_id.to_string();
        let id_str = finding_id.to_string();
        let sql = "SELECT team_id, id, source_label, observed_at, summary, source_reference, cve_id, created_by, created_at \
                   FROM findings FINAL \
                   WHERE team_id = {team_id: UUID} AND id = {finding_id: UUID} \
                   LIMIT 1 FORMAT JSONEachRow";
        let mut rows: Vec<ChFindingRow> = self
            .query_json_each_row(sql, &[("team_id", &team_str), ("finding_id", &id_str)])
            .await?;
        Ok(rows.pop())
    }
}

pub fn validate_allowed_table(table: &str) -> Result<(), ClickHouseError> {
    if ALLOWED_TABLES.contains(&table) {
        Ok(())
    } else {
        Err(ClickHouseError::DisallowedTable)
    }
}

fn map_reqwest_error(err: reqwest::Error) -> ClickHouseError {
    let clean = err.without_url();
    let kind = if clean.is_timeout() {
        "timeout"
    } else if clean.is_connect() {
        "connect"
    } else if clean.is_redirect() {
        "redirect"
    } else if clean.is_body() {
        "body"
    } else if clean.is_decode() {
        "decode"
    } else {
        "request"
    };
    ClickHouseError::RequestFailed(kind)
}

pub fn format_ch_datetime64(dt: DateTime<Utc>) -> String {
    dt.with_timezone(&Utc)
        .format("%Y-%m-%d %H:%M:%S%.6f")
        .to_string()
}

pub fn parse_ch_datetime64(raw: &str) -> Result<DateTime<Utc>, String> {
    let s = raw.trim();
    if let Ok(dt) = DateTime::parse_from_rfc3339(s) {
        return Ok(dt.with_timezone(&Utc));
    }
    for fmt in [
        "%Y-%m-%d %H:%M:%S%.f",
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%dT%H:%M:%S%.f",
        "%Y-%m-%dT%H:%M:%S",
    ] {
        if let Ok(naive) = NaiveDateTime::parse_from_str(s, fmt) {
            return Ok(DateTime::<Utc>::from_naive_utc_and_offset(naive, Utc));
        }
    }
    Err(format!("invalid ClickHouse DateTime64 value: '{s}'"))
}

pub mod ch_datetime64 {
    use super::{format_ch_datetime64, parse_ch_datetime64};
    use chrono::{DateTime, Utc};
    use serde::{self, Deserialize, Deserializer, Serializer};

    pub fn serialize<S>(dt: &DateTime<Utc>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&format_ch_datetime64(*dt))
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<DateTime<Utc>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        parse_ch_datetime64(&s).map_err(serde::de::Error::custom)
    }
}

pub fn deserialize_u64_flexible<'de, D>(deserializer: D) -> Result<u64, D::Error>
where
    D: Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum NumOrStr {
        Num(u64),
        Str(String),
    }

    match NumOrStr::deserialize(deserializer)? {
        NumOrStr::Num(n) => Ok(n),
        NumOrStr::Str(s) => s
            .trim()
            .parse::<u64>()
            .map_err(|_| serde::de::Error::custom("invalid u64")),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ChFindingRow {
    pub team_id: Uuid,
    pub id: Uuid,
    pub source_label: String,
    #[serde(with = "ch_datetime64")]
    pub observed_at: DateTime<Utc>,
    pub summary: String,
    pub source_reference: Option<String>,
    pub cve_id: Option<String>,
    pub created_by: Uuid,
    #[serde(with = "ch_datetime64")]
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ChCaseEventRow {
    pub team_id: Uuid,
    pub case_id: Uuid,
    #[serde(with = "ch_datetime64")]
    pub created_at: DateTime<Utc>,
    pub id: Uuid,
    pub actor_id: Uuid,
    pub revision: Option<i32>,
    pub event_type: String,
    pub details: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ChSourceRow {
    pub team_id: Uuid,
    pub run_id: Uuid,
    pub source_id: String,
    pub url: String,
    pub title: String,
    pub excerpt: String,
    #[serde(with = "ch_datetime64")]
    pub retrieved_at: DateTime<Utc>,
    pub advisory_class: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ChInvestigationMetricRow {
    pub team_id: Uuid,
    pub run_id: Uuid,
    pub case_id: Uuid,
    pub status: String,
    pub review_recommendation: Option<String>,
    pub kev_status: String,
    pub applicability: Option<String>,
    pub source_count: u16,
    #[serde(deserialize_with = "deserialize_u64_flexible")]
    pub duration_ms: u64,
    pub model_version: Option<String>,
    #[serde(with = "ch_datetime64")]
    pub finished_at: DateTime<Utc>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::extract::Query;
    use axum::http::{HeaderMap, StatusCode};
    use axum::routing::{get, post};
    use axum::Router;
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};
    use tokio::net::TcpListener;

    #[derive(Clone, Default)]
    struct MockChState {
        calls: Arc<Mutex<Vec<RecordedCall>>>,
    }

    #[derive(Debug, Clone)]
    struct RecordedCall {
        path: String,
        query: HashMap<String, String>,
        headers: HashMap<String, String>,
        body: String,
    }

    async fn spawn_mock_ch(app: Router) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        format!("http://{addr}")
    }

    #[test]
    fn table_allowlist_blocks_injection() {
        for ok in [
            "findings",
            "case_events",
            "investigation_sources",
            "investigation_metrics",
        ] {
            assert!(validate_allowed_table(ok).is_ok());
        }
        for bad in ["findings; DROP TABLE findings", "users", "findings_v2", ""] {
            assert_eq!(
                validate_allowed_table(bad).unwrap_err(),
                ClickHouseError::DisallowedTable
            );
        }
    }

    #[test]
    fn datetime64_formatting_and_tolerant_parsing() {
        let dt = DateTime::parse_from_rfc3339("2026-11-29T08:15:30.123456Z")
            .unwrap()
            .with_timezone(&Utc);
        let formatted = format_ch_datetime64(dt);
        assert_eq!(formatted, "2026-11-29 08:15:30.123456");
        assert_eq!(parse_ch_datetime64(&formatted).unwrap(), dt);
        assert_eq!(
            parse_ch_datetime64("2026-11-29T08:15:30.123456Z").unwrap(),
            dt
        );
        assert!(parse_ch_datetime64("2026-11-29 08:15:30").is_ok());
        assert!(parse_ch_datetime64("not-a-timestamp").is_err());
    }

    #[test]
    fn debug_redacts_password() {
        let ch = ClickHouseClient::new(
            "http://127.0.0.1:8123",
            "nextsocops",
            "nextsocops",
            Some("super-secret-ch-pw".into()),
        )
        .unwrap();
        let rendered = format!("{ch:?}");
        assert!(!rendered.contains("super-secret-ch-pw"));
        assert!(rendered.contains("password_set: true"));
    }

    #[tokio::test]
    async fn client_sends_auth_headers_encodes_params_and_roundtrips_json_each_row() {
        let state = MockChState::default();
        let app = Router::new()
            .route(
                "/ping",
                get({
                    let state = state.clone();
                    move |headers: HeaderMap| {
                        let state = state.clone();
                        async move {
                            state.calls.lock().unwrap().push(RecordedCall {
                                path: "/ping".into(),
                                query: HashMap::new(),
                                headers: headers_to_map(&headers),
                                body: String::new(),
                            });
                            "Ok.\n"
                        }
                    }
                }),
            )
            .route(
                "/",
                post({
                    let state = state.clone();
                    move |headers: HeaderMap,
                          Query(query): Query<HashMap<String, String>>,
                          body: String| {
                        let state = state.clone();
                        async move {
                            let is_select =
                                body.contains("FORMAT JSONEachRow") && !body.starts_with("INSERT");
                            state.calls.lock().unwrap().push(RecordedCall {
                                path: "/".into(),
                                query,
                                headers: headers_to_map(&headers),
                                body: body.clone(),
                            });
                            if is_select {
                                let row = json_row_fixture();
                                (StatusCode::OK, format!("{row}\n"))
                            } else {
                                (StatusCode::OK, String::new())
                            }
                        }
                    }
                }),
            );

        let base = spawn_mock_ch(app).await;
        let client =
            ClickHouseClient::new(&base, "nextsocops", "ch_user", Some("ch_secret".into()))
                .unwrap();

        client.ping().await.unwrap();
        client.ensure_schema().await.unwrap();

        // Empty insert is a no-op (no HTTP request made)
        let empty: Vec<ChFindingRow> = vec![];
        client
            .insert_json_each_row("findings", &empty)
            .await
            .unwrap();

        let team_id = Uuid::new_v4();
        let finding = ChFindingRow {
            team_id,
            id: Uuid::new_v4(),
            source_label: "SIEM".into(),
            observed_at: Utc::now(),
            summary: "OpenSSH exposure".into(),
            source_reference: Some("EVT-1".into()),
            cve_id: Some("CVE-2024-6387".into()),
            created_by: Uuid::new_v4(),
            created_at: Utc::now(),
        };
        client
            .insert_json_each_row("findings", std::slice::from_ref(&finding))
            .await
            .unwrap();

        let rows: Vec<ChInvestigationMetricRow> = client
            .query_json_each_row(
                "SELECT * FROM investigation_metrics WHERE team_id = {team_id: UUID} FORMAT JSONEachRow",
                &[("team_id", &team_id.to_string()), ("q", "hello world&x=1")],
            )
            .await
            .unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].duration_ms, 1605);
        assert_eq!(rows[0].source_count, 3);

        let calls = state.calls.lock().unwrap();
        // 1 ping + 5 DDL (1 create db + 4 create tables) + 1 insert + 1 select = 8 calls
        assert_eq!(calls.len(), 8);

        // Ping has user + key, no db header
        assert_eq!(calls[0].path, "/ping");
        assert_eq!(
            calls[0]
                .headers
                .get("x-clickhouse-user")
                .map(String::as_str),
            Some("ch_user")
        );
        assert_eq!(
            calls[0].headers.get("x-clickhouse-key").map(String::as_str),
            Some("ch_secret")
        );

        // Insert call checks URL params and NDJSON body
        let insert_call = &calls[6];
        assert_eq!(
            insert_call.query.get("query").map(String::as_str),
            Some("INSERT INTO findings FORMAT JSONEachRow")
        );
        assert_eq!(
            insert_call
                .query
                .get("wait_end_of_query")
                .map(String::as_str),
            Some("1")
        );
        assert_eq!(
            insert_call
                .headers
                .get("x-clickhouse-database")
                .map(String::as_str),
            Some("nextsocops")
        );
        assert!(insert_call.body.contains("OpenSSH exposure"));

        // Select call checks param_ encoding
        let select_call = &calls[7];
        assert_eq!(
            select_call.query.get("param_team_id").map(String::as_str),
            Some(team_id.to_string().as_str())
        );
        assert_eq!(
            select_call.query.get("param_q").map(String::as_str),
            Some("hello world&x=1")
        );
    }

    fn headers_to_map(headers: &HeaderMap) -> HashMap<String, String> {
        headers
            .iter()
            .filter_map(|(k, v)| {
                v.to_str()
                    .ok()
                    .map(|s| (k.as_str().to_ascii_lowercase(), s.to_string()))
            })
            .collect()
    }

    fn json_row_fixture() -> String {
        serde_json::json!({
            "team_id": Uuid::new_v4(),
            "run_id": Uuid::new_v4(),
            "case_id": Uuid::new_v4(),
            "status": "complete",
            "review_recommendation": "show_draft",
            "kev_status": "listed",
            "applicability": "affected",
            "source_count": 3,
            "duration_ms": "1605",
            "model_version": "nextsocops-4b",
            "finished_at": "2026-11-29 08:15:30.123456"
        })
        .to_string()
    }
}
