CREATE DATABASE IF NOT EXISTS nextsocops;

CREATE TABLE IF NOT EXISTS nextsocops.findings
(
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
ORDER BY (team_id, observed_at, id);

CREATE TABLE IF NOT EXISTS nextsocops.case_events
(
    team_id UUID,
    case_id UUID,
    created_at DateTime64(6, 'UTC'),
    id UUID,
    actor_id UUID,
    revision Nullable(Int32),
    event_type LowCardinality(String),
    details String DEFAULT '{}' CODEC(ZSTD(3))
)
ENGINE = ReplacingMergeTree(created_at)
PARTITION BY toYYYYMM(created_at)
ORDER BY (team_id, case_id, created_at, id);

CREATE TABLE IF NOT EXISTS nextsocops.investigation_sources
(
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
ORDER BY (team_id, run_id, source_id);

CREATE TABLE IF NOT EXISTS nextsocops.investigation_metrics
(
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
ORDER BY (team_id, run_id);
