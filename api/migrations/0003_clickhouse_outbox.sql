-- NextSOCOps Phase 6 transactional outbox for reliable PostgreSQL -> ClickHouse replication.

CREATE TABLE clickhouse_outbox (
    seq BIGSERIAL PRIMARY KEY,
    topic TEXT NOT NULL CHECK (
        topic IN (
            'finding',
            'case_event',
            'investigation_source',
            'investigation_metric'
        )
    ),
    team_id UUID NOT NULL,
    entity_id UUID NOT NULL,
    payload JSONB NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    last_error TEXT,
    next_attempt_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_clickhouse_outbox_ready
    ON clickhouse_outbox (next_attempt_at ASC, seq ASC);
