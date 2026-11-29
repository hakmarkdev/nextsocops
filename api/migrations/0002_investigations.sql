-- NextSOCOps Phase 4 AI investigation runs, leases, and advisory sources.

CREATE TABLE investigation_runs (
    id UUID PRIMARY KEY,
    team_id UUID NOT NULL REFERENCES teams(id),
    case_id UUID NOT NULL,
    requester_id UUID NOT NULL,
    request_id UUID NOT NULL,
    request_digest TEXT NOT NULL,
    query_inputs JSONB NOT NULL,
    approved_query TEXT NOT NULL CHECK (char_length(approved_query) BETWEEN 1 AND 300),
    selected_finding_ids UUID[] NOT NULL CHECK (cardinality(selected_finding_ids) BETWEEN 1 AND 20),
    request_deeper_review BOOLEAN NOT NULL DEFAULT FALSE,
    status TEXT NOT NULL DEFAULT 'queued' CHECK (
        status IN ('queued', 'running', 'complete', 'needs_review', 'failed')
    ),
    stage TEXT NOT NULL DEFAULT 'queued' CHECK (
        stage IN (
            'queued',
            'retrieve_sources',
            'slm_draft',
            'route_and_critique',
            'finished',
            'failed'
        )
    ),
    lease_token UUID,
    lease_expires_at TIMESTAMPTZ,
    enrichment JSONB,
    draft JSONB,
    review_recommendation TEXT CHECK (
        review_recommendation IS NULL OR review_recommendation IN (
            'show_draft',
            'request_deeper_review',
            'insufficient_evidence'
        )
    ),
    critique JSONB,
    stage_outcomes JSONB NOT NULL DEFAULT '{}'::jsonb,
    failure_reason TEXT CHECK (failure_reason IS NULL OR char_length(failure_reason) <= 200),
    model_version TEXT,
    prompt_version TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    started_at TIMESTAMPTZ,
    finished_at TIMESTAMPTZ,
    UNIQUE (case_id, request_id),
    CHECK (status <> 'running' OR (lease_token IS NOT NULL AND lease_expires_at IS NOT NULL)),
    FOREIGN KEY (team_id, case_id) REFERENCES cases(team_id, id) ON DELETE CASCADE,
    FOREIGN KEY (team_id, requester_id) REFERENCES members(team_id, id)
);

CREATE INDEX idx_investigation_runs_queue ON investigation_runs (status, created_at ASC);
CREATE INDEX idx_investigation_runs_team_status ON investigation_runs (team_id, status);
CREATE INDEX idx_investigation_runs_lease ON investigation_runs (status, lease_expires_at)
    WHERE status = 'running';
CREATE INDEX idx_investigation_runs_case_created ON investigation_runs (case_id, created_at DESC);

CREATE TABLE investigation_sources (
    run_id UUID NOT NULL REFERENCES investigation_runs(id) ON DELETE CASCADE,
    source_id TEXT NOT NULL CHECK (char_length(source_id) BETWEEN 1 AND 32),
    url TEXT NOT NULL CHECK (url ~ '^https://' AND char_length(url) <= 1000),
    title TEXT NOT NULL CHECK (char_length(title) BETWEEN 1 AND 300),
    excerpt TEXT NOT NULL CHECK (char_length(excerpt) <= 2000),
    retrieved_at TIMESTAMPTZ NOT NULL,
    advisory_class TEXT NOT NULL CHECK (char_length(advisory_class) BETWEEN 1 AND 64),
    PRIMARY KEY (run_id, source_id)
);
