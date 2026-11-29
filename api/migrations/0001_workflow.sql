-- NextSOCOps Phase 2 core workflow schema:
-- teams, members, sessions, cases, findings, case_findings, handoff_revisions, case_events.

CREATE TABLE teams (
    id UUID PRIMARY KEY,
    name TEXT NOT NULL UNIQUE CHECK (char_length(name) BETWEEN 1 AND 120),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE members (
    id UUID PRIMARY KEY,
    team_id UUID NOT NULL REFERENCES teams(id),
    issuer TEXT NOT NULL CHECK (char_length(issuer) BETWEEN 1 AND 500),
    subject TEXT NOT NULL CHECK (char_length(subject) BETWEEN 1 AND 255),
    display_name TEXT NOT NULL CHECK (char_length(display_name) BETWEEN 1 AND 120),
    role TEXT NOT NULL CHECK (role IN ('reader', 'analyst')),
    active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (issuer, subject),
    UNIQUE (team_id, id)
);

CREATE INDEX idx_members_team_active ON members (team_id, active);

CREATE TABLE sessions (
    token_hash TEXT PRIMARY KEY,
    member_id UUID NOT NULL REFERENCES members(id) ON DELETE CASCADE,
    csrf_token TEXT NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_sessions_member_expires ON sessions (member_id, expires_at);

CREATE TABLE cases (
    id UUID PRIMARY KEY,
    team_id UUID NOT NULL REFERENCES teams(id),
    title TEXT NOT NULL CHECK (char_length(title) BETWEEN 1 AND 200),
    priority TEXT NOT NULL CHECK (priority IN ('low', 'medium', 'high', 'critical')),
    status TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'closed')),
    created_by UUID NOT NULL,
    current_assignee_id UUID,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (team_id, id),
    FOREIGN KEY (team_id, created_by) REFERENCES members(team_id, id),
    FOREIGN KEY (team_id, current_assignee_id) REFERENCES members(team_id, id)
);

CREATE INDEX idx_cases_team_updated ON cases (team_id, updated_at DESC, id DESC);
CREATE INDEX idx_cases_team_assignee ON cases (team_id, current_assignee_id, updated_at DESC, id DESC);

CREATE TABLE findings (
    id UUID PRIMARY KEY,
    team_id UUID NOT NULL REFERENCES teams(id),
    source_label TEXT NOT NULL CHECK (char_length(source_label) BETWEEN 1 AND 120),
    observed_at TIMESTAMPTZ NOT NULL,
    summary TEXT NOT NULL CHECK (char_length(summary) BETWEEN 1 AND 2000),
    source_reference TEXT CHECK (source_reference IS NULL OR char_length(source_reference) <= 500),
    cve_id TEXT CHECK (cve_id IS NULL OR cve_id ~ '^CVE-[0-9]{4}-[0-9]{4,}$'),
    created_by UUID NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (team_id, id),
    FOREIGN KEY (team_id, created_by) REFERENCES members(team_id, id)
);

CREATE INDEX idx_findings_team_observed ON findings (team_id, observed_at DESC, id DESC);

CREATE TABLE case_findings (
    team_id UUID NOT NULL,
    case_id UUID NOT NULL,
    finding_id UUID NOT NULL,
    linked_by UUID NOT NULL,
    linked_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (case_id, finding_id),
    FOREIGN KEY (team_id, case_id) REFERENCES cases(team_id, id) ON DELETE CASCADE,
    FOREIGN KEY (team_id, finding_id) REFERENCES findings(team_id, id) ON DELETE CASCADE,
    FOREIGN KEY (team_id, linked_by) REFERENCES members(team_id, id)
);

CREATE INDEX idx_case_findings_team_case ON case_findings (team_id, case_id, linked_at DESC);

CREATE TABLE handoff_revisions (
    case_id UUID NOT NULL,
    team_id UUID NOT NULL,
    revision INTEGER NOT NULL CHECK (revision >= 1),
    request_id UUID NOT NULL,
    request_digest TEXT NOT NULL,
    author_id UUID NOT NULL,
    recipient_id UUID NOT NULL,
    published_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    payload JSONB NOT NULL,
    acknowledged_by UUID,
    acknowledged_at TIMESTAMPTZ,
    PRIMARY KEY (case_id, revision),
    UNIQUE (case_id, request_id),
    CHECK ((acknowledged_by IS NULL) = (acknowledged_at IS NULL)),
    CHECK (acknowledged_by IS NULL OR acknowledged_by = recipient_id),
    FOREIGN KEY (team_id, case_id) REFERENCES cases(team_id, id) ON DELETE CASCADE,
    FOREIGN KEY (team_id, author_id) REFERENCES members(team_id, id),
    FOREIGN KEY (team_id, recipient_id) REFERENCES members(team_id, id),
    FOREIGN KEY (team_id, acknowledged_by) REFERENCES members(team_id, id)
);

CREATE INDEX idx_handoff_revisions_case_rev_desc ON handoff_revisions (case_id, revision DESC);

CREATE OR REPLACE FUNCTION enforce_handoff_revision_immutability()
RETURNS TRIGGER AS $$
BEGIN
    IF NEW.case_id IS DISTINCT FROM OLD.case_id
       OR NEW.team_id IS DISTINCT FROM OLD.team_id
       OR NEW.revision IS DISTINCT FROM OLD.revision
       OR NEW.request_id IS DISTINCT FROM OLD.request_id
       OR NEW.request_digest IS DISTINCT FROM OLD.request_digest
       OR NEW.author_id IS DISTINCT FROM OLD.author_id
       OR NEW.recipient_id IS DISTINCT FROM OLD.recipient_id
       OR NEW.published_at IS DISTINCT FROM OLD.published_at
       OR NEW.payload IS DISTINCT FROM OLD.payload
    THEN
        RAISE EXCEPTION 'handoff_revisions publication columns are immutable'
            USING ERRCODE = '23514';
    END IF;

    IF OLD.acknowledged_by IS NOT NULL
       AND (NEW.acknowledged_by IS DISTINCT FROM OLD.acknowledged_by
            OR NEW.acknowledged_at IS DISTINCT FROM OLD.acknowledged_at)
    THEN
        RAISE EXCEPTION 'handoff_revisions acknowledgment receipt is immutable once set'
            USING ERRCODE = '23514';
    END IF;

    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER trg_handoff_revisions_immutable
BEFORE UPDATE ON handoff_revisions
FOR EACH ROW
EXECUTE FUNCTION enforce_handoff_revision_immutability();

CREATE TABLE case_events (
    id UUID PRIMARY KEY,
    team_id UUID NOT NULL,
    case_id UUID NOT NULL,
    actor_id UUID NOT NULL,
    revision INTEGER,
    event_type TEXT NOT NULL CHECK (
        event_type IN (
            'case_created',
            'case_closed',
            'case_reopened',
            'case_assigned',
            'finding_linked',
            'finding_detached',
            'handoff_published',
            'handoff_acknowledged'
        )
    ),
    details JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    FOREIGN KEY (team_id, case_id) REFERENCES cases(team_id, id) ON DELETE CASCADE,
    FOREIGN KEY (team_id, actor_id) REFERENCES members(team_id, id)
);

CREATE INDEX idx_case_events_case_created ON case_events (case_id, created_at ASC, id ASC);
