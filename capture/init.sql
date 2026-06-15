-- BIS v0.1 Database Schema (Idempotent)
-- Postgres 15+ with pgvector extension
-- Updated: deterministic signature_id (sha256 hex), idempotent evidence

CREATE EXTENSION IF NOT EXISTS vector;
CREATE EXTENSION IF NOT EXISTS "uuid-ossp";

-- events table
CREATE TABLE IF NOT EXISTS events (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    tenant_id TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    session_id TEXT NOT NULL,
    workflow_id TEXT,
    timestamp_ms BIGINT NOT NULL,
    channel TEXT NOT NULL,
    event_type TEXT NOT NULL,
    payload_jsonb JSONB NOT NULL DEFAULT '{}',
    payload_fingerprint TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_events_tenant_agent ON events(tenant_id, agent_id);
CREATE INDEX IF NOT EXISTS idx_events_session ON events(tenant_id, agent_id, session_id);
CREATE INDEX IF NOT EXISTS idx_events_workflow ON events(tenant_id, agent_id, workflow_id);
CREATE INDEX IF NOT EXISTS idx_events_timestamp ON events(tenant_id, agent_id, timestamp_ms);

-- signatures table (signature_id is now deterministic sha256 hex, TEXT not UUID)
CREATE TABLE IF NOT EXISTS signatures (
    signature_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    window_id TEXT NOT NULL,
    vector vector(1564) NOT NULL,
    feature_summary_jsonb JSONB NOT NULL DEFAULT '{}',
    window_fingerprint TEXT NOT NULL,
    extractor_version TEXT NOT NULL,
    signature_version TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_signatures_tenant_agent ON signatures(tenant_id, agent_id);
-- Unique constraint for idempotent signature computation
CREATE UNIQUE INDEX IF NOT EXISTS idx_signatures_idempotent
    ON signatures(tenant_id, agent_id, window_fingerprint, extractor_version, signature_version);

-- baselines table (signature reference is now TEXT)
CREATE TABLE IF NOT EXISTS baselines (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    tenant_id TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    baseline_signature_id TEXT NOT NULL REFERENCES signatures(signature_id),
    baseline_version INT NOT NULL DEFAULT 1,
    status TEXT NOT NULL DEFAULT 'active',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_baselines_active
    ON baselines(tenant_id, agent_id) WHERE status = 'active';

-- lineage_edges table (signature references are now TEXT)
CREATE TABLE IF NOT EXISTS lineage_edges (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    tenant_id TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    from_signature_id TEXT NOT NULL REFERENCES signatures(signature_id),
    to_signature_id TEXT NOT NULL REFERENCES signatures(signature_id),
    drift_magnitude DOUBLE PRECISION NOT NULL,
    drift_velocity DOUBLE PRECISION,
    threshold_version TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_lineage_tenant_agent ON lineage_edges(tenant_id, agent_id);
-- Unique constraint: one lineage edge per (from, to) pair
CREATE UNIQUE INDEX IF NOT EXISTS idx_lineage_idempotent
    ON lineage_edges(tenant_id, from_signature_id, to_signature_id);

-- evidence_records table
CREATE TABLE IF NOT EXISTS evidence_records (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    tenant_id TEXT NOT NULL,
    evidence_jsonb JSONB NOT NULL,
    evidence_fingerprint TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_evidence_tenant ON evidence_records(tenant_id);
CREATE INDEX IF NOT EXISTS idx_evidence_fingerprint ON evidence_records(evidence_fingerprint);
-- Unique constraint for idempotent evidence storage
CREATE UNIQUE INDEX IF NOT EXISTS idx_evidence_idempotent
    ON evidence_records(tenant_id, evidence_fingerprint);
