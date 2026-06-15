-- =============================================================================
-- AgenticSafe — Operational Capture Schema v1
-- Database: agenticsafe (Cloud SQL agenticsafe-pg)
-- Purpose:  Operational data layer. Agent registry, transactions,
--           risk signals, remediation decisions, metadata log.
--           Agent events live in BigQuery (behavioral_identity_vault.agent_events)
-- =============================================================================

CREATE EXTENSION IF NOT EXISTS "uuid-ossp";
CREATE EXTENSION IF NOT EXISTS pg_trgm;


-- =============================================================================
-- TABLE 1: agent_registry
-- =============================================================================

CREATE TABLE IF NOT EXISTS agent_registry (
    bis_agent_id        UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    org_id              TEXT NOT NULL,
    claimed_agent_id    TEXT,
    claimed_name        TEXT,
    role                TEXT,
    business_unit       TEXT,
    owner               TEXT,
    agent_type          TEXT,
    environment         TEXT,
    peer_group          TEXT GENERATED ALWAYS AS (
                            COALESCE(role, 'unknown') || '.' ||
                            COALESCE(business_unit, 'unknown')
                        ) STORED,
    attributes          JSONB NOT NULL DEFAULT '{}',
    bis_verified        BOOLEAN NOT NULL DEFAULT FALSE,
    bis_confidence      DOUBLE PRECISION,
    bis_match_decision  TEXT,
    bis_baseline_id     TEXT,
    first_seen_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_seen_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    total_transactions  BIGINT NOT NULL DEFAULT 0,
    total_events        BIGINT NOT NULL DEFAULT 0,
    is_active           BOOLEAN NOT NULL DEFAULT TRUE
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_agent_registry_org_claimed
    ON agent_registry(org_id, claimed_agent_id)
    WHERE claimed_agent_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_agent_registry_org
    ON agent_registry(org_id);
CREATE INDEX IF NOT EXISTS idx_agent_registry_peer_group
    ON agent_registry(org_id, peer_group);
CREATE INDEX IF NOT EXISTS idx_agent_registry_role
    ON agent_registry(org_id, role);
CREATE INDEX IF NOT EXISTS idx_agent_registry_bu
    ON agent_registry(org_id, business_unit);
CREATE INDEX IF NOT EXISTS idx_agent_registry_last_seen
    ON agent_registry(org_id, last_seen_at DESC);
CREATE INDEX IF NOT EXISTS idx_agent_registry_name_trgm
    ON agent_registry USING gin(claimed_name gin_trgm_ops);

COMMENT ON TABLE agent_registry IS
    'One row per unique agent. bis_agent_id is our stable identity. '
    'claimed_* fields are untrusted metadata from the enterprise. '
    'BIS verifies identity behaviorally and updates bis_* fields async.';


-- =============================================================================
-- TABLE 2: transactions
-- =============================================================================

CREATE TABLE IF NOT EXISTS transactions (
    transaction_id      UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    org_id              TEXT NOT NULL,
    bis_agent_id        UUID NOT NULL REFERENCES agent_registry(bis_agent_id),
    session_id          TEXT NOT NULL,
    conversation_id     TEXT,
    workflow_id         TEXT,
    status              TEXT NOT NULL DEFAULT 'open',
    outcome             TEXT,
    stages_captured     TEXT[] NOT NULL DEFAULT '{}',
    stage_count         INT NOT NULL DEFAULT 0,
    remediation_action  TEXT,
    remediation_reason  TEXT,
    policy_ids_applied  TEXT[] NOT NULL DEFAULT '{}',
    started_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    completed_at        TIMESTAMPTZ,
    duration_ms         INT GENERATED ALWAYS AS (
                            CASE
                                WHEN completed_at IS NOT NULL
                                THEN EXTRACT(EPOCH FROM (completed_at - started_at))::INT * 1000
                                ELSE NULL
                            END
                        ) STORED
);

CREATE INDEX IF NOT EXISTS idx_transactions_org
    ON transactions(org_id);
CREATE INDEX IF NOT EXISTS idx_transactions_agent
    ON transactions(org_id, bis_agent_id);
CREATE INDEX IF NOT EXISTS idx_transactions_session
    ON transactions(org_id, session_id);
CREATE INDEX IF NOT EXISTS idx_transactions_status
    ON transactions(org_id, status);
CREATE INDEX IF NOT EXISTS idx_transactions_outcome
    ON transactions(org_id, outcome);
CREATE INDEX IF NOT EXISTS idx_transactions_started
    ON transactions(org_id, started_at DESC);
CREATE INDEX IF NOT EXISTS idx_transactions_workflow
    ON transactions(org_id, workflow_id)
    WHERE workflow_id IS NOT NULL;

COMMENT ON TABLE transactions IS
    'One row per agent interaction. Groups all stage events. '
    'Risk summary and remediation outcome rolled up here at close. '
    'Raw events live in BigQuery behavioral_identity_vault.agent_events.';


-- =============================================================================
-- TABLE 3: agent_metadata_log
-- =============================================================================

CREATE TABLE IF NOT EXISTS agent_metadata_log (
    id                  UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    org_id              TEXT NOT NULL,
    bis_agent_id        UUID NOT NULL REFERENCES agent_registry(bis_agent_id),
    transaction_id      UUID REFERENCES transactions(transaction_id),
    claimed_agent_id    TEXT,
    claimed_name        TEXT,
    role                TEXT,
    business_unit       TEXT,
    owner               TEXT,
    agent_type          TEXT,
    environment         TEXT,
    raw_attributes      JSONB NOT NULL DEFAULT '{}',
    source              TEXT NOT NULL,
    received_at         TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_metadata_log_org_agent
    ON agent_metadata_log(org_id, bis_agent_id);
CREATE INDEX IF NOT EXISTS idx_metadata_log_received
    ON agent_metadata_log(org_id, received_at DESC);

COMMENT ON TABLE agent_metadata_log IS
    'Append-only log of all metadata envelopes received. '
    'agent_registry is current state. This is the full history for audit.';


-- =============================================================================
-- TABLE 4: risk_signals
-- =============================================================================

CREATE TABLE IF NOT EXISTS risk_signals (
    signal_id           UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    org_id              TEXT NOT NULL,
    bis_agent_id        UUID NOT NULL REFERENCES agent_registry(bis_agent_id),
    transaction_id      UUID NOT NULL REFERENCES transactions(transaction_id),
    event_id            TEXT NOT NULL,  -- BigQuery event_id reference
    signal_type         TEXT NOT NULL,
    severity            TEXT NOT NULL,
    score               DOUBLE PRECISION NOT NULL CHECK (score >= 0.0 AND score <= 1.0),
    trigger_pattern     TEXT NOT NULL,
    trigger_detail      JSONB NOT NULL DEFAULT '{}',
    stage               TEXT NOT NULL,
    evaluated           BOOLEAN NOT NULL DEFAULT FALSE,
    evaluated_at        TIMESTAMPTZ,
    evaluation_outcome  TEXT,
    detected_at         TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_risk_signals_org
    ON risk_signals(org_id);
CREATE INDEX IF NOT EXISTS idx_risk_signals_agent
    ON risk_signals(org_id, bis_agent_id);
CREATE INDEX IF NOT EXISTS idx_risk_signals_transaction
    ON risk_signals(transaction_id);
CREATE INDEX IF NOT EXISTS idx_risk_signals_severity
    ON risk_signals(org_id, severity);
CREATE INDEX IF NOT EXISTS idx_risk_signals_type
    ON risk_signals(org_id, signal_type);
CREATE INDEX IF NOT EXISTS idx_risk_signals_detected
    ON risk_signals(org_id, detected_at DESC);
CREATE INDEX IF NOT EXISTS idx_risk_signals_pending
    ON risk_signals(org_id)
    WHERE evaluated = FALSE;

COMMENT ON TABLE risk_signals IS
    'Normalized risk signals extracted from agent events. '
    'event_id references BigQuery agent_events.event_id. '
    'Written async after event capture.';


-- =============================================================================
-- TABLE 5: remediation_decisions
-- =============================================================================

CREATE TABLE IF NOT EXISTS remediation_decisions (
    decision_id         UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    org_id              TEXT NOT NULL,
    bis_agent_id        UUID NOT NULL REFERENCES agent_registry(bis_agent_id),
    transaction_id      UUID NOT NULL REFERENCES transactions(transaction_id),
    stage               TEXT NOT NULL,
    event_id            TEXT,           -- BigQuery event_id reference
    action              TEXT NOT NULL,
    reason              TEXT NOT NULL,
    policy_ids          TEXT[] NOT NULL DEFAULT '{}',
    signal_ids          UUID[] NOT NULL DEFAULT '{}',
    bis_confidence      DOUBLE PRECISION,
    bis_match_decision  TEXT,
    risk_score          DOUBLE PRECISION,
    detail              JSONB NOT NULL DEFAULT '{}',
    decision_latency_ms INT,
    reviewed_by         TEXT,
    reviewed_at         TIMESTAMPTZ,
    review_outcome      TEXT,
    decided_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_remediation_org
    ON remediation_decisions(org_id);
CREATE INDEX IF NOT EXISTS idx_remediation_agent
    ON remediation_decisions(org_id, bis_agent_id);
CREATE INDEX IF NOT EXISTS idx_remediation_transaction
    ON remediation_decisions(transaction_id);
CREATE INDEX IF NOT EXISTS idx_remediation_action
    ON remediation_decisions(org_id, action);
CREATE INDEX IF NOT EXISTS idx_remediation_decided
    ON remediation_decisions(org_id, decided_at DESC);
CREATE INDEX IF NOT EXISTS idx_remediation_pending_review
    ON remediation_decisions(org_id)
    WHERE action = 'human_in_the_loop' AND reviewed_at IS NULL;

COMMENT ON TABLE remediation_decisions IS
    'Immutable audit trail for every enforcement action. '
    'Written once, never modified. '
    'event_id references BigQuery agent_events.event_id.';


-- =============================================================================
-- VIEWS
-- =============================================================================

CREATE OR REPLACE VIEW v_agent_summary AS
SELECT
    ar.bis_agent_id,
    ar.org_id,
    ar.claimed_agent_id,
    ar.claimed_name,
    ar.role,
    ar.business_unit,
    ar.owner,
    ar.agent_type,
    ar.environment,
    ar.peer_group,
    ar.bis_verified,
    ar.bis_confidence,
    ar.bis_match_decision,
    ar.total_transactions,
    ar.total_events,
    ar.first_seen_at,
    ar.last_seen_at,
    COUNT(DISTINCT t.transaction_id) FILTER (
        WHERE t.started_at > NOW() - INTERVAL '24 hours'
    ) AS transactions_24h,
    COUNT(DISTINCT rs.signal_id) FILTER (
        WHERE rs.detected_at > NOW() - INTERVAL '24 hours'
        AND rs.severity IN ('high', 'critical')
    ) AS high_risk_signals_24h,
    COUNT(DISTINCT rd.decision_id) FILTER (
        WHERE rd.decided_at > NOW() - INTERVAL '24 hours'
        AND rd.action = 'hard_stop'
    ) AS hard_stops_24h
FROM agent_registry ar
LEFT JOIN transactions t         ON t.bis_agent_id  = ar.bis_agent_id
LEFT JOIN risk_signals rs        ON rs.bis_agent_id = ar.bis_agent_id
LEFT JOIN remediation_decisions rd ON rd.bis_agent_id = ar.bis_agent_id
WHERE ar.is_active = TRUE
GROUP BY ar.bis_agent_id;


CREATE OR REPLACE VIEW v_transaction_detail AS
SELECT
    t.transaction_id,
    t.org_id,
    t.session_id,
    t.workflow_id,
    t.status,
    t.outcome,
    t.stages_captured,
    t.stage_count,
    t.remediation_action,
    t.remediation_reason,
    t.started_at,
    t.completed_at,
    t.duration_ms,
    ar.claimed_agent_id,
    ar.claimed_name,
    ar.role,
    ar.business_unit,
    ar.owner,
    ar.agent_type,
    ar.environment,
    ar.bis_verified,
    ar.bis_confidence,
    ar.bis_match_decision
FROM transactions t
JOIN agent_registry ar ON ar.bis_agent_id = t.bis_agent_id;


-- =============================================================================
-- FUNCTIONS
-- =============================================================================

CREATE OR REPLACE FUNCTION upsert_agent(
    p_org_id            TEXT,
    p_claimed_agent_id  TEXT,
    p_claimed_name      TEXT,
    p_role              TEXT,
    p_business_unit     TEXT,
    p_owner             TEXT,
    p_agent_type        TEXT,
    p_environment       TEXT,
    p_attributes        JSONB
) RETURNS UUID AS $$
DECLARE
    v_bis_agent_id UUID;
BEGIN
    SELECT bis_agent_id INTO v_bis_agent_id
    FROM agent_registry
    WHERE org_id = p_org_id
      AND claimed_agent_id = p_claimed_agent_id;

    IF v_bis_agent_id IS NULL THEN
        INSERT INTO agent_registry (
            org_id, claimed_agent_id, claimed_name,
            role, business_unit, owner,
            agent_type, environment, attributes
        ) VALUES (
            p_org_id, p_claimed_agent_id, p_claimed_name,
            p_role, p_business_unit, p_owner,
            p_agent_type, p_environment,
            COALESCE(p_attributes, '{}')
        )
        RETURNING bis_agent_id INTO v_bis_agent_id;
    ELSE
        UPDATE agent_registry SET
            claimed_name  = COALESCE(p_claimed_name, claimed_name),
            role          = COALESCE(p_role, role),
            business_unit = COALESCE(p_business_unit, business_unit),
            owner         = COALESCE(p_owner, owner),
            agent_type    = COALESCE(p_agent_type, agent_type),
            environment   = COALESCE(p_environment, environment),
            attributes    = attributes || COALESCE(p_attributes, '{}'),
            last_seen_at  = NOW()
        WHERE bis_agent_id = v_bis_agent_id;
    END IF;

    RETURN v_bis_agent_id;
END;
$$ LANGUAGE plpgsql;


CREATE OR REPLACE FUNCTION close_transaction_counters(
    p_bis_agent_id UUID,
    p_event_count  INT
) RETURNS VOID AS $$
BEGIN
    UPDATE agent_registry SET
        total_transactions = total_transactions + 1,
        total_events       = total_events + p_event_count,
        last_seen_at       = NOW()
    WHERE bis_agent_id = p_bis_agent_id;
END;
$$ LANGUAGE plpgsql;


CREATE OR REPLACE FUNCTION update_bis_identity(
    p_bis_agent_id      UUID,
    p_confidence        DOUBLE PRECISION,
    p_match_decision    TEXT,
    p_baseline_id       TEXT
) RETURNS VOID AS $$
BEGIN
    UPDATE agent_registry SET
        bis_verified       = TRUE,
        bis_confidence     = p_confidence,
        bis_match_decision = p_match_decision,
        bis_baseline_id    = p_baseline_id
    WHERE bis_agent_id = p_bis_agent_id;
END;
$$ LANGUAGE plpgsql;
