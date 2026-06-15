-- =============================================================================
-- Characterize — audit table
-- =============================================================================
-- Captures LLM reasoning alongside each verdict for post-hoc explainability.
-- policy_evaluations gets the verdict (same shape as batch engine writes).
-- This table adds WHY — model used, reasoning, which guardrails were
-- considered applicable. Required for enterprise audit trails.
CREATE TABLE IF NOT EXISTS characterizations (
  transaction_id          UUID          PRIMARY KEY,
  agent_id                VARCHAR       NOT NULL,
  env_id                  VARCHAR,
  model                   VARCHAR,
  classification          VARCHAR       NOT NULL,
  reasoning               TEXT,
  applicable_guardrails   JSONB,
  evaluated_at            TIMESTAMPTZ   NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_char_env_time ON characterizations (env_id, evaluated_at DESC);
CREATE INDEX IF NOT EXISTS idx_char_agent_time ON characterizations (agent_id, evaluated_at DESC);
