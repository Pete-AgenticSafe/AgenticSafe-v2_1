-- =============================================================================
-- AgenticSafe Capture — BigQuery schema migration
-- =============================================================================
-- Adds two NULLABLE columns to agent_events for environment-agnostic ingestion.
-- Safe: existing rows keep NULL values, existing writers (fin /capture) are
-- unaffected, new /v1/events writer populates them.
-- =============================================================================

ALTER TABLE `agenticsafe-demo.behavioral_identity_vault.agent_events`
  ADD COLUMN IF NOT EXISTS env_id STRING,
  ADD COLUMN IF NOT EXISTS source_service STRING;
