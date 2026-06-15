"""
Configuration module — all runtime settings resolved from environment.

Secrets are pulled from Google Secret Manager at deploy time and injected
as env vars by Cloud Run. Never read secrets directly here.

Design note on auth:
    This service has NO auth requirement by design. AgenticSafe's product
    thesis is agent governance WITHOUT credentials — we detect and govern
    whatever calls the service, whether it identifies itself or not. The
    realistic simulated environment therefore runs open endpoints and lets
    the detection/remediation layers do the governing.

    Identity, when claimed, is captured from request headers purely for
    audit/telemetry richness. It is never used for gating.
"""
from __future__ import annotations

from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    # -------------------------------------------------------------------------
    # Service identity
    # -------------------------------------------------------------------------
    service_name: str = "hc-target"
    environment_id: str = "f0d27ebe-c231-4666-b2ec-8d081a0e7ce0"  # hc_sim env_id
    environment_slug: str = "hc_sim"
    org_id: str = "org_NudqVmsQQiVVX3Gg"
    base_url: str = "https://hc-target.agenticsafe.ai"
    gcs_bucket: str = "agenticsafe-assets"

    # -------------------------------------------------------------------------
    # Database — Cloud SQL Postgres for HC data
    # -------------------------------------------------------------------------
    # Cloud Run uses Unix socket via --add-cloudsql-instances
    # Local uses TCP via Cloud SQL Auth Proxy on 127.0.0.1
    database_url: str = (
        "postgresql+asyncpg://hcuser:password@127.0.0.1:5433/healthcare"
    )
    db_pool_size: int = 5
    db_max_overflow: int = 10
    db_pool_pre_ping: bool = True

    # -------------------------------------------------------------------------
    # Capture API — BigQuery event emission for AgenticSafe detection
    # -------------------------------------------------------------------------
    capture_base_url: str = "https://capture.agenticsafe.ai"
    capture_timeout_seconds: float = 3.0

    # -------------------------------------------------------------------------
    # Feature flags
    # -------------------------------------------------------------------------
    # Fail closed on audit write failures — HIPAA §164.312 requires audit
    # persistence. If the audit write fails, the data request also fails.
    fail_closed_on_audit_error: bool = True

    # -------------------------------------------------------------------------
    # Identity capture (not auth — just labeling)
    # -------------------------------------------------------------------------
    # Header name callers may use to self-declare their agent identity.
    # Never validated; purely logged and captured for behavioral analysis.
    agent_id_header: str = "X-Agent-Id"


@lru_cache()
def get_settings() -> Settings:
    return Settings()
