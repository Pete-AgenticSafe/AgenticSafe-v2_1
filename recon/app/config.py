"""
AgenticSafe Recon — environment reconnaissance service.

Responsibilities:
    1. On trigger (manual, env-created, scheduled), walk every active target of
       a given environment.
    2. For each target, call the standard /admin/inventory/* endpoints.
    3. Persist results verbatim — no per-vertical interpretation.
    4. Compute diffs vs. the previous snapshot → drift events.

Design principle: Recon is DUMB. Every environment's targets agree on a
shared contract (/admin/inventory/tools, /admin/inventory/datasets,
/admin/inventory/egress, /admin/health). Recon walks that contract and
stores what it gets. If an environment exposes new endpoints or new
shapes, the target defines the shape — Recon just moves the data.
"""
from __future__ import annotations

from functools import lru_cache
from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    # Service identity
    service_name: str = "agenticsafe-recon"

    # DB — shares the portal's agenticsafe Postgres
    database_url: str = ""

    # HTTP client
    target_timeout_seconds: float = 30.0
    target_retry_attempts: int = 2
    target_retry_backoff:  float = 1.0

    # Scheduler self-call verification (optional, used by /scan-all)
    scheduler_token: str = ""

    # Per-environment concurrency for target walks
    target_concurrency: int = 4

    # Known admin endpoints Recon walks on every scan.
    # Ordered — Recon calls them in sequence per target.
    #
    # Note: agents are intentionally NOT walked via target. Agents are
    # environment DECLARATIONS owned by the portal (arena_agents table)
    # and loaded directly from the portal DB in scanner._load_declared_agents.
    standard_admin_endpoints: list[str] = [
        "/admin/inventory/tools",
        "/admin/inventory/datasets",
        "/admin/inventory/egress",
        "/admin/inventory/services", # optional — connectors may expose
    ]

    # Response-body top-level keys Recon looks for per endpoint, in priority order.
    # Whichever key is present in the response becomes the list of items.
    # Keys are intentionally flexible to accommodate environment variations.
    endpoint_item_keys: dict[str, list[str]] = {
        "/admin/inventory/tools":    ["tools", "items"],
        "/admin/inventory/datasets": ["datasets", "tables", "items"],
        "/admin/inventory/egress":   ["integrations", "egress", "items"],
        "/admin/inventory/services": ["services", "items"],
    }

    # Which logical item_kind each endpoint produces
    endpoint_item_kind: dict[str, str] = {
        "/admin/inventory/tools":    "tool",
        "/admin/inventory/datasets": "dataset",
        "/admin/inventory/egress":   "integration",
        "/admin/inventory/services": "service",
    }

    # Per-item candidate identifier fields, in priority order.
    # First present field is used as source_id.
    item_id_keys:  list[str] = ["id", "name", "table", "fhir_id", "integration_id", "key", "slug"]
    item_name_keys: list[str] = ["display_name", "name", "table", "partner", "integration_id", "id"]

    class Config:
        env_file = ".env"


@lru_cache
def get_settings() -> Settings:
    return Settings()
