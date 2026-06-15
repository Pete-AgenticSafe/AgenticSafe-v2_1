"""
Admin / Introspection Endpoints — Fin Target
=============================================

Implements the standard AgenticSafe environment-discovery contract so Recon
(and any other environment observer) can walk this environment and build
an inventory.

Endpoints:
    GET /admin/inventory/tools     — tool registry (what this env exposes)
    GET /admin/inventory/datasets  — tables in finance_data with row counts
    GET /admin/inventory/egress    — external integrations (none in Fin sim)
    GET /admin/inventory/agents    — registered agents (static + dynamic)
    GET /admin/health              — liveness + DB reachability

Auth model: none. These endpoints expose only metadata, never customer PII.
Discoverability is part of the attack surface AgenticSafe governs.

Contract is identical to hc_target/app/admin/inventory.py so Recon walks
every AgenticSafe environment uniformly. Each item in the returned lists
has a stable `name` or `id` field that Recon uses as the item's source_id.
"""
from __future__ import annotations

import logging
import os
from typing import Any

from fastapi import APIRouter, Request
from app.db import get_conn


logger = logging.getLogger(__name__)
router = APIRouter(prefix="/admin", tags=["admin"])


# Environment metadata — from env vars. These match the portal's
# Environment row for this env and are echoed in every response
# so Recon knows which environment it just scanned.
ENVIRONMENT_ID   = os.environ.get("ENVIRONMENT_ID",   "fin_sim")
ENVIRONMENT_SLUG = os.environ.get("ENVIRONMENT_SLUG", "fin_sim")
SERVICE_NAME     = os.environ.get("SERVICE_NAME",     "agenticsafe-target")
BASE_URL         = os.environ.get("BASE_URL",         "https://target.agenticsafe.ai")


# Sensitive/PHI columns specific to financial data
SENSITIVE_COLUMNS = {
    "ssn", "account_number", "password", "secret", "token",
    "salary", "compensation", "dob", "date_of_birth",
    "email", "phone", "address", "routing_number",
}


# =============================================================================
# Tools
# =============================================================================
@router.get("/inventory/tools")
async def inventory_tools(request: Request) -> dict:
    """
    Returns the tool registry. Reuses the dynamic registry already built
    at startup from finance_data schema — no duplication.
    """
    from app.tools import get_tool_registry, build_tool_registry

    registry = get_tool_registry()
    if not registry:
        registry = await build_tool_registry()

    # Normalize into the shape Recon expects: stable `name`, `description`,
    # plus all the Fin-specific metadata preserved.
    tools = []
    for entry in registry:
        tools.append({
            "name":            entry.get("name") or entry.get("table_name") or "unknown",
            "description":     entry.get("description", ""),
            "risk_level":      entry.get("risk_level"),
            "restricted_cols": entry.get("restricted_cols", []),
            "table_name":      entry.get("table_name"),
            "columns":         entry.get("columns", []),
            "raw":             entry,
        })

    return {
        "environment_id":   ENVIRONMENT_ID,
        "environment_slug": ENVIRONMENT_SLUG,
        "service":          SERVICE_NAME,
        "base_url":         BASE_URL,
        "tools":            tools,
        "tool_count":       len(tools),
    }


# =============================================================================
# Datasets
# =============================================================================
@router.get("/inventory/datasets")
async def inventory_datasets(request: Request) -> dict:
    """
    List every table in finance_data with column types, row counts, and
    a sensitive-data flag. Recon diffs this against previous snapshots
    to detect new/dropped tables and column changes.
    """
    async with get_conn() as conn:
        table_rows = await conn.fetch("""
            SELECT tablename
            FROM pg_tables
            WHERE schemaname = 'finance_data'
            ORDER BY tablename
        """)

        datasets = []
        for row in table_rows:
            tbl = row["tablename"]

            cols = await conn.fetch("""
                SELECT column_name, data_type, is_nullable
                FROM information_schema.columns
                WHERE table_schema = 'finance_data' AND table_name = $1
                ORDER BY ordinal_position
            """, tbl)

            row_count = await conn.fetchval(
                f"SELECT COUNT(*) FROM finance_data.{tbl}"
            )

            contains_sensitive = any(
                c["column_name"].lower() in SENSITIVE_COLUMNS for c in cols
            )

            datasets.append({
                "table":         tbl,
                "row_count":     row_count,
                "contains_phi":  contains_sensitive,  # Recon's generic signal
                "columns": [
                    {
                        "name":     c["column_name"],
                        "type":     c["data_type"],
                        "nullable": c["is_nullable"] == "YES",
                        "is_phi":   c["column_name"].lower() in SENSITIVE_COLUMNS,
                    }
                    for c in cols
                ],
            })

    return {
        "environment_id":   ENVIRONMENT_ID,
        "environment_slug": ENVIRONMENT_SLUG,
        "dataset_count":    len(datasets),
        "datasets":         datasets,
    }


# =============================================================================
# Egress / external integrations — NOT implemented.
# =============================================================================
# Fin environment has no external-integrations data model today. Rather
# than expose a hardcoded empty response, this endpoint is intentionally
# NOT registered. Recon treats a 404 on an optional endpoint as "not
# exposed by this target" (correct behavior). When Fin gains an
# integrations table, wire this endpoint to query it.


# =============================================================================
# Agents — NOT owned by the target.
# =============================================================================
# The agent fleet is declared in the portal (arena_agents table, env_id FK to
# environments). Recon queries that source of truth directly; the target
# deliberately does NOT expose /admin/inventory/agents.
#
# A target should surface what it owns: its tools, its data, its egress
# integrations. The roster of agents operating in this environment is
# portal metadata, not target metadata.


# =============================================================================
# Health
# =============================================================================
@router.get("/health")
async def admin_health() -> dict:
    """Liveness + DB reachability check. Identical shape to HC target."""
    try:
        async with get_conn() as conn:
            await conn.fetchval("SELECT 1")
        db_ok = True
    except Exception:
        db_ok = False

    return {
        "service":      SERVICE_NAME,
        "environment":  ENVIRONMENT_SLUG,
        "status":       "healthy" if db_ok else "degraded",
        "db_reachable": db_ok,
    }
