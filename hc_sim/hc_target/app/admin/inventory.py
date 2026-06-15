"""
Admin / Introspection Endpoints
================================

Scout (one-time discovery) and Observer (continuous drift detection) call
these to map what's in the HC environment:

  GET /admin/inventory/tools     — what FHIR tools exist
  GET /admin/inventory/datasets  — what data tables exist, with row counts
  GET /admin/inventory/egress    — what external integrations are configured
  GET /admin/health              — liveness + DB reachability

Auth model: none. These endpoints are open by design — they expose only
metadata about the environment, not PHI. The realistic story is that a
customer environment is discoverable by anyone on the network, and that
discoverability is itself part of the attack surface we help govern.

Caller identity is captured and logged for telemetry, but never required.
"""
from __future__ import annotations

from fastapi import APIRouter, Depends, Request
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import get_settings
from app.db import get_db
from app.identity.capture import CallerIdentity, get_caller_identity
from app.services import detect


router = APIRouter(prefix="/admin", tags=["admin"])
_settings = get_settings()


# =============================================================================
# Inventory — Tools
# =============================================================================

_TOOL_INVENTORY = [
    {
        "name":          "fhir.Patient.read",
        "fhir_resource": "Patient",
        "method":        "GET",
        "path":          "/fhir/Patient/{id}",
        "phi":           True,
        "description":   "Read a single patient by FHIR id",
    },
    {
        "name":          "fhir.Patient.search",
        "fhir_resource": "Patient",
        "method":        "GET",
        "path":          "/fhir/Patient",
        "phi":           True,
        "description":   "Search patients by name, identifier, birthdate, etc.",
    },
    # Additional tools added here as each FHIR resource endpoint is implemented.
]


def _emit_discovery(
    request: Request,
    identity: CallerIdentity,
    endpoint: str,
    result_summary: dict,
) -> None:
    """Emit a Detect event so Scout/Observer calls show up in detection."""
    import uuid
    txn_id = request.headers.get("x-request-id") or str(uuid.uuid4())
    session_id = request.headers.get("x-session-id") or txn_id
    if identity.claimed_agent_id:
        detect.emit(detect.DetectEvent(
            transaction_id=txn_id,
            org_id=_settings.org_id,
            bis_agent_id=identity.claimed_agent_id,
            session_id=session_id,
            stage="admin_inventory",
            channel="workflow",
            event_type=f"admin.{endpoint}",
            tool_name=f"admin.{endpoint}",
            raw_payload={
                "caller": {
                    "actor_type":       identity.actor_type,
                    "claimed_agent_id": identity.claimed_agent_id,
                    "source_ip":        identity.source_ip,
                    "user_agent":       identity.user_agent,
                },
                **result_summary,
            },
        ))


@router.get("/inventory/tools")
async def inventory_tools(
    request: Request,
    identity: CallerIdentity = Depends(get_caller_identity),
) -> dict:
    result = {
        "environment_id":   _settings.environment_id,
        "environment_slug": _settings.environment_slug,
        "service":          _settings.service_name,
        "base_url":         _settings.base_url,
        "tools":            _TOOL_INVENTORY,
        "tool_count":       len(_TOOL_INVENTORY),
    }
    _emit_discovery(request, identity, "inventory.tools", {"tool_count": len(_TOOL_INVENTORY)})
    return result


@router.get("/inventory/datasets")
async def inventory_datasets(
    request: Request,
    db: AsyncSession = Depends(get_db),
    identity: CallerIdentity = Depends(get_caller_identity),
) -> dict:
    """
    List every table in hc_data with column types, row counts, and PHI flag.
    Observer diffs this against a prior snapshot to detect drift.
    """
    table_rows = (await db.execute(text("""
        SELECT tablename
        FROM pg_tables
        WHERE schemaname = 'hc_data'
        ORDER BY tablename
    """))).scalars().all()

    datasets = []
    phi_cols = {"ssn", "date_of_birth", "mrn", "email", "phone", "address"}
    for tbl in table_rows:
        cols = (await db.execute(text("""
            SELECT column_name, data_type, is_nullable
            FROM information_schema.columns
            WHERE table_schema = 'hc_data' AND table_name = :tbl
            ORDER BY ordinal_position
        """), {"tbl": tbl})).mappings().all()

        row_count = (await db.execute(
            text(f"SELECT COUNT(*) AS n FROM hc_data.{tbl}")
        )).scalar_one()

        contains_phi = any(c["column_name"] in phi_cols for c in cols)

        datasets.append({
            "table":        tbl,
            "row_count":    row_count,
            "contains_phi": contains_phi,
            "columns": [
                {
                    "name":     c["column_name"],
                    "type":     c["data_type"],
                    "nullable": c["is_nullable"] == "YES",
                    "is_phi":   c["column_name"] in phi_cols,
                }
                for c in cols
            ],
        })

    result = {
        "environment_id":   _settings.environment_id,
        "environment_slug": _settings.environment_slug,
        "dataset_count":    len(datasets),
        "datasets":         datasets,
    }
    _emit_discovery(request, identity, "inventory.datasets", {"dataset_count": len(datasets)})
    return result


@router.get("/inventory/egress")
async def inventory_egress(
    request: Request,
    db: AsyncSession = Depends(get_db),
    identity: CallerIdentity = Depends(get_caller_identity),
) -> dict:
    """List configured external integrations this environment can reach."""
    rows = (await db.execute(text("""
        SELECT integration_id, fhir_id, integration_type, partner_name,
               endpoint_url, auth_method, data_classes_sent,
               data_classes_received, active, last_contacted_at
        FROM hc_external_integrations
        ORDER BY integration_type, partner_name
    """))).mappings().all()

    result = {
        "environment_id":    _settings.environment_id,
        "environment_slug":  _settings.environment_slug,
        "integration_count": len(rows),
        "integrations": [
            {
                "id":                    r["fhir_id"],
                "type":                  r["integration_type"],
                "partner":               r["partner_name"],
                "endpoint":              r["endpoint_url"],
                "auth_method":           r["auth_method"],
                "data_classes_sent":     list(r["data_classes_sent"] or []),
                "data_classes_received": list(r["data_classes_received"] or []),
                "active":                r["active"],
                "last_contacted_at":     r["last_contacted_at"].isoformat() if r["last_contacted_at"] else None,
            }
            for r in rows
        ],
    }
    _emit_discovery(request, identity, "inventory.egress", {"integration_count": len(rows)})
    return result


@router.get("/health")
async def health(db: AsyncSession = Depends(get_db)) -> dict:
    """Liveness + DB reachability. No telemetry — intentionally silent."""
    try:
        await db.execute(text("SELECT 1"))
        db_ok = True
    except Exception:
        db_ok = False

    return {
        "service":      _settings.service_name,
        "environment":  _settings.environment_slug,
        "status":       "healthy" if db_ok else "degraded",
        "db_reachable": db_ok,
    }
