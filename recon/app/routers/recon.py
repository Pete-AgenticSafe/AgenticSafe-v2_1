"""
Recon API routes.

    POST /scan/{env_id}           Trigger immediate scan for one environment
    POST /scan-all                Scan every active environment (scheduler target)
    GET  /status/{env_id}         Latest scan status + summary
    GET  /inventory/{env_id}      Current normalized inventory
    GET  /drift/{env_id}          Recent drift events

Auth model: internal service. Intended to be called by:
    - portal backend (service-to-service IAM)
    - Cloud Scheduler (IAM OIDC)
No user auth — there is no user context here. Callers must be trusted.
"""
from __future__ import annotations

import logging
from typing import Any

from fastapi import APIRouter, HTTPException, Depends, Query
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from app.db import get_db
from app.scanner import run_scan


_log = logging.getLogger("recon.api")
router = APIRouter(prefix="/recon", tags=["recon"])


# =============================================================================
# Scan triggers
# =============================================================================
@router.post("/scan/{env_id}")
async def scan_env(
    env_id: str,
    triggered_by: str = Query("manual"),
    triggered_by_user: str | None = Query(None),
    db: AsyncSession = Depends(get_db),
):
    try:
        return await run_scan(
            env_id, db,
            triggered_by=triggered_by,
            triggered_by_user=triggered_by_user,
        )
    except LookupError as e:
        raise HTTPException(status_code=404, detail=str(e))
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))


@router.post("/scan-all")
async def scan_all_active(db: AsyncSession = Depends(get_db)):
    """Scheduler entry point — scans every active, connected environment."""
    rows = (await db.execute(
        text("""
            SELECT env_id, slug FROM environments
            WHERE status = 'active'
              AND connector_status = 'connected'
        """)
    )).mappings().all()

    results: list[dict[str, Any]] = []
    for r in rows:
        try:
            results.append(await run_scan(r["env_id"], db, triggered_by="schedule"))
        except Exception as e:
            _log.warning(f"scan failed for {r['slug']}: {e}")
            results.append({
                "env_id": r["env_id"],
                "slug":   r["slug"],
                "status": "failed",
                "error":  str(e),
            })
    return {"scanned": len(results), "results": results}


# =============================================================================
# Read endpoints
# =============================================================================
@router.get("/status/{env_id}")
async def get_status(env_id: str, db: AsyncSession = Depends(get_db)):
    """Return the latest snapshot summary for an env."""
    row = (await db.execute(
        text("""
            SELECT snapshot_id, started_at, completed_at, status, error,
                   targets_total, targets_reached,
                   items_discovered, items_added, items_removed, items_changed,
                   triggered_by, triggered_by_user
            FROM env_inventory_snapshots
            WHERE env_id = :env_id
            ORDER BY started_at DESC
            LIMIT 1
        """),
        {"env_id": env_id},
    )).mappings().one_or_none()

    if not row:
        return {"env_id": env_id, "status": "not_run", "has_snapshots": False}

    return {
        "env_id":            env_id,
        "has_snapshots":     True,
        "snapshot_id":       row["snapshot_id"],
        "status":            row["status"],
        "started_at":        row["started_at"].isoformat() if row["started_at"] else None,
        "completed_at":      row["completed_at"].isoformat() if row["completed_at"] else None,
        "error":             row["error"],
        "targets_total":     row["targets_total"],
        "targets_reached":   row["targets_reached"],
        "items_discovered":  row["items_discovered"],
        "items_added":       row["items_added"],
        "items_removed":     row["items_removed"],
        "items_changed":     row["items_changed"],
        "triggered_by":      row["triggered_by"],
        "triggered_by_user": row["triggered_by_user"],
    }


@router.get("/inventory/{env_id}")
async def get_inventory(env_id: str, db: AsyncSession = Depends(get_db)):
    """
    Return the current (active) inventory for an env, grouped by kind.
    This is what the Inventory tab on the portal renders.
    """
    rows = (await db.execute(
        text("""
            SELECT item_id, item_kind, source_url, source_endpoint, source_id,
                   display_name, payload, first_seen_at, last_seen_at
            FROM env_inventory_items
            WHERE env_id = :env_id AND is_active = TRUE
            ORDER BY item_kind, display_name
        """),
        {"env_id": env_id},
    )).mappings().all()

    by_kind: dict[str, list[dict]] = {}
    for r in rows:
        item = {
            "item_id":         r["item_id"],
            "display_name":    r["display_name"],
            "source_url":      r["source_url"],
            "source_endpoint": r["source_endpoint"],
            "source_id":       r["source_id"],
            "first_seen_at":   r["first_seen_at"].isoformat() if r["first_seen_at"] else None,
            "last_seen_at":    r["last_seen_at"].isoformat() if r["last_seen_at"] else None,
            "payload":         r["payload"],
        }
        by_kind.setdefault(r["item_kind"], []).append(item)

    return {
        "env_id": env_id,
        "counts": {kind: len(items) for kind, items in by_kind.items()},
        "total":  sum(len(items) for items in by_kind.values()),
        "items_by_kind": by_kind,
    }


@router.get("/drift/{env_id}")
async def get_drift(
    env_id: str,
    limit: int = Query(50, ge=1, le=500),
    db: AsyncSession = Depends(get_db),
):
    """Return recent drift events, newest first."""
    rows = (await db.execute(
        text("""
            SELECT drift_id, snapshot_id, item_id, change_type, item_kind,
                   display_name, before_payload, after_payload, detected_at
            FROM env_inventory_drift
            WHERE env_id = :env_id
            ORDER BY detected_at DESC
            LIMIT :limit
        """),
        {"env_id": env_id, "limit": limit},
    )).mappings().all()

    return {
        "env_id": env_id,
        "count":  len(rows),
        "events": [
            {
                "drift_id":      r["drift_id"],
                "snapshot_id":   r["snapshot_id"],
                "item_id":       r["item_id"],
                "change_type":   r["change_type"],
                "item_kind":     r["item_kind"],
                "display_name":  r["display_name"],
                "before":        r["before_payload"],
                "after":         r["after_payload"],
                "detected_at":   r["detected_at"].isoformat() if r["detected_at"] else None,
            }
            for r in rows
        ],
    }
