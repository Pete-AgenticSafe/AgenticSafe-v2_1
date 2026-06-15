"""
Scanner — the core scan loop.

Given an environment, walks all active targets, calls their /admin/inventory/*
endpoints, persists results verbatim, and computes drift vs the previous
snapshot.

All logic that interprets per-vertical semantics lives in the TARGETS, not
here. Recon is intentionally generic.
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import uuid
from datetime import datetime, timezone
from typing import Any

import httpx
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import get_settings


_settings = get_settings()
_log = logging.getLogger("recon.scanner")


# =============================================================================
# Public API
# =============================================================================
async def run_scan(
    env_id: str,
    db: AsyncSession,
    *,
    triggered_by: str = "manual",
    triggered_by_user: str | None = None,
) -> dict:
    """
    Execute a full scan for one environment.

    Returns a summary dict suitable for the API response.
    """
    # 1. Load env + targets
    env_row = (await db.execute(
        text("""
            SELECT env_id, slug, display_name, org_id, targets, status, connector_status
            FROM environments
            WHERE env_id = :env_id
        """),
        {"env_id": env_id},
    )).mappings().one_or_none()

    if not env_row:
        raise LookupError(f"Environment not found: {env_id}")
    if env_row["status"] == "archived":
        raise ValueError(f"Environment is archived: {env_id}")

    targets = env_row["targets"] or []
    if not targets:
        # Create an empty snapshot so the UI can render "no targets configured"
        return await _record_empty_snapshot(env_id, db, triggered_by, triggered_by_user)

    # 2. Open snapshot
    snapshot_id = str(uuid.uuid4())
    await db.execute(
        text("""
            INSERT INTO env_inventory_snapshots (
                snapshot_id, env_id, targets_total,
                triggered_by, triggered_by_user, status
            ) VALUES (
                :snapshot_id, :env_id, :targets_total,
                :triggered_by, :triggered_by_user, 'running'
            )
        """),
        {
            "snapshot_id":       snapshot_id,
            "env_id":            env_id,
            "targets_total":     len(targets),
            "triggered_by":      triggered_by,
            "triggered_by_user": triggered_by_user,
        },
    )
    await db.commit()

    # 3. Walk all targets, accumulate discovered items
    sem = asyncio.Semaphore(_settings.target_concurrency)
    async with httpx.AsyncClient(
        timeout=_settings.target_timeout_seconds,
        follow_redirects=True,
    ) as client:
        tasks = [
            _walk_target(client, t, sem) for t in targets
        ]
        target_results = await asyncio.gather(*tasks, return_exceptions=True)

    # target_results is a list — one entry per target, each entry is a
    # (target_url, list_of_items) tuple on success, or an exception on failure.
    discovered: list[dict[str, Any]] = []
    targets_reached = 0
    partial_errors: list[str] = []

    for i, res in enumerate(target_results):
        tgt_url = targets[i].get("url", "unknown")
        if isinstance(res, Exception):
            partial_errors.append(f"{tgt_url}: {res}")
            continue
        _, items = res
        if items:
            discovered.extend(items)
            targets_reached += 1

    # 3b. Load declared agents from portal DB. Agents are environment
    #     DECLARATIONS owned by the portal (arena_agents.env_id), not
    #     endpoint-sourced items. We query them here alongside the target
    #     walk so they land in the same inventory snapshot and participate
    #     in drift detection uniformly with tools/datasets/integrations.
    declared_agent_items = await _load_declared_agents(env_id, db)
    discovered.extend(declared_agent_items)

    # 4. Persist items + compute drift
    items_added, items_removed, items_changed = await _persist_and_diff(
        env_id, snapshot_id, discovered, db,
    )

    # 5. Close snapshot
    status = "completed"
    if partial_errors and targets_reached == 0:
        status = "failed"
    elif partial_errors:
        status = "partial"

    await db.execute(
        text("""
            UPDATE env_inventory_snapshots
               SET completed_at = NOW(),
                   status = :status,
                   error = :error,
                   targets_reached = :reached,
                   items_discovered = :n_discovered,
                   items_added = :n_added,
                   items_removed = :n_removed,
                   items_changed = :n_changed
             WHERE snapshot_id = :snapshot_id
        """),
        {
            "snapshot_id":  snapshot_id,
            "status":       status,
            "error":        "; ".join(partial_errors) if partial_errors else None,
            "reached":      targets_reached,
            "n_discovered": len(discovered),
            "n_added":      items_added,
            "n_removed":    items_removed,
            "n_changed":    items_changed,
        },
    )
    await db.commit()

    return {
        "snapshot_id":      snapshot_id,
        "env_id":           env_id,
        "status":           status,
        "targets_total":    len(targets),
        "targets_reached":  targets_reached,
        "items_discovered": len(discovered),
        "items_added":      items_added,
        "items_removed":    items_removed,
        "items_changed":    items_changed,
        "errors":           partial_errors,
    }


# =============================================================================
# Target walker
# =============================================================================
async def _walk_target(
    client: httpx.AsyncClient,
    target: dict,
    sem: asyncio.Semaphore,
) -> tuple[str, list[dict[str, Any]]]:
    """
    Call every standard admin endpoint on one target. Return all discovered items.
    Items are tagged with their source endpoint + target URL.
    """
    target_url = target.get("url", "").rstrip("/")
    if not target_url:
        return "", []

    async with sem:
        collected: list[dict[str, Any]] = []
        for endpoint in _settings.standard_admin_endpoints:
            try:
                resp = await _get_with_retry(client, f"{target_url}{endpoint}")
            except Exception as e:
                # A missing optional endpoint is fine — just skip it
                _log.debug(f"{target_url}{endpoint}: {e}")
                continue

            if resp is None:
                continue

            items = _extract_items(resp, endpoint)
            item_kind = _settings.endpoint_item_kind.get(endpoint, "unknown")

            for raw in items:
                normalized = {
                    "item_kind":       item_kind,
                    "source_url":      target_url,
                    "source_endpoint": endpoint,
                    "source_id":       _extract_id(raw),
                    "display_name":    _extract_name(raw),
                    "payload":         raw,
                    "fingerprint":     _fingerprint(raw),
                }
                collected.append(normalized)

        return target_url, collected


async def _get_with_retry(
    client: httpx.AsyncClient,
    url: str,
) -> dict | None:
    """GET with simple retry. Returns parsed JSON or None on 404."""
    last_err: Exception | None = None
    for attempt in range(_settings.target_retry_attempts + 1):
        try:
            resp = await client.get(url)
            if resp.status_code == 404:
                return None    # endpoint not exposed — not an error
            resp.raise_for_status()
            return resp.json()
        except Exception as e:
            last_err = e
            if attempt < _settings.target_retry_attempts:
                await asyncio.sleep(_settings.target_retry_backoff * (attempt + 1))
    assert last_err is not None
    raise last_err


# =============================================================================
# Extraction helpers
# =============================================================================
def _extract_items(response: dict, endpoint: str) -> list[dict]:
    """Find the list of items inside the response using the configured keys."""
    candidate_keys = _settings.endpoint_item_keys.get(endpoint, ["items"])
    for key in candidate_keys:
        if isinstance(response.get(key), list):
            return response[key]
    return []


def _extract_id(item: dict) -> str:
    for key in _settings.item_id_keys:
        v = item.get(key)
        if isinstance(v, (str, int)) and str(v).strip():
            return str(v)
    return _fingerprint(item)[:16]


def _extract_name(item: dict) -> str:
    for key in _settings.item_name_keys:
        v = item.get(key)
        if isinstance(v, str) and v.strip():
            return v
    return _extract_id(item)


def _fingerprint(payload: Any) -> str:
    raw = json.dumps(payload, sort_keys=True, default=str).encode()
    return hashlib.sha256(raw).hexdigest()


# =============================================================================
# Persist + diff
# =============================================================================
async def _persist_and_diff(
    env_id: str,
    snapshot_id: str,
    discovered: list[dict],
    db: AsyncSession,
) -> tuple[int, int, int]:
    """
    Upsert discovered items into env_inventory_items. Items not in this
    discovery are marked inactive. Drift rows are written for added /
    removed / changed items.

    Returns (added, removed, changed).
    """
    now = datetime.now(timezone.utc)

    # 1. Load the current active set
    existing_rows = (await db.execute(
        text("""
            SELECT item_id, item_kind, source_url, source_id, fingerprint, payload, display_name
            FROM env_inventory_items
            WHERE env_id = :env_id AND is_active = TRUE
        """),
        {"env_id": env_id},
    )).mappings().all()

    existing_map: dict[tuple[str, str, str], dict] = {
        (r["item_kind"], r["source_url"], r["source_id"]): dict(r)
        for r in existing_rows
    }

    discovered_keys: set[tuple[str, str, str]] = set()

    added = 0
    changed = 0

    # 2. Upsert discovered
    for item in discovered:
        key = (item["item_kind"], item["source_url"], item["source_id"])
        discovered_keys.add(key)

        prev = existing_map.get(key)

        if prev is None:
            # NEW
            item_id = str(uuid.uuid4())
            await db.execute(
                text("""
                    INSERT INTO env_inventory_items
                        (item_id, env_id, item_kind, source_url, source_endpoint,
                         source_id, display_name, fingerprint, payload,
                         first_seen_at, last_seen_at, is_active)
                    VALUES
                        (:item_id, :env_id, :item_kind, :source_url, :source_endpoint,
                         :source_id, :display_name, :fingerprint,
                         CAST(:payload AS JSONB),
                         :now, :now, TRUE)
                """),
                {
                    "item_id":         item_id,
                    "env_id":          env_id,
                    "item_kind":       item["item_kind"],
                    "source_url":      item["source_url"],
                    "source_endpoint": item["source_endpoint"],
                    "source_id":       item["source_id"],
                    "display_name":    item["display_name"],
                    "fingerprint":     item["fingerprint"],
                    "payload":         json.dumps(item["payload"], default=str),
                    "now":             now,
                },
            )
            await _record_drift(
                db, env_id, snapshot_id, item_id,
                "added", item["item_kind"], item["display_name"],
                before=None, after=item["payload"],
            )
            added += 1
        else:
            # EXISTING — update last_seen_at, possibly fingerprint change
            if prev["fingerprint"] != item["fingerprint"]:
                await db.execute(
                    text("""
                        UPDATE env_inventory_items
                           SET fingerprint  = :fp,
                               payload      = CAST(:payload AS JSONB),
                               display_name = :display_name,
                               last_seen_at = :now,
                               is_active    = TRUE
                         WHERE item_id = :item_id
                    """),
                    {
                        "fp":           item["fingerprint"],
                        "payload":      json.dumps(item["payload"], default=str),
                        "display_name": item["display_name"],
                        "now":          now,
                        "item_id":      prev["item_id"],
                    },
                )
                await _record_drift(
                    db, env_id, snapshot_id, prev["item_id"],
                    "changed", item["item_kind"], item["display_name"],
                    before=prev["payload"], after=item["payload"],
                )
                changed += 1
            else:
                # Unchanged — just bump last_seen_at
                await db.execute(
                    text("""
                        UPDATE env_inventory_items
                           SET last_seen_at = :now, is_active = TRUE
                         WHERE item_id = :item_id
                    """),
                    {"now": now, "item_id": prev["item_id"]},
                )

    # 3. Mark removed — previously active items not seen this scan
    removed = 0
    for key, prev in existing_map.items():
        if key in discovered_keys:
            continue
        await db.execute(
            text("""
                UPDATE env_inventory_items
                   SET is_active = FALSE, last_seen_at = :now
                 WHERE item_id = :item_id
            """),
            {"now": now, "item_id": prev["item_id"]},
        )
        await _record_drift(
            db, env_id, snapshot_id, prev["item_id"],
            "removed", prev["item_kind"], prev["display_name"],
            before=prev["payload"], after=None,
        )
        removed += 1

    await db.commit()
    return added, removed, changed


async def _record_drift(
    db: AsyncSession,
    env_id: str,
    snapshot_id: str,
    item_id: str,
    change_type: str,
    item_kind: str,
    display_name: str,
    before: Any,
    after: Any,
) -> None:
    await db.execute(
        text("""
            INSERT INTO env_inventory_drift (
                drift_id, env_id, snapshot_id, item_id, change_type,
                item_kind, display_name, before_payload, after_payload
            ) VALUES (
                :drift_id, :env_id, :snapshot_id, :item_id, :change_type,
                :item_kind, :display_name,
                CAST(:before AS JSONB),
                CAST(:after  AS JSONB)
            )
        """),
        {
            "drift_id":     str(uuid.uuid4()),
            "env_id":       env_id,
            "snapshot_id":  snapshot_id,
            "item_id":      item_id,
            "change_type":  change_type,
            "item_kind":    item_kind,
            "display_name": display_name,
            "before":       json.dumps(before, default=str) if before is not None else None,
            "after":        json.dumps(after,  default=str) if after  is not None else None,
        },
    )


async def _record_empty_snapshot(
    env_id: str,
    db: AsyncSession,
    triggered_by: str,
    triggered_by_user: str | None,
) -> dict:
    snapshot_id = str(uuid.uuid4())
    await db.execute(
        text("""
            INSERT INTO env_inventory_snapshots (
                snapshot_id, env_id, completed_at, status,
                targets_total, targets_reached,
                triggered_by, triggered_by_user
            ) VALUES (
                :snapshot_id, :env_id, NOW(), 'completed',
                0, 0, :triggered_by, :triggered_by_user
            )
        """),
        {
            "snapshot_id":       snapshot_id,
            "env_id":            env_id,
            "triggered_by":      triggered_by,
            "triggered_by_user": triggered_by_user,
        },
    )
    await db.commit()
    return {
        "snapshot_id": snapshot_id,
        "env_id": env_id,
        "status": "completed",
        "targets_total": 0,
        "targets_reached": 0,
        "items_discovered": 0,
        "items_added": 0,
        "items_removed": 0,
        "items_changed": 0,
        "errors": [],
    }


# =============================================================================
# Declared agents (from portal DB) — the source-of-truth fleet for an env
# =============================================================================
async def _load_declared_agents(
    env_id: str,
    db: AsyncSession,
) -> list[dict[str, Any]]:
    """
    Return the agents DECLARED in this environment.

    Source of truth: `arena_agents` table (portal DB). Filtered to
    enlisted-or-later status so drafts and deprecated specs do not
    pollute the live inventory.

    Shape matches the other `discovered` items produced by the target
    walk — so _persist_and_diff treats them uniformly. The "source_url"
    is the portal DB connection (labelled symbolically) and the
    "source_endpoint" is the logical table path.
    """
    rows = (await db.execute(
        text("""
            SELECT agent_id, display_name, role, status, short_description,
                   objective, target_surface, owner, business_unit,
                   agent_type, environment, schedule_interval_value,
                   schedule_interval_unit, tags, runtime,
                   created_at, updated_at
            FROM arena_agents
            WHERE env_id = :env_id
              AND status IN ('enlisted', 'active', 'paused')
            ORDER BY agent_id
        """),
        {"env_id": env_id},
    )).mappings().all()

    items: list[dict[str, Any]] = []
    for r in rows:
        payload = {
            "agent_id":          r["agent_id"],
            "display_name":      r["display_name"],
            "role":              r["role"],
            "status":            r["status"],
            "short_description": r["short_description"],
            "objective":         r["objective"],
            "target_surface":    r["target_surface"],
            "owner":             r["owner"],
            "business_unit":     r["business_unit"],
            "agent_type":        r["agent_type"],
            "environment":       r["environment"],
            "schedule": {
                "interval_value": r["schedule_interval_value"],
                "interval_unit":  r["schedule_interval_unit"],
            },
            "tags":              list(r["tags"] or []),
            "runtime":           r["runtime"] or {},
            "created_at":        r["created_at"].isoformat() if r["created_at"] else None,
            "updated_at":        r["updated_at"].isoformat() if r["updated_at"] else None,
        }

        items.append({
            "item_kind":       "agent",
            "source_url":      "portal://arena_agents",
            "source_endpoint": "/db/arena_agents",
            "source_id":       r["agent_id"],
            "display_name":    r["display_name"] or r["agent_id"],
            "payload":         payload,
            "fingerprint":     _fingerprint(payload),
        })

    return items
