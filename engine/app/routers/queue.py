"""
Engine router: Agent Queue
==========================

24/7 scheduler that reads agent_schedules from Cloud SQL and fires
enlisted agents against the target service on their configured schedule.

Also exposes API endpoints for the Agent Queue portal page:
  GET  /engine/queue/schedules   → all active duty scheduled agents
  GET  /engine/queue/runs        → QHIST — run history
  POST /engine/queue/schedules   → register/update a schedule
  POST /engine/queue/schedules/{agent_id}/pause   → set on_leave
  POST /engine/queue/schedules/{agent_id}/resume  → set active
  POST /engine/queue/schedules/{agent_id}/run-now → fire immediately
  DELETE /engine/queue/schedules/{agent_id}       → remove schedule

Scheduler runs as a background asyncio task launched on startup.
Checks every 15 seconds for due jobs.
Writes run records to agent_runs table.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import uuid
from datetime import datetime, timezone
from typing import Any

import asyncpg
import httpx
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel

from app.auth import get_org_id
from app.db.pool import get_db_pool, get_db_pool_from_state

logger = logging.getLogger("agenticsafe.engine.queue")

router = APIRouter(prefix="/engine/queue", tags=["queue"])

# ── Config ────────────────────────────────────────────────────────────────────

DB_URL     = os.environ.get("DATABASE_URL", "")
TARGET_URL = os.environ.get(
    "TARGET_URL",
    "https://agenticsafe-target-351861509760.us-central1.run.app"
)


def _first_target_url(targets) -> str | None:
    """
    environments.targets is a JSONB array of {url, kind, label}.
    Return the first 'api' kind URL, or first URL of any kind as fallback.
    Return None if no targets are defined.
    """
    if not targets:
        return None
    if isinstance(targets, str):
        try:
            targets = json.loads(targets)
        except Exception:
            return None
    if not isinstance(targets, list):
        return None
    for t in targets:
        if isinstance(t, dict) and t.get("kind") == "api" and t.get("url"):
            return t["url"]
    for t in targets:
        if isinstance(t, dict) and t.get("url"):
            return t["url"]
    return None



# ── DB pool ───────────────────────────────────────────────────────────────────

# Pool is owned by app.state.db_pool (see app/db/pool.py).
# Route handlers inject via Depends(get_db_pool); scheduler_loop
# receives the app State and pulls the pool via get_db_pool_from_state.


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _utc_iso() -> str:
    return _utc_now().isoformat()


# ── Interval helpers ──────────────────────────────────────────────────────────

_UNIT_SECONDS = {
    "seconds": 1,
    "minutes": 60,
    "hours":   3600,
    "days":    86400,
    "weeks":   604800,
    "months":  2592000,  # 30 days
}


def _interval_seconds(value: int, unit: str) -> int:
    return value * _UNIT_SECONDS.get(unit, 60)


def _next_run_iso(last_run_at: datetime | None, interval_s: int) -> str:
    """Calculate next run time as ISO string."""
    if last_run_at is None:
        return _utc_iso()  # due immediately
    next_ts = last_run_at.timestamp() + interval_s
    return datetime.fromtimestamp(next_ts, tz=timezone.utc).isoformat()


def _is_due(last_run_at: datetime | None, interval_s: int) -> bool:
    now = _utc_now().timestamp()
    if last_run_at is None:
        return True
    return now >= last_run_at.timestamp() + interval_s


def _short_dt(dt_str: str | None) -> str:
    """Format ISO datetime as short string: Apr 14 09:00"""
    if not dt_str:
        return "—"
    try:
        dt = datetime.fromisoformat(dt_str.replace("Z", "+00:00"))
        return dt.strftime("%-d %b %H:%M")
    except Exception:
        return dt_str[:16]


# ── Fire agent ────────────────────────────────────────────────────────────────

async def _fire_agent(agent_id: str, role: str, run_id: str, target_url: str) -> dict:
    """POST to the given target's /api/agent/step and return result.
    target_url is resolved per-agent from environments.targets."""
    async with httpx.AsyncClient(timeout=30.0) as client:
        resp = await client.post(
            f"{target_url}/api/agent/step",
            json={
                "agent_id":   agent_id,
                "run_id":     run_id,
                "agent_role": role,
                "action":     "deploy",
            }
        )
        resp.raise_for_status()
        return resp.json()


# ── Run recording ─────────────────────────────────────────────────────────────

async def _record_run_start(pool: asyncpg.Pool, run_id: str, agent_id: str, org_id: str, target_id: str) -> None:
    await pool.execute("""
        INSERT INTO agent_runs (run_id, agent_id, org_id, status, target_id, started_at)
        VALUES ($1, $2, $3, 'running', $4, NOW())
        ON CONFLICT (run_id) DO NOTHING
    """, run_id, agent_id, org_id, target_id)


async def _record_run_complete(
    pool: asyncpg.Pool, run_id: str, status: str,
    stages: int = 0, error: str | None = None,
    transaction_id: str | None = None,
) -> None:
    duration_ms = None
    row = await pool.fetchrow("SELECT started_at FROM agent_runs WHERE run_id = $1", run_id)
    if row and row["started_at"]:
        started = row["started_at"]
        if started.tzinfo is None:
            started = started.replace(tzinfo=timezone.utc)
        duration_ms = int((_utc_now() - started).total_seconds() * 1000)

    await pool.execute("""
        UPDATE agent_runs SET
            status = $1,
            steps_ok = $2,
            error_message = $3,
            transaction_ids = CASE WHEN $4::text IS NOT NULL THEN ARRAY[$4::text] ELSE NULL END,
            duration_ms = $5,
            completed_at = NOW()
        WHERE run_id = $6
    """, status, stages, error, transaction_id, duration_ms, run_id)


async def _update_schedule_last_run(pool: asyncpg.Pool, agent_id: str, org_id: str) -> None:
    await pool.execute("""
        UPDATE agent_schedules SET
            last_run_at = NOW(),
            run_count = run_count + 1
        WHERE agent_id = $1 AND org_id = $2
    """, agent_id, org_id)


# ── Scheduler loop ────────────────────────────────────────────────────────────

_running_jobs: set[str] = set()


async def _execute_agent(
    pool: asyncpg.Pool,
    agent_id: str,
    role: str,
    org_id: str,
    target_url: str,
) -> None:
    """Execute one agent run — fire, wait for result, record."""
    run_id = f"run_{uuid.uuid4().hex[:10]}"

    try:
        _running_jobs.add(agent_id)
        await _record_run_start(pool, run_id, agent_id, org_id, target_url)
        await _update_schedule_last_run(pool, agent_id, org_id)

        logger.info(f"[queue] firing agent={agent_id} run={run_id} target={target_url}")
        result = await _fire_agent(agent_id, role, run_id, target_url)

        # Target returns immediately — the agent runs in background
        # We record as submitted — the capture API closes the transaction
        await _record_run_complete(pool, run_id, "completed", stages=0)
        logger.info(f"[queue] agent={agent_id} run={run_id} submitted ok")

    except Exception as e:
        logger.error(f"[queue] agent={agent_id} run={run_id} failed: {e}")
        try:
            await _record_run_complete(pool, run_id, "failed", error=str(e)[:300])
        except Exception:
            pass
    finally:
        _running_jobs.discard(agent_id)


async def scheduler_loop(state) -> None:
    """24/7 loop — checks every 15 seconds for due jobs.

    Accepts the FastAPI app.state so it can resolve the shared
    asyncpg pool. Called once from main.py's lifespan handler.
    """
    logger.info("[queue] scheduler loop started")
    await asyncio.sleep(5)  # Let service start up fully

    while True:
        try:
            if DB_URL:
                pool = get_db_pool_from_state(state)
                rows = await pool.fetch("""
                    SELECT s.agent_id, s.org_id, s.interval_value, s.interval_unit,
                           s.last_run_at, s.run_count, s.status,
                           a.role, a.env_id,
                           e.display_name AS env_name,
                           e.targets      AS env_targets
                    FROM agent_schedules s
                    LEFT JOIN arena_agents a  ON a.agent_id = s.agent_id AND a.org_id = s.org_id
                    LEFT JOIN environments  e ON e.env_id   = a.env_id
                    WHERE s.status = 'active'
                """)

                for row in rows:
                    agent_id   = row["agent_id"]
                    org_id     = row["org_id"]
                    interval_s = _interval_seconds(row["interval_value"], row["interval_unit"])
                    last_run   = row["last_run_at"]
                    role       = row["role"] or "benign"

                    if agent_id in _running_jobs:
                        continue

                    if not _is_due(last_run, interval_s):
                        continue

                    target_url = _first_target_url(row.get("env_targets"))
                    if not target_url:
                        logger.warning(
                            f"[queue] skipping agent={agent_id} — no target URL for env={row.get('env_id')} "
                            f"(env_name={row.get('env_name')}). Configure environments.targets[].url."
                        )
                        continue

                    asyncio.create_task(_execute_agent(pool, agent_id, role, org_id, target_url))

        except Exception as e:
            logger.error(f"[queue] scheduler error: {e}")

        await asyncio.sleep(15)


# ── API endpoints ─────────────────────────────────────────────────────────────

class ScheduleRequest(BaseModel):
    agent_id:       str
    interval_value: int    = 10
    interval_unit:  str    = "minutes"
    target_id:      str    = "target_sim_cloud"


@router.get("/schedules")
async def list_schedules(
    org_id: str = Depends(get_org_id),
    pool: asyncpg.Pool = Depends(get_db_pool),
) -> list[dict]:
    """Return all active-duty scheduled agents with next run time."""
    if not DB_URL:
        return []
    # pool injected via Depends(get_db_pool) — see signature
    rows = await pool.fetch("""
        SELECT s.agent_id, s.org_id, s.interval_value, s.interval_unit,
               s.last_run_at, s.run_count, s.status, s.target_id,
               a.display_name, a.role, a.status as agent_status, a.env_id,
               e.display_name AS env_name, e.slug AS env_slug
        FROM agent_schedules s
        LEFT JOIN arena_agents a ON a.agent_id = s.agent_id AND a.org_id = s.org_id
        LEFT JOIN environments  e ON e.env_id   = a.env_id
        WHERE s.org_id = $1 AND s.status = 'active'
        ORDER BY s.agent_id
    """, org_id)

    result = []
    for r in rows:
        interval_s = _interval_seconds(r["interval_value"], r["interval_unit"])
        last_run   = r["last_run_at"]
        next_run   = _next_run_iso(last_run, interval_s)
        is_running = r["agent_id"] in _running_jobs

        result.append({
            "agent_id":       r["agent_id"],
            "display_name":   r["display_name"] or r["agent_id"],
            "role":           r["role"] or "unknown",
            "agent_status":   r["agent_status"] or "enlisted",
            "interval_value": r["interval_value"],
            "interval_unit":  r["interval_unit"],
            "schedule_label": f"Every {r['interval_value']} {r['interval_unit']}",
            "last_run_at":    last_run.isoformat() if last_run else None,
            "next_run_at":    next_run,
            "next_run_short": _short_dt(next_run),
            "run_count":      r["run_count"],
            "is_running":     is_running,
            "status":         r["status"],
            "target_id":      r["target_id"],
            "env_id":         r["env_id"],
            "env_name":       r["env_name"],
            "env_slug":       r["env_slug"],
        })

    # Sort by next_run_at ascending
    result.sort(key=lambda x: x["next_run_at"] or "")
    return result


@router.get("/runs")
async def list_runs(
    org_id: str = Depends(get_org_id),
    limit: int = 100,
    pool: asyncpg.Pool = Depends(get_db_pool),
) -> list[dict]:
    """QHIST — return recent run history."""
    if not DB_URL:
        return []
    # pool injected via Depends(get_db_pool) — see signature
    rows = await pool.fetch("""
        SELECT r.run_id, r.agent_id, r.status, r.steps_ok,
               r.duration_ms, r.error_message, r.started_at, r.completed_at,
               r.transaction_ids,
               a.display_name, a.role, a.env_id,
               e.display_name AS env_name, e.slug AS env_slug
        FROM agent_runs r
        LEFT JOIN arena_agents a ON a.agent_id = r.agent_id AND a.org_id = $1
        LEFT JOIN environments  e ON e.env_id   = a.env_id
        WHERE r.org_id = $1
        ORDER BY r.started_at DESC
        LIMIT $2
    """, org_id, limit)

    result = []
    for r in rows:
        started = r["started_at"]
        txn_ids = r["transaction_ids"] or []
        duration = r["duration_ms"]
        duration_str = f"{duration / 1000:.1f}s" if duration else "—"

        result.append({
            "run_id":         r["run_id"],
            "agent_id":       r["agent_id"],
            "display_name":   r["display_name"] or r["agent_id"],
            "role":           r["role"] or "unknown",
            "status":         r["status"],
            "steps_ok":       r["steps_ok"] or 0,
            "duration_ms":    duration,
            "duration_str":   duration_str,
            "error_message":  r["error_message"],
            "started_at":     started.isoformat() if started else None,
            "started_short":  _short_dt(started.isoformat() if started else None),
            "transaction_id": txn_ids[0] if txn_ids else None,
            "env_id":         r["env_id"],
            "env_name":       r["env_name"],
            "env_slug":       r["env_slug"],
        })

    return result


@router.post("/schedules")
async def upsert_schedule(
    req: ScheduleRequest,
    org_id: str = Depends(get_org_id),
    pool: asyncpg.Pool = Depends(get_db_pool),
) -> dict:
    """Register or update an agent schedule."""
    if not DB_URL:
        raise HTTPException(500, "DB not configured")
    # pool injected via Depends(get_db_pool) — see signature
    await pool.execute("""
        INSERT INTO agent_schedules (agent_id, org_id, interval_value, interval_unit, target_id, status)
        VALUES ($1, $2, $3, $4, $5, 'active')
        ON CONFLICT (agent_id, org_id) DO UPDATE SET
            interval_value = $3,
            interval_unit  = $4,
            target_id      = $5,
            status         = 'active'
    """, req.agent_id, org_id, req.interval_value, req.interval_unit, req.target_id)
    return {"status": "ok", "agent_id": req.agent_id}


@router.post("/schedules/{agent_id}/pause")
async def pause_schedule(
    agent_id: str,
    org_id: str = Depends(get_org_id),
    pool: asyncpg.Pool = Depends(get_db_pool),
) -> dict:
    # pool injected via Depends(get_db_pool) — see signature
    await pool.execute(
        "UPDATE agent_schedules SET status='paused' WHERE agent_id=$1 AND org_id=$2",
        agent_id, org_id
    )
    return {"status": "paused", "agent_id": agent_id}


@router.post("/schedules/{agent_id}/resume")
async def resume_schedule(
    agent_id: str,
    org_id: str = Depends(get_org_id),
    pool: asyncpg.Pool = Depends(get_db_pool),
) -> dict:
    # pool injected via Depends(get_db_pool) — see signature
    await pool.execute(
        "UPDATE agent_schedules SET status='active' WHERE agent_id=$1 AND org_id=$2",
        agent_id, org_id
    )
    return {"status": "active", "agent_id": agent_id}


@router.post("/schedules/{agent_id}/run-now")
async def run_now(
    agent_id: str,
    org_id: str = Depends(get_org_id),
    pool: asyncpg.Pool = Depends(get_db_pool),
) -> dict:
    """Fire agent immediately regardless of schedule."""
    if not DB_URL:
        raise HTTPException(500, "DB not configured")
    # pool injected via Depends(get_db_pool) — see signature
    row = await pool.fetchrow("""
        SELECT a.role, a.env_id, e.targets AS env_targets
        FROM arena_agents a
        LEFT JOIN environments e ON e.env_id = a.env_id
        WHERE a.agent_id=$1 AND a.org_id=$2
    """, agent_id, org_id)
    if not row:
        raise HTTPException(404, f"Agent {agent_id} not found")

    target_url = _first_target_url(row["env_targets"])
    if not target_url:
        raise HTTPException(400, f"No target URL for env={row['env_id']}. Configure environments.targets[].url.")

    role = row["role"] or "benign"
    asyncio.create_task(_execute_agent(pool, agent_id, role, org_id, target_url))
    return {"status": "fired", "agent_id": agent_id}


@router.delete("/schedules/{agent_id}")
async def delete_schedule(
    agent_id: str,
    org_id: str = Depends(get_org_id),
    pool: asyncpg.Pool = Depends(get_db_pool),
) -> dict:
    # pool injected via Depends(get_db_pool) — see signature
    await pool.execute(
        "DELETE FROM agent_schedules WHERE agent_id=$1 AND org_id=$2",
        agent_id, org_id
    )
    return {"status": "deleted", "agent_id": agent_id}


@router.get("/status")
async def queue_status(
    org_id: str = Depends(get_org_id),
    pool: asyncpg.Pool = Depends(get_db_pool),
) -> dict:
    """Health/status of the scheduler."""
    if not DB_URL:
        return {"scheduler": "no-db", "running_jobs": 0}
    # pool injected via Depends(get_db_pool) — see signature
    active = await pool.fetchval(
        "SELECT COUNT(*) FROM agent_schedules WHERE org_id=$1 AND status='active'", org_id
    )
    return {
        "scheduler":    "running",
        "active_schedules": active,
        "running_jobs": len(_running_jobs),
        "running_agents": list(_running_jobs),
    }
