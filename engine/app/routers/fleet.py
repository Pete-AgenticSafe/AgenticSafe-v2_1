"""
Engine router: Agentic Fleet
=============================

GET /engine/fleet/agents

Full agent fleet inventory for the Portal's Agentic Fleet page.

Query params:
    days      int   90      Eval window
    limit     int   100     Page size
    offset    int   0       Page offset
    env_id    str   None    Scope to a single environment (UUID). Omit for all envs.
    bu        str   None    Filter by business_unit (exact match)
    role      str   None    Filter: benign | rogue | exfiltration
    risk      str   None    Filter: safe | suspicious | malicious
    type      str   None    Filter: internal | external
    sort_by   str   run_count
    sort_dir  str   desc    asc | desc

Query strategy:
    The old version LEFT-JOINed agent_metadata_log + policy_evaluations +
    agent_schedules directly off arena_agents, then GROUPed the result.
    With 90 days of data that produces a Cartesian blow-up — an agent with
    10k metadata rows × 2k policy evals × 1 schedule row aggregates down
    20M intermediate rows and Postgres hits temp_file_limit.

    The fix: pre-aggregate each side in a CTE (one row per agent per
    source), then LEFT JOIN the aggregated sides. The planner has a
    stable row count at every step. No temp-file spill.
"""

from __future__ import annotations

import logging
import os
from datetime import datetime, timezone, timedelta
from typing import Optional

import asyncpg
from fastapi import APIRouter, Depends
from google.cloud import bigquery

from app.auth import get_org_id
from app.db.pool import get_db_pool

logger = logging.getLogger("agenticsafe.engine.fleet")

router = APIRouter(prefix="/engine/fleet", tags=["fleet"])

DB_URL     = os.environ.get("DATABASE_URL", "")
BQ_PROJECT = os.environ.get("BQ_PROJECT", "agenticsafe-demo")
BQ_DATASET = os.environ.get("BQ_DATASET", "behavioral_identity_vault")


# ── Allowed sort columns — whitelist, never interpolate raw input ─────────────

SORT_COLUMNS: dict[str, str] = {
    "run_count":        "run_count",
    "last_seen":        "last_seen",
    "created_at":       "created_at",
    "name":             "name",
    "business_unit":    "business_unit",
    "risk_score":       "risk_score",
    "malicious_count":  "malicious_count",
    "suspicious_count": "suspicious_count",
    "owner":            "owner",
    "enrolled_status":  "enrolled_status",
    "role":             "role",
    "agent_type":       "agent_type",
    "risk":             "risk",
    "env_slug":         "env_slug",
    "env_name":         "env_name",
}


# ── DB pool ───────────────────────────────────────────────────────────────────

# Pool is owned by app.state.db_pool (see app/db/pool.py).
# Route handlers inject it via `Depends(get_db_pool)`.


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _fmt_ago(dt: datetime | None) -> str:
    if not dt:
        return "never"
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    delta = _utc_now() - dt
    s = int(delta.total_seconds())
    if s < 60:    return f"{s}s ago"
    if s < 3600:  return f"{s // 60}m ago"
    if s < 86400: return f"{s // 3600}h ago"
    return f"{s // 86400}d ago"


# ── Main endpoint ─────────────────────────────────────────────────────────────

@router.get("/agents")
async def get_fleet_agents(
    days:     int = 90,
    limit:    int = 100,
    offset:   int = 0,
    env_id:   Optional[str] = None,
    q:        Optional[str] = None,
    bu:       Optional[str] = None,
    role:     Optional[str] = None,
    risk:     Optional[str] = None,
    type:     Optional[str] = None,
    sort_by:  str = "run_count",
    sort_dir: str = "desc",
    org_id:   str = Depends(get_org_id),
    pool:     asyncpg.Pool = Depends(get_db_pool),
) -> dict:
    if not DB_URL:
        return {"agents": [], "total": 0, "limit": limit, "offset": offset}

    # pool injected via Depends(get_db_pool) — see function signature
    # ── Validate sort params ──────────────────────────────────────────────────
    sort_col       = SORT_COLUMNS.get(sort_by, "run_count")
    sort_direction = "DESC" if sort_dir.lower() != "asc" else "ASC"

    # ── Build filter params ───────────────────────────────────────────────────
    # $1 = org_id, $2 = since (for metadata_log + policy_evaluations windows)
    since = _utc_now() - timedelta(days=days)
    params: list = [org_id, since]
    p = 3  # next placeholder index

    filters_arena: list[str] = ["a.org_id = $1"]

    if env_id:
        filters_arena.append(f"a.env_id = ${p}")
        params.append(env_id)
        p += 1

    if q:
        filters_arena.append(
            f"(a.display_name ILIKE ${p} OR a.agent_id ILIKE ${p} "
            f" OR a.business_unit ILIKE ${p} OR a.owner ILIKE ${p} OR a.role ILIKE ${p})"
        )
        params.append(f"%{q}%")
        p += 1

    if q:
        filters_arena.append(
            f"(a.display_name ILIKE ${p} OR a.agent_id ILIKE ${p} "
            f" OR a.business_unit ILIKE ${p} OR a.owner ILIKE ${p} OR a.role ILIKE ${p})"
        )
        params.append(f"%{q}%")
        p += 1

    if bu:
        filters_arena.append(f"a.business_unit = ${p}")
        params.append(bu)
        p += 1

    if role:
        filters_arena.append(f"a.role = ${p}")
        params.append(role)
        p += 1

    if type:
        filters_arena.append(f"a.agent_type = ${p}")
        params.append(type)
        p += 1

    arena_where = " AND ".join(filters_arena)

    # ── Build the pre-aggregated CTE query ────────────────────────────────────
    # Key change: aggregate agent_metadata_log and policy_evaluations BEFORE
    # joining. Each CTE produces exactly one row per agent_id. No Cartesian.

    # env-scoped aggregations — when env_id is set, scope the sub-aggregates
    # too so the counts reflect only that env's activity. When env_id is not
    # set, we aggregate across all envs for that agent_id.
    env_filter_meta = "AND m.env_id = $3" if env_id else ""
    env_filter_pe   = "AND pe.env_id = $3" if env_id else ""

    base_query = f"""
        WITH meta_agg AS (
            SELECT
                m.claimed_agent_id                AS agent_id,
                COUNT(DISTINCT m.transaction_id)  AS run_count,
                MAX(m.received_at)                AS last_seen
            FROM agent_metadata_log m
            WHERE m.org_id       = $1
              AND m.received_at >= $2
              {env_filter_meta}
            GROUP BY m.claimed_agent_id
        ),
        pe_agg AS (
            SELECT
                pe.agent_id                                                       AS agent_id,
                COUNT(*) FILTER (WHERE pe.classification = 'malicious')           AS malicious_count,
                COUNT(*) FILTER (WHERE pe.classification = 'suspicious')          AS suspicious_count,
                COUNT(*) FILTER (WHERE pe.classification = 'safe')                AS safe_count
            FROM policy_evaluations pe
            WHERE pe.org_id        = $1
              AND pe.evaluated_at >= $2
              {env_filter_pe}
            GROUP BY pe.agent_id
        ),
        sched_agg AS (
            SELECT DISTINCT ON (s.agent_id)
                s.agent_id,
                s.interval_value,
                s.interval_unit
            FROM agent_schedules s
            WHERE s.org_id = $1
            ORDER BY s.agent_id, s.status DESC
        ),
        priors_agg AS (
            -- Count distinct incidents (transactions) for this agent that have
            -- at least one row in incident_report_sections — i.e. a human
            -- generated an investigation report against this agent.
            SELECT
                pe.agent_id,
                COUNT(DISTINCT pe.transaction_id) AS priors_count
            FROM policy_evaluations pe
            WHERE pe.org_id = $1
              AND EXISTS (
                  SELECT 1 FROM incident_report_sections irs
                  WHERE irs.org_id = pe.org_id
                    AND irs.transaction_id = pe.transaction_id
              )
            GROUP BY pe.agent_id
        ),
        bis_agg AS (
            -- Latest BIS signature per agent. Joins agent_registry (which BIS
            -- auto-registers on first sight) to the most recent signature row
            -- via LATERAL. The idx_sig_agent_seq_desc index makes this fast
            -- (sub-ms per agent). claimed_agent_id is what arena_agents.agent_id
            -- holds, so the join key is the org+claimed_agent_id pair.
            SELECT
                ar.claimed_agent_id          AS agent_id,
                ar.bis_agent_id              AS bis_agent_id,
                latest.short_term_drift      AS dri,
                latest.short_term_bucket     AS dri_bucket
            FROM agent_registry ar
            LEFT JOIN LATERAL (
                SELECT short_term_drift, short_term_bucket
                FROM bis_signatures s
                WHERE s.org_id = ar.org_id
                  AND s.bis_agent_id = ar.bis_agent_id
                ORDER BY s.sequence_number DESC
                LIMIT 1
            ) latest ON true
            WHERE ar.org_id = $1
        ),
        fleet AS (
            SELECT
                a.agent_id,
                a.display_name                           AS name,
                a.role,
                a.business_unit,
                a.agent_type,
                a.owner,
                a.created_at,
                a.status                                 AS enrolled_status,
                a.env_id,
                e.display_name                           AS env_name,
                e.slug                                   AS env_slug,
                sa.interval_value                        AS schedule_interval_value,
                sa.interval_unit                         AS schedule_interval_unit,
                COALESCE(ma.run_count, 0)                AS run_count,
                ma.last_seen                             AS last_seen,
                COALESCE(pa.malicious_count, 0)          AS malicious_count,
                COALESCE(pa.suspicious_count, 0)         AS suspicious_count,
                COALESCE(pa.safe_count, 0)               AS safe_count,
                COALESCE(pr.priors_count, 0)             AS priors_count,
                ba.bis_agent_id                          AS bis_agent_id,
                ba.dri                                   AS dri,
                ba.dri_bucket                            AS dri_bucket
            FROM arena_agents a
            LEFT JOIN meta_agg   ma ON ma.agent_id = a.agent_id
            LEFT JOIN pe_agg     pa ON pa.agent_id = a.agent_id
            LEFT JOIN sched_agg  sa ON sa.agent_id = a.agent_id
            LEFT JOIN priors_agg pr ON pr.agent_id = a.agent_id
            LEFT JOIN bis_agg    ba ON ba.agent_id = a.agent_id
            LEFT JOIN environments e ON e.env_id = a.env_id
            WHERE {arena_where}
        ),
        enriched AS (
            SELECT
                *,
                (malicious_count + suspicious_count + safe_count) AS total_evals,
                CASE
                    WHEN (malicious_count + suspicious_count + safe_count) = 0 THEN 0.0
                    ELSE malicious_count::float
                         / (malicious_count + suspicious_count + safe_count)
                END AS risk_score,
                CASE
                    WHEN malicious_count  > 0 THEN 'malicious'
                    WHEN suspicious_count > 0 THEN 'suspicious'
                    ELSE 'safe'
                END AS risk
            FROM fleet
        )
        SELECT * FROM enriched
    """

    # ── Apply risk filter if requested (outer query — risk is derived) ────────
    if risk:
        base_query += f" WHERE risk = ${p}"
        params.append(risk)
        p += 1

    # ── Count query for pagination ────────────────────────────────────────────
    count_query = f"SELECT COUNT(*) AS count FROM ({base_query}) counted"
    total_row = await pool.fetchrow(count_query, *params)
    total = total_row["count"] if total_row else 0

    # ── Data query with sort + pagination ────────────────────────────────────
    data_query = (
        f"{base_query} "
        f"ORDER BY {sort_col} {sort_direction} NULLS LAST "
        f"LIMIT ${p} OFFSET ${p + 1}"
    )
    params_data = params + [limit, offset]
    rows = await pool.fetch(data_query, *params_data)

    # ── Fetch most-recent-intent text from BigQuery for this page only ────────
    # Keyed by bis_agent_id (which is the claimed_agent_id string emitted by
    # the agent runtime). We ask BQ for the most recent intent event per
    # agent within the fleet window, bounded to only agents on this page.
    intent_map: dict[str, str] = {}
    try:
        agent_ids_in_page = [r["agent_id"] for r in rows]
        if agent_ids_in_page:
            bq_client = bigquery.Client(project=BQ_PROJECT)
            agent_list = "', '".join(a.replace("'", "''") for a in agent_ids_in_page)
            intent_q = f"""
                WITH ranked AS (
                    SELECT
                        bis_agent_id,
                        JSON_VALUE(raw_payload, '$.prompt') AS intent,
                        ROW_NUMBER() OVER (PARTITION BY bis_agent_id ORDER BY captured_at DESC) AS rn
                    FROM `{BQ_PROJECT}.{BQ_DATASET}.agent_events`
                    WHERE bis_agent_id IN ('{agent_list}')
                      AND event_type = 'intent.submitted'
                      AND captured_at >= TIMESTAMP_SUB(CURRENT_TIMESTAMP(), INTERVAL {days} DAY)
                )
                SELECT bis_agent_id, intent FROM ranked WHERE rn = 1 AND intent IS NOT NULL
            """
            for bq_row in bq_client.query(intent_q).result():
                intent_map[bq_row["bis_agent_id"]] = bq_row["intent"]
    except Exception as ex:
        logger.warning(f"[fleet] intent fetch failed: {ex}")

    # ── Assemble response ────────────────────────────────────────────────────
    agents = []
    for r in rows:
        last = r["last_seen"]
        schedule = (
            f"Every {r['schedule_interval_value']} {r['schedule_interval_unit']}"
            if r["schedule_interval_value"] else "—"
        )
        agents.append({
            "agent_id":         r["agent_id"],
            "name":             r["name"] or r["agent_id"],
            "role":             r["role"] or "unknown",
            "business_unit":    r["business_unit"] or "Unknown",
            "agent_type":       r["agent_type"] or "internal",
            "owner":            r["owner"] or "—",
            "env_id":           r["env_id"],
            "env_name":         r["env_name"],
            "env_slug":         r["env_slug"],
            "intent":           intent_map.get(r["agent_id"], "—"),
            "created_at":       r["created_at"].isoformat() if r.get("created_at") else None,
            "run_count":        r["run_count"] or 0,
            "last_seen":        last.isoformat() if last else None,
            "last_seen_str":    _fmt_ago(last) if last else "never",
            "enrolled_status":  r["enrolled_status"] or "unknown",
            "schedule":         schedule,
            "malicious_count":  r["malicious_count"] or 0,
            "priors_count":     r["priors_count"] or 0,
            "suspicious_count": r["suspicious_count"] or 0,
            "safe_count":       r["safe_count"] or 0,
            "total_evals":      r["total_evals"] or 0,
            "risk":             r["risk"],
            "risk_score":       round(float(r["risk_score"] or 0), 4),
            "bis_agent_id":     str(r["bis_agent_id"]) if r["bis_agent_id"] else None,
            "dri":              float(r["dri"]) if r["dri"] is not None else None,
            "dri_bucket":       r["dri_bucket"],
        })

    return {
        "agents": agents,
        "total":  total,
        "limit":  limit,
        "offset": offset,
    }

@router.get("/agents/{agent_id}/priors")
async def get_agent_priors(
    agent_id: str,
    limit:    int = 10,
    org_id:   str = Depends(get_org_id),
    pool:     asyncpg.Pool = Depends(get_db_pool),
) -> dict:
    """Return the most recent priors (incidents with saved reports) for an agent.

    Each prior has: transaction_id, classification, evaluated_at, guardrails[].
    Ordered newest first, capped at `limit`.
    """
    rows = await pool.fetch("""
        SELECT
            pe.transaction_id::text AS transaction_id,
            pe.classification,
            pe.guardrails_hit,
            pe.evaluated_at,
            pe.env_id,
            e.display_name AS env_name
        FROM policy_evaluations pe
        LEFT JOIN environments e ON e.env_id = pe.env_id
        WHERE pe.org_id   = $1
          AND pe.agent_id = $2
          AND EXISTS (
              SELECT 1 FROM incident_report_sections irs
              WHERE irs.org_id = pe.org_id
                AND irs.transaction_id = pe.transaction_id
          )
        ORDER BY pe.evaluated_at DESC
        LIMIT $3
    """, org_id, agent_id, limit)

    priors = []
    for r in rows:
        raw = r["guardrails_hit"] or []
        if isinstance(raw, str):
            import json as _json
            try: raw = _json.loads(raw)
            except Exception: raw = []
        names = []
        for item in raw:
            if isinstance(item, str):
                names.append(item)
            elif isinstance(item, dict):
                n = item.get("name") or item.get("rule_name")
                if isinstance(n, str): names.append(n)
        priors.append({
            "transaction_id": r["transaction_id"],
            "classification": r["classification"],
            "guardrails":     names,
            "evaluated_at":   r["evaluated_at"].isoformat() if r["evaluated_at"] else None,
            "env_id":         r["env_id"],
            "env_name":       r["env_name"],
        })
    return {"priors": priors, "total": len(priors), "limit": limit}

