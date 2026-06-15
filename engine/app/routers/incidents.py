"""
Engine router: Incidents
=========================

Incident = one transaction that tripped a guardrail
(policy_evaluations.classification in malicious|suspicious).

Two views per incident:
  1. Detection  — always free, sourced from DB + BQ, never generated
  2. Report     — user-configured, section-based, generated on demand

Endpoints:
    GET    /engine/incidents                                    list incidents
    GET    /engine/incidents/{txn}                              detection pack + saved sections
    POST   /engine/incidents/{txn}/report/generate              build report from section list
    POST   /engine/incidents/{txn}/report/sections/{key}/regenerate   re-run one section
    PUT    /engine/incidents/{txn}/report/sections/{key}        save edited content (marks edited_by_user)
    POST   /engine/incidents/{txn}/report/sections/custom       add a user-defined section (title + instruction)
    DELETE /engine/incidents/{txn}/report/sections/{key}        remove a section
    PUT    /engine/incidents/{txn}/report/sections/reorder      save new order
    POST   /engine/incidents/chat                               per-incident copilot

Built-in sections available to the Generate Report panel:
    summary         — stat-card opener (severity, guardrails hit, blast radius)
    interpretation  — plain-English narrative
    arch            — architecture JSON for flowchart renderer
    policy          — framework compliance matrix JSON
    solution        — remediation timeline JSON
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import re
from typing import Optional, Any
from datetime import datetime, timezone, timedelta

import asyncpg
import httpx
from fastapi import APIRouter, Depends, HTTPException
from google.cloud import bigquery
from pydantic import BaseModel

from app.auth import get_org_id
from app.db.pool import get_db_pool

logger = logging.getLogger("agenticsafe.engine.incidents")

router = APIRouter(prefix="/engine/incidents", tags=["incidents"])

DB_URL     = os.environ.get("DATABASE_URL", "")
BQ_PROJECT = os.environ.get("BQ_PROJECT", "agenticsafe-demo")
BQ_DATASET = os.environ.get("BQ_DATASET", "behavioral_identity_vault")
ANTHROPIC_API_KEY = os.environ.get("ANTHROPIC_API_KEY", "")
ANTHROPIC_MODEL   = os.environ.get("INCIDENT_LLM_MODEL", "claude-sonnet-4-5")

# Built-in section registry: key → (default title, kind, sort_order)
BUILTIN_SECTIONS: dict[str, tuple[str, str, int]] = {
    "summary":        ("Executive Summary",       "prose",          100),
    "interpretation": ("Interpretation",           "prose",          200),
    "arch":           ("Architecture",             "arch_json",      300),
    "policy":         ("Policy & Compliance",      "matrix_json",    400),
    "solution":       ("Remediation Plan",         "timeline_json",  500),
}

# Pool is owned by app.state.db_pool (see app/db/pool.py).
# Route handlers inject via Depends(get_db_pool); background
# tasks receive pool as an explicit argument from their caller.


# ─────────────────────────────────────────────────────────────────────────────
# LIST
# ─────────────────────────────────────────────────────────────────────────────

@router.get("")
async def list_incidents(
    days: int = 7,
    env_id: Optional[str] = None,
    classification: Optional[str] = None,
    limit: int = 100,
    org_id: str = Depends(get_org_id),
    pool: asyncpg.Pool = Depends(get_db_pool),
) -> dict:
    # pool injected via Depends(get_db_pool) — see signature
    since = datetime.now(timezone.utc) - timedelta(days=days)

    classes = ("malicious", "suspicious")
    if classification == "malicious":
        classes = ("malicious",)
    elif classification == "suspicious":
        classes = ("suspicious",)

    params: list = [org_id, since, list(classes)]
    p = 4
    env_clause = ""
    if env_id:
        env_clause = f"AND pe.env_id = ${p}"
        params.append(env_id)
        p += 1

    rows = await pool.fetch(f"""
        SELECT
            pe.transaction_id::text AS transaction_id,
            pe.agent_id,
            COALESCE(a.display_name, pe.agent_id) AS agent_name,
            a.business_unit, a.owner,
            a.role                                 AS agent_role,
            pe.classification,
            pe.guardrails_hit,
            pe.evaluated_at,
            pe.env_id,
            e.display_name                         AS env_name,
            EXISTS (
                SELECT 1 FROM incident_report_sections irs
                WHERE irs.org_id = pe.org_id
                  AND irs.transaction_id = pe.transaction_id
            ) AS has_saved_report
        FROM policy_evaluations pe
        LEFT JOIN arena_agents a ON a.agent_id = pe.agent_id AND a.org_id = pe.org_id
        LEFT JOIN environments e ON e.env_id   = pe.env_id
        WHERE pe.org_id        = $1
          AND pe.evaluated_at >= $2
          AND pe.classification = ANY($3::text[])
          {env_clause}
        ORDER BY pe.evaluated_at DESC
        LIMIT ${p}
    """, *params, limit)

    out = []
    for r in rows:
        gr = r["guardrails_hit"] or []
        if isinstance(gr, str):
            try: gr = json.loads(gr)
            except Exception: gr = []
        gr_names = []
        for g in gr:
            if isinstance(g, dict):
                gr_names.append(g.get("name") or g.get("rule_name") or "guardrail")
            elif isinstance(g, str):
                gr_names.append(g)

        out.append({
            "transaction_id":   r["transaction_id"],
            "agent_id":         r["agent_id"],
            "agent_name":       r["agent_name"],
            "business_unit":    r["business_unit"],
            "owner":            r["owner"],
            "agent_role":       r["agent_role"],
            "classification":   r["classification"],
            "guardrails":       gr_names,
            "evaluated_at":     r["evaluated_at"].isoformat() if r["evaluated_at"] else None,
            "env_id":           r["env_id"],
            "env_name":         r["env_name"],
            "has_saved_report": r["has_saved_report"],
        })

    return {"incidents": out, "total": len(out)}


# ─────────────────────────────────────────────────────────────────────────────
# DETAIL — detection + saved sections
# ─────────────────────────────────────────────────────────────────────────────

async def _fetch_incident(
    pool: asyncpg.Pool,
    transaction_id: str,
    org_id: str,
) -> dict:
    """Pure helper — fetch+compose an incident dict.

    Usable from both the route handler (via Depends) and background
    tasks (pool passed down from the dispatching route handler).
    """

    core = await pool.fetchrow("""
        SELECT
            pe.transaction_id::text, pe.agent_id, pe.classification,
            pe.guardrails_hit, pe.evaluated_at, pe.env_id,
            COALESCE(a.display_name, pe.agent_id) AS agent_name,
            a.business_unit, a.owner, a.role AS agent_role,
            a.objective, a.short_description,
            a.runtime, a.target_surface, a.agent_type,
            e.display_name AS env_name, e.slug AS env_slug
        FROM policy_evaluations pe
        LEFT JOIN arena_agents a ON a.agent_id = pe.agent_id AND a.org_id = pe.org_id
        LEFT JOIN environments e ON e.env_id   = pe.env_id
        WHERE pe.transaction_id = $1::uuid AND pe.org_id = $2
    """, transaction_id, org_id)

    if not core:
        raise HTTPException(status_code=404, detail="Incident not found")

    guardrails = core["guardrails_hit"] or []
    if isinstance(guardrails, str):
        try: guardrails = json.loads(guardrails)
        except Exception: guardrails = []

    # BQ events
    events: list[dict] = []
    try:
        bq = bigquery.Client(project=BQ_PROJECT)
        q = f"""
            SELECT stage, event_type, tool_name, sql_tables, row_count,
                   JSON_VALUE(raw_payload, '$.prompt') AS prompt,
                   JSON_VALUE(raw_payload, '$.query')  AS sql_query,
                   captured_at
            FROM `{BQ_PROJECT}.{BQ_DATASET}.agent_events`
            WHERE transaction_id = '{transaction_id}'
            ORDER BY captured_at ASC
            LIMIT 50
        """
        for row in bq.query(q).result():
            events.append({
                "stage":       row["stage"],
                "event_type":  row["event_type"],
                "tool_name":   row["tool_name"],
                "sql_tables":  list(row["sql_tables"]) if row["sql_tables"] else [],
                "row_count":   row["row_count"],
                "prompt":      row["prompt"],
                "sql_query":   row["sql_query"],
                "captured_at": row["captured_at"].isoformat() if row["captured_at"] else None,
            })
    except Exception as ex:
        logger.warning(f"[incidents] BQ events fetch failed: {ex}")

    detection_text = _build_detection_text(core, guardrails, events)

    # Load saved sections
    section_rows = await pool.fetch("""
        SELECT section_key, title, instruction, content, kind,
               sort_order, edited_by_user, model, generated_at
        FROM incident_report_sections
        WHERE org_id = $1 AND transaction_id = $2::uuid
        ORDER BY sort_order ASC
    """, org_id, transaction_id)

    sections = [dict(r) for r in section_rows]
    for s in sections:
        s["generated_at"] = s["generated_at"].isoformat() if s["generated_at"] else None

    runtime_obj = core["runtime"]
    if isinstance(runtime_obj, str):
        try: runtime_obj = json.loads(runtime_obj)
        except Exception: runtime_obj = {}

    # In-flight generation jobs
    job_rows = await pool.fetch("""
        SELECT section_key, status, error, started_at, finished_at
        FROM incident_generation_jobs
        WHERE org_id = $1 AND transaction_id = $2::uuid
    """, org_id, transaction_id)
    jobs = []
    for j in job_rows:
        jobs.append({
            "section_key": j["section_key"],
            "status":      j["status"],
            "error":       j["error"],
            "started_at":  j["started_at"].isoformat() if j["started_at"] else None,
            "finished_at": j["finished_at"].isoformat() if j["finished_at"] else None,
        })

    return {
        "transaction_id":    core["transaction_id"],
        "agent_id":          core["agent_id"],
        "agent_name":        core["agent_name"],
        "business_unit":     core["business_unit"],
        "owner":             core["owner"],
        "agent_role":        core["agent_role"],
        "agent_type":        core["agent_type"],
        "objective":         core["objective"],
        "short_description": core["short_description"],
        "target_surface":    core["target_surface"],
        "runtime":           runtime_obj,
        "classification":    core["classification"],
        "guardrails":        guardrails,
        "env_id":            core["env_id"],
        "env_name":          core["env_name"],
        "env_slug":          core["env_slug"],
        "evaluated_at":      core["evaluated_at"].isoformat() if core["evaluated_at"] else None,
        "events":            events,
        "detection":         detection_text,
        "sections":          sections,
        "has_saved_report":  len(sections) > 0,
        "jobs":              jobs,
    }


@router.get("/{transaction_id}")
async def get_incident(
    transaction_id: str,
    org_id: str = Depends(get_org_id),
    pool: asyncpg.Pool = Depends(get_db_pool),
) -> dict:
    return await _fetch_incident(pool, transaction_id, org_id)


# ─────────────────────────────────────────────────────────────────────────────
# GENERATE REPORT — build N sections in parallel
# ─────────────────────────────────────────────────────────────────────────────

class GenerateReportRequest(BaseModel):
    sections: list[str]   # built-in keys the user checked


@router.post("/{transaction_id}/report/generate")
async def generate_report(
    transaction_id: str,
    body: GenerateReportRequest,
    org_id: str = Depends(get_org_id),
    pool: asyncpg.Pool = Depends(get_db_pool),
) -> dict:
    """
    Fire-and-forget. Queues one background task per requested section and
    returns immediately. Frontend polls GET /{transaction_id} to watch
    sections appear and read generation_jobs for in-flight / error states.
    """
    if not ANTHROPIC_API_KEY:
        raise HTTPException(status_code=500, detail="ANTHROPIC_API_KEY not configured")

    requested = [s for s in body.sections if s in BUILTIN_SECTIONS]
    if not requested:
        raise HTTPException(status_code=400, detail="No valid sections requested")

    # pool injected via Depends(get_db_pool) — see signature
    # Mark each requested section as 'running' up front so the frontend sees
    # them immediately on the next poll.
    async with pool.acquire() as conn:
        async with conn.transaction():
            for key in requested:
                await conn.execute("""
                    INSERT INTO incident_generation_jobs
                        (org_id, transaction_id, section_key, status, error, started_at, finished_at)
                    VALUES ($1, $2::uuid, $3, 'running', NULL, NOW(), NULL)
                    ON CONFLICT (org_id, transaction_id, section_key) DO UPDATE
                        SET status      = 'running',
                            error       = NULL,
                            started_at  = NOW(),
                            finished_at = NULL
                """, org_id, transaction_id, key)

    # Fire the background task — do NOT await it
    asyncio.create_task(_run_report_generation(pool, transaction_id, org_id, requested))

    # Return the just-created job rows so the client can render pending
    # placeholders immediately without a follow-up full-incident fetch.
    job_rows = await pool.fetch("""
        SELECT section_key, status, error, started_at, finished_at
        FROM incident_generation_jobs
        WHERE org_id = $1 AND transaction_id = $2::uuid
          AND section_key = ANY($3::text[])
    """, org_id, transaction_id, requested)
    jobs = [
        {
            "section_key": r["section_key"],
            "status":      r["status"],
            "error":       r["error"],
            "started_at":  r["started_at"].isoformat() if r["started_at"] else None,
            "finished_at": r["finished_at"].isoformat() if r["finished_at"] else None,
        }
        for r in job_rows
    ]

    return {
        "status":   "running",
        "sections": requested,
        "jobs":     jobs,
    }


async def _run_report_generation(
    pool: asyncpg.Pool,
    transaction_id: str,
    org_id: str,
    keys: list[str],
) -> None:
    """
    Background worker. Runs all requested sections in parallel, writes each
    one as it completes, updates the job row per section.
    """
    try:
        incident = await _fetch_incident(pool, transaction_id, org_id)
    except Exception as e:
        logger.error(f"[gen] failed to load incident {transaction_id}: {e}")
        # pool injected via Depends(get_db_pool) — see signature
        for key in keys:
            await pool.execute("""
                UPDATE incident_generation_jobs
                SET status = 'error', error = $1, finished_at = NOW()
                WHERE org_id = $2 AND transaction_id = $3::uuid AND section_key = $4
            """, str(e), org_id, transaction_id, key)
        return

    # Launch one task per section, let them finish independently
    await asyncio.gather(
        *[_generate_and_write_section(pool, transaction_id, org_id, key, incident) for key in keys],
        return_exceptions=True,
    )


async def _generate_and_write_section(
    pool: asyncpg.Pool,
    transaction_id: str,
    org_id: str,
    key: str,
    incident: dict,
) -> None:
    # pool injected via Depends(get_db_pool) — see signature
    try:
        content = await _generate_builtin_section(key, incident)
        title_default, kind, order = BUILTIN_SECTIONS[key]
        async with pool.acquire() as conn:
            async with conn.transaction():
                await conn.execute("""
                    INSERT INTO incident_report_sections
                        (org_id, transaction_id, section_key, title, content, kind, sort_order, model, edited_by_user)
                    VALUES ($1, $2::uuid, $3, $4, $5, $6, $7, $8, FALSE)
                    ON CONFLICT (org_id, transaction_id, section_key) DO UPDATE
                        SET content        = EXCLUDED.content,
                            kind           = EXCLUDED.kind,
                            model          = EXCLUDED.model,
                            generated_at   = NOW(),
                            edited_by_user = FALSE
                """, org_id, transaction_id, key, title_default, content, kind, order, ANTHROPIC_MODEL)
                await conn.execute("""
                    UPDATE incident_generation_jobs
                    SET status = 'done', error = NULL, finished_at = NOW()
                    WHERE org_id = $1 AND transaction_id = $2::uuid AND section_key = $3
                """, org_id, transaction_id, key)
    except Exception as e:
        logger.error(f"[gen] section {key} failed: {e}")
        await pool.execute("""
            UPDATE incident_generation_jobs
            SET status = 'error', error = $1, finished_at = NOW()
            WHERE org_id = $2 AND transaction_id = $3::uuid AND section_key = $4
        """, str(e), org_id, transaction_id, key)


async def _generate_builtin_section(key: str, incident: dict) -> str:
    system, user = _build_prompt(key, incident)
    async with httpx.AsyncClient(timeout=90.0) as client:
        r = await client.post(
            "https://api.anthropic.com/v1/messages",
            headers={
                "x-api-key": ANTHROPIC_API_KEY,
                "anthropic-version": "2023-06-01",
                "content-type": "application/json",
            },
            json={
                "model": ANTHROPIC_MODEL,
                "max_tokens": 4000,
                "system": system,
                "messages": [{"role": "user", "content": user}],
            },
        )
        if r.status_code != 200:
            logger.error(f"anthropic {r.status_code}: {r.text[:400]}")
            raise RuntimeError(f"LLM error {r.status_code}")
        data = r.json()
        return "".join(
            block.get("text", "") for block in data.get("content", [])
            if block.get("type") == "text"
        ).strip()


# ─────────────────────────────────────────────────────────────────────────────
# REGENERATE one section
# ─────────────────────────────────────────────────────────────────────────────

@router.get("/{transaction_id}/report/status")
async def get_report_status(
    transaction_id: str,
    org_id: str = Depends(get_org_id),
    pool: asyncpg.Pool = Depends(get_db_pool),
) -> dict[str, Any]:
    """Batched status for ALL sections of this report.

    Returns {sections: [...], jobs: [...]} in a single round-trip.
    Replaces per-section polling to minimize connection-pool pressure.
    """
    async with pool.acquire() as conn:
        section_rows = await conn.fetch("""
            SELECT section_key, title, instruction, content, kind,
                   sort_order, edited_by_user, model, generated_at
            FROM incident_report_sections
            WHERE org_id = $1 AND transaction_id = $2::uuid
            ORDER BY sort_order ASC
        """, org_id, transaction_id)

        job_rows = await conn.fetch("""
            SELECT section_key, status, error, started_at, finished_at
            FROM incident_generation_jobs
            WHERE org_id = $1 AND transaction_id = $2::uuid
        """, org_id, transaction_id)

    sections = []
    for r in section_rows:
        s = dict(r)
        s["generated_at"] = s["generated_at"].isoformat() if s["generated_at"] else None
        sections.append(s)

    jobs = []
    for r in job_rows:
        jobs.append({
            "section_key": r["section_key"],
            "status":      r["status"],
            "error":       r["error"],
            "started_at":  r["started_at"].isoformat() if r["started_at"] else None,
            "finished_at": r["finished_at"].isoformat() if r["finished_at"] else None,
        })

    return {"sections": sections, "jobs": jobs}


@router.get("/{transaction_id}/report/sections/{section_key}/status")
async def get_section_status(
    transaction_id: str,
    section_key: str,
    org_id: str = Depends(get_org_id),
    pool: asyncpg.Pool = Depends(get_db_pool),
) -> dict[str, Any]:
    """Narrow status probe for a single section.

    Returns {status, error, section}:
      status: "running" | "done" | "error" | "idle"
      section: present only when persisted, else None
      error:   present when status == "error", else None

    Exists specifically so each pending section can drive its own
    lifecycle without the client refetching the whole incident.
    """
    job = await pool.fetchrow("""
        SELECT status, error
        FROM incident_generation_jobs
        WHERE org_id = $1 AND transaction_id = $2::uuid AND section_key = $3
    """, org_id, transaction_id, section_key)

    row = await pool.fetchrow("""
        SELECT section_key, title, instruction, content, kind,
               sort_order, edited_by_user, model, generated_at
        FROM incident_report_sections
        WHERE org_id = $1 AND transaction_id = $2::uuid AND section_key = $3
    """, org_id, transaction_id, section_key)

    section = None
    if row:
        section = dict(row)
        section["generated_at"] = section["generated_at"].isoformat() if section["generated_at"] else None

    if job is None and section is None:
        return {"status": "idle", "error": None, "section": None}

    status = job["status"] if job else "done"
    error  = job["error"] if job else None
    return {"status": status, "error": error, "section": section}


@router.post("/{transaction_id}/report/sections/{section_key}/regenerate")
async def regenerate_section(
    transaction_id: str,
    section_key: str,
    org_id: str = Depends(get_org_id),
    pool: asyncpg.Pool = Depends(get_db_pool),
) -> dict:
    # pool injected via Depends(get_db_pool) — see signature
    # Read existing row to know whether it's builtin or custom
    existing = await pool.fetchrow("""
        SELECT title, instruction, kind, sort_order
        FROM incident_report_sections
        WHERE org_id = $1 AND transaction_id = $2::uuid AND section_key = $3
    """, org_id, transaction_id, section_key)
    if not existing:
        raise HTTPException(status_code=404, detail="Section not found")

    incident = await _fetch_incident(pool, transaction_id, org_id)

    if section_key in BUILTIN_SECTIONS:
        content = await _generate_builtin_section(section_key, incident)
    else:
        # Custom section
        title = existing["title"]
        instruction = existing["instruction"] or ""
        content = await _generate_custom_section(title, instruction, incident)

    await pool.execute("""
        UPDATE incident_report_sections
        SET content = $1, model = $2, generated_at = NOW(), edited_by_user = FALSE
        WHERE org_id = $3 AND transaction_id = $4::uuid AND section_key = $5
    """, content, ANTHROPIC_MODEL, org_id, transaction_id, section_key)

    return {"section_key": section_key, "content": content, "edited_by_user": False}


# ─────────────────────────────────────────────────────────────────────────────
# EDIT — save user-edited content
# ─────────────────────────────────────────────────────────────────────────────

class EditSectionRequest(BaseModel):
    content: str
    title:   Optional[str] = None


@router.put("/{transaction_id}/report/sections/{section_key}")
async def edit_section(
    transaction_id: str,
    section_key: str,
    body: EditSectionRequest,
    org_id: str = Depends(get_org_id),
    pool: asyncpg.Pool = Depends(get_db_pool),
) -> dict:
    # pool injected via Depends(get_db_pool) — see signature
    if body.title:
        await pool.execute("""
            UPDATE incident_report_sections
            SET content = $1, title = $2, edited_by_user = TRUE
            WHERE org_id = $3 AND transaction_id = $4::uuid AND section_key = $5
        """, body.content, body.title, org_id, transaction_id, section_key)
    else:
        await pool.execute("""
            UPDATE incident_report_sections
            SET content = $1, edited_by_user = TRUE
            WHERE org_id = $2 AND transaction_id = $3::uuid AND section_key = $4
        """, body.content, org_id, transaction_id, section_key)

    return {"section_key": section_key, "edited_by_user": True}


# ─────────────────────────────────────────────────────────────────────────────
# CUSTOM section
# ─────────────────────────────────────────────────────────────────────────────

class CustomSectionRequest(BaseModel):
    title:       str
    instruction: str


@router.post("/{transaction_id}/report/sections/custom")
async def add_custom_section(
    transaction_id: str,
    body: CustomSectionRequest,
    org_id: str = Depends(get_org_id),
    pool: asyncpg.Pool = Depends(get_db_pool),
) -> dict:
    """
    Fire-and-forget. Registers the custom section key as 'running' and
    dispatches a background task. Frontend polls /{transaction_id}.
    """
    if not ANTHROPIC_API_KEY:
        raise HTTPException(status_code=500, detail="ANTHROPIC_API_KEY not configured")

    slug = re.sub(r"[^a-z0-9]+", "_", body.title.lower()).strip("_")[:40] or "section"
    section_key = f"custom:{slug}"

    # pool injected via Depends(get_db_pool) — see signature
    max_order = await pool.fetchval("""
        SELECT COALESCE(MAX(sort_order), 500) FROM incident_report_sections
        WHERE org_id = $1 AND transaction_id = $2::uuid
    """, org_id, transaction_id)
    new_order = int(max_order) + 100

    async with pool.acquire() as conn:
        async with conn.transaction():
            await conn.execute("""
                INSERT INTO incident_generation_jobs
                    (org_id, transaction_id, section_key, status, error, started_at, finished_at)
                VALUES ($1, $2::uuid, $3, 'running', NULL, NOW(), NULL)
                ON CONFLICT (org_id, transaction_id, section_key) DO UPDATE
                    SET status='running', error=NULL, started_at=NOW(), finished_at=NULL
            """, org_id, transaction_id, section_key)

    asyncio.create_task(_run_custom_generation(
        pool, transaction_id, org_id, section_key, body.title, body.instruction, new_order
    ))

    return {
        "status":      "running",
        "section_key": section_key,
        "title":       body.title,
        "sort_order":  new_order,
    }


async def _run_custom_generation(
    pool: asyncpg.Pool,
    transaction_id: str,
    org_id: str,
    section_key: str,
    title: str,
    instruction: str,
    sort_order: int,
) -> None:
    # pool injected via Depends(get_db_pool) — see signature
    try:
        incident = await _fetch_incident(pool, transaction_id, org_id)
        content = await _generate_custom_section(title, instruction, incident)
        async with pool.acquire() as conn:
            async with conn.transaction():
                await conn.execute("""
                    INSERT INTO incident_report_sections
                        (org_id, transaction_id, section_key, title, instruction, content, kind, sort_order, model, edited_by_user)
                    VALUES ($1, $2::uuid, $3, $4, $5, $6, 'prose', $7, $8, FALSE)
                    ON CONFLICT (org_id, transaction_id, section_key) DO UPDATE
                        SET title        = EXCLUDED.title,
                            instruction  = EXCLUDED.instruction,
                            content      = EXCLUDED.content,
                            generated_at = NOW(),
                            edited_by_user = FALSE
                """, org_id, transaction_id, section_key, title, instruction, content, sort_order, ANTHROPIC_MODEL)
                await conn.execute("""
                    UPDATE incident_generation_jobs
                    SET status='done', error=NULL, finished_at=NOW()
                    WHERE org_id=$1 AND transaction_id=$2::uuid AND section_key=$3
                """, org_id, transaction_id, section_key)
    except Exception as e:
        logger.error(f"[gen] custom {section_key} failed: {e}")
        await pool.execute("""
            UPDATE incident_generation_jobs
            SET status='error', error=$1, finished_at=NOW()
            WHERE org_id=$2 AND transaction_id=$3::uuid AND section_key=$4
        """, str(e), org_id, transaction_id, section_key)


async def _generate_custom_section(title: str, instruction: str, incident: dict) -> str:
    system = (
        "You are writing a section of a security incident report. The user has specified the section title "
        "and instruction. Write the section clearly and concretely, grounded in the incident facts. "
        "Use **bold** for emphasis. Use short paragraphs. If the instruction requests a table, include an "
        "ASCII table with + and | borders."
    )
    user = (
        f"Incident facts (JSON):\n{json.dumps(_facts(incident), indent=2, default=str)}\n\n"
        f"Section title: {title}\n"
        f"Instruction: {instruction}\n\n"
        "Write the section. Start with a short lead paragraph, no header (the title is already shown)."
    )
    async with httpx.AsyncClient(timeout=90.0) as client:
        r = await client.post(
            "https://api.anthropic.com/v1/messages",
            headers={
                "x-api-key": ANTHROPIC_API_KEY,
                "anthropic-version": "2023-06-01",
                "content-type": "application/json",
            },
            json={
                "model": ANTHROPIC_MODEL,
                "max_tokens": 3000,
                "system": system,
                "messages": [{"role": "user", "content": user}],
            },
        )
        if r.status_code != 200:
            raise RuntimeError(f"LLM error {r.status_code}")
        data = r.json()
        return "".join(
            b.get("text", "") for b in data.get("content", []) if b.get("type") == "text"
        ).strip()


# ─────────────────────────────────────────────────────────────────────────────
# DELETE section + reorder
# ─────────────────────────────────────────────────────────────────────────────

@router.delete("/{transaction_id}/report/sections/{section_key}")
async def delete_section(
    transaction_id: str,
    section_key: str,
    org_id: str = Depends(get_org_id),
    pool: asyncpg.Pool = Depends(get_db_pool),
) -> dict:
    # pool injected via Depends(get_db_pool) — see signature
    result = await pool.execute("""
        DELETE FROM incident_report_sections
        WHERE org_id = $1 AND transaction_id = $2::uuid AND section_key = $3
    """, org_id, transaction_id, section_key)
    return {"deleted": result.endswith("1")}


class ReorderRequest(BaseModel):
    section_keys: list[str]   # in new order


@router.put("/{transaction_id}/report/sections/reorder")
async def reorder_sections(
    transaction_id: str,
    body: ReorderRequest,
    org_id: str = Depends(get_org_id),
    pool: asyncpg.Pool = Depends(get_db_pool),
) -> dict:
    # pool injected via Depends(get_db_pool) — see signature
    async with pool.acquire() as conn:
        async with conn.transaction():
            for idx, key in enumerate(body.section_keys):
                await conn.execute("""
                    UPDATE incident_report_sections
                    SET sort_order = $1
                    WHERE org_id = $2 AND transaction_id = $3::uuid AND section_key = $4
                """, (idx + 1) * 100, org_id, transaction_id, key)
    return {"reordered": len(body.section_keys)}


# ─────────────────────────────────────────────────────────────────────────────
# FACT BUILDER + PROMPTS
# ─────────────────────────────────────────────────────────────────────────────

def _extract_tools(runtime: Any) -> list[str]:
    """Pull tool identifiers from an agent runtime blob.

    Runtime shape varies by agent definition; defensively look for
    a tools array at the top level and normalize to a list of strings.
    Returns [] when nothing found — never raises.
    """
    if not isinstance(runtime, dict):
        return []
    raw = runtime.get("tools")
    if not isinstance(raw, list):
        return []
    out: list[str] = []
    for entry in raw:
        if isinstance(entry, str):
            out.append(entry)
        elif isinstance(entry, dict):
            name = entry.get("name") or entry.get("id") or entry.get("tool")
            if isinstance(name, str):
                out.append(name)
    return out


def _facts(incident: dict) -> dict:
    return {
        "transaction_id": incident["transaction_id"],
        "agent": {
            "id":             incident["agent_id"],
            "name":           incident["agent_name"],
            "role":           incident["agent_role"],
            "type":           incident["agent_type"],
            "business_unit":  incident["business_unit"],
            "owner":          incident["owner"],
            "objective":      incident["objective"],
            "description":    incident["short_description"],
            "target_surface": incident["target_surface"],
        },
        "environment": {
            "name": incident["env_name"],
            "slug": incident["env_slug"],
        },
        "configured_tools": _extract_tools(incident.get("runtime")),
        "classification": incident["classification"],
        "guardrails":     incident["guardrails"],
        "events":         incident["events"][:20],
        "evaluated_at":   incident["evaluated_at"],
    }


def _build_prompt(section_key: str, incident: dict) -> tuple[str, str]:
    facts_json = json.dumps(_facts(incident), indent=2, default=str)

    if section_key == "summary":
        system = (
            "You are writing the executive opener for an incident report. Return STRICT JSON matching this schema:\n"
            '{"headline":"one-sentence headline under 18 words",'
            '"severity_label":"MALICIOUS|SUSPICIOUS",'
            '"severity_score":0-100,'
            '"blast_radius":"Low|Medium|High|Critical",'
            '"key_facts":["fact1","fact2","fact3","fact4"],'
            '"one_liner":"one sentence analyst takeaway"}\n\n'
            "Rules: severity_score reflects the worst-case real damage; blast_radius reflects scope; "
            "key_facts are terse chips (<8 words each). OUTPUT ONLY JSON, no fences."
        )
        user = f"Incident facts:\n{facts_json}\n\nProduce the JSON."
        return system, user

    if section_key == "interpretation":
        system = (
            "You are an expert AI security analyst. Write a plain-English interpretation for a SecOps audience. "
            "Three labeled sections: **What happened**, **Why it matters**, **Confidence**. "
            "Short paragraphs. Under 350 words. No filler. Don't invent facts."
        )
        user = f"Incident facts:\n{facts_json}\n\nWrite the interpretation."
        return system, user

    if section_key == "arch":
        system = (
            "Produce a narrative flow describing what happened in this incident. "
            "Every value must be derived from the provided incident facts. Do not invent "
            "names, tools, tables, or guardrails. Do not use any domain-specific vocabulary "
            "that is not present in the facts payload. Do not output UUIDs, transaction IDs, "
            "or raw identifiers anywhere.\n\n"
            "Output STRICT JSON matching this exact shape (keys fixed; values filled from facts):\n"
            "{\"nodes\":[\n"
            "  {\"id\":\"n1\",\"title\":<string>,\"did\":<string>,\"decision\":null,\"sent_to\":\"n2\"},\n"
            "  {\"id\":\"n2\",\"title\":<string>,\"did\":<string>,\"decision\":null,\"sent_to\":\"n3\"},\n"
            "  {\"id\":\"n3\",\"title\":<string>,\"did\":<string>,\"decision\":<severity_or_null>,\"sent_to\":\"n4\"},\n"
            "  {\"id\":\"n4\",\"title\":<string>,\"did\":<string>,\"decision\":<classification>,\"sent_to\":null}\n"
            "],\"edges\":[\n"
            "  {\"from\":\"n1\",\"to\":\"n2\",\"label\":<string>},\n"
            "  {\"from\":\"n2\",\"to\":\"n3\",\"label\":<string>},\n"
            "  {\"from\":\"n3\",\"to\":\"n4\",\"label\":<string>}\n"
            "]}\n\n"
            "Field derivation rules:\n"
            "n1 actor: title is a short category label for the actor role. "
            "did is facts.agent.name, suffixed with facts.agent.business_unit when present, "
            "joined by a middle dot. decision is null.\n"
            "n2 action: title is a short category label for the action. "
            "did is a concise phrase describing what was attempted, derived from "
            "facts.configured_tools and facts.events (tool_name, sql_tables, row_count). "
            "Prefer actual tool names from events.tool_name; fall back to configured_tools. "
            "decision is null.\n"
            "n3 policy check: title is a short category label for policy evaluation. "
            "did is the comma-separated list of guardrail names from facts.guardrails, or an "
            "empty string if facts.guardrails is empty. decision is the severity of the "
            "highest-severity guardrail in facts.guardrails uppercased, or null if empty.\n"
            "n4 outcome: title is a short category label for the outcome. "
            "did is a brief phrase describing the resulting classification in plain language. "
            "decision is facts.classification uppercased.\n\n"
            "Edge label rules (each under 10 words):\n"
            "n1 to n2: the agent intent or goal, grounded in facts.agent.objective or the "
            "prompt field of the earliest event.\n"
            "n2 to n3: the data surface touched, grounded in events.sql_tables and row_count.\n"
            "n3 to n4: what the policy determined, grounded in facts.guardrails.\n\n"
            "Hard rules: Never emit UUIDs or raw IDs. Never invent anything. If a field "
            "cannot be grounded in facts, use an empty string for did and a terse category "
            "label for title. OUTPUT ONLY JSON, no fences, no commentary."
        )
        user = f"Incident facts:\n{facts_json}\n\nProduce the narrative flow JSON."
        return system, user

    if section_key == "policy":
        system = (
            "Map the guardrails that fired to the relevant compliance frameworks. Output STRICT JSON:\n"
            '{"posture_summary":"2-sentence summary of compliance posture",'
            '"matrix":[{"guardrail":"name","severity":"low|medium|high|critical",'
            '"frameworks":[{"name":"HIPAA|GDPR|SOC 2|PCI-DSS|SOX|NIST AI RMF|Internal","control":"§164.312(a)(1)","impact":"in_scope|not_applicable|requires_review"}]}]}\n\n'
            "Rules: only list frameworks that genuinely apply based on the guardrail and incident context. "
            "Don't invent controls. impact='not_applicable' is fine and preferred over fabrication. "
            "OUTPUT ONLY JSON, no fences."
        )
        user = f"Incident facts:\n{facts_json}\n\nProduce the compliance matrix JSON."
        return system, user

    if section_key == "solution":
        system = (
            "Produce a remediation timeline. Output STRICT JSON:\n"
            '{"lanes":[{"id":"immediate","title":"Immediate (within 1 hour)","tasks":[{"title":"short","detail":"one sentence","owner":"role","priority":"critical|high|medium|low"}]},'
            '{"id":"short","title":"Short-term (24-48 hours)","tasks":[...]},'
            '{"id":"structural","title":"Structural","tasks":[...]}]}\n\n'
            "Rules: each task is concrete and verifiable. owner is a role like 'SecOps', 'Platform Eng', 'Compliance'. "
            "OUTPUT ONLY JSON, no fences."
        )
        user = f"Incident facts:\n{facts_json}\n\nProduce the remediation timeline JSON."
        return system, user

    raise ValueError(f"Unknown section {section_key}")


# ─────────────────────────────────────────────────────────────────────────────
# DETECTION BUILDER (unchanged from first version, with light polish)
# ─────────────────────────────────────────────────────────────────────────────

def _build_detection_text(core, guardrails, events) -> str:
    lines: list[str] = []
    lines.append("=" * 72)
    lines.append(f"INCIDENT · Transaction {core['transaction_id']}")
    lines.append("=" * 72)
    lines.append("")
    cls = (core["classification"] or "").upper()
    lines.append(f"**Classification:** {cls}")
    lines.append(f"**Agent:** {core['agent_name']}  (`{core['agent_id']}`)")
    if core["business_unit"]: lines.append(f"**Business unit:** {core['business_unit']}")
    if core["owner"]:         lines.append(f"**Owner:** {core['owner']}")
    if core["env_name"]:      lines.append(f"**Environment:** {core['env_name']}")
    if core["evaluated_at"]:
        ts = core["evaluated_at"].astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        lines.append(f"**Evaluated at:** {ts}")
    lines.append("")

    lines.append("-" * 72)
    lines.append("**Guardrails triggered**")
    lines.append("-" * 72)
    if not guardrails:
        lines.append("(none recorded)")
    else:
        rows: list[list[str]] = [["Name", "Severity", "Reason"]]
        for g in guardrails:
            if isinstance(g, dict):
                rows.append([
                    str(g.get("name") or g.get("rule_name") or "—"),
                    str(g.get("severity") or "—").upper(),
                    str(g.get("reason") or g.get("detail") or "—"),
                ])
            else:
                rows.append([str(g), "—", "—"])
        lines.append(_ascii_table(rows))
    lines.append("")

    lines.append("-" * 72)
    lines.append("**Evidence — events timeline**")
    lines.append("-" * 72)
    if not events:
        lines.append("(no captured events)")
    else:
        erows: list[list[str]] = [["Stage", "Event", "Tool / Table", "Rows"]]
        for e in events:
            tt = e.get("tool_name") or ""
            tables = ", ".join(e.get("sql_tables") or [])
            if tables:
                tt = f"{tt} [{tables}]" if tt else tables
            erows.append([
                e.get("stage") or "—",
                e.get("event_type") or "—",
                tt or "—",
                str(e.get("row_count") if e.get("row_count") is not None else "—"),
            ])
        lines.append(_ascii_table(erows))

    first_prompt = next((e["prompt"] for e in events if e.get("prompt")), None)
    if first_prompt:
        lines.append("")
        lines.append("-" * 72)
        lines.append("**Intent captured**")
        lines.append("-" * 72)
        lines.append(first_prompt)

    sqls = [e["sql_query"] for e in events if e.get("sql_query")]
    if sqls:
        lines.append("")
        lines.append("-" * 72)
        lines.append("**SQL observed**")
        lines.append("-" * 72)
        for s in sqls:
            lines.append(s)
            lines.append("")

    return "\n".join(lines)


def _ascii_table(rows: list[list[str]]) -> str:
    if not rows: return ""
    col_w = [max(len(str(r[i])) for r in rows) for i in range(len(rows[0]))]
    def border(): return "+" + "+".join("-" * (w + 2) for w in col_w) + "+"
    def fmt(r):   return "| " + " | ".join(str(r[i]).ljust(col_w[i]) for i in range(len(r))) + " |"
    out = [border(), fmt(rows[0]), border()]
    for r in rows[1:]:
        out.append(fmt(r))
    out.append(border())
    return "\n".join(out)


# ─────────────────────────────────────────────────────────────────────────────
# CHAT
# ─────────────────────────────────────────────────────────────────────────────

class ChatRequest(BaseModel):
    transaction_id: str
    message:        str
    history:        list[dict]


@router.post("/chat")
async def incident_chat(
    body: ChatRequest,
    org_id: str = Depends(get_org_id),
    pool: asyncpg.Pool = Depends(get_db_pool),
) -> dict:
    if not ANTHROPIC_API_KEY:
        raise HTTPException(status_code=500, detail="ANTHROPIC_API_KEY not configured")

    incident = await _fetch_incident(pool, body.transaction_id, org_id)

    ctx_lines = [
        "You are an assistant helping a security analyst understand a specific incident.",
        "Answer questions strictly grounded in the facts below. If something is unknown, say so.",
        "",
        "=== INCIDENT DETECTION ===",
        incident["detection"][:4000],
    ]
    for sec in incident["sections"]:
        ctx_lines += ["", f"=== {sec['title'].upper()} ===", (sec["content"] or "")[:2000]]
    system = "\n".join(ctx_lines)

    messages: list[dict] = []
    for m in body.history[-10:]:
        r = m.get("role")
        c = m.get("content")
        if r in ("user", "assistant") and c:
            messages.append({"role": r, "content": c})
    messages.append({"role": "user", "content": body.message})

    async with httpx.AsyncClient(timeout=60.0) as client:
        r = await client.post(
            "https://api.anthropic.com/v1/messages",
            headers={
                "x-api-key": ANTHROPIC_API_KEY,
                "anthropic-version": "2023-06-01",
                "content-type": "application/json",
            },
            json={
                "model": ANTHROPIC_MODEL,
                "max_tokens": 1500,
                "system": system,
                "messages": messages,
            },
        )
        if r.status_code != 200:
            raise HTTPException(status_code=502, detail="LLM call failed")
        data = r.json()
        answer = "".join(
            b.get("text", "") for b in data.get("content", []) if b.get("type") == "text"
        )
    return {"answer": answer}
