"""
BIS v2 — HTTP router

Wraps the BIS engine modules (store, drift, baseline, evidence) into
HTTP endpoints. Three classes of caller:

  - Capture service (real-time event ingest, OIDC-authenticated as
    service account; reads X-Org-ID header)
  - Cloud Scheduler (catchup tick + class-baseline recompute, OIDC-
    authenticated; reads X-Org-ID header)
  - Portal frontend (drift queries, baseline operator actions, evidence
    integrity, lineage; goes through portal backend proxy with Auth0
    session; uses Depends(get_org_id))

Auth pattern (matches existing conventions in simulation.py, learning.py,
command.py):
  - Tick / ingest endpoints: read X-Org-ID header directly. The caller
    is a service account, not an Auth0 user, so get_org_id can't apply.
  - User-facing endpoints: Depends(get_org_id) handles Auth0 token
    validation and org extraction.

Logger naming follows the explicit-dotted-name convention used across
the engine — "agenticsafe.engine.bis", not __name__. The hierarchy
propagates from "agenticsafe.engine".
"""

from __future__ import annotations

import json
import logging
import os
import uuid
from datetime import datetime, timezone
from typing import Any, Optional

import asyncpg
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field

from app.auth import get_org_id
from app.db.pool import get_db_pool

# BIS engine helpers
from app.bis import baseline as baseline_module
from app.bis import constants
from app.bis import drift as drift_module
from app.bis import evidence as evidence_module
from app.bis import store as store_module


logger = logging.getLogger("agenticsafe.engine.bis")

router = APIRouter(prefix="/engine/bis", tags=["bis"])


# Environment configuration. BQ_PROJECT and BQ_DATASET match the existing
# convention from fleet.py / simulation.py / command.py.
BQ_PROJECT = os.getenv("BQ_PROJECT", "agenticsafe-demo")
BQ_DATASET = os.getenv("BQ_DATASET", "behavioral_identity_vault")


# ---------------------------------------------------------------------------
# Request bodies
# ---------------------------------------------------------------------------


class IngestRequest(BaseModel):
    """Real-time event ingestion payload sent by Capture's fire-and-forget.

    event_id is the unique identifier already assigned by Capture; it
    matches the bigquery agent_events.event_id and serves as the
    bis_event_buffer primary key for natural deduplication.
    """
    event_id: str = Field(..., min_length=1)
    claimed_agent_id: str = Field(..., min_length=1)
    env_id: Optional[str] = None
    event_data: dict = Field(default_factory=dict)
    first_seen_event_id: Optional[str] = None


class TickRequest(BaseModel):
    """Catchup tick request from Cloud Scheduler. env_id may be omitted
    to scan all envs for an org (less common; per-env scheduler jobs
    are the typical pattern)."""
    env_id: Optional[str] = None
    vocabulary_version: str = constants.INITIAL_VOCABULARY_VERSION


class BackfillRequest(BaseModel):
    """Body for POST /engine/bis/backfill.

    Backfill is a deliberate, operator-initiated replay of BigQuery
    agent_events into BIS. Unlike /tick (which has a 15-minute bootstrap
    clamp to protect against drowning), backfill bypasses the clamp and
    processes events from the supplied timestamp forward.

    The endpoint loops run_catchup_tick internally until BQ is exhausted,
    creating one bis_runs record per inner iteration plus one parent
    backfill record. Idempotent: events already turned into signatures
    dedupe at signature insert.
    """
    env_id: Optional[str] = None
    from_timestamp_ms: int                 # bypass bootstrap clamp; use this as floor
    vocabulary_version: str = constants.INITIAL_VOCABULARY_VERSION
    max_iterations: int = 50               # safety cap; row_cap=5000 × 50 = 250K events


class MidTermDriftRequest(BaseModel):
    """Operator-supplied range drift query from the Behavior page."""
    early_seq_start: int
    early_seq_end: int
    late_seq_start: int
    late_seq_end: int
    vocabulary_version: str = constants.INITIAL_VOCABULARY_VERSION
    top_n: int = 10


class RangeDriftRequest(BaseModel):
    """Brush-selected range drift from the Behavior page Range Identity card.

    Operator drags a brush selection on the Lineage Timeline; the timeline's
    midpoint splits the selection into two ranges. K caps the centroid input
    via even sampling so the comparison stays representational regardless of
    range width.

    1-indexed sequence numbers — matches the lineage display.
    """
    bis_agent_id: str = Field(..., min_length=1)
    from_index_start: int = Field(..., ge=1)
    from_index_end: int = Field(..., ge=1)
    to_index_start: int = Field(..., ge=1)
    to_index_end: int = Field(..., ge=1)
    k: int = Field(default=5, ge=1, le=100)
    vocabulary_version: str = constants.INITIAL_VOCABULARY_VERSION


class EnrollBaselineRequest(BaseModel):
    source_signature_id: str = Field(..., min_length=1)
    enrolled_by: str = Field(..., min_length=1)


class RotateBaselineRequest(BaseModel):
    source_signature_id: str = Field(..., min_length=1)
    enrolled_by: str = Field(..., min_length=1)


class RecomputeClassBaselinesRequest(BaseModel):
    vocabulary_version: str = constants.INITIAL_VOCABULARY_VERSION


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _read_org_id_header(request: Request) -> str:
    """Service-account callers (Capture, Cloud Scheduler) authenticate
    via OIDC token but don't carry an Auth0 session, so get_org_id
    can't apply. They pass org context through the X-Org-ID header.

    Matches the pattern in simulation.py, learning.py, command.py.
    """
    org_id = request.headers.get("X-Org-ID", "")
    if not org_id:
        raise HTTPException(
            status_code=400,
            detail="X-Org-ID header required",
        )
    return org_id


def _parse_uuid(raw: str, label: str) -> uuid.UUID:
    """Convert a path parameter to UUID, returning 400 on bad input."""
    try:
        return uuid.UUID(raw)
    except (ValueError, TypeError):
        raise HTTPException(
            status_code=400,
            detail=f"{label} must be a valid UUID; got {raw!r}",
        )


# ---------------------------------------------------------------------------
# Real-time ingest endpoint
# ---------------------------------------------------------------------------


@router.post("/ingest")
async def ingest(
    request: Request,
    body: IngestRequest,
    pool: asyncpg.Pool = Depends(get_db_pool),
) -> dict:
    """Real-time event ingest. Called by agenticsafe-capture's
    fire-and-forget bg thread after the BigQuery insert completes.

    Capture authenticates with an OIDC token whose audience equals the
    direct Cloud Run URL of agenticsafe-engine. X-Org-ID header carries
    the org context.

    The endpoint is intentionally lightweight from Capture's perspective
    — Capture doesn't wait for the response (fire-and-forget), and the
    response body is mostly for diagnostic logging. The actual ingest
    work (buffer write, possible drain, signature build, drift compute,
    evidence append) happens here in the engine.
    """
    org_id = _read_org_id_header(request)

    try:
        result = await store_module.ingest_event(
            pool=pool,
            org_id=org_id,
            env_id=body.env_id,
            claimed_agent_id=body.claimed_agent_id,
            event_id=body.event_id,
            event_data=body.event_data,
            first_seen_event_id=body.first_seen_event_id,
        )
        return result
    except Exception as e:
        # Log loudly and re-raise as 500. Capture's fire-and-forget will
        # log the response status, not block. Operator can investigate
        # via Cloud Logging.
        logger.exception(
            "[bis.ingest] failed for org=%s agent=%s event=%s: %s",
            org_id, body.claimed_agent_id, body.event_id, e,
        )
        raise HTTPException(
            status_code=500,
            detail=f"ingest failed: {type(e).__name__}: {e}",
        )


# ---------------------------------------------------------------------------
# Catchup tick endpoint (Cloud Scheduler)
# ---------------------------------------------------------------------------


@router.post("/tick")
async def tick(
    request: Request,
    body: TickRequest,
    pool: asyncpg.Pool = Depends(get_db_pool),
) -> dict:
    """Catchup tick. Reads BigQuery agent_events forward of the last
    high-water mark and replays events the real-time path missed.

    Fired by Cloud Scheduler (per env, every N minutes per the design
    doc). Records observability via bis_runs.

    The OIDC token's audience MUST equal the direct Cloud Run URL of
    agenticsafe-engine, never the engine.agenticsafe.ai custom domain.
    Cloud Run only validates audience-direct tokens for service-to-
    service auth; custom-domain audiences silently fail.
    """
    org_id = _read_org_id_header(request)

    # Lazy BQ client construction — avoids importing google.cloud.bigquery
    # at module import time so the engine boots cleanly even when bigquery
    # isn't installed (test contexts).
    try:
        from google.cloud import bigquery
        bq_client = bigquery.Client(project=BQ_PROJECT)
    except ImportError as e:
        logger.error("[bis.tick] google-cloud-bigquery not installed: %s", e)
        raise HTTPException(
            status_code=503,
            detail="BigQuery client unavailable",
        )

    # Insert the bis_runs row early so it captures partial state if the
    # tick fails mid-run. We update it on completion (or error).
    run_id = await pool.fetchval(
        """
        INSERT INTO bis_runs (org_id, env_id, status)
        VALUES ($1, $2, 'running')
        RETURNING run_id
        """,
        org_id, body.env_id,
    )

    try:
        summary = await store_module.run_catchup_tick(
            pool=pool,
            bq_client=bq_client,
            bq_project=BQ_PROJECT,
            bq_dataset=BQ_DATASET,
            org_id=org_id,
            env_id=body.env_id,
            vocabulary_version=body.vocabulary_version,
        )

        await pool.execute(
            """
            UPDATE bis_runs
            SET status = 'complete',
                agents_processed = $1,
                signatures_written = $2,
                completed_at = NOW()
            WHERE run_id = $3
            """,
            summary["agents_touched"],
            summary["signatures_built"],
            run_id,
        )

        return {
            "run_id": str(run_id),
            **summary,
        }

    except Exception as e:
        logger.exception(
            "[bis.tick] failed for org=%s env=%s: %s",
            org_id, body.env_id, e,
        )
        await pool.execute(
            """
            UPDATE bis_runs
            SET status = 'error',
                error_message = $1,
                completed_at = NOW()
            WHERE run_id = $2
            """,
            f"{type(e).__name__}: {e}",
            run_id,
        )
        raise HTTPException(
            status_code=500,
            detail=f"tick failed: {type(e).__name__}: {e}",
        )


@router.post("/backfill")
async def backfill(
    body: BackfillRequest,
    org_id: str = Depends(get_org_id),
    pool: asyncpg.Pool = Depends(get_db_pool),
) -> dict:
    """Operator-initiated backfill of historical BQ events into BIS.

    Loops run_catchup_tick (bypassing the bootstrap clamp) until BQ is
    exhausted (no more rows in a tick) or max_iterations is reached.
    Each inner iteration creates a bis_runs record. The response
    aggregates totals across all iterations.

    Why a loop: each tick is capped at CATCHUP_MAX_EVENTS_PER_TICK
    (5000) events, but a backfill might span hundreds of thousands of
    events. The loop chains them together as one operation.
    """
    if not pool:
        raise HTTPException(status_code=503, detail="db pool unavailable")

    # Lazy BQ client construction — same pattern as /tick.
    try:
        from google.cloud import bigquery
        bq_client = bigquery.Client(project=BQ_PROJECT)
    except ImportError as e:
        logger.error("[bis.backfill] google-cloud-bigquery not installed: %s", e)
        raise HTTPException(
            status_code=503,
            detail="BigQuery client unavailable",
        )

    iter_count = 0
    total_events_seen = 0
    total_events_ingested = 0
    total_signatures_built = 0
    total_signatures_dedup = 0
    total_agents_touched = 0
    final_hw = body.from_timestamp_ms
    iterations: list[dict] = []
    error_message: str | None = None
    cursor_ms = body.from_timestamp_ms     # advanced each iteration

    logger.info(
        "[bis.backfill] start org=%s env=%s from_ms=%d max_iter=%d",
        org_id, body.env_id, body.from_timestamp_ms, body.max_iterations,
    )

    for i in range(body.max_iterations):
        iter_count = i + 1
        # Create a run record for this iteration (auditability)
        run_id = await pool.fetchval(
            """
            INSERT INTO bis_runs (org_id, env_id, status)
            VALUES ($1, $2, 'running')
            RETURNING run_id
            """,
            org_id, body.env_id,
        )

        try:
            summary = await store_module.run_catchup_tick(
                pool=pool,
                bq_client=bq_client,
                bq_project=BQ_PROJECT,
                bq_dataset=BQ_DATASET,
                org_id=org_id,
                env_id=body.env_id,
                vocabulary_version=body.vocabulary_version,
                bootstrap_floor_override_ms=cursor_ms,
            )

            await pool.execute(
                """
                UPDATE bis_runs
                SET status = 'complete',
                    agents_processed = $1,
                    signatures_written = $2,
                    completed_at = NOW()
                WHERE run_id = $3
                """,
                summary["agents_touched"],
                summary["signatures_built"],
                run_id,
            )

            total_events_seen += summary["events_seen"]
            total_events_ingested += summary["events_ingested"]
            total_signatures_built += summary["signatures_built"]
            total_signatures_dedup += summary["signatures_dedup"]
            total_agents_touched = max(total_agents_touched, summary["agents_touched"])
            final_hw = summary["new_high_water"]
            cursor_ms = summary["new_high_water"]   # advance cursor for next iteration
            iterations.append({
                "iter": iter_count,
                "run_id": str(run_id),
                "events_seen": summary["events_seen"],
                "signatures_built": summary["signatures_built"],
                "row_cap_hit": summary["row_cap_hit"],
                "new_high_water": summary["new_high_water"],
            })

            logger.info(
                "[bis.backfill] iter=%d events=%d sigs=%d row_cap_hit=%s",
                iter_count, summary["events_seen"], summary["signatures_built"],
                summary["row_cap_hit"],
            )

            # Exit conditions:
            # 1. BQ returned 0 rows — fully caught up
            # 2. row_cap not hit — we got everything in BQ on this pass
            if summary["events_seen"] == 0:
                logger.info("[bis.backfill] BQ exhausted at iter %d", iter_count)
                break
            if not summary["row_cap_hit"]:
                logger.info("[bis.backfill] row cap not hit at iter %d; done", iter_count)
                break

        except Exception as exc:
            error_message = f"iter {iter_count}: {exc}"
            logger.exception("[bis.backfill] failed at iter %d", iter_count)
            await pool.execute(
                """
                UPDATE bis_runs
                SET status = 'error',
                    error_message = $1,
                    completed_at = NOW()
                WHERE run_id = $2
                """,
                str(exc), run_id,
            )
            break

    return {
        "ok": error_message is None,
        "iterations_run": iter_count,
        "total_events_seen": total_events_seen,
        "total_events_ingested": total_events_ingested,
        "total_signatures_built": total_signatures_built,
        "total_signatures_dedup": total_signatures_dedup,
        "agents_touched": total_agents_touched,
        "final_high_water_ms": final_hw,
        "max_iterations": body.max_iterations,
        "exhausted": iter_count < body.max_iterations,
        "iterations": iterations,
        "error": error_message,
    }


# ---------------------------------------------------------------------------
# Per-agent drift endpoints
# ---------------------------------------------------------------------------


@router.get("/agent/{bis_agent_id}/drift")
async def agent_drift(
    bis_agent_id: str,
    vocabulary_version: str = constants.INITIAL_VOCABULARY_VERSION,
    top_n: int = 10,
    lifetime_k: int | None = None,
    org_id: str = Depends(get_org_id),
    pool: asyncpg.Pool = Depends(get_db_pool),
) -> dict:
    """Short-term and lifetime drift verdicts for one agent.

    Returns both modes in one call so the Behavior page can render both
    drift numbers and bucket badges with a single round-trip.
    """
    agent_uuid = _parse_uuid(bis_agent_id, "bis_agent_id")

    short_term = await drift_module.short_term_drift(
        pool=pool,
        org_id=org_id,
        bis_agent_id=agent_uuid,
        vocabulary_version=vocabulary_version,
        top_n=top_n,
    )
    lifetime = await drift_module.lifetime_drift(
        pool=pool,
        org_id=org_id,
        bis_agent_id=agent_uuid,
        vocabulary_version=vocabulary_version,
        top_n=top_n,
        k_override=lifetime_k,
    )

    return {
        "bis_agent_id": bis_agent_id,
        "vocabulary_version": vocabulary_version,
        "short_term": short_term,
        "lifetime": lifetime,
    }


@router.post("/agent/{bis_agent_id}/drift/mid-term")
async def agent_drift_mid_term(
    bis_agent_id: str,
    body: MidTermDriftRequest,
    org_id: str = Depends(get_org_id),
    pool: asyncpg.Pool = Depends(get_db_pool),
) -> dict:
    """Operator-supplied range drift. The Behavior page lets the user
    pick two lineage points (or two ranges) and compare. This endpoint
    is called interactively from that explorer."""
    agent_uuid = _parse_uuid(bis_agent_id, "bis_agent_id")

    verdict = await drift_module.mid_term_drift(
        pool=pool,
        org_id=org_id,
        bis_agent_id=agent_uuid,
        early_seq_range=(body.early_seq_start, body.early_seq_end),
        late_seq_range=(body.late_seq_start, body.late_seq_end),
        vocabulary_version=body.vocabulary_version,
        top_n=body.top_n,
    )
    return verdict


@router.post("/drift/range")
async def drift_range(
    body: RangeDriftRequest,
    org_id: str = Depends(get_org_id),
    pool: asyncpg.Pool = Depends(get_db_pool),
) -> dict:
    """Brush-selected Range Identity drift between two operator-chosen ranges.

    Powers the Behavior page Range Identity card. K caps the per-range
    centroid input via even sampling so the comparison is representational
    regardless of range width. No evidence record is written — exploration
    queries should not flood the chain. The returned evidence_fingerprint is
    a deterministic SHA-256 over the inputs+result, useful as a stable
    identifier when the operator wants to share or save a comparison.

    Determinism: identical inputs (same agent, same ranges, same K, same
    vocabulary version, same underlying signatures) -> byte-identical
    response.
    """
    agent_uuid = _parse_uuid(body.bis_agent_id, "bis_agent_id")

    return await drift_module.range_drift(
        pool=pool,
        org_id=org_id,
        bis_agent_id=agent_uuid,
        from_seq_range=(body.from_index_start, body.from_index_end),
        to_seq_range=(body.to_index_start, body.to_index_end),
        k=body.k,
        vocabulary_version=body.vocabulary_version,
    )


# ---------------------------------------------------------------------------
# Per-agent lineage (signatures over time)
# ---------------------------------------------------------------------------


@router.get("/agent/{bis_agent_id}/lineage")
async def agent_lineage(
    bis_agent_id: str,
    vocabulary_version: str = constants.INITIAL_VOCABULARY_VERSION,
    limit: int = 500,
    org_id: str = Depends(get_org_id),
    pool: asyncpg.Pool = Depends(get_db_pool),
) -> dict:
    """Return the agent's signature lineage in chronological order.

    Used by the Behavior page to render the drift-over-time chart and
    the mid-term drift explorer cursors.

    Each row carries the stamped drift values from when the signature
    was created — no recomputation. Older signatures may have NULL
    drift (pre-bootstrap) which the frontend renders as a gap in the
    drift line.
    """
    agent_uuid = _parse_uuid(bis_agent_id, "bis_agent_id")

    rows = await pool.fetch(
        """
        SELECT
            signature_id,
            sequence_number,
            event_count,
            low_signal,
            short_term_drift,
            lifetime_drift,
            short_term_bucket,
            lifetime_bucket,
            created_at
        FROM bis_signatures
        WHERE org_id = $1
          AND bis_agent_id = $2
          AND vocabulary_version = $3
        ORDER BY sequence_number ASC
        LIMIT $4
        """,
        org_id, agent_uuid, vocabulary_version, limit,
    )

    signatures = [
        {
            "signature_id": r["signature_id"],
            "sequence_number": int(r["sequence_number"]),
            "event_count": int(r["event_count"]),
            "low_signal": bool(r["low_signal"]),
            "short_term_drift": (
                float(r["short_term_drift"])
                if r["short_term_drift"] is not None else None
            ),
            "lifetime_drift": (
                float(r["lifetime_drift"])
                if r["lifetime_drift"] is not None else None
            ),
            "short_term_bucket": r["short_term_bucket"],
            "lifetime_bucket": r["lifetime_bucket"],
            "created_at": r["created_at"].isoformat(),
        }
        for r in rows
    ]

    return {
        "bis_agent_id": bis_agent_id,
        "vocabulary_version": vocabulary_version,
        "signatures": signatures,
        "count": len(signatures),
    }


# ---------------------------------------------------------------------------
# Per-agent baseline endpoints
# ---------------------------------------------------------------------------


@router.get("/agent/{bis_agent_id}/baseline")
async def agent_baseline_get(
    bis_agent_id: str,
    org_id: str = Depends(get_org_id),
    pool: asyncpg.Pool = Depends(get_db_pool),
) -> dict:
    """Return the agent's currently active baseline, or an
    {"active": False} verdict if not enrolled."""
    agent_uuid = _parse_uuid(bis_agent_id, "bis_agent_id")

    active = await baseline_module.get_active_baseline(
        pool=pool, org_id=org_id, bis_agent_id=agent_uuid,
    )
    if active is None:
        return {
            "bis_agent_id": bis_agent_id,
            "active": False,
        }
    return {
        "bis_agent_id": bis_agent_id,
        "active": True,
        "baseline": active,
    }


@router.post("/agent/{bis_agent_id}/baseline/enroll")
async def agent_baseline_enroll(
    bis_agent_id: str,
    body: EnrollBaselineRequest,
    org_id: str = Depends(get_org_id),
    pool: asyncpg.Pool = Depends(get_db_pool),
) -> dict:
    """Operator-driven first enrollment. Refuses if the agent already
    has an active baseline (call /baseline/rotate instead) or if the
    source signature doesn't exist for this agent."""
    agent_uuid = _parse_uuid(bis_agent_id, "bis_agent_id")

    try:
        result = await baseline_module.enroll_baseline(
            pool=pool,
            org_id=org_id,
            bis_agent_id=agent_uuid,
            source_signature_id=body.source_signature_id,
            enrolled_by=body.enrolled_by,
        )
        return result
    except ValueError as e:
        # Operator-correctable errors: already-active baseline, bad sig_id
        raise HTTPException(status_code=409, detail=str(e))


@router.post("/agent/{bis_agent_id}/baseline/rotate")
async def agent_baseline_rotate(
    bis_agent_id: str,
    body: RotateBaselineRequest,
    org_id: str = Depends(get_org_id),
    pool: asyncpg.Pool = Depends(get_db_pool),
) -> dict:
    """Operator-driven baseline rotation. Archives the prior active
    baseline and inserts a new active one at version+1."""
    agent_uuid = _parse_uuid(bis_agent_id, "bis_agent_id")

    try:
        result = await baseline_module.rotate_baseline(
            pool=pool,
            org_id=org_id,
            bis_agent_id=agent_uuid,
            source_signature_id=body.source_signature_id,
            enrolled_by=body.enrolled_by,
        )
        return result
    except ValueError as e:
        raise HTTPException(status_code=409, detail=str(e))


# ---------------------------------------------------------------------------
# Class baseline endpoints
# ---------------------------------------------------------------------------


@router.get("/class/{class_id}/baseline")
async def class_baseline_get(
    class_id: str,
    vocabulary_version: str = constants.INITIAL_VOCABULARY_VERSION,
    org_id: str = Depends(get_org_id),
    pool: asyncpg.Pool = Depends(get_db_pool),
) -> dict:
    """Latest class baseline for (org, class, vocab). 404 if none yet."""
    latest = await baseline_module.get_latest_class_baseline(
        pool=pool,
        org_id=org_id,
        class_id=class_id,
        vocabulary_version=vocabulary_version,
    )
    if latest is None:
        raise HTTPException(
            status_code=404,
            detail=(
                f"no class baseline yet for class={class_id} "
                f"vocab={vocabulary_version}"
            ),
        )
    return latest


@router.post("/class/recompute")
async def class_baseline_recompute(
    request: Request,
    body: RecomputeClassBaselinesRequest,
    pool: asyncpg.Pool = Depends(get_db_pool),
) -> dict:
    """Fan-out recompute of every class baseline for this org.

    Called by Cloud Scheduler (one job per env or one global job per
    org, deployment choice). Reads X-Org-ID header — service account
    auth, no Auth0 session.
    """
    org_id = _read_org_id_header(request)

    summary = await baseline_module.recompute_all_class_baselines(
        pool=pool,
        org_id=org_id,
        vocabulary_version=body.vocabulary_version,
    )
    return summary


# ---------------------------------------------------------------------------
# Evidence chain integrity
# ---------------------------------------------------------------------------


@router.get("/evidence/integrity")
async def evidence_integrity(
    max_records: Optional[int] = None,
    org_id: str = Depends(get_org_id),
    pool: asyncpg.Pool = Depends(get_db_pool),
) -> dict:
    """Walk the org's evidence chain from genesis to head, recompute
    each fingerprint, verify links. Used by the Evidence Ledger page's
    'Verify Chain' button.

    For very large chains, max_records caps the walk. None walks the
    entire chain; production calls should pass None to verify in full.
    """
    return await evidence_module.verify_chain_integrity(
        pool=pool,
        org_id=org_id,
        max_records=max_records,
    )


# ---------------------------------------------------------------------------
# bis_runs observability
# ---------------------------------------------------------------------------


@router.get("/runs")
async def runs(
    env_id: Optional[str] = None,
    limit: int = 50,
    org_id: str = Depends(get_org_id),
    pool: asyncpg.Pool = Depends(get_db_pool),
) -> dict:
    """Recent bis_runs rows for observability. Used by the Behavior /
    Engineering / Status page to surface tick health."""
    if env_id:
        rows = await pool.fetch(
            """
            SELECT run_id, env_id, status, agents_processed,
                   signatures_written, error_message,
                   started_at, completed_at
            FROM bis_runs
            WHERE org_id = $1 AND env_id = $2
            ORDER BY started_at DESC
            LIMIT $3
            """,
            org_id, env_id, limit,
        )
    else:
        rows = await pool.fetch(
            """
            SELECT run_id, env_id, status, agents_processed,
                   signatures_written, error_message,
                   started_at, completed_at
            FROM bis_runs
            WHERE org_id = $1
            ORDER BY started_at DESC
            LIMIT $2
            """,
            org_id, limit,
        )

    runs_list = [
        {
            "run_id": str(r["run_id"]),
            "env_id": r["env_id"],
            "status": r["status"],
            "agents_processed": int(r["agents_processed"] or 0),
            "signatures_written": int(r["signatures_written"] or 0),
            "error_message": r["error_message"],
            "started_at": r["started_at"].isoformat() if r["started_at"] else None,
            "completed_at": r["completed_at"].isoformat() if r["completed_at"] else None,
        }
        for r in rows
    ]

    return {
        "runs": runs_list,
        "count": len(runs_list),
    }
