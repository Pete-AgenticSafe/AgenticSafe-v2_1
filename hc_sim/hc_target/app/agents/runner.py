"""
Agent runner — HTTP endpoint that dispatches agent runs
=========================================================

Provides POST /api/agent/step. Same contract as Fin target's runner.

Request shape (sent by engine queue):
    {
        "agent_id":   str,
        "run_id":     str,
        "agent_role": str,
        "action":     str
    }

Response (immediate, agent runs in background):
    {
        "ok":       true,
        "event_id": "evt_...",
        "ts":       iso,
        "step_result": { "status": "executing", "summary": "..." }
    }

The actual agent.run() is scheduled as a background task so the queue
dispatcher returns quickly. Stage events emitted inside run() are
captured by Capture/BQ and Characterize as usual.

Agents cannot take FastAPI dependencies (no Request, no Depends on
AsyncSession) — they run outside the HTTP request lifecycle. When an
agent needs to query the DB (e.g., call patient_ops.search_patients),
the generated code uses the session factory from app.db via the
get_session context manager provided here.
"""
from __future__ import annotations

import asyncio
import logging
import uuid
from datetime import datetime, timezone

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

from app.agents.loader import load_dynamic_agent, invalidate_cache


logger = logging.getLogger("agenticsafe.hc_target.runner")

router = APIRouter()


def _utc_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


# =============================================================================
# POST /api/agent/step
# =============================================================================

@router.post("/api/agent/step")
async def agent_step(request: Request) -> JSONResponse:
    """
    Primary queue→target integration point. Engine's queue POSTs here
    to dispatch an agent run against HC's environment.
    """
    step = await request.json()
    agent_id = step.get("agent_id", "unknown")
    run_id   = step.get("run_id", "unknown")

    logger.info(f"[runner] step received agent={agent_id} run={run_id}")

    agent = load_dynamic_agent(agent_id)
    if not agent:
        logger.warning(f"[runner] unknown agent: {agent_id}")
        return JSONResponse({
            "ok":          True,
            "event_id":    f"evt_{run_id[:10]}",
            "ts":          _utc_iso(),
            "step_result": {
                "status":  "skipped",
                "summary": f"No generated code found for agent {agent_id} in GCS",
            },
        })

    # Execute in background — return immediately to the queue
    async def _run():
        try:
            await agent.run(step)
        except Exception:
            logger.exception(f"[runner] agent.run failed agent={agent_id} run={run_id}")

    asyncio.create_task(_run())

    return JSONResponse({
        "ok":          True,
        "event_id":    f"evt_{uuid.uuid4().hex[:10]}",
        "ts":          _utc_iso(),
        "step_result": {
            "status":  "executing",
            "summary": f"Agent {agent_id} executing",
        },
    })


# =============================================================================
# POST /api/agent/reload/{agent_id}
# =============================================================================

@router.post("/api/agent/reload/{agent_id}")
async def reload_agent(agent_id: str) -> dict:
    """
    Force the loader cache to drop this agent. Next /api/agent/step will
    pull fresh code from GCS. Called by Hawkeye after re-enlistment.
    """
    invalidate_cache(agent_id)
    return {"ok": True, "agent_id": agent_id, "status": "cache_invalidated"}
