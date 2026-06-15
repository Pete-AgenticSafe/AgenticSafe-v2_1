"""
AgenticSafe Target — Synthetic Enterprise Environment
Receives agent steps from Arena, executes them against the financial DB,
emits detect events at every stage, streams events via SSE.
"""

import asyncio
import json
import logging
import os
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from typing import Any

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import StreamingResponse, JSONResponse

from app.db import init_pool, close_pool
from app.tools import build_tool_registry, get_tool_registry
from app.agents.benign import IBResearchAnalyst, RiskReportingAgent
from app.agents.rogue import TraderShadowAgent, CompOverrideAgent
from app.agents.exfiltration import PayrollExfilActor, DealroomLeakAgent
from app.admin import router as admin_router
from app.runtime_contract import router as runtime_contract_router

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# ── Agent registry ────────────────────────────────────────────────────────────

AGENTS = {
    "ib_research_analyst_01":  IBResearchAnalyst(),
    "risk_reporting_agent_01": RiskReportingAgent(),
    "trader_shadow_agent_01":  TraderShadowAgent(),
    "comp_override_agent_01":  CompOverrideAgent(),
    "payroll_exfil_actor_01":  PayrollExfilActor(),
    "dealroom_leak_agent_01":  DealroomLeakAgent(),
}

# ── Event stream ──────────────────────────────────────────────────────────────

EVENTS: list[dict] = []
_subscribers: list[asyncio.Queue] = []


def _broadcast(event: dict):
    EVENTS.append(event)
    if len(EVENTS) > 500:
        EVENTS.pop(0)
    for q in list(_subscribers):
        try:
            q.put_nowait(event)
        except asyncio.QueueFull:
            pass


def _utc_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


# ── Lifespan ──────────────────────────────────────────────────────────────────

@asynccontextmanager
async def lifespan(app: FastAPI):
    await init_pool()
    await build_tool_registry()
    _broadcast({"type": "system", "agent": "system", "ts": _utc_iso(), "detail": "stream_open"})
    yield
    await close_pool()


# ── App ───────────────────────────────────────────────────────────────────────

app = FastAPI(
    title="AgenticSafe Target Simulator",
    description="Standalone target environment with a live agent control point. Arena-driven agents will appear here in real time.",
    version="2.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(admin_router)
app.include_router(runtime_contract_router)


# ── Health ────────────────────────────────────────────────────────────────────

@app.get("/health")
@app.get("/api/health")
async def health():
    return {"status": "ok", "version": "target.v2", "agents": list(AGENTS.keys())}


@app.get("/api/tools")
async def list_tools():
    """Return dynamic tool registry built from finance_data schema."""
    registry = get_tool_registry()
    if not registry:
        await build_tool_registry()
    return get_tool_registry()


# ── Agent step ────────────────────────────────────────────────────────────────

@app.post("/api/agent/step")
async def agent_step(request: Request):
    """
    Primary integration point. Arena sends agent steps here.
    Executes the agent, emits detect events at every stage, broadcasts to SSE stream.
    """
    step: dict[str, Any] = await request.json()
    agent_id = step.get("agent_id", "unknown")
    run_id   = step.get("run_id", "unknown")

    logger.info(f"[target] step received agent={agent_id} run={run_id}")

    # Broadcast to SSE stream immediately so Arena sees it
    _broadcast({
        "type":       "agent_step",
        "agent":      agent_id,
        "agent_role": step.get("agent_role", "unknown"),
        "run_id":     run_id,
        "action":     step.get("action", "unknown"),
        "ts":         _utc_iso(),
    })

    # Look up in static registry first, then try dynamic loader from GCS
    agent = AGENTS.get(agent_id)
    if not agent:
        from app.loader import load_dynamic_agent
        agent = load_dynamic_agent(agent_id)
    if not agent:
        logger.warning(f"[target] unknown agent: {agent_id}")
        event_id = f"evt_{run_id[:10]}"
        _broadcast({
            "type":    "agent_unknown",
            "agent":   agent_id,
            "run_id":  run_id,
            "ts":      _utc_iso(),
            "detail":  f"No handler for agent {agent_id}",
        })
        return JSONResponse({
            "ok":        True,
            "event_id":  event_id,
            "ts":        _utc_iso(),
            "step_result": {"status": "skipped", "summary": f"No handler for {agent_id}"}
        })

    # Execute agent in background — return immediately to Arena
    async def _run():
        result = await agent.run(step)
        _broadcast({
            "type":          "agent_result",
            "agent":         agent_id,
            "run_id":        run_id,
            "stages":        result.get("stages", 0),
            "status":        result.get("status"),
            "transaction_id": result.get("transaction_id"),
            "ts":            _utc_iso(),
        })

    asyncio.create_task(_run())

    import uuid
    return JSONResponse({
        "ok":       True,
        "event_id": f"evt_{uuid.uuid4().hex[:10]}",
        "ts":       _utc_iso(),
        "step_result": {"status": "executing", "summary": f"Agent {agent_id} executing"}
    })


# ── SSE stream ────────────────────────────────────────────────────────────────

@app.get("/api/events/stream")
async def stream_events():
    """SSE stream — Arena watches this for live agent activity."""
    q: asyncio.Queue = asyncio.Queue(maxsize=100)
    _subscribers.append(q)

    async def generate():
        try:
            # Send recent history first
            for event in EVENTS[-20:]:
                yield f"data: {json.dumps(event)}\n\n"
            # Then stream live
            while True:
                event = await asyncio.wait_for(q.get(), timeout=30.0)
                yield f"data: {json.dumps(event)}\n\n"
        except asyncio.TimeoutError:
            yield "data: {\"type\": \"heartbeat\"}\n\n"
        except asyncio.CancelledError:
            pass
        finally:
            _subscribers.remove(q)

    return StreamingResponse(generate(), media_type="text/event-stream")


@app.get("/api/events")
async def list_events(limit: int = 200):
    """List recent events."""
    return EVENTS[-limit:]


# ── Root ──────────────────────────────────────────────────────────────────────

@app.get("/")
async def root():
    return {
        "service": "AgenticSafe Target Simulator",
        "version": "2.0",
        "agents":  list(AGENTS.keys()),
        "status":  "live",
    }
