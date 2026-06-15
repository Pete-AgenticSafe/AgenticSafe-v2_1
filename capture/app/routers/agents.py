"""
AgenticSafe Capture API — Agents Router
Query the agent registry.
"""

from fastapi import APIRouter, HTTPException, Query
from app.db import get_conn
from app.models import AgentResponse

router = APIRouter(prefix="/agents", tags=["agents"])


@router.get("", response_model=list[AgentResponse])
async def list_agents(
    org_id: str = Query(...),
    limit:  int = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0),
):
    """List all agents for an org, most recently active first."""
    async with get_conn() as conn:
        rows = await conn.fetch(
            """
            SELECT
                bis_agent_id::text, org_id,
                claimed_agent_id, claimed_name,
                role, business_unit, owner, agent_type, environment,
                peer_group, bis_verified, bis_confidence, bis_match_decision,
                total_transactions, total_events,
                first_seen_at::text, last_seen_at::text, is_active
            FROM agent_registry
            WHERE org_id = $1 AND is_active = TRUE
            ORDER BY last_seen_at DESC
            LIMIT $2 OFFSET $3
            """,
            org_id, limit, offset,
        )
        return [AgentResponse(**dict(r)) for r in rows]


@router.get("/{bis_agent_id}", response_model=AgentResponse)
async def get_agent(bis_agent_id: str, org_id: str = Query(...)):
    """Get a single agent by bis_agent_id."""
    async with get_conn() as conn:
        row = await conn.fetchrow(
            """
            SELECT
                bis_agent_id::text, org_id,
                claimed_agent_id, claimed_name,
                role, business_unit, owner, agent_type, environment,
                peer_group, bis_verified, bis_confidence, bis_match_decision,
                total_transactions, total_events,
                first_seen_at::text, last_seen_at::text, is_active
            FROM agent_registry
            WHERE bis_agent_id = $1::uuid AND org_id = $2
            """,
            bis_agent_id, org_id,
        )
        if not row:
            raise HTTPException(status_code=404, detail="Agent not found")
        return AgentResponse(**dict(row))
