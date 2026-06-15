"""
AgenticSafe Capture API — Transactions Router
"""

from fastapi import APIRouter, HTTPException, Query
from app.db import get_conn
from app.models import TransactionResponse

router = APIRouter(prefix="/transactions", tags=["transactions"])


@router.get("", response_model=list[TransactionResponse])
async def list_transactions(
    org_id:        str = Query(...),
    bis_agent_id:  str = Query(None),
    status:        str = Query(None),
    limit:         int = Query(50, ge=1, le=500),
    offset:        int = Query(0, ge=0),
):
    async with get_conn() as conn:
        rows = await conn.fetch(
            """
            SELECT
                transaction_id::text, org_id, bis_agent_id::text,
                session_id, status, outcome,
                stages_captured, stage_count,
                risk_score, risk_level, risk_flags,
                remediation_action, remediation_reason,
                started_at::text, completed_at::text, duration_ms
            FROM transactions
            WHERE org_id = $1
              AND ($2::uuid IS NULL OR bis_agent_id = $2::uuid)
              AND ($3 IS NULL OR status = $3)
            ORDER BY started_at DESC
            LIMIT $4 OFFSET $5
            """,
            org_id, bis_agent_id, status, limit, offset,
        )
        return [TransactionResponse(**dict(r)) for r in rows]


@router.get("/{transaction_id}", response_model=TransactionResponse)
async def get_transaction(transaction_id: str, org_id: str = Query(...)):
    async with get_conn() as conn:
        row = await conn.fetchrow(
            """
            SELECT
                transaction_id::text, org_id, bis_agent_id::text,
                session_id, status, outcome,
                stages_captured, stage_count,
                risk_score, risk_level, risk_flags,
                remediation_action, remediation_reason,
                started_at::text, completed_at::text, duration_ms
            FROM transactions
            WHERE transaction_id = $1::uuid AND org_id = $2
            """,
            transaction_id, org_id,
        )
        if not row:
            raise HTTPException(status_code=404, detail="Transaction not found")
        return TransactionResponse(**dict(row))


@router.patch("/{transaction_id}/close")
async def close_transaction(transaction_id: str, org_id: str = Query(...)):
    """Close an open transaction when interaction completes normally."""
    async with get_conn() as conn:
        row = await conn.fetchrow(
            """
            UPDATE transactions SET
                status       = 'complete',
                outcome      = COALESCE(outcome, 'allowed'),
                completed_at = NOW()
            WHERE transaction_id = $1::uuid
              AND org_id         = $2
              AND status         = 'open'
            RETURNING bis_agent_id::text, stage_count
            """,
            transaction_id, org_id,
        )
        if not row:
            raise HTTPException(
                status_code=404,
                detail="Transaction not found or already closed"
            )
        await conn.execute(
            "SELECT close_transaction_counters($1::uuid, $2)",
            row["bis_agent_id"], row["stage_count"],
        )
        return {"status": "closed", "transaction_id": transaction_id}
