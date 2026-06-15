"""
AgenticSafe Capture API — Core Capture Router
POST /capture — primary integration point.

Flow per call:
  1. Upsert agent registry (Cloud SQL)
  2. Get or create transaction (Cloud SQL)
  3. Write event to BigQuery (background thread)
  4. Log metadata envelope
  5. Update transaction stage tracking
  6. Return status < 50ms
"""

import json
import uuid
import threading

from fastapi import APIRouter, HTTPException

from app.db import get_conn, insert_event_to_bq, fire_to_bis
from app.models import CaptureRequest, CaptureResponse
from app.utils import fingerprint, now_ms

router = APIRouter()


@router.post("/capture", response_model=CaptureResponse)
async def capture_event(req: CaptureRequest):
    """
    Intercept an agent stage event, store it, return confirmation.
    Called by the agent (or gateway) at each of the 6 observable stages.
    """

    async with get_conn() as conn:

        # ── 1. Upsert agent registry ─────────────────────────────────────────
        bis_agent_id: str = await conn.fetchval(
            """
            SELECT upsert_agent($1,$2,$3,$4,$5,$6,$7,$8,$9::jsonb)
            """,
            req.agent.org_id,
            req.agent.claimed_agent_id,
            req.agent.claimed_name,
            req.agent.role,
            req.agent.business_unit,
            req.agent.owner,
            req.agent.agent_type,
            req.agent.environment,
            json.dumps(req.agent.attributes),
        )
        bis_agent_id = str(bis_agent_id)

        # ── 2. Get or create transaction ─────────────────────────────────────
        transaction_id = req.session.transaction_id

        if transaction_id:
            exists = await conn.fetchval(
                """
                SELECT transaction_id FROM transactions
                WHERE transaction_id = $1::uuid
                  AND bis_agent_id   = $2::uuid
                  AND status         = 'open'
                """,
                transaction_id, bis_agent_id,
            )
            if not exists:
                transaction_id = None

        if not transaction_id:
            transaction_id = await conn.fetchval(
                """
                INSERT INTO transactions (
                    org_id, bis_agent_id, session_id,
                    conversation_id, workflow_id, status
                ) VALUES ($1, $2::uuid, $3, $4, $5, 'open')
                RETURNING transaction_id::text
                """,
                req.agent.org_id,
                bis_agent_id,
                req.session.session_id,
                req.session.conversation_id,
                req.session.workflow_id,
            )

        payload_fp = fingerprint(req.event.payload)
        event_id   = str(uuid.uuid4())

        # ── 3. Write to BigQuery in background ───────────────────────────────
        bq_row = {
            "event_id":            event_id,
            "transaction_id":      transaction_id,
            "org_id":              req.agent.org_id,
            "bis_agent_id":        bis_agent_id,
            "session_id":          req.session.session_id,
            "stage":               req.event.stage,
            "channel":             req.event.channel,
            "event_type":          req.event.event_type,
            "raw_payload":         json.dumps(req.event.payload),
            "payload_fingerprint": payload_fp,
            "tool_name":           req.event.tool_name,
            "sql_tables":          req.event.sql_tables or [],
            "code_language":       req.event.code_language,
            "output_destination":  req.event.output_destination,
            "data_volume_bytes":   req.event.data_volume_bytes,
            "row_count":           req.event.row_count,
            "bis_ingested":        False,
            "timestamp_ms":        req.event.timestamp_ms,
            "captured_at":         _iso_now(),
        }
        threading.Thread(
            target=insert_event_to_bq,
            args=(bq_row,),
            daemon=True,
        ).start()

        # ── 3b. Fire-and-forget BIS ingest ───────────────────────────────────
        # Same fire-and-forget pattern as the BigQuery insert above. BIS
        # buffers per-agent on the engine and drains to a signature every
        # 100 events. If this call fails (engine down, network), the event
        # still made it to BigQuery; the BIS catchup tick replays from BQ.
        threading.Thread(
            target=fire_to_bis,
            kwargs={
                "org_id":           req.agent.org_id,
                "event_id":         bq_row["event_id"],
                "claimed_agent_id": req.agent.claimed_agent_id,
                "env_id":           req.agent.environment,
                "event_data": {
                    "channel":      req.event.channel,
                    "event_type":   req.event.event_type,
                    "tool_name":    req.event.tool_name,
                    "timestamp_ms": req.event.timestamp_ms,
                    "raw_payload":  req.event.payload,
                },
            },
            daemon=True,
        ).start()

        # ── 4. Log metadata envelope ─────────────────────────────────────────
        await conn.execute(
            """
            INSERT INTO agent_metadata_log (
                org_id, bis_agent_id, transaction_id,
                claimed_agent_id, claimed_name, role,
                business_unit, owner, agent_type, environment,
                raw_attributes, source
            ) VALUES ($1,$2::uuid,$3::uuid,$4,$5,$6,$7,$8,$9,$10,$11::jsonb,'gateway')
            """,
            req.agent.org_id, bis_agent_id, transaction_id,
            req.agent.claimed_agent_id, req.agent.claimed_name,
            req.agent.role, req.agent.business_unit,
            req.agent.owner, req.agent.agent_type, req.agent.environment,
            json.dumps(req.agent.attributes),
        )

        # ── 5. Update transaction stage tracking ─────────────────────────────
        if req.event.event_type == "transaction.completed":
            await conn.execute(
                """
                UPDATE transactions SET
                    stages_captured = array_append(stages_captured, $1::text),
                    stage_count     = stage_count + 1,
                    status          = 'closed',
                    completed_at    = NOW()
                WHERE transaction_id = $2::uuid
                """,
                req.event.stage,
                transaction_id,
            )
        elif req.event.event_type == "transaction.failed":
            await conn.execute(
                """
                UPDATE transactions SET
                    stages_captured = array_append(stages_captured, $1::text),
                    stage_count     = stage_count + 1,
                    status          = 'failed',
                    completed_at    = NOW()
                WHERE transaction_id = $2::uuid
                """,
                req.event.stage,
                transaction_id,
            )
        else:
            await conn.execute(
                """
                UPDATE transactions SET
                    stages_captured = array_append(stages_captured, $1::text),
                    stage_count     = stage_count + 1
                WHERE transaction_id = $2::uuid
                """,
                req.event.stage,
                transaction_id,
            )

    return CaptureResponse(
        bis_agent_id   = bis_agent_id,
        transaction_id = transaction_id,
        event_id       = event_id,
        status         = "captured",
    )


def _iso_now() -> str:
    from datetime import datetime, timezone
    return datetime.now(timezone.utc).isoformat()
