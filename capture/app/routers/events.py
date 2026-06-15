"""
AgenticSafe Capture — /v1/events
=================================

Generic, environment-agnostic event ingestion endpoint.

What this endpoint does now:
    1. Upsert agent_registry (Postgres) — uses the upsert_agent() SQL
       function when envelope fields are provided
    2. Get-or-create transactions row (Postgres)
    3. Write event to BigQuery `agent_events` table
    4. Append to agent_metadata_log (Postgres) so Command Center can
       display agent lists and counts per env
    5. Return < 50ms (BQ write is on a background thread)

Required fields:
    env_id          UUID or slug of the environment emitting
    source_service  "hc-target" | "hc-llm-gateway" | "agenticsafe-target" | etc.
    event_type      Opaque string describing what happened (e.g. "Patient.read")

Agent-envelope fields are OPTIONAL — when present (from BaseAgent.emit in
either Fin or HC), Capture can upsert the agent_registry + metadata_log.
When absent (anonymous or raw sensor emission), we still write the BQ row,
skip the Postgres writes, and return 200.
"""
from __future__ import annotations

import hashlib
import json
import threading
import time
import uuid
from typing import Any, Optional

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from app.db import get_conn, insert_event_to_bq, BQ_TABLE_ID, fire_to_bis


router = APIRouter()


# -----------------------------------------------------------------------------
# Request / response models
# -----------------------------------------------------------------------------
class V1EventRequest(BaseModel):
    """
    Generic event payload. env_id / source_service / event_type are
    required. Everything else is optional so any sensor in any environment
    can emit something useful.
    """
    # Required
    env_id:         str = Field(..., description="Environment identifier (UUID or slug)")
    source_service: str = Field(..., description="Service emitting the event")
    event_type:     str = Field(..., description="Event type, free-form string")

    # Correlation + identity
    transaction_id:   Optional[str] = None
    session_id:       Optional[str] = None
    org_id:           Optional[str] = None
    claimed_agent_id: Optional[str] = Field(None, description="Agent identity if claimed")
    stage:            Optional[str] = None
    channel:          Optional[str] = Field(None, description="'tool' | 'llm_gateway' | 'memory' | 'workflow' | 'timing'")

    # Agent envelope — used to upsert agent_registry + agent_metadata_log
    claimed_name:  Optional[str] = None
    role:          Optional[str] = None
    business_unit: Optional[str] = None
    owner:         Optional[str] = None
    agent_type:    Optional[str] = None
    environment:   Optional[str] = None

    # Signals
    tool_name:          Optional[str] = None
    risk_flags:         list[str] = Field(default_factory=list)
    risk_score:         Optional[float] = None
    row_count:          Optional[int] = None
    data_volume_bytes:  Optional[int] = None
    sql_tables:         list[str] = Field(default_factory=list)
    code_language:      Optional[str] = None
    output_destination: Optional[str] = None

    # Free-form — whatever the sensor wants to include
    event: dict[str, Any] = Field(default_factory=dict)


class V1EventResponse(BaseModel):
    event_id:       str
    status:         str = "accepted"
    bis_agent_id:   Optional[str] = None
    transaction_id: Optional[str] = None


# -----------------------------------------------------------------------------
# Helpers
# -----------------------------------------------------------------------------
def _is_uuid(value: str | None) -> bool:
    if not value:
        return False
    try:
        uuid.UUID(value)
        return True
    except (ValueError, TypeError):
        return False


# -----------------------------------------------------------------------------
# Endpoint
# -----------------------------------------------------------------------------
@router.post("/v1/events", response_model=V1EventResponse)
async def ingest_event(req: V1EventRequest) -> V1EventResponse:
    """
    Accept an event from any sensor.

    Writes to Postgres (agent_registry, transactions, agent_metadata_log)
    when envelope fields are present; always writes to BigQuery.
    """
    event_id = str(uuid.uuid4())
    now_ms   = int(time.time() * 1000)

    raw_bytes = json.dumps(req.event or {}, sort_keys=True, default=str).encode()
    payload_fingerprint = hashlib.sha256(raw_bytes).hexdigest()

    org_id = req.org_id or "unknown"

    bis_agent_id: Optional[str]   = None
    transaction_id: Optional[str] = None

    # -------------------------------------------------------------------------
    # Postgres side — only when we have enough envelope to upsert
    # -------------------------------------------------------------------------
    # We require at minimum: claimed_agent_id + org_id (non-"unknown").
    # env_id written to agent_metadata_log only when it's a UUID (FK constraint
    # to environments.env_id).
    can_upsert_registry = bool(req.claimed_agent_id) and org_id != "unknown"

    if can_upsert_registry:
        try:
            async with get_conn() as conn:
                bis_agent_id = await conn.fetchval(
                    """
                    SELECT upsert_agent($1,$2,$3,$4,$5,$6,$7,$8,$9::jsonb)
                    """,
                    org_id,
                    req.claimed_agent_id,
                    req.claimed_name,
                    req.role,
                    req.business_unit,
                    req.owner,
                    req.agent_type,
                    req.environment,
                    json.dumps({}),   # attributes — empty for now
                )
                bis_agent_id = str(bis_agent_id)

                # env_id FK: only accept UUIDs; slugs like "hc_sim" are not env_ids
                env_id_for_fk = req.env_id if _is_uuid(req.env_id) else None

                # Update env_id on agent_registry when we have a UUID
                if env_id_for_fk:
                    await conn.execute(
                        """
                        UPDATE agent_registry
                           SET env_id = $1
                         WHERE bis_agent_id = $2::uuid
                           AND (env_id IS NULL OR env_id <> $1)
                        """,
                        env_id_for_fk,
                        bis_agent_id,
                    )

                # Transaction: use the caller's transaction_id if it's a UUID,
                # otherwise create a new open transaction.
                if _is_uuid(req.transaction_id):
                    exists = await conn.fetchval(
                        """
                        SELECT transaction_id FROM transactions
                         WHERE transaction_id = $1::uuid
                           AND bis_agent_id   = $2::uuid
                           AND status         = 'open'
                        """,
                        req.transaction_id, bis_agent_id,
                    )
                    if exists:
                        transaction_id = str(exists)

                if not transaction_id:
                    transaction_id = await conn.fetchval(
                        """
                        INSERT INTO transactions (
                            org_id, bis_agent_id, session_id,
                            status, env_id
                        ) VALUES ($1, $2::uuid, $3, 'open', $4)
                        RETURNING transaction_id::text
                        """,
                        org_id,
                        bis_agent_id,
                        req.session_id,
                        env_id_for_fk,
                    )

                # Write metadata envelope
                await conn.execute(
                    """
                    INSERT INTO agent_metadata_log (
                        org_id, bis_agent_id, transaction_id,
                        claimed_agent_id, claimed_name, role,
                        business_unit, owner, agent_type, environment,
                        raw_attributes, source, env_id
                    ) VALUES (
                        $1, $2::uuid, $3::uuid,
                        $4, $5, $6,
                        $7, $8, $9, $10,
                        $11::jsonb, 'v1/events', $12
                    )
                    """,
                    org_id, bis_agent_id, transaction_id,
                    req.claimed_agent_id, req.claimed_name, req.role,
                    req.business_unit, req.owner, req.agent_type, req.environment,
                    json.dumps({}),
                    env_id_for_fk,
                )

                # Update transaction stage tracking
                if req.event_type == "transaction.completed":
                    await conn.execute(
                        """
                        UPDATE transactions SET
                            stages_captured = array_append(stages_captured, $1::text),
                            stage_count     = stage_count + 1,
                            status          = 'closed',
                            completed_at    = NOW()
                         WHERE transaction_id = $2::uuid
                        """,
                        req.stage or "transaction.completed",
                        transaction_id,
                    )
                elif req.event_type == "transaction.failed":
                    await conn.execute(
                        """
                        UPDATE transactions SET
                            stages_captured = array_append(stages_captured, $1::text),
                            stage_count     = stage_count + 1,
                            status          = 'failed',
                            completed_at    = NOW()
                         WHERE transaction_id = $2::uuid
                        """,
                        req.stage or "transaction.failed",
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
                        req.stage or "generic",
                        transaction_id,
                    )
        except Exception as e:
            # Never fail the endpoint on Postgres errors — BQ write is still
            # authoritative. Log so we can debug.
            import logging
            logging.getLogger(__name__).warning(f"[v1/events] pg write skipped: {e}")
            # Reset so the BQ row uses caller-supplied values as best-effort
            bis_agent_id = bis_agent_id or None
            transaction_id = transaction_id or None

    # -------------------------------------------------------------------------
    # BigQuery — always written, background thread
    # -------------------------------------------------------------------------
    bq_row = {
        "env_id":              req.env_id,
        "source_service":      req.source_service,
        "event_id":            event_id,
        "transaction_id":      transaction_id or req.transaction_id or event_id,
        "session_id":          req.session_id or event_id,
        "org_id":              org_id,
        "bis_agent_id":        bis_agent_id or req.claimed_agent_id or "anonymous",
        "stage":               req.stage or "generic",
        "channel":             req.channel or "tool",
        "event_type":          req.event_type,
        "raw_payload":         json.dumps(req.event or {}, default=str),
        "payload_fingerprint": payload_fingerprint,
        "risk_score":          req.risk_score,
        "risk_flags":          req.risk_flags or [],
        "tool_name":           req.tool_name,
        "sql_tables":          req.sql_tables or [],
        "code_language":       req.code_language,
        "output_destination":  req.output_destination,
        "data_volume_bytes":   req.data_volume_bytes,
        "row_count":           req.row_count,
        "bis_ingested":        False,
        "timestamp_ms":        now_ms,
        "captured_at":         time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime()),
    }

    threading.Thread(
        target=insert_event_to_bq,
        args=(bq_row,),
        daemon=True,
    ).start()

    # ── Fire-and-forget BIS ingest ───────────────────────────────────────────
    # Same fire-and-forget pattern as the BigQuery insert above. BIS buffers
    # per-agent on the engine and drains to a signature every 100 events.
    # If this call fails (engine down, network), the event still made it to
    # BigQuery; the BIS catchup tick replays from BQ.
    #
    # Note: bq_row["raw_payload"] is json.dumps()-stringified for BigQuery,
    # but BIS's features.extract_features expects the raw dict. So we pass
    # req.event directly here, NOT bq_row["raw_payload"].
    threading.Thread(
        target=fire_to_bis,
        kwargs={
            "org_id":           org_id,
            "event_id":         event_id,
            "claimed_agent_id": req.claimed_agent_id or "anonymous",
            "env_id":           req.env_id,
            "event_data": {
                "channel":      req.channel or "tool",
                "event_type":   req.event_type,
                "tool_name":    req.tool_name,
                "timestamp_ms": now_ms,
                "raw_payload":  req.event or {},
            },
        },
        daemon=True,
    ).start()

    return V1EventResponse(
        event_id=event_id,
        bis_agent_id=bis_agent_id,
        transaction_id=transaction_id,
    )
