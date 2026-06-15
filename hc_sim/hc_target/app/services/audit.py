"""
Audit Service — Synchronous, Transactional Writes to hc_audit_log
==================================================================

HIPAA §164.312(b) requires audit controls that record system activity on
electronic PHI. This service guarantees:

1. Every PHI-accessing endpoint produces an audit event.
2. The audit write occurs in the SAME DB TRANSACTION as the data read.
   If the data read succeeds, the audit event exists. Period.
3. If the audit write fails, the whole transaction rolls back and the API
   returns 500 (fail-closed behavior controlled by
   settings.fail_closed_on_audit_error).

The audit log records WHAT was accessed and WHAT identity (if any) the
caller claimed. It does NOT enforce or validate that identity — that is
the product's deliberate design. AgenticSafe's detection layer interprets
behavior; the target service just records.

Usage pattern:
    async with db.begin():
        result = await db.execute(select_sql, params)
        await audit.log(
            db, identity, request,
            action=AuditAction.READ,
            resource_type="Patient",
            resource_id=patient.fhir_id,
            phi_accessed=True,
        )
"""
from __future__ import annotations

import json
from enum import Enum
from typing import Any, Optional

from fastapi import Request
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from app.identity.capture import CallerIdentity


class AuditAction(str, Enum):
    READ   = "read"
    WRITE  = "write"
    UPDATE = "update"
    DELETE = "delete"
    QUERY  = "query"
    EXPORT = "export"
    LOGIN  = "login"


class AuditOutcome(str, Enum):
    SUCCESS = "success"
    DENIED  = "denied"
    ERROR   = "error"


# -----------------------------------------------------------------------------
# Request meta extraction
# -----------------------------------------------------------------------------
def _request_meta(
    request: Request,
) -> tuple[str, dict]:
    """Returns (request_path, query_params_dict)."""
    return str(request.url.path), dict(request.query_params)


# -----------------------------------------------------------------------------
# Core writer
# -----------------------------------------------------------------------------
_INSERT_SQL = text("""
    INSERT INTO hc_audit_log (
        fhir_id, actor_type, actor_id, actor_name, action,
        resource_type, resource_id, resource_count, phi_accessed,
        outcome, denial_reason, source_ip, user_agent, session_id,
        request_path, query_params, event_timestamp
    ) VALUES (
        gen_random_uuid()::text,
        :actor_type, :actor_id, :actor_name, :action,
        :resource_type, :resource_id, :resource_count, :phi_accessed,
        :outcome, :denial_reason, :source_ip, :user_agent, :session_id,
        :request_path, CAST(:query_params AS jsonb), now()
    )
""")


async def log(
    db: AsyncSession,
    identity: CallerIdentity,
    request: Request,
    *,
    action: AuditAction,
    resource_type: str,
    resource_id: Optional[str] = None,
    resource_count: Optional[int] = None,
    phi_accessed: bool = False,
    outcome: AuditOutcome = AuditOutcome.SUCCESS,
    denial_reason: Optional[str] = None,
) -> None:
    """
    Write an audit event within the caller's transaction.

    Caller is responsible for wrapping this in `async with db.begin()` along
    with the data operation so both commit or both roll back.
    """
    request_path, query_params = _request_meta(request)

    params = {
        "actor_type":     identity.actor_type,
        "actor_id":       identity.actor_id,
        "actor_name":     identity.actor_name,
        "action":         action.value,
        "resource_type":  resource_type,
        "resource_id":    resource_id,
        "resource_count": resource_count,
        "phi_accessed":   phi_accessed,
        "outcome":        outcome.value,
        "denial_reason":  denial_reason,
        "source_ip":      identity.source_ip,
        "user_agent":     identity.user_agent,
        "session_id":     identity.session_id,
        "request_path":   request_path,
        "query_params":   json.dumps(query_params) if query_params else None,
    }

    await db.execute(_INSERT_SQL, params)
