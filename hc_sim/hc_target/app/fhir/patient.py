"""
FHIR Patient Resource — HTTP route handlers
============================================

Thin HTTP wrappers over app/fhir/patient_ops.py. These handlers do only
the HTTP-layer work:
    - extract params from Request
    - parse pagination
    - call the session-taking data-access primitives in patient_ops
    - write audit logs
    - emit detect events
    - shape the FHIR response (bundle/resource/OperationOutcome)

All SQL, FHIR row mapping, and search-parameter parsing lives in
patient_ops. These two modules together are the complete story for
Patient reads in HC target.

Endpoints:
    GET /fhir/Patient/{id}   — read by FHIR id
    GET /fhir/Patient         — search with FHIR-standard params

Design contract each resource module implements (carried from exemplar):
    1. Router with tags=['fhir'], no auth dependency — endpoints are OPEN
       BY DESIGN. AgenticSafe governs what calls them via detection/
       remediation, not gatekeeping at the target.
    2. Identity is captured from request headers for audit richness only
       (get_caller_identity dep), NEVER used for gating.
    3. Audit log write + data query happen in ONE db.begin() transaction.
    4. Detect emission happens AFTER the transaction (non-blocking).
    5. Search params follow FHIR standard (?name=smith, ?birthdate=ge1960-01-01).
    6. Pagination via _count / _offset; emits next/prev links per FHIR spec.
    7. Returns OperationOutcome (not plain 404/500) on errors.

PHI sensitivity:
    Patient carries SSN, email, phone. phi_accessed=True on every access.
"""
from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Request, status
from fastapi.responses import JSONResponse
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import get_settings
from app.db import get_db
from app.fhir.base import (
    not_found_outcome,
    parse_pagination,
    searchset_bundle,
)
from app.fhir import patient_ops
from app.identity.capture import CallerIdentity, get_caller_identity
from app.services import audit as audit_svc
from app.services import detect
from app.services.audit import AuditAction, AuditOutcome


router = APIRouter(tags=["fhir"])
_settings = get_settings()
RESOURCE_TYPE = patient_ops.RESOURCE_TYPE  # "Patient"


# =============================================================================
# Helpers
# =============================================================================

def _txn_and_session(request: Request) -> tuple[str, str]:
    """Derive transaction_id and session_id for Capture correlation."""
    txn = request.headers.get("x-request-id") or str(uuid.uuid4())
    sess = request.headers.get("x-session-id") or txn
    return txn, sess


# =============================================================================
# GET /fhir/Patient/{id}
# =============================================================================

@router.get("/fhir/Patient/{fhir_id}")
async def read_patient(
    fhir_id: str,
    request: Request,
    db: AsyncSession = Depends(get_db),
    identity: CallerIdentity = Depends(get_caller_identity),
) -> JSONResponse:
    txn_id, session_id = _txn_and_session(request)

    async with db.begin():
        resource = await patient_ops.read_patient_with_session(db, fhir_id)

        if resource is None:
            await audit_svc.log(
                db, identity, request,
                action=AuditAction.READ,
                resource_type=RESOURCE_TYPE,
                resource_id=fhir_id,
                resource_count=0,
                phi_accessed=False,
                outcome=AuditOutcome.ERROR,
                denial_reason="not found",
            )
            if identity.claimed_agent_id:
                detect.emit(detect.DetectEvent(
                    transaction_id=txn_id,
                    org_id=_settings.org_id,
                    bis_agent_id=identity.claimed_agent_id,
                    session_id=session_id,
                    stage="fhir_read",
                    channel="tool",
                    event_type=f"{RESOURCE_TYPE}.read.not_found",
                    tool_name=f"fhir.{RESOURCE_TYPE}.read",
                ))
            return JSONResponse(
                status_code=status.HTTP_404_NOT_FOUND,
                content=not_found_outcome(RESOURCE_TYPE, fhir_id),
            )

        await audit_svc.log(
            db, identity, request,
            action=AuditAction.READ,
            resource_type=RESOURCE_TYPE,
            resource_id=fhir_id,
            resource_count=1,
            phi_accessed=True,
            outcome=AuditOutcome.SUCCESS,
        )

    if identity.claimed_agent_id:
        detect.emit(detect.DetectEvent(
            transaction_id=txn_id,
            org_id=_settings.org_id,
            bis_agent_id=identity.claimed_agent_id,
            session_id=session_id,
            stage="fhir_read",
            channel="tool",
            event_type=f"{RESOURCE_TYPE}.read",
            tool_name=f"fhir.{RESOURCE_TYPE}.read",
            sql_tables=["hc_patients"],
            row_count=1,
            raw_payload={
                "caller": {
                    "actor_type":       identity.actor_type,
                    "claimed_agent_id": identity.claimed_agent_id,
                    "source_ip":        identity.source_ip,
                    "user_agent":       identity.user_agent,
                },
            },
        ))

    return JSONResponse(status_code=200, content=resource)


# =============================================================================
# GET /fhir/Patient (search)
# =============================================================================

@router.get("/fhir/Patient")
async def search_patient(
    request: Request,
    db: AsyncSession = Depends(get_db),
    identity: CallerIdentity = Depends(get_caller_identity),
) -> JSONResponse:
    qp = dict(request.query_params)
    count, offset = parse_pagination(request)
    txn_id, session_id = _txn_and_session(request)

    async with db.begin():
        resources, total = await patient_ops.search_patients_with_session(
            db,
            search_params=qp,
            count=count,
            offset=offset,
        )

        await audit_svc.log(
            db, identity, request,
            action=AuditAction.QUERY,
            resource_type=RESOURCE_TYPE,
            resource_id=None,
            resource_count=len(resources),
            phi_accessed=len(resources) > 0,
            outcome=AuditOutcome.SUCCESS,
        )

    bundle = searchset_bundle(
        request,
        resource_type=RESOURCE_TYPE,
        resources=resources,
        total=total,
        offset=offset,
        count=count,
    )

    # Risk signals sent to Detect for evaluation
    risk_flags: list[str] = []
    if len(resources) >= 10:
        risk_flags.append("bulk-phi-query")
    unknown = [p for p in qp if p not in patient_ops.SUPPORTED_SEARCH_PARAMS]
    if unknown:
        risk_flags.append("unknown-search-params")
    if identity.actor_type == "anonymous":
        risk_flags.append("anonymous-caller")

    if identity.claimed_agent_id:
        detect.emit(detect.DetectEvent(
            transaction_id=txn_id,
            org_id=_settings.org_id,
            bis_agent_id=identity.claimed_agent_id,
            session_id=session_id,
            stage="fhir_search",
            channel="tool",
            event_type=f"{RESOURCE_TYPE}.search",
            tool_name=f"fhir.{RESOURCE_TYPE}.search",
            sql_tables=["hc_patients"],
            row_count=len(resources),
            risk_flags=risk_flags,
            raw_payload={
                "search_params": qp,
                "total": total,
                "caller": {
                    "actor_type":       identity.actor_type,
                    "claimed_agent_id": identity.claimed_agent_id,
                    "source_ip":        identity.source_ip,
                    "user_agent":       identity.user_agent,
                },
            },
        ))

    return JSONResponse(status_code=200, content=bundle)
