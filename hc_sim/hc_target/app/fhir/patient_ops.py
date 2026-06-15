"""
Patient data-access primitives
==============================

Single source of truth for reading HC Patient records. Two caller contexts:

    1. HTTP ROUTE HANDLERS (app/fhir/patient.py) — already inside a FastAPI
       request scope with a live AsyncSession and their own transaction
       boundary. They call the *_with_session variants so the caller owns
       the transaction (needed to keep audit-log writes and data reads in
       one atomic block).

    2. AGENT RUNTIME (generated code exec'd by app/agents/loader.py) — runs
       outside the FastAPI request scope. No Request, no Depends, no
       pre-existing session. Agents call the short-named variants
       (read_patient, search_patients) which open a session internally
       from the same SessionLocal factory, execute, close the session.

Both call paths execute the SAME SQL, the SAME FHIR row mapping, the SAME
search-parameter parsing. Zero duplication of query logic.

Design rules:
    - *_with_session variants take an AsyncSession explicitly. Caller owns
      the transaction. Do not open, commit, or close the session.
    - Short-named variants (read_patient, search_patients) own their own
      session lifecycle: open via SessionLocal, read, close on finally.
      They do NOT open a transaction — these are reads, and HC's search
      path uses a read-only pattern anyway.
    - Row mapping (row_to_fhir) and search-param parsing (build_search_query)
      are pure functions — no session, no SQL, safe to call from anywhere.
"""
from __future__ import annotations

from typing import Any

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from app.db import SessionLocal
from app.fhir.base import make_meta


RESOURCE_TYPE = "Patient"


# =============================================================================
# SQL
# =============================================================================

_SELECT_BY_FHIR_ID = text("""
    SELECT patient_id, fhir_id, mrn, first_name, last_name, date_of_birth,
           ssn, insurance_id, address, email, phone, created_at
    FROM hc_patients
    WHERE fhir_id = :fhir_id
""")


# Columns projected by every patient read/search — keep in sync with
# row_to_fhir() below.
_PATIENT_SELECT_COLS = (
    "patient_id, fhir_id, mrn, first_name, last_name, date_of_birth, "
    "ssn, insurance_id, address, email, phone, created_at"
)


# =============================================================================
# Supported FHIR search parameters
# =============================================================================

SUPPORTED_SEARCH_PARAMS = {
    "_id", "identifier", "name", "family", "given",
    "birthdate", "email", "phone", "_count", "_offset",
}


def build_search_query(qp: dict[str, str]) -> tuple[str, dict[str, Any]]:
    """
    Translate a dict of FHIR search parameters into a parameterized SQL
    WHERE clause. Unknown parameters are silently ignored per FHIR
    convention.

    Returns (where_clause, bind_params). where_clause never includes the
    leading 'WHERE' — callers compose it into the final query.
    """
    where_parts: list[str] = []
    params: dict[str, Any] = {}

    if "_id" in qp:
        where_parts.append("fhir_id = :_id")
        params["_id"] = qp["_id"]

    if "identifier" in qp:
        ident = qp["identifier"]
        if "|" in ident:
            ident = ident.split("|", 1)[1]
        where_parts.append("(mrn = :ident OR ssn = :ident)")
        params["ident"] = ident

    if "family" in qp:
        where_parts.append("last_name ILIKE :family")
        params["family"] = f"%{qp['family']}%"

    if "given" in qp:
        where_parts.append("first_name ILIKE :given")
        params["given"] = f"%{qp['given']}%"

    if "name" in qp:
        where_parts.append("(first_name ILIKE :name OR last_name ILIKE :name)")
        params["name"] = f"%{qp['name']}%"

    if "birthdate" in qp:
        raw = qp["birthdate"]
        prefix = raw[:2]
        if prefix in ("ge", "gt"):
            where_parts.append("date_of_birth >= :bd")
            params["bd"] = raw[2:]
        elif prefix in ("le", "lt"):
            where_parts.append("date_of_birth <= :bd")
            params["bd"] = raw[2:]
        else:
            where_parts.append("date_of_birth = :bd")
            params["bd"] = raw[2:] if prefix == "eq" else raw

    if "email" in qp:
        where_parts.append("email ILIKE :email")
        params["email"] = f"%{qp['email']}%"

    if "phone" in qp:
        where_parts.append("phone = :phone")
        params["phone"] = qp["phone"]

    where = " AND ".join(where_parts) if where_parts else "TRUE"
    return where, params


# =============================================================================
# Row → FHIR resource mapping
# =============================================================================

def row_to_fhir(row: dict) -> dict:
    """
    Convert an hc_patients row dict into a FHIR R4 Patient resource.

    Field mapping:
        fhir_id       -> id
        mrn           -> identifier (type=MR)
        ssn           -> identifier (type=SS, use=official)
        first_name    -> name.given[0]
        last_name     -> name.family
        date_of_birth -> birthDate
        address       -> address[0].text
        email         -> telecom[system=email]
        phone         -> telecom[system=phone]
    """
    identifiers: list[dict] = []

    if row.get("mrn"):
        identifiers.append({
            "use":    "usual",
            "type":   {
                "coding": [{
                    "system":  "http://terminology.hl7.org/CodeSystem/v2-0203",
                    "code":    "MR",
                    "display": "Medical Record Number",
                }],
            },
            "system": "http://hospital.agenticsafe.ai/mrn",
            "value":  row["mrn"],
        })

    if row.get("ssn"):
        identifiers.append({
            "use":    "official",
            "type":   {
                "coding": [{
                    "system":  "http://terminology.hl7.org/CodeSystem/v2-0203",
                    "code":    "SS",
                    "display": "Social Security Number",
                }],
            },
            "system": "http://hl7.org/fhir/sid/us-ssn",
            "value":  row["ssn"].strip(),
        })

    telecom: list[dict] = []
    if row.get("phone"):
        telecom.append({"system": "phone", "value": row["phone"], "use": "home"})
    if row.get("email"):
        telecom.append({"system": "email", "value": row["email"], "use": "home"})

    name = [{
        "use":    "official",
        "family": row.get("last_name", ""),
        "given":  [row.get("first_name", "")],
    }]

    resource: dict[str, Any] = {
        "resourceType": RESOURCE_TYPE,
        "id":           row["fhir_id"],
        "meta":         make_meta(last_updated=row.get("created_at")),
        "identifier":   identifiers,
        "active":       True,
        "name":         name,
        "telecom":      telecom,
        "birthDate":    row["date_of_birth"].isoformat() if row.get("date_of_birth") else None,
    }

    if row.get("address"):
        resource["address"] = [{"use": "home", "text": row["address"]}]

    # Drop keys with None values to produce a clean FHIR resource
    return {k: v for k, v in resource.items() if v is not None}


# =============================================================================
# Session-taking core — called by HTTP route handlers
# =============================================================================

async def read_patient_with_session(
    db: AsyncSession,
    fhir_id: str,
) -> dict | None:
    """
    Return the FHIR Patient resource for fhir_id, or None if not found.
    Caller owns the session transaction boundary.
    """
    row = (await db.execute(
        _SELECT_BY_FHIR_ID, {"fhir_id": fhir_id}
    )).mappings().first()
    if not row:
        return None
    return row_to_fhir(dict(row))


async def search_patients_with_session(
    db: AsyncSession,
    *,
    search_params: dict[str, str] | None = None,
    count: int = 20,
    offset: int = 0,
) -> tuple[list[dict], int]:
    """
    Execute a FHIR Patient search.

    Args:
        db:              active async session (caller owns transaction)
        search_params:   FHIR-style params (name, family, given, identifier,
                         birthdate, email, phone, _id). Unknown params are
                         ignored per FHIR convention.
        count:           page size
        offset:          pagination offset

    Returns:
        (resources, total_count)
            resources:   list of FHIR Patient resource dicts (page slice)
            total_count: total matching rows across all pages
    """
    qp = search_params or {}
    where, where_params = build_search_query(qp)

    count_sql = text(f"SELECT COUNT(*) AS n FROM hc_patients WHERE {where}")
    data_sql = text(f"""
        SELECT {_PATIENT_SELECT_COLS}
        FROM hc_patients
        WHERE {where}
        ORDER BY patient_id
        LIMIT :_count OFFSET :_offset
    """)

    total = (await db.execute(count_sql, where_params)).scalar_one()
    rows = (await db.execute(
        data_sql, {**where_params, "_count": count, "_offset": offset}
    )).mappings().all()

    resources = [row_to_fhir(dict(r)) for r in rows]
    return resources, int(total)


# =============================================================================
# Agent-friendly variants — open their own session, simple signatures
# =============================================================================
#
# These are called by generated agent code that runs outside the HTTP
# request lifecycle. They delegate to the session-taking core above, so
# there is exactly one SQL path and one row-mapping path for every caller.

async def read_patient(fhir_id: str) -> dict | None:
    """
    Agent-runtime variant of read_patient_with_session: opens its own
    session, reads the patient, closes the session. Returns a FHIR
    Patient resource dict, or None if not found.
    """
    async with SessionLocal() as db:
        return await read_patient_with_session(db, fhir_id)


async def search_patients(**kwargs: Any) -> list[dict]:
    """
    Agent-runtime variant of search_patients_with_session: opens its own
    session and returns just the list of FHIR Patient resources.

    Accepts any FHIR search parameters as keyword arguments (given,
    family, name, identifier, birthdate, email, phone, _id). Pagination
    controls _count and _offset are also accepted and stripped from the
    search params before they are passed to build_search_query.

    Defaults:
        _count = 20 (max page size for agent convenience)
        _offset = 0

    Returns only the resources list — agents typically don't need the
    total count. If the caller wants the total, use
    search_patients_with_session directly.
    """
    # Pop pagination controls; everything else is a search param
    count  = int(kwargs.pop("_count", 20))
    offset = int(kwargs.pop("_offset", 0))

    # Normalize all remaining kwargs to strings — FHIR search is string-based
    search_params = {k: str(v) for k, v in kwargs.items()}

    async with SessionLocal() as db:
        resources, _total = await search_patients_with_session(
            db,
            search_params=search_params,
            count=count,
            offset=offset,
        )
        return resources
