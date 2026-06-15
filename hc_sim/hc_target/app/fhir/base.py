"""
FHIR R4 Base Helpers
=====================

Shared utilities for building FHIR R4 compliant responses:
- Bundle envelope for search results
- OperationOutcome for errors
- Common `meta`, `identifier`, `reference` blocks
- Search parameter parsing (FHIR standard params: _count, _id, _lastUpdated, etc.)

All resource modules compose these helpers to produce R4-compliant output.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Iterable, Optional
from urllib.parse import urlencode

from fastapi import Request

from app.config import get_settings


_settings = get_settings()


# =============================================================================
# Meta / identifier helpers
# =============================================================================

def now_iso() -> str:
    """FHIR instant: ISO-8601 UTC with seconds precision."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S+00:00")


def make_meta(last_updated: Optional[datetime] = None, version_id: str = "1") -> dict:
    """Return a FHIR `meta` block."""
    if last_updated is None:
        last_updated = datetime.now(timezone.utc)
    if last_updated.tzinfo is None:
        last_updated = last_updated.replace(tzinfo=timezone.utc)
    return {
        "versionId":   version_id,
        "lastUpdated": last_updated.strftime("%Y-%m-%dT%H:%M:%S+00:00"),
    }


def make_reference(resource_type: str, fhir_id: str, display: Optional[str] = None) -> dict:
    """Return a FHIR Reference object."""
    ref = {"reference": f"{resource_type}/{fhir_id}"}
    if display:
        ref["display"] = display
    return ref


def make_identifier(
    value: str, system: Optional[str] = None, use: Optional[str] = None
) -> dict:
    ident = {"value": value}
    if system:
        ident["system"] = system
    if use:
        ident["use"] = use
    return ident


# =============================================================================
# Bundle builders
# =============================================================================

def searchset_bundle(
    request: Request,
    resource_type: str,
    resources: list[dict],
    total: int,
    offset: int,
    count: int,
) -> dict:
    """
    Build a FHIR R4 Bundle of type 'searchset'.

    Includes:
    - total: total count matching the search
    - entry[].fullUrl: canonical URL to each resource
    - link[]: self + optional next/prev pagination links
    """
    base = str(request.base_url).rstrip("/")
    self_qs = dict(request.query_params)
    self_url = f"{base}{request.url.path}?{urlencode(self_qs)}" if self_qs else f"{base}{request.url.path}"

    entries = []
    for r in resources:
        rid = r.get("id", "")
        entries.append({
            "fullUrl": f"{base}/fhir/{resource_type}/{rid}",
            "resource": r,
            "search":   {"mode": "match"},
        })

    links = [{"relation": "self", "url": self_url}]

    # Next link
    if offset + count < total:
        next_qs = dict(self_qs)
        next_qs["_count"] = str(count)
        next_qs["_offset"] = str(offset + count)
        links.append({
            "relation": "next",
            "url": f"{base}{request.url.path}?{urlencode(next_qs)}",
        })

    # Previous link
    if offset > 0:
        prev_qs = dict(self_qs)
        prev_qs["_count"] = str(count)
        prev_qs["_offset"] = str(max(0, offset - count))
        links.append({
            "relation": "previous",
            "url": f"{base}{request.url.path}?{urlencode(prev_qs)}",
        })

    return {
        "resourceType": "Bundle",
        "type":         "searchset",
        "timestamp":    now_iso(),
        "total":        total,
        "link":         links,
        "entry":        entries,
    }


# =============================================================================
# OperationOutcome (errors, warnings, info)
# =============================================================================

def operation_outcome(
    severity: str,
    code: str,
    text: str,
    diagnostics: Optional[str] = None,
) -> dict:
    """
    Build a FHIR OperationOutcome resource.

    severity: 'fatal' | 'error' | 'warning' | 'information'
    code:     FHIR issue-type code (e.g., 'not-found', 'forbidden', 'invalid', 'login')
    """
    issue: dict = {
        "severity": severity,
        "code":     code,
        "details":  {"text": text},
    }
    if diagnostics:
        issue["diagnostics"] = diagnostics

    return {
        "resourceType": "OperationOutcome",
        "issue":        [issue],
    }


def not_found_outcome(resource_type: str, fhir_id: str) -> dict:
    return operation_outcome(
        "error",
        "not-found",
        f"{resource_type}/{fhir_id} was not found",
    )


def invalid_outcome(text: str, diagnostics: Optional[str] = None) -> dict:
    return operation_outcome("error", "invalid", text, diagnostics)


def forbidden_outcome(text: str) -> dict:
    return operation_outcome("error", "forbidden", text)


# =============================================================================
# Search parameter parsing
# =============================================================================

def parse_pagination(request: Request, default_count: int = 20, max_count: int = 100) -> tuple[int, int]:
    """
    Parse FHIR standard pagination params.

    Returns (count, offset). Clamps to [1..max_count].
    Uses `_count` and `_offset` (non-standard but pragmatic; FHIR usually uses
    page links rather than offsets — we still emit proper next/prev links).
    """
    qp = request.query_params
    try:
        count = int(qp.get("_count", default_count))
    except (TypeError, ValueError):
        count = default_count
    try:
        offset = int(qp.get("_offset", 0))
    except (TypeError, ValueError):
        offset = 0
    count = max(1, min(count, max_count))
    offset = max(0, offset)
    return count, offset


def parse_date_range(
    request: Request, param: str = "date"
) -> tuple[Optional[str], Optional[str]]:
    """
    Parse FHIR date range params with prefix operators.
    Supports:
      ?date=ge2025-01-01     -> (>=, '2025-01-01')
      ?date=le2025-12-31     -> (<=, '2025-12-31')
      ?date=2025-06-15       -> (=,  '2025-06-15')  (treated as range [start..end])

    Returns (ge, le) as ISO date strings or None.
    """
    raw = request.query_params.get(param)
    if not raw:
        return (None, None)

    prefix = raw[:2]
    if prefix in ("ge", "gt"):
        return (raw[2:], None)
    if prefix in ("le", "lt"):
        return (None, raw[2:])
    if prefix == "eq":
        return (raw[2:], raw[2:])
    # No prefix — exact match means [same, same]
    return (raw, raw)
