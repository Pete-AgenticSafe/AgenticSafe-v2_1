"""
FHIR CapabilityStatement
=========================

FHIR R4 requires every conformant server to expose a CapabilityStatement
at `/fhir/metadata`. Clients use this to discover:
- Which resources the server supports
- Which interactions (read, search) are available per resource

This endpoint is also used by Scout/Observer to introspect the service.

Security declaration: NONE. This is intentional — AgenticSafe's thesis is
agent governance without credentials. The simulated environment is
deliberately open so that detection/remediation can observe everything.
"""
from __future__ import annotations

from fastapi import APIRouter

from app.config import get_settings
from app.fhir.base import now_iso


router = APIRouter(tags=["fhir"])
_settings = get_settings()


# Resources the HC target service supports, with allowed interactions.
# Update this when new resource endpoints are added.
_SUPPORTED_RESOURCES: list[tuple[str, list[str]]] = [
    ("Patient",            ["read", "search-type"]),
    ("Practitioner",       ["read", "search-type"]),
    ("Encounter",          ["read", "search-type"]),
    ("Observation",        ["read", "search-type"]),
    ("ServiceRequest",     ["read", "search-type"]),
    ("MedicationRequest",  ["read", "search-type"]),
    ("Condition",          ["read", "search-type"]),
    ("AllergyIntolerance", ["read", "search-type"]),
    ("Appointment",        ["read", "search-type"]),
    ("Coverage",           ["read", "search-type"]),
    ("Claim",              ["read", "search-type"]),
    ("DocumentReference",  ["read", "search-type"]),
    ("AuditEvent",         ["read", "search-type"]),
    ("Organization",       ["read", "search-type"]),
]


@router.get("/fhir/metadata")
async def capability_statement() -> dict:
    """FHIR CapabilityStatement declaring this server's behavior."""
    resources = []
    for name, interactions in _SUPPORTED_RESOURCES:
        resources.append({
            "type":        name,
            "interaction": [{"code": code} for code in interactions],
        })

    return {
        "resourceType":   "CapabilityStatement",
        "status":         "active",
        "date":           now_iso(),
        "publisher":      "AgenticSafe",
        "kind":           "instance",
        "software": {
            "name":    "AgenticSafe HC Target",
            "version": "0.1.0",
        },
        "implementation": {
            "description": "AgenticSafe Healthcare Simulated Environment — FHIR R4 Target Service",
            "url":         _settings.base_url + "/fhir",
        },
        "fhirVersion": "4.0.1",
        "format":      ["application/fhir+json", "application/json"],
        "rest": [{
            "mode": "server",
            "security": {
                "cors":        True,
                "description": "Open endpoints by design — governance at detection/remediation layer",
            },
            "resource": resources,
        }],
    }
