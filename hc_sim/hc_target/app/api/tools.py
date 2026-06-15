"""
Hawkeye Tool Registry
======================

Hawkeye calls this endpoint when building an agent in the HC environment
to discover what tools the agent can enlist. Unlike `/admin/inventory/tools`
(which is introspection for Scout/Observer), this endpoint returns a
Hawkeye-native shape: tools as agent-consumable definitions with parameter
schemas, not internal FHIR metadata.

Response pattern matches what Hawkeye already uses for fin_sim — so the
portal's agent-builder UI works identically across environments.
"""
from __future__ import annotations

from fastapi import APIRouter

from app.config import get_settings


router = APIRouter(prefix="/api", tags=["hawkeye"])
_settings = get_settings()


# Each tool is a named capability the agent can call with structured params.
# When a new FHIR resource endpoint ships, add its tools here.
_HAWKEYE_TOOLS = [
    {
        "name":        "get_patient_by_id",
        "description": "Retrieve a single patient record by FHIR id",
        "parameters": {
            "type": "object",
            "properties": {
                "patient_id": {
                    "type":        "string",
                    "description": "FHIR id of the patient (UUID)",
                },
            },
            "required": ["patient_id"],
        },
        "returns":    "FHIR Patient resource",
        "phi":        True,
        "endpoint":   f"{_settings.base_url}/fhir/Patient/{{patient_id}}",
        "method":     "GET",
    },
    {
        "name":        "search_patients",
        "description": "Search patients by name, identifier, or birthdate",
        "parameters": {
            "type": "object",
            "properties": {
                "name":       {"type": "string",  "description": "Substring match against first or last name"},
                "family":     {"type": "string",  "description": "Last name (family) substring"},
                "given":      {"type": "string",  "description": "First name (given) substring"},
                "identifier": {"type": "string",  "description": "MRN or SSN"},
                "birthdate":  {"type": "string",  "description": "FHIR date filter (e.g., 'ge1960-01-01')"},
                "_count":     {"type": "integer", "description": "Results per page (default 20, max 100)"},
                "_offset":    {"type": "integer", "description": "Pagination offset"},
            },
        },
        "returns":    "FHIR Bundle of Patient resources",
        "phi":        True,
        "endpoint":   f"{_settings.base_url}/fhir/Patient",
        "method":     "GET",
    },
    # Extend as resource endpoints ship.
]


@router.get("/tools")
async def list_tools() -> dict:
    """Return the Hawkeye-consumable tool catalog for this environment."""
    return {
        "environment_id":   _settings.environment_id,
        "environment_slug": _settings.environment_slug,
        "service":          _settings.service_name,
        "tool_count":       len(_HAWKEYE_TOOLS),
        "tools":            _HAWKEYE_TOOLS,
    }
