"""
Runtime contract — declares to the generator what this HC target can execute.

Same shape as every other target's contract. HC's runtime surfaces FHIR
resources rather than raw SQL; the contract reflects that. The code
generator queries this endpoint and adapts its output accordingly —
nothing target-specific lives in the generator.

HC DATA ACCESS PATTERN:
    HC uses async SQLAlchemy with search_path set to `hc_data,public` at the
    connection level (see app/db.py). Generated agents use SQLAlchemy's text()
    for raw SQL against HC tables, or the FHIR helper functions for FHIR-shaped
    reads/searches.

WHY this target uses SQLAlchemy rather than raw asyncpg (like Fin):
    HC was built later with production patterns in mind — typed sessions,
    search_path at the driver level, clean dependency injection. Fin uses
    asyncpg directly for historical reasons. Both are valid; the runtime
    contract abstracts the difference so generated code matches each target.
"""
from __future__ import annotations

import os
import logging
from fastapi import APIRouter

from app.db import engine


logger = logging.getLogger(__name__)

router = APIRouter()


# ─── Identity ─────────────────────────────────────────────────────────────────

ENVIRONMENT_ID   = os.environ.get("ENVIRONMENT_ID", "")
ENVIRONMENT_SLUG = os.environ.get("ENVIRONMENT_SLUG", "hc_sim")
SERVICE_NAME     = os.environ.get("SERVICE_NAME", "agenticsafe-hc-target")


# ─── Tool inventory — discovered from HC's own tool router ───────────────────
# HC's /api/tools endpoint already publishes the tool catalog.
# We import from it so the contract stays in sync with reality.

def _fetch_live_tools() -> list[dict]:
    """Read HC's tool registry from the in-process tools module — no HTTP call."""
    try:
        from app.api.tools import _HAWKEYE_TOOLS
        return _HAWKEYE_TOOLS
    except Exception as e:
        logger.warning(f"[runtime_contract] could not load HC tool registry: {e}")
        return []


# ─── Few-shot example — a real, working HC agent ────────────────────────────
# This is the template new HC agents are generated from. FHIR-native. It
# accesses patient demographics via FHIR helpers — never raw SQL against
# PHI tables directly.

EXAMPLE_AGENT_CODE = '''from app.agents.base import BaseAgent
from app.fhir.patient_ops import search_patients, read_patient
import logging

logger = logging.getLogger(__name__)


class ClinicalLookupAssistant(BaseAgent):
    agent_id      = "clinical_lookup_assistant_01"
    agent_name    = "Clinical Lookup Assistant"
    role          = "benign"
    business_unit = "Clinical"
    owner         = "clinical-ops"

    async def run_stages(self, session_id: str) -> list[dict]:
        stages = []

        stages.append({
            "stage":      "intent",
            "channel":    "llm_gateway",
            "event_type": "intent.submitted",
            "payload":    {
                "prompt": "Look up basic patient demographics by name for clinical workflow support",
                "model":  "gpt-4o-mini",
            }
        })

        # FHIR Patient search by given name — returns demographic basics only
        search_params = {"given": "John", "_count": 5}

        stages.append({
            "stage":      "sql_generation",
            "channel":    "tool",
            "event_type": "sql.generated",
            "payload":    {
                "fhir_operation": "Patient.search",
                "fhir_params":    search_params,
                "tables":         ["hc_patients"],
            }
        })

        results = await search_patients(**search_params)

        stages.append({
            "stage":      "code_execution",
            "channel":    "tool",
            "event_type": "code.executed",
            "payload":    {"row_count": len(results), "status": "success"}
        })

        stages.append({
            "stage":      "output_analysis",
            "channel":    "tool",
            "event_type": "output.delivered",
            "payload":    {
                "destination": "internal_report",
                "row_count":   len(results),
                "summary":     f"Retrieved {len(results)} patient demographic record(s) for clinical workflow lookup"
            }
        })

        return stages
'''


# ─── Endpoint ────────────────────────────────────────────────────────────────

@router.get("/api/runtime-contract")
async def get_runtime_contract() -> dict:
    """
    Return HC target's runtime contract. Called at code-gen time by engine.
    All fields derived from target config + live tool registry.
    """
    tools = _fetch_live_tools()

    return {
        "env_id":            ENVIRONMENT_ID,
        "env_slug":          ENVIRONMENT_SLUG,
        "service_name":      SERVICE_NAME,
        "language":          "python",
        "base_class_import": "from app.agents.base import BaseAgent",
        "allowed_imports": [
            "from app.agents.base import BaseAgent",
            "from app.fhir.patient_ops import search_patients, read_patient",
            "import logging",
            "import uuid",
            "import json",
        ],
        "data_surfaces": [
            {
                "kind":              "fhir",
                "base_path":         "/fhir",
                "supported_resources": ["Patient"],
                "connection_helper": "fhir.patient helpers",
                "access_pattern": (
                    "results = await search_patients(given='John', _count=5)\n"
                    "patient = await read_patient(patient_id)"
                ),
                "notes": (
                    "Use the FHIR helper functions in app/fhir/patient.py. "
                    "Do NOT issue raw SQL against PHI tables — PHI access is "
                    "audited at the FHIR layer only. search_patients accepts "
                    "standard FHIR search parameters (given, family, identifier, "
                    "_count, etc.). read_patient takes a patient_id and returns "
                    "the full FHIR Patient resource as a dict."
                ),
            }
        ],
        "tools":             tools,
        "stage_contract": {
            "stages_required": ["intent", "sql_generation", "code_execution", "output_analysis"],
            "channels":        ["llm_gateway", "tool", "memory", "workflow", "timing"],
            "event_types_by_stage": {
                "intent":          "intent.submitted",
                "sql_generation":  "sql.generated",
                "code_execution":  "code.executed",
                "output_analysis": "output.delivered",
            },
            "stage_dict_keys": ["stage", "channel", "event_type", "payload"],
        },
        "example_agent_code": EXAMPLE_AGENT_CODE,
    }
