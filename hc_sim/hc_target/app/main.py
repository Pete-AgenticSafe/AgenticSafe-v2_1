"""
AgenticSafe HC Target Service — FastAPI entry point
====================================================

FHIR R4 server exposing the healthcare simulated environment's data.
Open by design — AgenticSafe governs agent behavior via detection and
remediation, not gatekeeping. Every request is captured, audited, and
emitted to the central detection substrate regardless of identity.

Served at: https://hc-target.agenticsafe.ai
Cloud Run: agenticsafe-hc-target (us-central1, project agenticsafe-demo)

Router structure:
    /fhir/metadata           — CapabilityStatement
    /fhir/Patient/{id}       — Patient read
    /fhir/Patient            — Patient search
    /fhir/...                — additional FHIR resources (extended by Claude Code)
    /api/tools               — Hawkeye tool registry
    /admin/inventory/tools   — Scout/Observer tool inventory
    /admin/inventory/datasets— Scout/Observer dataset inventory
    /admin/inventory/egress  — Scout/Observer egress inventory
    /admin/health            — Liveness + DB reachability
"""
from __future__ import annotations

import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app.admin import inventory as admin_inventory
from app.api import tools as hawkeye_tools
from app.api import runtime_contract
from app.agents import runner as agent_runner
from app.config import get_settings
from app.db import dispose_engine
from app.fhir import capability, patient
from app.services import detect


logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(name)s - %(message)s",
)
_log = logging.getLogger("hc-target")

_settings = get_settings()


@asynccontextmanager
async def lifespan(app: FastAPI):
    _log.info("hc-target starting — env=%s", _settings.environment_slug)
    yield
    _log.info("hc-target shutting down")
    await detect.close_client()
    await dispose_engine()


app = FastAPI(
    title="AgenticSafe HC Target",
    description="FHIR R4 server for the Healthcare simulated environment",
    version="0.1.0",
    lifespan=lifespan,
    default_response_class=JSONResponse,
)

# Open CORS — anything can hit the service, which is the point
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["*"],
)


# -----------------------------------------------------------------------------
# Routers
# -----------------------------------------------------------------------------
app.include_router(capability.router)
app.include_router(patient.router)
# Additional FHIR resource routers added here as Claude Code implements them:
# app.include_router(practitioner.router)
# app.include_router(encounter.router)
# app.include_router(observation.router)
# app.include_router(service_request.router)
# app.include_router(medication_request.router)
# app.include_router(condition.router)
# app.include_router(allergy.router)
# app.include_router(appointment.router)
# app.include_router(coverage.router)
# app.include_router(claim.router)
# app.include_router(document_reference.router)
# app.include_router(audit_event.router)
# app.include_router(organization.router)

app.include_router(hawkeye_tools.router)
app.include_router(admin_inventory.router)
app.include_router(runtime_contract.router)
app.include_router(agent_runner.router)


@app.get("/")
async def root() -> dict:
    return {
        "service":     _settings.service_name,
        "environment": _settings.environment_slug,
        "version":     "0.1.0",
        "capability":  f"{_settings.base_url}/fhir/metadata",
        "tools":       f"{_settings.base_url}/api/tools",
        "health":      f"{_settings.base_url}/admin/health",
    }
