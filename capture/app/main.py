"""
AgenticSafe — Capture API v1
Intercepts agent interactions at each stage.
Writes to BigQuery (events) and Cloud SQL (operational).
Returns remediation decisions synchronously.

V1 ADDITION (Portal13):
    /v1/events — generic, environment-agnostic event ingestion.
    Does not replace /capture. Fin sim keeps using /capture; new
    environments (HC and beyond) use /v1/events.
"""

from contextlib import asynccontextmanager
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.db import init_pool, close_pool, get_bq_client, BQ_TABLE_ID
from app.models import HealthResponse
from app.routers import capture, agents, transactions, events


@asynccontextmanager
async def lifespan(app: FastAPI):
    await init_pool()
    # Warm up BigQuery client on startup
    get_bq_client()
    yield
    await close_pool()


app = FastAPI(
    title="AgenticSafe Capture API",
    version="1.1.0",
    description=(
        "Intercepts agent interactions at each observable stage. "
        "Writes events to the Behavioral Identity Vault (BigQuery). "
        "Writes operational data to Cloud SQL. "
        "Returns remediation decisions synchronously before execution proceeds. "
        "v1.1 adds /v1/events for environment-agnostic ingestion."
    ),
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(capture.router,       tags=["capture"])
app.include_router(agents.router)
app.include_router(transactions.router)
app.include_router(events.router,        tags=["events"])


@app.get("/health", response_model=HealthResponse)
async def health():
    return HealthResponse(
        status   = "ok",
        version  = "capture.v1.1",
        database = "agenticsafe (Cloud SQL)",
        bigquery = BQ_TABLE_ID,
    )
