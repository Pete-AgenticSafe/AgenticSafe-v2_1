"""
AgenticSafe Recon — FastAPI entry point.
"""
from contextlib import asynccontextmanager
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.config import get_settings
from app.db import dispose_engine
from app.routers import recon


_settings = get_settings()


@asynccontextmanager
async def lifespan(app: FastAPI):
    yield
    await dispose_engine()


app = FastAPI(
    title="AgenticSafe Recon",
    version="1.0.0",
    description=(
        "Environment reconnaissance service. Walks target admin endpoints to "
        "maintain a live inventory of tools, datasets, agents, and integrations "
        "per environment. Writes snapshots to Postgres. Computes drift."
    ),
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(recon.router)


@app.get("/")
async def root() -> dict:
    return {
        "service": _settings.service_name,
        "version": "1.0.0",
        "routes": [
            "POST /recon/scan/{env_id}",
            "POST /recon/scan-all",
            "GET  /recon/status/{env_id}",
            "GET  /recon/inventory/{env_id}",
            "GET  /recon/drift/{env_id}",
        ],
    }


@app.get("/health")
async def health() -> dict:
    return {"service": _settings.service_name, "status": "ok"}
