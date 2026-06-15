"""AgenticSafe Characterize — FastAPI entry point."""
from contextlib import asynccontextmanager
from fastapi import FastAPI

from app.config import get_settings
from app.db import dispose_engine
from app.routers import characterize as characterize_router


_settings = get_settings()


@asynccontextmanager
async def lifespan(app: FastAPI):
    yield
    await dispose_engine()


app = FastAPI(
    title="AgenticSafe Characterize",
    version="1.0.0",
    description=(
        "Real-time LLM-assisted behavioral characterization. "
        "Called by target-side detect.py on intent.submitted events. "
        "Writes verdicts to policy_evaluations (same shape as engine batch evaluator)."
    ),
    lifespan=lifespan,
)

app.include_router(characterize_router.router)


@app.get("/")
async def root():
    return {
        "service": _settings.service_name,
        "version": "1.0.0",
        "model":   _settings.llm_model,
        "routes":  ["POST /characterize"],
    }


@app.get("/health")
async def health():
    return {"service": _settings.service_name, "status": "ok"}
