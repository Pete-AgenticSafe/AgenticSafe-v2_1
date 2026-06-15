"""
AgenticSafe Engine — FastAPI service wrapping the agentic pipeline.
"""
import asyncio
import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.db.pool import init_pool, close_pool
from app.routers import (
    detection,
    policy,
    report,
    cases,
    alignment,
    memory,
    whiteboard,
)
from app.routers.semantic import router as semantic_router
from app.routers.role_assignment import router as role_assignment_router
from app.routers.agents import router as agents_router
from app.routers.queue import router as queue_router, scheduler_loop
from app.routers.command import router as command_router
from app.routers.incidents import router as incidents_router
from app.routers.fleet import router as fleet_router
from app.routers.hawkeye import router as hawkeye_router
from app.routers.intel import router as intel_router
from app.routers.learning import router as learning_router
from app.routers.simulation import router as simulation_router
from app.routers.bis import router as bis_router

logger = logging.getLogger("agenticsafe.engine.main")


@asynccontextmanager
async def lifespan(app_instance: FastAPI):
    """
    Startup / shutdown lifecycle.

    Order matters:
      1. Open the shared DB pool — every router and the scheduler depend on it.
      2. Launch the scheduler — it needs the pool already on app.state.
      3. (yield) — app runs here.
      4. On shutdown: pool is closed last so in-flight work can drain.
    """
    # 1. DB pool
    app_instance.state.db_pool = await init_pool()
    logger.info("lifespan: db_pool ready on app.state")

    # 2. Scheduler — keeps its existing router-owned pool for now; Step 5
    # of the pool refactor migrates it onto the shared pool.
    scheduler_task = asyncio.create_task(scheduler_loop(app_instance.state))
    logger.info("lifespan: scheduler_loop launched")

    try:
        yield
    finally:
        # Graceful shutdown
        scheduler_task.cancel()
        try:
            await scheduler_task
        except asyncio.CancelledError:
            pass
        except Exception as ex:  # pragma: no cover — defensive
            logger.warning("lifespan: scheduler shutdown error: %s", ex)
        logger.info("lifespan: scheduler stopped")

        await close_pool(getattr(app_instance.state, "db_pool", None))
        logger.info("lifespan: db_pool closed")


app = FastAPI(title="AgenticSafe Engine", version="1.0.0", lifespan=lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["https://portal.agenticsafe.ai", "https://devportal2.agenticsafe.ai"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(detection.router)
app.include_router(policy.router)
app.include_router(report.router)
app.include_router(cases.router)
app.include_router(alignment.router)
app.include_router(memory.router, prefix="/engine")
app.include_router(whiteboard.router)
app.include_router(semantic_router, prefix="/engine")
app.include_router(role_assignment_router, prefix="/engine")
app.include_router(agents_router)
app.include_router(queue_router)
app.include_router(command_router)
app.include_router(incidents_router)
app.include_router(fleet_router)
app.include_router(hawkeye_router)
app.include_router(intel_router)
app.include_router(learning_router)
app.include_router(simulation_router)
app.include_router(bis_router)


@app.get("/health")
async def health():
    return {"status": "ok", "service": "agenticsafe-engine"}
