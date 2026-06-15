"""
app/db/pool.py
==============

Single asyncpg connection pool for the entire engine process.

Design principle
----------------
One pool per process, created at FastAPI startup via the lifespan handler,
closed at shutdown. Every caller (HTTP handlers, background tasks) borrows
connections from this one pool. No router is allowed to call
asyncpg.create_pool directly.

Why that matters
----------------
Cloud SQL imposes a hard limit on concurrent connections. When each router
owns its own pool, the total open connection count is:

    (# routers) × (pool.max_size) × (# Cloud Run instances)

That multiplies past the Postgres limit very quickly and surfaces as
asyncpg.exceptions.TooManyConnectionsError under normal load. One shared
pool lets us reason about connections against the true limit:

    (pool.max_size) × (# Cloud Run instances) ≤ cloud_sql_max_connections

Sizing
------
Pool sizing is controlled via environment variables so we can tune per
environment without code changes:

    DB_POOL_MIN_SIZE           (default 1)
    DB_POOL_MAX_SIZE           (default 4)
    DB_POOL_COMMAND_TIMEOUT_S  (default 30)
    DB_POOL_ACQUIRE_TIMEOUT_S  (default 10)
    DB_POOL_MAX_INACTIVE_S     (default 300)

Defaults are chosen for the demo environment's db-f1-micro Postgres
(max_connections = 25) with Cloud Run maxScale = 5. Production tiers
with 200+ max_connections should set DB_POOL_MAX_SIZE higher via env.

Future-proofing
---------------
The public dependency `get_db_pool(request)` returns `asyncpg.Pool`
today. At multi-tenant shard-routing time, this function becomes the
seam: it reads the org_id off the request and returns the pool for the
right shard. Router code does not change — they just keep depending
on `get_db_pool`.
"""
from __future__ import annotations

import logging
import os

import asyncpg
from fastapi import Request
from starlette.datastructures import State

logger = logging.getLogger("agenticsafe.engine.db")


# ─── Configuration ──────────────────────────────────────────────────────────

def _int_env(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, "").strip() or default)
    except ValueError:
        logger.warning("invalid int for env %s, using default %d", name, default)
        return default


DB_URL              = os.environ.get("DATABASE_URL", "")
POOL_MIN_SIZE       = _int_env("DB_POOL_MIN_SIZE", 1)
POOL_MAX_SIZE       = _int_env("DB_POOL_MAX_SIZE", 4)
POOL_CMD_TIMEOUT_S  = _int_env("DB_POOL_COMMAND_TIMEOUT_S", 30)
POOL_ACQ_TIMEOUT_S  = _int_env("DB_POOL_ACQUIRE_TIMEOUT_S", 10)
POOL_MAX_INACTIVE_S = _int_env("DB_POOL_MAX_INACTIVE_S", 300)


# ─── Lifecycle ──────────────────────────────────────────────────────────────

async def init_pool() -> asyncpg.Pool:
    """
    Called once on app startup from the lifespan handler.
    Returns the created pool. The caller is responsible for storing it
    on app.state so both HTTP handlers and background tasks can reach it.
    """
    if not DB_URL:
        raise RuntimeError("DATABASE_URL is not set; engine cannot start")

    logger.info(
        "init_pool: min=%d max=%d cmd_timeout=%ds acquire_timeout=%ds max_inactive=%ds",
        POOL_MIN_SIZE, POOL_MAX_SIZE, POOL_CMD_TIMEOUT_S,
        POOL_ACQ_TIMEOUT_S, POOL_MAX_INACTIVE_S,
    )

    pool = await asyncpg.create_pool(
        DB_URL,
        min_size=POOL_MIN_SIZE,
        max_size=POOL_MAX_SIZE,
        command_timeout=POOL_CMD_TIMEOUT_S,
        timeout=POOL_ACQ_TIMEOUT_S,
        max_inactive_connection_lifetime=POOL_MAX_INACTIVE_S,
    )

    # Fail loud if we cannot talk to Postgres at startup.
    async with pool.acquire() as conn:
        await conn.fetchval("SELECT 1")

    logger.info("init_pool: ready")
    return pool


async def close_pool(pool: asyncpg.Pool | None) -> None:
    """
    Called once on app shutdown from the lifespan handler.
    Gracefully drains in-flight queries, then closes all sockets.
    """
    if pool is None:
        return
    logger.info("close_pool: closing")
    await pool.close()
    logger.info("close_pool: closed")


# ─── FastAPI dependency ─────────────────────────────────────────────────────

def get_db_pool(request: Request) -> asyncpg.Pool:
    """
    FastAPI dependency. Usage in a router:

        from app.db.pool import get_db_pool
        from fastapi import Depends
        import asyncpg

        @router.get("/something")
        async def handler(
            pool: asyncpg.Pool = Depends(get_db_pool),
            org_id: str = Depends(get_org_id),
        ):
            rows = await pool.fetch("SELECT ... WHERE org_id = $1", org_id)
            ...

    Future shard-routing implementation will read org_id off the request
    context and return the correct shard's pool. Handler signatures will
    not change.
    """
    pool = getattr(request.app.state, "db_pool", None)
    if pool is None:
        raise RuntimeError(
            "db_pool is not initialized on app.state. "
            "This means the FastAPI lifespan handler did not run or failed. "
            "Check engine startup logs."
        )
    return pool


def get_db_pool_from_state(state: State) -> asyncpg.Pool:
    """
    Same pool, but retrievable without a Request. Intended for background
    tasks (e.g. scheduler_loop) that do not run inside an HTTP request.
    """
    pool = getattr(state, "db_pool", None)
    if pool is None:
        raise RuntimeError("db_pool not initialized on app.state")
    return pool
