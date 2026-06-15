"""
Database connection to agenticsafe-fin (financial DB).
Uses asyncpg via Cloud SQL proxy socket on Cloud Run.
"""
import os
import asyncpg
from contextlib import asynccontextmanager

DATABASE_URL = os.environ.get(
    "DATABASE_URL",
    "postgresql://finuser:password@/financial?host=/cloudsql/agenticsafe-demo:us-central1:agenticsafe-fin"
)

_pool: asyncpg.Pool | None = None


async def init_pool():
    global _pool
    _pool = await asyncpg.create_pool(DATABASE_URL, min_size=1, max_size=5, command_timeout=30)


async def close_pool():
    global _pool
    if _pool:
        await _pool.close()
        _pool = None


@asynccontextmanager
async def get_conn():
    if _pool is None:
        raise RuntimeError("DB pool not initialized")
    async with _pool.acquire() as conn:
        yield conn
