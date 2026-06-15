"""
Database module — async SQLAlchemy engine and session factory.

Usage in endpoints:
    from app.db import get_db
    async def handler(db: AsyncSession = Depends(get_db)):
        ...

All queries run against the `hc_data` schema. We set search_path via asyncpg
server_settings so it's applied for every connection at the driver level —
this is the production-correct pattern for async pools; connection-level
event listeners don't reliably propagate SET commands through the async
pool's greenlet boundary.
"""
from __future__ import annotations

from typing import AsyncIterator

from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)

from app.config import get_settings


_settings = get_settings()


def _make_engine() -> AsyncEngine:
    # asyncpg-specific connect args: set search_path for every connection
    # at the driver level. This survives the async pool boundary correctly.
    connect_args = {
        "server_settings": {
            "search_path": "hc_data,public",
            "application_name": _settings.service_name,
        },
    }

    return create_async_engine(
        _settings.database_url,
        pool_size=_settings.db_pool_size,
        max_overflow=_settings.db_max_overflow,
        pool_pre_ping=_settings.db_pool_pre_ping,
        echo=False,
        future=True,
        connect_args=connect_args,
    )


engine: AsyncEngine = _make_engine()

SessionLocal: async_sessionmaker[AsyncSession] = async_sessionmaker(
    engine,
    expire_on_commit=False,
    autoflush=False,
    autocommit=False,
)


async def get_db() -> AsyncIterator[AsyncSession]:
    """FastAPI dependency — yields a session, closes on finally."""
    session = SessionLocal()
    try:
        yield session
    finally:
        await session.close()


async def dispose_engine() -> None:
    await engine.dispose()
