"""
AgenticSafe Capture API — Database Connections
Two write targets:
  - Cloud SQL (asyncpg)  → operational data (registry, transactions, signals, decisions)
  - BigQuery             → event data lake (agent_events)
"""

import os
import logging
import asyncpg
from contextlib import asynccontextmanager
from google.cloud import bigquery

logger = logging.getLogger(__name__)

# =============================================================================
# Cloud SQL — operational data
# =============================================================================

DATABASE_URL = os.environ.get(
    "DATABASE_URL",
    "postgresql://portal:portal@localhost:5432/agenticsafe"
)

_pool: asyncpg.Pool | None = None


async def init_pool():
    """
    Build connection kwargs from DATABASE_URL.

    asyncpg does not support the `postgresql://...?host=/cloudsql/...` URL
    syntax (SQLAlchemy does; asyncpg does not). When the URL carries a
    `host=` query param pointing at a Unix socket directory (Cloud SQL
    socket mount), parse it into explicit kwargs so asyncpg uses the
    socket instead of defaulting to TCP localhost.
    """
    global _pool
    from urllib.parse import urlparse, parse_qs, unquote

    parsed = urlparse(DATABASE_URL)
    query = parse_qs(parsed.query)
    socket_host = query.get("host", [None])[0]

    if socket_host and socket_host.startswith("/"):
        # Cloud SQL Unix socket path — pass as explicit kwargs
        _pool = await asyncpg.create_pool(
            user=unquote(parsed.username or ""),
            password=unquote(parsed.password or ""),
            database=parsed.path.lstrip("/"),
            host=socket_host,
            min_size=2,
            max_size=10,
            command_timeout=30,
        )
    else:
        # Standard TCP URL — let asyncpg parse it directly
        _pool = await asyncpg.create_pool(
            DATABASE_URL,
            min_size=2,
            max_size=10,
            command_timeout=30,
        )


async def close_pool():
    global _pool
    if _pool:
        await _pool.close()
        _pool = None


def get_pool() -> asyncpg.Pool:
    if _pool is None:
        raise RuntimeError("Database pool not initialized")
    return _pool


@asynccontextmanager
async def get_conn():
    pool = get_pool()
    async with pool.acquire() as conn:
        yield conn


# =============================================================================
# BigQuery — event data lake
# =============================================================================

GCP_PROJECT = os.environ.get("GCP_PROJECT", "agenticsafe-demo")
BQ_DATASET  = os.environ.get("BQ_DATASET", "behavioral_identity_vault")
BQ_TABLE    = os.environ.get("BQ_TABLE", "agent_events")
BQ_TABLE_ID = f"{GCP_PROJECT}.{BQ_DATASET}.{BQ_TABLE}"

_bq_client: bigquery.Client | None = None


def get_bq_client() -> bigquery.Client:
    """
    BigQuery client using Application Default Credentials.
    On Cloud Run this is the service account automatically.
    No key file needed.
    """
    global _bq_client
    if _bq_client is None:
        _bq_client = bigquery.Client(project=GCP_PROJECT)
    return _bq_client


def insert_event_to_bq(event_row: dict) -> None:
    """
    Stream a single agent event row into BigQuery.
    Queryable within seconds of insert.

    Fire and forget — errors are logged but never block the
    capture response. Remediation decision must return < 50ms.
    BigQuery write happens in a background thread.
    """
    try:
        client = get_bq_client()
        errors = client.insert_rows_json(BQ_TABLE_ID, [event_row])
        if errors:
            logger.error(f"BigQuery insert errors for event: {errors}")
    except Exception as e:
        logger.error(f"BigQuery insert failed: {e}")


# =============================================================================
# BIS v2 — fire-and-forget event delivery to engine /engine/bis/ingest
# =============================================================================
# Mirrors the insert_event_to_bq pattern: bg thread, errors logged but never
# raise, never blocks the capture response. The engine's BIS module receives
# events here in real time, buffers them per-agent, and drains to a signature
# every DEFAULT_WINDOW_SIZE (100) events.
#
# Auth:
#   Capture's service account (351861509760-compute@developer.gserviceaccount.com)
#   already has roles/run.invoker on the engine.
#   We mint an OIDC identity token with audience = direct Cloud Run URL.
#   Custom-domain audiences (engine.agenticsafe.ai) silently fail Cloud Run's
#   auth check; ALWAYS use the direct URL.
#
# Failure mode:
#   If the engine ingest call fails (network blip, engine down, transient
#   error), the event still made it to BigQuery via the parallel path.
#   The catchup tick (Cloud Scheduler -> /engine/bis/tick) replays from
#   BigQuery and produces the missing signature. No data loss.

import threading

import requests
from google.auth.transport.requests import Request as _GoogleAuthRequest
from google.oauth2 import id_token as _id_token

# Direct Cloud Run URL for the engine — NOT engine.agenticsafe.ai.
# Custom-domain audiences fail Cloud Run's OIDC verification.
BIS_ENGINE_URL = os.environ.get(
    "BIS_ENGINE_URL",
    "https://agenticsafe-engine-351861509760.us-central1.run.app",
)
BIS_INGEST_PATH = "/engine/bis/ingest"
BIS_TIMEOUT_SECONDS = float(os.environ.get("BIS_TIMEOUT_SECONDS", "5.0"))


def fire_to_bis(
    *,
    org_id: str,
    event_id: str,
    claimed_agent_id: str,
    env_id: str | None,
    event_data: dict,
) -> None:
    """
    Fire-and-forget event delivery to the engine's BIS ingest endpoint.
    Same contract as insert_event_to_bq — daemon thread, errors logged
    but never block the capture response.

    Args:
        org_id:           org owning the agent (X-Org-ID header value)
        event_id:         unique event identifier; also goes to BigQuery
                          as event_id, so dedup at BIS uses the same key
        claimed_agent_id: text agent identifier from the agent runtime
        env_id:           env where the event happened, may be None
        event_data:       the event body — channel, event_type, tool_name,
                          timestamp_ms, raw_payload — features.extract_features
                          on the engine reads these keys
    """
    try:
        token = _id_token.fetch_id_token(
            _GoogleAuthRequest(),
            BIS_ENGINE_URL,
        )

        body = {
            "event_id": event_id,
            "claimed_agent_id": claimed_agent_id,
            "env_id": env_id,
            "event_data": event_data,
        }

        resp = requests.post(
            f"{BIS_ENGINE_URL}{BIS_INGEST_PATH}",
            headers={
                "Authorization": f"Bearer {token}",
                "X-Org-ID": org_id,
                "Content-Type": "application/json",
            },
            json=body,
            timeout=BIS_TIMEOUT_SECONDS,
        )
        if resp.status_code >= 400:
            logger.error(
                f"BIS ingest non-2xx for event {event_id}: "
                f"{resp.status_code} {resp.text[:200]}"
            )
    except Exception as e:
        # Never raise — capture's response budget must not depend on BIS.
        logger.error(f"BIS ingest failed for event {event_id}: {e}")
