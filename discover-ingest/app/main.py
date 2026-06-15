"""
AgenticSafe — Discover Ingest Worker (locator-driven)

Reads each environment's logs from ITS configured log source (S3 / GCS / ...),
not a hardcoded bucket. Triggered by Cloud Scheduler (/scan) or manually (/run).

    GET  /health
    POST /scan?env_id=         Cloud Scheduler — scan the env's source, ingest new files
    POST /run                  manual single-object ingest (body: env_id, object_path)
    POST /test-source?env_id=  test the env's configured source (no ingest)

Auth: Cloud Scheduler IAM token (no oauth2-proxy). DB: sync psycopg via
DATABASE_URL_RAW. org_id + log_source resolved from the environments table.
"""
from __future__ import annotations

import logging
import os
from contextlib import asynccontextmanager

from fastapi import Body, FastAPI, HTTPException, Query
from pydantic import BaseModel

from app import loader, scan

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("agenticsafe.discover")


@asynccontextmanager
async def lifespan(app: FastAPI):
    if not (os.environ.get("DATABASE_URL_RAW") or os.environ.get("DATABASE_URL")):
        logger.error("DATABASE_URL_RAW not configured — ingests will fail")
    yield


app = FastAPI(title="AgenticSafe Discover Ingest Worker", version="2.0.0", lifespan=lifespan)


class RunRequest(BaseModel):
    env_id: str
    object_path: str


@app.get("/health")
async def health():
    return {"status": "ok", "service": "discover-ingest"}


@app.post("/scan")
async def scan_endpoint(env_id: str = Query(..., min_length=1)):
    conn = None
    try:
        conn = loader.connect()
        return scan.scan_env(conn, env_id)
    except Exception as e:
        logger.exception("[discover] /scan failed env=%s", env_id)
        raise HTTPException(status_code=500, detail=str(e))
    finally:
        if conn is not None:
            conn.close()


@app.post("/run")
async def run_endpoint(body: RunRequest = Body(...)):
    conn = None
    try:
        conn = loader.connect()
        result = scan.run_one(conn, body.env_id, body.object_path)
        if result.get("status") == "failed" and result.get("error") == "unknown env_id":
            raise HTTPException(status_code=404, detail="unknown env_id")
        return result
    except HTTPException:
        raise
    except Exception as e:
        logger.exception("[discover] /run failed env=%s path=%s", body.env_id, body.object_path)
        raise HTTPException(status_code=500, detail=str(e))
    finally:
        if conn is not None:
            conn.close()


@app.post("/test-source")
async def test_source_endpoint(env_id: str = Query(..., min_length=1)):
    """Test the env's configured log source without ingesting. Used by the
    portal's 'Test connection' button (proxied through the portal backend)."""
    conn = None
    try:
        conn = loader.connect()
        return scan.test_source(conn, env_id)
    except Exception as e:
        logger.exception("[discover] /test-source failed env=%s", env_id)
        raise HTTPException(status_code=500, detail=str(e))
    finally:
        if conn is not None:
            conn.close()
