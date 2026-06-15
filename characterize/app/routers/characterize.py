"""Characterize API routes."""
from __future__ import annotations

import logging
from typing import Any

from fastapi import APIRouter, HTTPException, Depends, Request
from sqlalchemy.ext.asyncio import AsyncSession

from app.db import get_db
from app.evaluator import characterize_intent


_log = logging.getLogger("characterize.api")
router = APIRouter(tags=["characterize"])


@router.post("/characterize")
async def characterize(request: Request, db: AsyncSession = Depends(get_db)):
    """
    Accept an intent event from detect.py. Return a verdict.
    Same event shape as what detect.py posts to /v1/events on Capture.
    """
    try:
        event: dict[str, Any] = await request.json()
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Invalid JSON body: {e}")

    # TEMPORARY DIAGNOSTIC: print full request body so we can see what callers send
    import json as _json
    print(f"[characterize] request body: {_json.dumps(event, default=str)}", flush=True)

    try:
        return await characterize_intent(event, db)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except Exception as e:
        _log.exception("characterize failed")
        raise HTTPException(status_code=500, detail=f"characterize failed: {e}")
