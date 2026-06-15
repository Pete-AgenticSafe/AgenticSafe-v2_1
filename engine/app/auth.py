"""
Auth for engine service.
Accepts Google Cloud identity tokens from the portal backend.
org_id comes from X-Org-ID header set by the portal.
"""
from __future__ import annotations

import os
from typing import Optional

import httpx
from fastapi import Depends, HTTPException, Request, Security
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from google.auth.transport import requests as google_requests
from google.oauth2 import id_token

ENGINE_AUDIENCE = os.environ.get(
    "ENGINE_AUDIENCE",
    "https://agenticsafe-engine-351861509760.us-central1.run.app"
)

bearer_scheme = HTTPBearer()


async def verify_token(
    credentials: HTTPAuthorizationCredentials = Security(bearer_scheme),
) -> dict:
    token = credentials.credentials
    try:
        request = google_requests.Request()
        payload = id_token.verify_token(token, request, audience=ENGINE_AUDIENCE)
        return payload
    except Exception as e:
        raise HTTPException(status_code=401, detail=f"Token invalid: {e}")


async def get_org_id(
    request: Request,
    payload: dict = Depends(verify_token),
) -> str:
    org_id = request.headers.get("X-Org-ID", "").strip()
    if not org_id:
        raise HTTPException(status_code=403, detail="Missing X-Org-ID header")
    return org_id
