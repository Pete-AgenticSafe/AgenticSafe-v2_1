"""
Identity Capture
=================

AgenticSafe's product thesis: govern agents WITHOUT credentials. Real
agents in real environments may or may not identify themselves, may lie
about who they are, or may have no identity at all. Our sensors govern
them regardless.

This module captures whatever identity signal the caller provides so that
audit logs and Capture events carry useful labels, while making ZERO
authorization decisions. Every request is served — governance happens at
the detection/remediation layer, not at the door.

What we capture (best-effort from request headers + network info):
    actor_id     — from X-Agent-Id header, or X-Request-Id, or source IP
    actor_type   — 'agent' if X-Agent-Id present, 'anonymous' otherwise
    actor_name   — from User-Agent header
    source_ip    — from X-Forwarded-For or request.client
    session_id   — from X-Session-Id header (if present)
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

from fastapi import Depends, Request

from app.config import get_settings


_settings = get_settings()


@dataclass
class CallerIdentity:
    """What (if anything) we know about who is calling."""
    actor_type: str                     # 'agent' | 'anonymous'
    actor_id: str                       # declared agent id OR source ip fallback
    actor_name: Optional[str]           # User-Agent string
    source_ip: Optional[str]
    session_id: Optional[str]
    claimed_agent_id: Optional[str]     # raw X-Agent-Id value if present
    user_agent: Optional[str]


def _source_ip(request: Request) -> Optional[str]:
    fwd = request.headers.get("x-forwarded-for")
    if fwd:
        return fwd.split(",")[0].strip()
    if request.client:
        return request.client.host
    return None


def capture_identity(request: Request) -> CallerIdentity:
    """Extract identity signals from the request. Never raises, never gates."""
    agent_id = request.headers.get(_settings.agent_id_header)
    user_agent = request.headers.get("user-agent")
    session_id = request.headers.get("x-session-id")
    ip = _source_ip(request)

    if agent_id:
        actor_type = "agent"
        actor_id = agent_id
    else:
        actor_type = "anonymous"
        actor_id = ip or "unknown"

    return CallerIdentity(
        actor_type=actor_type,
        actor_id=actor_id,
        actor_name=user_agent,
        source_ip=ip,
        session_id=session_id,
        claimed_agent_id=agent_id,
        user_agent=user_agent,
    )


# FastAPI dependency form
async def get_caller_identity(request: Request) -> CallerIdentity:
    return capture_identity(request)
