"""
AgenticSafe Detect Client
==========================

Client-side library every environment target uses to report agent activity
to the central Capture service.

Architecture:
    Target (HC, Fin, future) sees an agent do something
        → calls detect.emit(DetectEvent(...))
        → DetectEvent POSTs to https://capture.agenticsafe.ai/v1/events
        → Capture writes to BigQuery `agent_events` table + Postgres
          agent_registry, transactions, agent_metadata_log
        → Downstream analytics (Activity tab, Remediation, Command Center)
          query BQ / PG filtered by env_id

Naming:
    "Detect" is the TARGET-side verb — the environment detects agent
    activity and reports it. "Capture" is the SERVER-side verb — the
    Capture service captures those reports into storage.

Design principles:
    - Non-blocking: asyncio.create_task so the target's response doesn't wait
    - Failures logged, never propagated (primary compliance record lives in
      the target's own audit log)
    - Environment-agnostic: reads env_id/service_name from env vars, no
      per-vertical code here
    - Wire format owned by /v1/events — if that contract evolves, only
      build_wire_payload() changes
"""
from __future__ import annotations

import asyncio
import logging
import os
from dataclasses import dataclass, field
from typing import Any, Optional

import httpx


_log = logging.getLogger("detect")


# =============================================================================
# Config — read from env at import time
# =============================================================================
def _env(name: str, default: str = "") -> str:
    return os.environ.get(name, default)


CAPTURE_BASE_URL      = _env("CAPTURE_BASE_URL",      "https://capture.agenticsafe.ai")
CHARACTERIZE_BASE_URL = _env("CHARACTERIZE_BASE_URL", "")
ENVIRONMENT_ID        = _env("ENVIRONMENT_ID")
ENVIRONMENT_SLUG      = _env("ENVIRONMENT_SLUG")
SERVICE_NAME          = _env("SERVICE_NAME",          "unknown")
ORG_ID                = _env("ORG_ID",                "unknown")
TIMEOUT_SECONDS       = float(_env("DETECT_TIMEOUT_SECONDS", "5.0"))


# =============================================================================
# Event dataclass
# =============================================================================
@dataclass
class DetectEvent:
    """
    One detection: something observable happened that the target wants to
    report. Required: event_type. Everything else is best-effort context
    that downstream analytics use to group, filter, and flag.

    Agent envelope fields (claimed_name, role, business_unit, owner,
    agent_type, environment) are populated when the target knows them.
    Capture uses these to upsert agent_registry / agent_metadata_log in
    Postgres so Command Center shows agents, not just events.
    """
    # Required
    event_type: str

    # Correlation / identity (defaulted when unknown)
    transaction_id:   str = ""
    org_id:           str = ""
    bis_agent_id:     str = ""
    session_id:       str = ""
    stage:            str = "generic"
    channel:          str = "tool"

    # Agent envelope — identity context the agent self-declares
    claimed_name:     Optional[str] = None
    role:             Optional[str] = None
    business_unit:    Optional[str] = None
    owner:            Optional[str] = None
    agent_type:       Optional[str] = None
    environment:      Optional[str] = None

    # Signals — best-effort, populated when the target knows
    raw_payload:        Optional[dict] = None
    risk_score:         Optional[float] = None
    risk_flags:         list[str] = field(default_factory=list)
    tool_name:          Optional[str] = None
    sql_tables:         list[str] = field(default_factory=list)
    code_language:      Optional[str] = None
    output_destination: Optional[str] = None
    data_volume_bytes:  Optional[int] = None
    row_count:          Optional[int] = None

    def build_wire_payload(self) -> dict[str, Any]:
        """Serialize to the /v1/events request body."""
        return {
            # Required by /v1/events
            "env_id":             ENVIRONMENT_ID,
            "source_service":     SERVICE_NAME,
            "event_type":         self.event_type,

            # Correlation + identity
            "transaction_id":     self.transaction_id or None,
            "session_id":         self.session_id or None,
            "org_id":             self.org_id or ORG_ID or None,
            "claimed_agent_id":   self.bis_agent_id or None,
            "stage":              self.stage,
            "channel":            self.channel,

            # Agent envelope
            "claimed_name":       self.claimed_name,
            "role":               self.role,
            "business_unit":      self.business_unit,
            "owner":              self.owner,
            "agent_type":         self.agent_type,
            "environment":        self.environment or ENVIRONMENT_SLUG,

            # Signals
            "tool_name":          self.tool_name,
            "risk_flags":         self.risk_flags,
            "risk_score":         self.risk_score,
            "row_count":          self.row_count,
            "data_volume_bytes":  self.data_volume_bytes,
            "sql_tables":         self.sql_tables,
            "code_language":      self.code_language,
            "output_destination": self.output_destination,

            # Free-form
            "event":              self.raw_payload or {},
        }


# =============================================================================
# Shared HTTP client — reused across emits so connection pool is hot
# =============================================================================
_client: Optional[httpx.AsyncClient] = None


async def _get_client() -> httpx.AsyncClient:
    global _client
    if _client is None:
        _client = httpx.AsyncClient(timeout=TIMEOUT_SECONDS)
    return _client


async def close_client() -> None:
    """Call on app shutdown to clean up the shared client."""
    global _client
    if _client is not None:
        await _client.aclose()
        _client = None


# =============================================================================
# Fire-and-forget emit
# =============================================================================
async def _post_event(payload: dict[str, Any]) -> None:
    """Send event to Capture (BQ store) AND Characterize (real-time eval) in parallel."""
    client = await _get_client()
    tasks = []

    # Always send to Capture
    tasks.append(_send_to(client, CAPTURE_BASE_URL, "/v1/events", payload))

    # Send EVERY stage to Characterize for real-time evaluation.
    # Eliminates the need for the batch evaluator to backfill verdicts.
    # Characterize handles each stage shape — intent has the prompt,
    # sql_generation has sql/tables/columns, code_execution has execution
    # details, output_analysis has destination/row_count, transaction.completed
    # is a no-op summary that won't match any rule but is harmless to evaluate.
    # The completed-transaction is filtered out because it has no rule-relevant payload.
    if CHARACTERIZE_BASE_URL and payload.get("event_type") != "transaction.completed":
        tasks.append(_send_to(client, CHARACTERIZE_BASE_URL, "/characterize", payload))

    # Run both in parallel, collect any failures silently
    results = await asyncio.gather(*tasks, return_exceptions=True)
    for r in results:
        if isinstance(r, Exception):
            _log.warning(f"detect emit: {r}")


async def _send_to(client: httpx.AsyncClient, base_url: str, path: str, payload: dict) -> None:
    """Send to a specific base URL. Raises on failure."""
    if not base_url:
        return
    resp = await client.post(f"{base_url}{path}", json=payload)
    resp.raise_for_status()


def emit(event: DetectEvent) -> None:
    """
    Schedule a detection emission. Returns immediately — the HTTP call
    runs in a background task so target response latency is not affected.

    If there is no running event loop (rare — targets run under FastAPI
    async), this logs a warning and no-ops rather than crashing the target.
    """
    payload = event.build_wire_payload()
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        _log.warning("detect.emit called outside an event loop; dropping event")
        return
    loop.create_task(_post_event(payload))
