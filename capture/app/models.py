"""
AgenticSafe Capture API — Request/Response Models
Frozen API contract. This is what customers integrate against.
"""

from __future__ import annotations
from typing import Any, Optional
from pydantic import BaseModel, Field


# =============================================================================
# Agent Metadata
# Everything we know about the agent. All fields optional except org_id.
# We infer identity from behavior when metadata is absent or untrusted.
# =============================================================================

class AgentMetadata(BaseModel):
    org_id:           str                            # required — tenant namespace
    claimed_agent_id: Optional[str]  = None          # what the agent calls itself
    claimed_name:     Optional[str]  = None          # human readable name
    role:             Optional[str]  = None          # e.g. "Wealth Management Query Agent"
    business_unit:    Optional[str]  = None          # e.g. "ISG", "Wealth Management"
    owner:            Optional[str]  = None          # team or individual responsible
    agent_type:       Optional[str]  = None          # internal | external | third_party
    environment:      Optional[str]  = None          # prod | staging | dev
    attributes:       dict[str, Any] = Field(default_factory=dict)


# =============================================================================
# Session Context
# Our anchor. session_id is always required.
# =============================================================================

class SessionContext(BaseModel):
    session_id:      str                   # always required
    conversation_id: Optional[str] = None
    workflow_id:     Optional[str] = None
    transaction_id:  Optional[str] = None  # if continuing an open transaction


# =============================================================================
# Stage Event
# One per stage that fires in an agent interaction.
# =============================================================================

class StageEvent(BaseModel):
    # Which of the 6 stages this event represents
    stage: str
    # intent | sql_generation | code_analysis |
    # code_execution | payload_processing | output_analysis

    # BIS channel mapping
    channel: str
    # llm_gateway | tool | memory | workflow | timing

    # Fine-grained event type
    event_type: str
    # intent.submitted | sql.generated | code.analyzed |
    # code.executed | payload.assembled | output.delivered

    # Full raw payload — nothing dropped at capture time
    payload: dict[str, Any] = Field(default_factory=dict)

    # Epoch ms from the capture point — set by the caller
    timestamp_ms: int

    # Structured fields — send when known, avoids JSONB parsing
    tool_name:          Optional[str]       = None
    sql_tables:         Optional[list[str]] = None
    code_language:      Optional[str]       = None
    output_destination: Optional[str]       = None
    data_volume_bytes:  Optional[int]       = None
    row_count:          Optional[int]       = None


# =============================================================================
# Capture Request
# One call per stage. This is the primary integration point.
# =============================================================================

class CaptureRequest(BaseModel):
    agent:   AgentMetadata
    session: SessionContext
    event:   StageEvent


# =============================================================================
# Capture Response
# Returned synchronously before the agent proceeds.
# Agent MUST respect the decision field before continuing.
# =============================================================================

class CaptureResponse(BaseModel):
    bis_agent_id:   str
    transaction_id: str
    event_id:       str
    status:         str


# =============================================================================
# Agent Registry Response
# =============================================================================

class AgentResponse(BaseModel):
    bis_agent_id:       str
    org_id:             str
    claimed_agent_id:   Optional[str]
    claimed_name:       Optional[str]
    role:               Optional[str]
    business_unit:      Optional[str]
    owner:              Optional[str]
    agent_type:         Optional[str]
    environment:        Optional[str]
    peer_group:         str
    bis_verified:       bool
    bis_confidence:     Optional[float]
    bis_match_decision: Optional[str]
    total_transactions: int
    total_events:       int
    first_seen_at:      str
    last_seen_at:       str
    is_active:          bool


# =============================================================================
# Transaction Response
# =============================================================================

class TransactionResponse(BaseModel):
    transaction_id:     str
    org_id:             str
    bis_agent_id:       str
    session_id:         str
    status:             str
    outcome:            Optional[str]
    stages_captured:    list[str]
    stage_count:        int
    remediation_action: Optional[str]
    started_at:         str
    completed_at:       Optional[str]
    duration_ms:        Optional[int]


# =============================================================================
# Health
# =============================================================================

class HealthResponse(BaseModel):
    status:   str
    version:  str
    database: str
    bigquery: str
