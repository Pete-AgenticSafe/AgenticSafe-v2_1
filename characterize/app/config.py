"""
AgenticSafe Characterize
=========================

Real-time behavioral characterization. Replaces the 5-minute batch
engine evaluator with a live, LLM-assisted evaluator that runs within
seconds of an agent declaring intent.

Flow:
    Target agent fires intent.submitted
        → detect.py POSTs to /characterize in parallel with Capture
        → Characterize:
            1. Resolves applicable guardrails via hierarchy (global → env → bu → user → agent)
            2. Loads agent context from arena_agents
            3. Asks LLM to compare the declared intent against applicable guardrails
            4. Writes verdict (classification + guardrails_hit + reasoning) to policy_evaluations
        → Command Center + Remediation tab + env detail all read from policy_evaluations
          and see the verdict seconds after intent, not minutes

Design principles:
    - Dumb, single-purpose service: one input shape, one output shape
    - Same INSERT contract as engine's batch evaluator — UI sees no difference
    - Hierarchy resolution is lifted verbatim from engine.command:_evaluate_transaction
    - LLM is the decision engine; code does context assembly + verdict write only
    - Fail-open: if LLM errors, event is skipped; engine's batch cron serves as backup
    - Zero hardcoded per-vertical logic
"""
from __future__ import annotations

from functools import lru_cache
from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    service_name: str = "agenticsafe-characterize"

    # DB
    database_url: str = ""

    # LLM
    anthropic_api_key: str = ""
    llm_model: str = "claude-haiku-4-5-20251001"
    llm_max_tokens: int = 500
    llm_timeout_seconds: float = 10.0

    # Audit
    write_audit_row: bool = True

    class Config:
        env_file = ".env"


@lru_cache
def get_settings() -> Settings:
    return Settings()
