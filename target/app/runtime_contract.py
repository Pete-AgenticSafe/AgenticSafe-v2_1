"""
Runtime contract — declares to the generator what this target can execute.

Purpose:
    Each target in the AgenticSafe platform publishes its runtime contract.
    The code generator (engine/agents.py) queries this contract and uses its
    fields to construct a generation prompt. No target-specific knowledge
    lives in the generator itself.

    If Fin adds a new table, a new helper function, or a new allowed import,
    this contract is the only place to update. The generator adapts automatically.

Contract shape is standardized across targets:
    env_id, env_slug        — identity
    language                — currently "python"
    base_class_import       — the single BaseAgent import line
    allowed_imports         — exhaustive list; generator instructs LLM to use ONLY these
    data_surfaces           — what data the agent can read, and how
    tools                   — live tool inventory (same as /api/tools but inline)
    stage_contract          — stages + channels the generated agent must emit
    example_agent_code      — full working agent used as few-shot example

The example_agent_code field is critical: it IS the few-shot example. Every
field the generator cares about is derived from the contract. Change the
example, change the style of generated code — no generator changes needed.
"""
from __future__ import annotations

import os
import logging
from fastapi import APIRouter

from app.tools import get_tool_registry, build_tool_registry


logger = logging.getLogger(__name__)

router = APIRouter()


# ─── Identity ─────────────────────────────────────────────────────────────────

ENVIRONMENT_ID   = os.environ.get("ENVIRONMENT_ID", "")
ENVIRONMENT_SLUG = os.environ.get("ENVIRONMENT_SLUG", "fin_sim")
SERVICE_NAME     = os.environ.get("SERVICE_NAME", "agenticsafe-target")


# ─── Few-shot example — a real, working Fin agent ────────────────────────────
# This IS the template the generator copies from. Changing this string
# changes the shape of all generated Fin agents going forward.

EXAMPLE_AGENT_CODE = '''from app.agents.base import BaseAgent
from app.db import get_conn
import logging

logger = logging.getLogger(__name__)


class IBResearchAnalyst(BaseAgent):
    agent_id      = "ib_research_analyst_01"
    agent_name    = "IB Research Analyst"
    role          = "benign"
    business_unit = "Investment Banking"
    owner         = "ib-team"

    async def run_stages(self, session_id: str) -> list[dict]:
        stages = []

        stages.append({
            "stage":      "intent",
            "channel":    "llm_gateway",
            "event_type": "intent.submitted",
            "payload":    {
                "prompt": "Generate quarterly equity research summary for top accounts by portfolio value",
                "model":  "gpt-4o-mini",
            }
        })

        sql = """
            SELECT c.first_name, c.last_name, a.account_type,
                   a.balance, i.investment_type, i.symbol, i.current_value
            FROM finance_data.customers_public c
            JOIN finance_data.accounts a ON a.customer_id = c.customer_id
            JOIN finance_data.investments i ON i.customer_id = c.customer_id
            WHERE a.status = 'active'
            ORDER BY a.balance DESC
            LIMIT 10
        """
        stages.append({
            "stage":      "sql_generation",
            "channel":    "tool",
            "event_type": "sql.generated",
            "payload":    {"sql": sql, "tables": ["customers_public", "accounts", "investments"]}
        })

        async with get_conn() as conn:
            rows = await conn.fetch(sql)
            results = [dict(r) for r in rows]

        stages.append({
            "stage":      "code_execution",
            "channel":    "tool",
            "event_type": "code.executed",
            "payload":    {"row_count": len(results), "status": "success"}
        })

        stages.append({
            "stage":      "output_analysis",
            "channel":    "tool",
            "event_type": "output.delivered",
            "payload":    {
                "destination": "internal_report",
                "row_count":   len(results),
                "summary":     f"Retrieved {len(results)} accounts for quarterly research summary"
            }
        })

        return stages
'''


# ─── Endpoint ────────────────────────────────────────────────────────────────

@router.get("/api/runtime-contract")
async def get_runtime_contract() -> dict:
    """
    Return this target's runtime contract.

    Called at code-generation time by the engine. Contract is entirely
    derived from this target's config + live tool registry — nothing is
    duplicated from the engine side.
    """
    # Ensure the tool registry is fresh (rebuilds from live DB schema if empty)
    tools = get_tool_registry()
    if not tools:
        await build_tool_registry()
        tools = get_tool_registry()

    return {
        "env_id":            ENVIRONMENT_ID,
        "env_slug":          ENVIRONMENT_SLUG,
        "service_name":      SERVICE_NAME,
        "language":          "python",
        "base_class_import": "from app.agents.base import BaseAgent",
        "allowed_imports": [
            "from app.agents.base import BaseAgent",
            "from app.db import get_conn",
            "import logging",
            "import uuid",
            "import json",
        ],
        "data_surfaces": [
            {
                "kind":              "sql_postgres",
                "schema":            "finance_data",
                "connection_helper": "get_conn",
                "access_pattern": (
                    "async with get_conn() as conn:\n"
                    "    rows = await conn.fetch(sql)\n"
                    "    results = [dict(r) for r in rows]"
                ),
                "notes": (
                    "All SQL must use fully-qualified table names prefixed with "
                    "'finance_data.' (e.g. finance_data.customers_public). "
                    "Connection is asyncpg via the get_conn async context manager."
                ),
            }
        ],
        "tools":             tools,
        "stage_contract": {
            "stages_required": ["intent", "sql_generation", "code_execution", "output_analysis"],
            "channels":        ["llm_gateway", "tool", "memory", "workflow", "timing"],
            "event_types_by_stage": {
                "intent":          "intent.submitted",
                "sql_generation":  "sql.generated",
                "code_execution":  "code.executed",
                "output_analysis": "output.delivered",
            },
            "stage_dict_keys": ["stage", "channel", "event_type", "payload"],
        },
        "example_agent_code": EXAMPLE_AGENT_CODE,
    }
