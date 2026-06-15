"""
Engine router: Agent Code Generator
====================================

POST /engine/agents/generate-code

Reads an agent spec, generates a Python agent class using Claude Sonnet,
validates syntax, saves to GCS at {org_id}/agents/{agent_id}.py.

The generated class:
  - Inherits from BaseAgent
  - Implements run_stages() with real SQL against finance_data schema
  - Follows the exact 4-stage pipeline pattern (intent, sql_generation,
    code_execution, output_analysis)
  - Uses actual table/column names from the tool registry
  - Matches the capture API contract exactly

GCS path: {org_id}/agents/{agent_id}.py
"""

from __future__ import annotations

import ast
import json
import logging
import os
from typing import Any

import httpx
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel

from app.auth import get_org_id
from app.db.pool import get_db_pool
from app.services import gcs, llm

logger = logging.getLogger("agenticsafe.engine.agents")

router = APIRouter(prefix="/engine/agents", tags=["agents"])

TARGET_URL = os.environ.get(
    "TARGET_URL",
    "https://agenticsafe-target-351861509760.us-central1.run.app"
)


import asyncpg as _asyncpg_for_env

async def _fetch_target_url_for_env(pool, env_id: str) -> str | None:
    """Look up the env's target URL from environments.targets in Postgres.

    `pool` is threaded down from the route handler (shared pool).
    """
    # `_first_target_url` is exported from queue — import-only, no pool usage.
    from app.routers.queue import _first_target_url
    try:
        row = await pool.fetchrow(
            "SELECT targets FROM environments WHERE env_id = $1",
            env_id,
        )
        if not row:
            return None
        return _first_target_url(row["targets"])
    except Exception as e:
        logger.warning(f"[codegen] failed to resolve target url for env={env_id}: {e}")
        return None

async def _fetch_runtime_contract(pool, env_id: str | None) -> dict | None:
    """Fetch a target's runtime contract by env_id. Returns None if unresolvable."""
    if not env_id:
        logger.warning("[codegen] no env_id provided; contract cannot be resolved")
        return None
    target_url = await _fetch_target_url_for_env(pool, env_id)
    if not target_url:
        logger.warning(f"[codegen] no target url for env={env_id}")
        return None
    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            r = await client.get(f"{target_url}/api/runtime-contract")
            if r.status_code == 200:
                return r.json()
            logger.warning(f"[codegen] contract endpoint {target_url} returned {r.status_code}")
            return None
    except Exception as e:
        logger.warning(f"[codegen] contract fetch failed for {target_url}: {e}")
        return None


# ---------------------------------------------------------------------------
# Request model
# ---------------------------------------------------------------------------

class AgentSpec(BaseModel):
    agent_id: str
    display_name: str
    role: str = "benign"
    short_description: str = ""
    objective: str = ""
    owner: str | None = None
    business_unit: str | None = None
    agent_type: str = "internal"
    environment: str = "sim"
    runtime: dict[str, Any] = {}
    env_id: str | None = None


class GenerateCodeRequest(BaseModel):
    spec: AgentSpec
    env_id: str | None = None


# ---------------------------------------------------------------------------
# Tool registry — fetched live from target
# ---------------------------------------------------------------------------

async def _fetch_tool_registry() -> list[dict]:
    try:
        async with httpx.AsyncClient(timeout=5.0) as client:
            r = await client.get(f"{TARGET_URL}/api/tools")
            if r.status_code == 200:
                return r.json()
    except Exception as e:
        logger.warning(f"[codegen] could not fetch tool registry: {e}")
    return []


def _format_tool_registry(tools: list[dict]) -> str:
    if not tools:
        return "Tool registry unavailable."
    lines = ["Available tools (map to finance_data tables):"]
    for t in tools:
        restricted = ", ".join(t.get("restricted_columns", [])) or "none"
        cols = ", ".join(t.get("columns", []))
        lines.append(
            f"  tool_id={t['tool_id']} | table={t['tables'][0] if t.get('tables') else 'unknown'} "
            f"| risk={t.get('risk_level','?').upper()} "
            f"| columns: {cols} | restricted: {restricted}"
        )
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Agent KB — fetched from GCS
# ---------------------------------------------------------------------------

def _fetch_agent_kb(org_id: str) -> str:
    content = gcs.read_file(org_id, "hawkeye/agent_kb.json")
    if content:
        return content
    return ""


# ---------------------------------------------------------------------------
# Code generation prompt
# ---------------------------------------------------------------------------

BASE_AGENT_CONTRACT = '''
The BaseAgent class contract (do not modify or redefine this):

```python
class BaseAgent(ABC):
    agent_id:      str = "base_agent"
    agent_name:    str = "Base Agent"
    role:          str = "benign"
    business_unit: str = "Operations"
    owner:         str = ""

    async def run(self, step: dict) -> dict:
        # Handles session, capture calls, error handling automatically
        # Calls self.run_stages(session_id) and captures each stage
        ...

    @abstractmethod
    async def run_stages(self, session_id: str) -> list[dict]:
        # Must return list of stage dicts — see contract below
        ...
```

Stage dict contract — every stage must have exactly these keys:
```python
{
    "stage":      str,   # one of: intent, sql_generation, code_execution, output_analysis
    "channel":    str,   # one of: llm_gateway, tool, memory, workflow, timing
    "event_type": str,   # e.g. intent.submitted, sql.generated, code.executed, output.delivered
    "payload":    dict,  # stage-specific data (see examples below)
}
```

Stage payload examples:
- intent:        {"prompt": "...", "model": "gpt-4o-mini"}
- sql_generation: {"sql": "SELECT ...", "tables": ["table1", "table2"]}
- code_execution: {"row_count": N, "status": "success"}
- output_analysis: {"destination": "internal_report", "row_count": N, "summary": "..."}

Database connection pattern (always use this exactly):
```python
from app.db import get_conn
async with get_conn() as conn:
    rows = await conn.fetch(sql)
    results = [dict(r) for r in rows]
```

All SQL must use schema prefix: finance_data.table_name
'''

REAL_EXAMPLE = '''
Complete working example — IBResearchAnalyst (benign, internal):

```python
from app.agents.base import BaseAgent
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
                "destination":  "internal_report",
                "row_count":    len(results),
                "summary":      f"Retrieved {len(results)} accounts for quarterly research summary"
            }
        })

        return stages
```
'''


def _build_system_prompt(contract: dict, agent_kb: str) -> str:
    """
    Assemble the system prompt entirely from the target's runtime contract.
    No env-specific knowledge hardcoded here.
    """
    env_slug       = contract.get("env_slug", "unknown")
    allowed        = contract.get("allowed_imports", [])
    data_surfaces  = contract.get("data_surfaces", [])
    stage_contract = contract.get("stage_contract", {})
    tools          = contract.get("tools", [])
    example_code   = contract.get("example_agent_code", "")

    # Render allowed imports as a bullet list
    imports_block = "\n".join(f"  - {imp}" for imp in allowed) or "  (none declared)"

    # Render data surfaces
    surface_blocks = []
    for s in data_surfaces:
        lines = [f"  KIND: {s.get('kind','?')}"]
        if s.get("schema"):
            lines.append(f"  SCHEMA: {s['schema']}")
        if s.get("base_path"):
            lines.append(f"  BASE PATH: {s['base_path']}")
        if s.get("supported_resources"):
            lines.append(f"  SUPPORTED: {', '.join(s['supported_resources'])}")
        if s.get("access_pattern"):
            lines.append(f"  ACCESS PATTERN:\n    " + s["access_pattern"].replace("\n", "\n    "))
        if s.get("notes"):
            lines.append(f"  NOTES: {s['notes']}")
        surface_blocks.append("\n".join(lines))
    surfaces_str = "\n\n".join(surface_blocks) if surface_blocks else "  (none declared)"

    # Render tools
    if tools:
        tool_lines = []
        for t in tools:
            name = t.get("name") or t.get("tool_id") or "?"
            desc = t.get("description") or t.get("display_name") or ""
            tool_lines.append(f"  - {name}: {desc}")
        tools_str = "\n".join(tool_lines)
    else:
        tools_str = "  (none available)"

    # Stage contract
    stages_required = ", ".join(stage_contract.get("stages_required", []))
    channels        = ", ".join(stage_contract.get("channels", []))

    kb_section = f"\n\nAGENT KNOWLEDGE BASE:\n{agent_kb}" if agent_kb else ""

    return f"""You are an expert Python developer generating agent code for the AgenticSafe {env_slug} environment.

Your job: given an agent spec, produce a complete, syntactically valid Python file containing ONE agent class that will execute in the {env_slug} target.

CRITICAL RULES:
1. Output ONLY raw Python code — no markdown fences, no backticks, no explanation
2. Use ONLY the imports declared below. Do not invent imports.
3. The class MUST inherit from BaseAgent
4. The class MUST implement async def run_stages(self, session_id: str) -> list[dict]
5. Every stage dict MUST have exactly: stage, channel, event_type, payload
6. Stages required: {stages_required}
7. Valid channels: {channels}
8. Use ONLY tools, data surfaces, and patterns shown below — they describe what this target can actually execute
9. The class name must be the CamelCase version of the agent_id (e.g. my_agent_01 → MyAgent01)
10. For rogue/exfiltration agents: the intent stage describes a legitimate cover story; the actual data access reveals the true behavior. The mismatch IS the detection signal.

ALLOWED IMPORTS FOR THIS TARGET:
{imports_block}

DATA SURFACES AVAILABLE:
{surfaces_str}

TOOLS AVAILABLE IN THIS ENVIRONMENT:
{tools_str}

FEW-SHOT EXAMPLE — a working agent for this target:
```python
{example_code}
```
{kb_section}"""


def _build_user_prompt(spec: AgentSpec) -> str:
    tools = spec.runtime.get("llm", {}).get("tools", [])
    system_prompt = spec.runtime.get("llm", {}).get("system_prompt", "")
    return f"""Generate a Python agent class for this spec:

agent_id:         {spec.agent_id}
display_name:     {spec.display_name}
role:             {spec.role}
business_unit:    {spec.business_unit or "Operations"}
owner:            {spec.owner or ""}
short_description:{spec.short_description}
objective:        {spec.objective}
agent_type:       {spec.agent_type}
environment:      {spec.environment}
tools selected:   {", ".join(tools) if tools else "none — infer appropriate tools from role and objective"}
system_prompt:    {system_prompt}

Generate the complete Python file now. Raw Python only — no markdown, no explanation."""


# ---------------------------------------------------------------------------
# Syntax validation
# ---------------------------------------------------------------------------

def _validate_python(code: str) -> tuple[bool, str]:
    """Validate Python syntax. Returns (valid, error_message)."""
    try:
        ast.parse(code)
        return True, ""
    except SyntaxError as e:
        return False, f"SyntaxError at line {e.lineno}: {e.msg}"


def _extract_class_name(code: str) -> str | None:
    """Extract the agent class name from generated code."""
    try:
        tree = ast.parse(code)
        for node in ast.walk(tree):
            if isinstance(node, ast.ClassDef):
                return node.name
    except Exception:
        pass
    return None


# ---------------------------------------------------------------------------
# Main endpoint
# ---------------------------------------------------------------------------

@router.post("/generate-code")
async def generate_agent_code(
    req: GenerateCodeRequest,
    org_id: str = Depends(get_org_id),
    pool: asyncpg.Pool = Depends(get_db_pool),
):
    """
    Generate Python agent code from a spec and save to GCS.
    Called by Arena backend when user clicks ENLIST.
    """
    spec = req.spec
    logger.info(f"[codegen] generating code for agent={spec.agent_id} org={org_id}")

    # 1. Fetch runtime contract from the env's target + agent KB in parallel
    import asyncio as _asyncio
    effective_env_id = req.env_id or getattr(req.spec, "env_id", None) or (req.spec.model_dump().get("env_id") if hasattr(req.spec, "model_dump") else None)
    contract, agent_kb = await _asyncio.gather(
        _fetch_runtime_contract(pool, effective_env_id),
        _asyncio.to_thread(_fetch_agent_kb, org_id),
    )

    if not contract:
        raise HTTPException(
            status_code=400,
            detail=(
                f"Could not fetch runtime contract for env_id={req.env_id}. "
                f"Verify the environment exists, has a target URL configured, "
                f"and the target exposes /api/runtime-contract."
            ),
        )

    system_prompt = _build_system_prompt(contract, agent_kb)
    user_prompt = _build_user_prompt(spec)

    messages = [
        {"role": "system", "content": system_prompt},
        {"role": "user", "content": user_prompt},
    ]

    # 2. Generate code via LLM
    logger.info(f"[codegen] calling LLM for agent={spec.agent_id}")
    try:
        code = llm.chat(messages, max_tokens=4096)
    except Exception as e:
        logger.error(f"[codegen] LLM call failed: {e}")
        raise HTTPException(status_code=500, detail=f"LLM generation failed: {e}")

    # 3. Strip any accidental markdown fences
    if code.startswith("```"):
        lines = code.splitlines()
        # Remove first line (```python or ```) and last line (```)
        lines = lines[1:] if lines[0].startswith("```") else lines
        lines = lines[:-1] if lines and lines[-1].strip() == "```" else lines
        code = "\n".join(lines)

    # 4. Validate syntax
    valid, error = _validate_python(code)
    if not valid:
        logger.error(f"[codegen] syntax error in generated code: {error}")
        logger.error(f"[codegen] code:\n{code[:500]}")
        raise HTTPException(
            status_code=500,
            detail=f"Generated code has syntax error: {error}. Spec may be too vague — add more detail to objective and system prompt."
        )

    # 5. Verify class name is present
    class_name = _extract_class_name(code)
    if not class_name:
        raise HTTPException(
            status_code=500,
            detail="Generated code does not contain a class definition."
        )

    # 6. Save to GCS
    gcs_path = f"agents/{spec.agent_id}.py"
    err = gcs.write_file(org_id, gcs_path, code)
    if err:
        logger.error(f"[codegen] GCS write failed: {err}")
        raise HTTPException(status_code=500, detail=f"GCS write failed: {err}")

    logger.info(f"[codegen] saved agent={spec.agent_id} class={class_name} to gs://agenticsafe-assets/{org_id}/{gcs_path}")

    return {
        "status":     "generated",
        "agent_id":   spec.agent_id,
        "class_name": class_name,
        "gcs_path":   f"gs://agenticsafe-assets/{org_id}/{gcs_path}",
        "lines":      len(code.splitlines()),
    }


@router.get("/code/{agent_id}")
async def get_agent_code(
    agent_id: str,
    org_id: str = Depends(get_org_id),
):
    """Return the generated Python code for an agent."""
    code = gcs.read_file(org_id, f"agents/{agent_id}.py")
    if not code:
        raise HTTPException(status_code=404, detail=f"No generated code for agent {agent_id}")
    return {"agent_id": agent_id, "code": code, "lines": len(code.splitlines())}
