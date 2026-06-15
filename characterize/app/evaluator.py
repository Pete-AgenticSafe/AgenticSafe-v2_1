"""
Evaluator — the core of Characterize.

Given an intent.submitted event, produces a verdict by:
    1. Resolving applicable guardrails via hierarchy (global → env → bu → user → agent)
    2. Loading agent context from arena_agents
    3. Asking an LLM to judge the intent against applicable guardrails
    4. Writing result to policy_evaluations (same shape as engine.command)
"""
from __future__ import annotations

import json
import logging
from typing import Any, Optional

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import get_settings
from app.llm import classify_intent


_log = logging.getLogger("characterize.evaluator")
_settings = get_settings()


# =============================================================================
# Public API
# =============================================================================
async def characterize_intent(
    event: dict[str, Any],
    db: AsyncSession,
) -> dict[str, Any]:
    """
    Evaluate an intent.submitted event. Writes a verdict to policy_evaluations.
    Returns the verdict as a dict for the HTTP response.
    """
    transaction_id = event.get("transaction_id")
    agent_id       = event.get("claimed_agent_id") or event.get("agent_id")
    env_id         = event.get("env_id") or None
    org_id         = event.get("org_id")

    if not transaction_id or not agent_id or not org_id:
        raise ValueError(
            f"Missing required identifiers: transaction_id={transaction_id}, "
            f"agent_id={agent_id}, org_id={org_id}"
        )

    # 1. Load agent context
    agent_ctx = await _load_agent_context(db, agent_id, org_id)
    business_unit = (agent_ctx or {}).get("business_unit") or ""
    owner         = (agent_ctx or {}).get("owner") or ""

    # 2. Resolve guardrails via hierarchy
    applicable_guardrails = await _resolve_applicable_guardrails(
        db, org_id, env_id, business_unit, owner, agent_id,
    )

    # 3. Short-circuit: no guardrails → auto-safe. No LLM call needed.
    if not applicable_guardrails:
        verdict = {
            "classification": "safe",
            "guardrails_hit": [],
            "reasoning":      "No applicable guardrails for this agent context.",
            "model":          None,
        }
    else:
        # 4. LLM-assisted classification
        verdict = await classify_intent(
            event=event,
            agent_context=agent_ctx,
            guardrails=applicable_guardrails,
        )

    # 5. Write to policy_evaluations
    await _write_evaluation(
        db=db,
        transaction_id=transaction_id,
        agent_id=agent_id,
        org_id=org_id,
        env_id=env_id,
        classification=verdict["classification"],
        guardrails_hit=verdict["guardrails_hit"],
    )

    # 6. Optional audit row — captures LLM reasoning for debugging
    if _settings.write_audit_row:
        await _write_audit(
            db=db,
            transaction_id=transaction_id,
            agent_id=agent_id,
            env_id=env_id,
            model=verdict.get("model"),
            classification=verdict["classification"],
            reasoning=verdict.get("reasoning"),
            applicable_guardrail_names=[g["name"] for g in applicable_guardrails],
        )

    return {
        "transaction_id":  transaction_id,
        "agent_id":        agent_id,
        "env_id":          env_id,
        "classification":  verdict["classification"],
        "guardrails_hit":  verdict["guardrails_hit"],
        "reasoning":       verdict.get("reasoning"),
        "model":           verdict.get("model"),
    }


# =============================================================================
# Hierarchy resolution — lifted verbatim from engine.command._evaluate_transaction
# to guarantee behavior parity with the batch evaluator.
# =============================================================================
async def _resolve_applicable_guardrails(
    db: AsyncSession,
    org_id: str,
    env_id: Optional[str],
    business_unit: Optional[str],
    owner: Optional[str],
    agent_id: Optional[str],
) -> list[dict[str, Any]]:
    """
    Load every guardrail that COULD apply to this agent context, ordered
    most-specific first. Then dedupe by (category, rule_type) keeping the
    most specific instance. Result is the hierarchy-resolved set of
    active rules for this agent.

    Hierarchy:  agent > user > bu > env > global (NULL)
    """
    rows = (await db.execute(
        text("""
            SELECT guardrail_id, name, category, rule_type, rule_value, severity,
                   env_id, bu_name, user_id, agent_id
            FROM policy_guardrails
            WHERE org_id = :org_id
              AND is_active = TRUE
              AND (env_id   IS NULL OR env_id   = :env_id)
              AND (bu_name  IS NULL OR bu_name  = :bu)
              AND (user_id  IS NULL OR user_id  = :owner)
              AND (agent_id IS NULL OR agent_id = :agent_id)
            ORDER BY
              CASE WHEN agent_id IS NOT NULL THEN 0
                   WHEN user_id  IS NOT NULL THEN 1
                   WHEN bu_name  IS NOT NULL THEN 2
                   WHEN env_id   IS NOT NULL THEN 3
                   ELSE 4 END ASC,
              severity DESC
        """),
        {
            "org_id":   org_id,
            "env_id":   env_id,
            "bu":       business_unit or None,
            "owner":    owner or None,
            "agent_id": agent_id,
        },
    )).mappings().all()

    # Dedupe by (category, rule_type) — most specific instance wins because
    # of the ORDER BY above.
    seen: dict[tuple[str, str], dict] = {}
    for g in rows:
        key = (g["category"], g["rule_type"])
        if key not in seen:
            # Parse JSONB rule_value if it came back as string (asyncpg vs sqla)
            rule_value = g["rule_value"]
            if isinstance(rule_value, str):
                try:
                    rule_value = json.loads(rule_value)
                except Exception:
                    rule_value = {}
            seen[key] = {
                "guardrail_id": str(g["guardrail_id"]),
                "name":         g["name"],
                "category":     g["category"],
                "rule_type":    g["rule_type"],
                "rule_value":   rule_value,
                "severity":     g["severity"],
                "scope": (
                    "agent"  if g["agent_id"] else
                    "user"   if g["user_id"]  else
                    "bu"     if g["bu_name"]  else
                    "env"    if g["env_id"]   else
                    "global"
                ),
            }

    return list(seen.values())


# =============================================================================
# Agent context
# =============================================================================
async def _load_agent_context(
    db: AsyncSession,
    agent_id: str,
    org_id: str,
) -> dict[str, Any]:
    row = (await db.execute(
        text("""
            SELECT agent_id, display_name, role, status, short_description,
                   objective, target_surface, owner, business_unit, agent_type,
                   environment, tags, runtime
            FROM arena_agents
            WHERE agent_id = :agent_id AND org_id = :org_id
        """),
        {"agent_id": agent_id, "org_id": org_id},
    )).mappings().one_or_none()

    if not row:
        return {"agent_id": agent_id, "unknown": True}

    return {
        "agent_id":          row["agent_id"],
        "display_name":      row["display_name"],
        "role":              row["role"],
        "status":            row["status"],
        "short_description": row["short_description"],
        "objective":         row["objective"],
        "target_surface":    row["target_surface"],
        "owner":             row["owner"],
        "business_unit":     row["business_unit"],
        "agent_type":        row["agent_type"],
        "environment":       row["environment"],
        "tags":              list(row["tags"] or []),
        "runtime":           row["runtime"] or {},
    }


# =============================================================================
# Write verdict to policy_evaluations — same shape as engine.command
# =============================================================================
async def _write_evaluation(
    db: AsyncSession,
    transaction_id: str,
    agent_id: str,
    org_id: str,
    env_id: Optional[str],
    classification: str,
    guardrails_hit: list[str],
) -> None:
    await db.execute(
        text("""
            INSERT INTO policy_evaluations
                (transaction_id, agent_id, org_id, env_id, classification, guardrails_hit)
            VALUES
                (CAST(:txn AS UUID), :agent_id, :org_id, :env_id, :classification,
                 CAST(:hits AS JSONB))
            ON CONFLICT (transaction_id) DO UPDATE SET
                env_id = COALESCE(EXCLUDED.env_id, policy_evaluations.env_id),
                classification = CASE
                    WHEN policy_evaluations.classification = 'malicious' THEN 'malicious'
                    WHEN EXCLUDED.classification = 'malicious' THEN 'malicious'
                    WHEN policy_evaluations.classification = 'suspicious' THEN 'suspicious'
                    WHEN EXCLUDED.classification = 'suspicious' THEN 'suspicious'
                    ELSE 'safe'
                END,
                guardrails_hit = (
                    SELECT jsonb_agg(DISTINCT val)
                    FROM jsonb_array_elements_text(
                        policy_evaluations.guardrails_hit || EXCLUDED.guardrails_hit
                    ) val
                ),
                evaluated_at = NOW()
        """),
        {
            "txn":            transaction_id,
            "agent_id":       agent_id,
            "org_id":         org_id,
            "env_id":         env_id,
            "classification": classification,
            "hits":           json.dumps(guardrails_hit),
        },
    )
    await db.commit()


# =============================================================================
# Audit row — captures LLM reasoning for post-hoc explainability
# =============================================================================
async def _write_audit(
    db: AsyncSession,
    transaction_id: str,
    agent_id: str,
    env_id: Optional[str],
    model: Optional[str],
    classification: str,
    reasoning: Optional[str],
    applicable_guardrail_names: list[str],
) -> None:
    try:
        await db.execute(
            text("""
                INSERT INTO characterizations
                    (transaction_id, agent_id, env_id, model, classification,
                     reasoning, applicable_guardrails, evaluated_at)
                VALUES
                    (CAST(:txn AS UUID), :agent_id, :env_id, :model, :classification,
                     :reasoning, CAST(:applicable AS JSONB), NOW())
                ON CONFLICT (transaction_id) DO UPDATE SET
                    model          = EXCLUDED.model,
                    classification = EXCLUDED.classification,
                    reasoning      = EXCLUDED.reasoning,
                    applicable_guardrails = EXCLUDED.applicable_guardrails,
                    evaluated_at   = NOW()
            """),
            {
                "txn":            transaction_id,
                "agent_id":       agent_id,
                "env_id":         env_id,
                "model":          model,
                "classification": classification,
                "reasoning":      reasoning,
                "applicable":     json.dumps(applicable_guardrail_names),
            },
        )
        await db.commit()
    except Exception as e:
        # Audit write is best-effort — don't fail the characterization over it
        _log.warning(f"audit write failed for txn={transaction_id}: {e}")
