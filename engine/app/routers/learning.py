"""
Learning Module — Harvester Router
====================================
Continuous pattern harvesting from observed agent behavior.

Three loops fire per tick (matches Slide 24 of the technical architecture):
  - active_discovery          → finds gaps: safe-classified events with suspicious shape
  - generative_interpretation → refines hits: clusters guardrail-triggering events
  - behavioral_continuity     → catches drift: per-agent shape changes over time

Each loop:
  - Reads canonical signals from Cloud SQL (transactions + policy_evaluations + agent_metadata_log)
  - Pulls raw payloads from BigQuery (agent_events) when needed
  - Calls Claude Haiku to propose pattern candidates
  - Writes one learning_runs row + N learned_patterns rows

The endpoint is fired by Cloud Scheduler (per-org, per-env) — not on user request.

DB pool: injected via Depends(get_db_pool); pool lives on app.state.db_pool.
"""

from __future__ import annotations

import json
import logging
import os
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

import asyncpg
from anthropic import Anthropic
from fastapi import APIRouter, Depends, HTTPException, Request
from google.cloud import bigquery
from pydantic import BaseModel

from app.auth import get_org_id
from app.db.pool import get_db_pool

logger = logging.getLogger("agenticsafe.engine.learning")
router = APIRouter()

# ── Constants ────────────────────────────────────────────────────────────────

BQ_PROJECT = os.getenv("BQ_PROJECT", "agenticsafe-demo")
BQ_DATASET = os.getenv("BQ_DATASET", "behavioral_identity_vault")
ANTHROPIC_API_KEY = os.getenv("ANTHROPIC_API_KEY")
HARVEST_MODEL = "claude-haiku-4-5-20251001"

LOOP_NAMES = ("active_discovery", "generative_interpretation", "behavioral_continuity")

# Window the harvester scans on each tick. Cloud Scheduler runs every 10 min;
# a 12-hour window gives the clustering/coverage loops enough volume to find
# meaningful patterns at fin_sim's blocked-intent rate while still being recent.
HARVEST_WINDOW_HOURS = 12


# ── Models ───────────────────────────────────────────────────────────────────

class HarvestRequest(BaseModel):
    env_id: str | None = None  # None = harvest across all envs for this org


class PatternCandidate(BaseModel):
    name: str
    description: str
    severity: str  # benign | suspicious | malicious
    rule_type: str  # deny_column | deny_table | max_rows | deny_destination | deny_column_value
    rule_value: dict
    evidence_count: int
    evidence_sample: list  # str or dict — operator reviews, schema doesn't gate


class DecisionRequest(BaseModel):
    pattern_id: str
    decision: str  # 'accepted' | 'dismissed'
    decided_by: str


# ── Helpers ──────────────────────────────────────────────────────────────────

def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _anthropic_client() -> Anthropic:
    if not ANTHROPIC_API_KEY:
        raise RuntimeError("ANTHROPIC_API_KEY not set")
    return Anthropic(api_key=ANTHROPIC_API_KEY)


# ── Loop implementations ─────────────────────────────────────────────────────

async def _loop_active_discovery(
    pool: asyncpg.Pool,
    bq_client: bigquery.Client,   # unused — kept for dispatcher signature parity
    org_id: str,
    env_id: str | None,
    since: datetime,
) -> tuple[int, list[PatternCandidate]]:
    """
    Coverage-gap detection.
    -----------------------
    Architectural note: blocked AND safe intents from characterize never reach
    BigQuery — characterize is the real-time gate, capture only writes completed
    actions. So we cannot inspect SQL/tool payloads of evaluated intents.

    Instead, this loop finds AGENTS that are operating with insufficient
    guardrail coverage. For each agent active in the window, we count their
    evaluations and check whether ANY guardrail in the org's policy graph
    targets that agent specifically (vs only env-scoped or global rules). The
    LLM is then asked to propose agent-scoped guardrails for the uncovered
    cohort, calibrated to the agent's observed classification distribution.

    Returns (signals_processed, candidates).
    """
    # Per-agent activity in the harvest window
    activity = await pool.fetch(
        """
        SELECT pe.agent_id,
               m.claimed_name,
               m.role,
               m.business_unit,
               COUNT(*)                                                     AS total_n,
               COUNT(*) FILTER (WHERE pe.classification = 'safe')           AS safe_n,
               COUNT(*) FILTER (WHERE pe.classification = 'suspicious')     AS suspicious_n,
               COUNT(*) FILTER (WHERE pe.classification = 'malicious')      AS malicious_n
        FROM policy_evaluations pe
        LEFT JOIN agent_metadata_log m ON m.transaction_id = pe.transaction_id
        WHERE pe.org_id = $1
          AND pe.evaluated_at >= $2
          AND ($3::varchar IS NULL OR pe.env_id = $3)
        GROUP BY pe.agent_id, m.claimed_name, m.role, m.business_unit
        HAVING COUNT(*) > 0
        """,
        org_id, since, env_id,
    )

    if not activity:
        return 0, []

    # Existing agent-scoped guardrails (so we can identify uncovered agents)
    covered_rows = await pool.fetch(
        """
        SELECT DISTINCT agent_id
        FROM policy_guardrails
        WHERE org_id = $1
          AND agent_id IS NOT NULL
          AND is_active = TRUE
        """,
        org_id,
    )
    covered_agents = {r["agent_id"] for r in covered_rows if r["agent_id"]}

    # Build coverage signals: which agents are uncovered or under-covered?
    signals = []
    for r in activity:
        agent_id = r["agent_id"]
        is_covered = agent_id in covered_agents
        if is_covered:
            continue  # covered agents are not gaps; skip them as signals
        signals.append({
            "agent_id":     agent_id,
            "claimed_name": r["claimed_name"],
            "role":         r["role"],
            "business_unit": r["business_unit"],
            "total_evaluations":     int(r["total_n"]),
            "safe_evaluations":      int(r["safe_n"]),
            "suspicious_evaluations": int(r["suspicious_n"]),
            "malicious_evaluations": int(r["malicious_n"]),
            "has_dedicated_guardrail": False,
        })

    if not signals:
        return len(activity), []

    candidates = _llm_propose_patterns(
        loop_name="active_discovery",
        prompt_intent=(
            "These agents have been actively producing transactions in the recent "
            "window but have NO agent-scoped guardrails defined. Each signal shows "
            "the agent's classification distribution (safe/suspicious/malicious counts) "
            "and metadata (role, business_unit if known). "
            "Propose agent-scoped guardrails that close the coverage gap for each "
            "agent — for example: a max_rows rule calibrated to the agent's role, "
            "a deny_table rule for tables outside their business unit's expected scope, "
            "or a deny_destination rule for an agent whose work shouldn't egress data. "
            "When you see meaningful coverage gaps, ALWAYS produce candidate guardrails. "
            "Each pattern's rule_value must include an agent_id field referencing the "
            "specific agent. Reference at least one agent_id in evidence_sample."
        ),
        signals=signals,
    )

    return len(activity), candidates


async def _loop_generative_interpretation(
    pool: asyncpg.Pool,
    bq_client: bigquery.Client,   # unused — kept for dispatcher signature parity
    org_id: str,
    env_id: str | None,
    since: datetime,
) -> tuple[int, list[PatternCandidate]]:
    """
    Rule-space mutation (mirrors the Simulation Module's pattern_expansion).
    -----------------------------------------------------------------------
    For each blocked intent observed in the window, look at the guardrails it
    triggered and propose near-variant rules — e.g. broaden a deny_column list,
    tighten a max_rows threshold, add an adjacent table to a deny_table rule.
    Each candidate is presented to the operator as a proposed enhancement to
    the existing rule space.

    No BigQuery dependency. Reads policy_evaluations.guardrails_hit + the
    existing guardrail_rule_values to give the LLM enough context to propose
    informed mutations.

    Returns (signals_processed, candidates).
    """
    rows = await pool.fetch(
        """
        SELECT pe.transaction_id::text AS transaction_id,
               pe.agent_id,
               pe.env_id,
               pe.classification,
               pe.guardrails_hit,
               m.business_unit,
               m.claimed_name
        FROM policy_evaluations pe
        LEFT JOIN agent_metadata_log m ON m.transaction_id = pe.transaction_id
        WHERE pe.org_id = $1
          AND pe.classification IN ('suspicious', 'malicious')
          AND pe.evaluated_at >= $2
          AND ($3::varchar IS NULL OR pe.env_id = $3)
        ORDER BY pe.evaluated_at DESC
        LIMIT 50
        """,
        org_id, since, env_id,
    )

    if not rows:
        return 0, []

    # Look up the actual rule definitions for the rules that have been firing.
    rule_rows = await pool.fetch(
        """
        SELECT name, rule_type, rule_value, severity, env_id
        FROM policy_guardrails
        WHERE org_id = $1
          AND is_active = TRUE
          AND ($2::varchar IS NULL OR env_id IS NULL OR env_id = $2)
        """,
        org_id, env_id,
    )

    # Most-specific-wins per rule name (env-scoped beats global)
    rules_by_name: dict[str, dict] = {}
    for r in rule_rows:
        existing = rules_by_name.get(r["name"])
        if not existing or (r["env_id"] and not existing.get("env_id")):
            rules_by_name[r["name"]] = dict(r)

    # Group blocked intents by guardrail signature, but bring the rule
    # definitions along so the LLM can mutate them informedly.
    clusters: dict[str, dict] = {}
    for r in rows:
        # asyncpg returns JSONB as str unless a codec is registered.
        # Handle both list and JSON-encoded string forms.
        raw_hit = r["guardrails_hit"]
        if isinstance(raw_hit, list):
            hits = raw_hit
        elif isinstance(raw_hit, str):
            try:
                hits = json.loads(raw_hit)
            except Exception:
                hits = []
        else:
            hits = []

        if not hits:
            continue

        key = ",".join(sorted(hits))
        triggered_rule_defs = []
        for name in hits:
            if name in rules_by_name:
                rule = rules_by_name[name]
                rv = rule["rule_value"]
                if isinstance(rv, str):
                    try:
                        rv = json.loads(rv)
                    except Exception:
                        rv = {}
                triggered_rule_defs.append({
                    "name":       rule["name"],
                    "rule_type":  rule["rule_type"],
                    "rule_value": rv,
                    "severity":   rule["severity"],
                })

        if key not in clusters:
            clusters[key] = {
                "guardrail_signature": key,
                "triggered_rules":     triggered_rule_defs,
                "transaction_ids":     [],
                "classifications":     [],
            }
        clusters[key]["transaction_ids"].append(r["transaction_id"])
        clusters[key]["classifications"].append(r["classification"])

    # Cluster threshold of 2+ (the 12h window means even niche patterns can collect 2).
    significant = [c for c in clusters.values() if len(c["transaction_ids"]) >= 2]
    if not significant:
        return len(rows), []

    # Cap evidence sample size for LLM context size
    for c in significant:
        c["transaction_ids"] = c["transaction_ids"][:5]
        c["classifications"] = c["classifications"][:5]

    candidates = _llm_propose_patterns(
        loop_name="generative_interpretation",
        prompt_intent=(
            "These guardrail signatures represent recurring violations. For each "
            "cluster, propose a near-variant rule mutation that improves detection "
            "coverage. Choose ONE of: "
            "(a) a TIGHTER variant of an existing triggered rule (e.g. lower max_rows, "
            "narrower allowed-tables list), or "
            "(b) a BROADER variant that catches related shapes (e.g. add a sibling "
            "column to a deny_column list, add an adjacent table to a deny_table list). "
            "When you see clusters of 2+ recurring violations with rule definitions to work from, "
            "ALWAYS produce candidate mutations. Each candidate should reference the cluster's "
            "guardrail_signature and at least one transaction_id from the cluster as evidence. "
            "Severity should match the original cluster classification."
        ),
        signals=significant,
    )

    return len(rows), candidates


async def _loop_behavioral_continuity(
    pool: asyncpg.Pool,
    bq_client: bigquery.Client,
    org_id: str,
    env_id: str | None,
    since: datetime,
) -> tuple[int, list[PatternCandidate]]:
    """
    Catch drift: per-agent classification distribution this window vs prior window.
    """
    prior_since = since - timedelta(hours=HARVEST_WINDOW_HOURS)

    rows = await pool.fetch(
        """
        WITH this_window AS (
            SELECT pe.agent_id,
                   pe.classification,
                   COUNT(*) AS n
            FROM policy_evaluations pe
            WHERE pe.org_id = $1
              AND pe.evaluated_at >= $2
              AND ($4::varchar IS NULL OR pe.env_id = $4)
            GROUP BY pe.agent_id, pe.classification
        ),
        prior_window AS (
            SELECT pe.agent_id,
                   pe.classification,
                   COUNT(*) AS n
            FROM policy_evaluations pe
            WHERE pe.org_id = $1
              AND pe.evaluated_at >= $3
              AND pe.evaluated_at <  $2
              AND ($4::varchar IS NULL OR pe.env_id = $4)
            GROUP BY pe.agent_id, pe.classification
        )
        SELECT COALESCE(t.agent_id, p.agent_id)               AS agent_id,
               COALESCE(t.classification, p.classification)   AS classification,
               COALESCE(t.n, 0)                               AS this_n,
               COALESCE(p.n, 0)                               AS prior_n
        FROM this_window t
        FULL OUTER JOIN prior_window p
          ON t.agent_id = p.agent_id AND t.classification = p.classification
        """,
        org_id, since, prior_since, env_id,
    )

    if not rows:
        return 0, []

    drift_signals = []
    for r in rows:
        if r["classification"] in ("suspicious", "malicious"):
            if r["this_n"] > 0 and r["prior_n"] == 0:
                drift_signals.append({
                    "agent_id": r["agent_id"],
                    "drift_type": "new_violation_class",
                    "classification": r["classification"],
                    "occurrences_this_window": r["this_n"],
                })
            elif r["prior_n"] > 0 and r["this_n"] >= r["prior_n"] * 3:
                drift_signals.append({
                    "agent_id": r["agent_id"],
                    "drift_type": "violation_escalation",
                    "classification": r["classification"],
                    "occurrences_this_window": r["this_n"],
                    "occurrences_prior_window": r["prior_n"],
                })

    if not drift_signals:
        return len(rows), []

    candidates = _llm_propose_patterns(
        loop_name="behavioral_continuity",
        prompt_intent=(
            "These agents show behavioral drift — either new violation types they "
            "weren't producing before, or violation escalation (3x or more). "
            "For each drift signal, propose an agent-scoped guardrail (rule_value "
            "should reference the agent_id) that would constrain this drift. "
            "Severity should match the observed classification."
        ),
        signals=drift_signals,
    )

    return len(rows), candidates


# ── LLM pattern proposal ─────────────────────────────────────────────────────

def _llm_propose_patterns(
    loop_name: str,
    prompt_intent: str,
    signals: list[dict],
) -> list[PatternCandidate]:
    """
    Single-shot LLM call returning structured JSON pattern candidates.
    Returns [] on any error or empty/malformed response — never raises.
    """
    if not signals:
        return []

    system_prompt = (
        "You are the Learning Module of an enterprise agentic AI governance system. "
        "Your job is to PROPOSE detection patterns from observed agent behavior. "
        "Operators review every proposal before it becomes a guardrail — your role is to surface "
        "what could be useful, not to gate-keep certainty.\n\n"
        f"Current loop: {loop_name}\n"
        f"Task: {prompt_intent}\n\n"
        "Respond with ONLY valid JSON in this exact shape:\n"
        "{\n"
        '  "patterns": [\n'
        "    {\n"
        '      "name": "short descriptive name",\n'
        '      "description": "one sentence explaining the pattern",\n'
        '      "severity": "benign|suspicious|malicious",\n'
        '      "rule_type": "deny_column|deny_table|max_rows|deny_destination|deny_column_value",\n'
        '      "rule_value": {... rule-type-specific JSON ...},\n'
        '      "evidence_count": <integer>,\n'
        '      "evidence_sample": [<up to 3 transaction_ids or agent_ids from input>]\n'
        "    }\n"
        "  ]\n"
        "}\n\n"
        "Rule value shapes:\n"
        '  deny_column        → {"columns": ["col1","col2"]}\n'
        '  deny_table         → {"tables": ["tbl1"]}\n'
        '  max_rows           → {"max": 100}\n'
        '  deny_destination   → {"destinations": ["external_endpoint"]}\n'
        '  deny_column_value  → {"min_length": 14}\n\n'
        "When the input contains the kind of signals the loop's task describes, ALWAYS produce "
        "candidates. These are operator-reviewed proposals, not enforcement actions — the human "
        "in the loop will accept or dismiss each one. Conservative silence is more harmful than "
        "an honestly-labeled imperfect candidate. If signals are genuinely empty (no input data), "
        "then return {\"patterns\": []}."
    )

    user_msg = json.dumps({"signals": signals}, default=str)[:30000]

    try:
        client = _anthropic_client()
        resp = client.messages.create(
            model=HARVEST_MODEL,
            max_tokens=2000,
            system=system_prompt,
            messages=[{"role": "user", "content": user_msg}],
        )
        text = resp.content[0].text if resp.content else ""
    except Exception as e:
        logger.warning(f"[learning.{loop_name}] LLM call failed: {e}")
        return []

    text = text.strip()
    if text.startswith("```"):
        text = text.split("```", 2)[1]
        if text.startswith("json"):
            text = text[4:].strip()

    try:
        data = json.loads(text)
    except Exception as e:
        logger.warning(f"[learning.{loop_name}] JSON parse failed: {e}; text={text[:300]}")
        return []

    raw_patterns = data.get("patterns", []) or []
    out: list[PatternCandidate] = []
    for p in raw_patterns:
        try:
            out.append(PatternCandidate(
                name=str(p["name"])[:200],
                description=str(p["description"])[:1000],
                severity=p["severity"],
                rule_type=p["rule_type"],
                rule_value=p["rule_value"] if isinstance(p["rule_value"], dict) else {},
                evidence_count=int(p.get("evidence_count", 0)),
                evidence_sample=p.get("evidence_sample", [])[:5] if isinstance(p.get("evidence_sample"), list) else [],
            ))
        except Exception as e:
            logger.warning(f"[learning.{loop_name}] skipping malformed pattern: {e}")
            continue

    return out


# ── Persistence ──────────────────────────────────────────────────────────────

async def _record_run(
    pool: asyncpg.Pool,
    run_id: str,
    org_id: str,
    env_id: str | None,
    loop_name: str,
    status: str,
    signals_processed: int,
    candidates_emitted: int,
    error_message: str | None = None,
) -> None:
    await pool.execute(
        """
        INSERT INTO learning_runs
            (run_id, org_id, env_id, loop_name, status,
             signals_processed, candidates_emitted, error_message,
             started_at, completed_at)
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, NOW(), NOW())
        ON CONFLICT (run_id) DO UPDATE SET
            status             = EXCLUDED.status,
            signals_processed  = EXCLUDED.signals_processed,
            candidates_emitted = EXCLUDED.candidates_emitted,
            error_message      = EXCLUDED.error_message,
            completed_at       = NOW()
        """,
        run_id, org_id, env_id, loop_name, status,
        signals_processed, candidates_emitted, error_message,
    )


async def _persist_candidates(
    pool: asyncpg.Pool,
    org_id: str,
    env_id: str | None,
    source_loop: str,
    candidates: list[PatternCandidate],
) -> int:
    """Insert candidates as 'proposed'."""
    inserted = 0
    for c in candidates:
        try:
            result = await pool.execute(
                """
                INSERT INTO learned_patterns
                    (pattern_id, org_id, env_id, name, description, severity,
                     rule_type, rule_value, evidence_count, evidence_sample,
                     source_loop, status, created_at, updated_at)
                VALUES ($1, $2, $3, $4, $5, $6,
                        $7, CAST($8 AS jsonb), $9, CAST($10 AS jsonb),
                        $11, 'proposed', NOW(), NOW())
                ON CONFLICT DO NOTHING
                """,
                str(uuid.uuid4()), org_id, env_id, c.name, c.description, c.severity,
                c.rule_type, json.dumps(c.rule_value), c.evidence_count,
                json.dumps(c.evidence_sample), source_loop,
            )
            if result and "INSERT 0 1" in result:
                inserted += 1
        except Exception as e:
            logger.warning(f"[learning] candidate insert failed for '{c.name}': {e}")
            continue

    return inserted


# ── Endpoints ────────────────────────────────────────────────────────────────

@router.post("/engine/learning/tick")
async def harvest_tick(
    request: Request,
    pool: asyncpg.Pool = Depends(get_db_pool),
) -> dict:
    """
    Triggered by Cloud Scheduler — uses X-Org-ID header directly.
    Matches the pattern of /engine/command/evaluate which is also Scheduler-fired.
    Runs all three loops sequentially for the given env (or across all envs if env_id is null).
    """
    org_id = request.headers.get("X-Org-ID", "")
    if not org_id:
        raise HTTPException(status_code=400, detail="X-Org-ID header required")

    # Read env_id from query param (Scheduler can append ?env_id=... to the URI)
    env_id = request.query_params.get("env_id") or None
    req = HarvestRequest(env_id=env_id)
    try:
        bq_client = bigquery.Client(project=BQ_PROJECT)
    except Exception as e:
        logger.warning(f"[learning.tick] BQ client init failed: {e}")
        raise HTTPException(status_code=503, detail="BigQuery unavailable")

    since = _utc_now() - timedelta(hours=HARVEST_WINDOW_HOURS)
    env_id = req.env_id

    summary: dict[str, Any] = {"org_id": org_id, "env_id": env_id, "loops": {}}

    loop_fns = {
        "active_discovery":          _loop_active_discovery,
        "generative_interpretation": _loop_generative_interpretation,
        "behavioral_continuity":     _loop_behavioral_continuity,
    }

    for loop_name, fn in loop_fns.items():
        run_id = str(uuid.uuid4())
        try:
            signals_processed, candidates = await fn(pool, bq_client, org_id, env_id, since)
            inserted = await _persist_candidates(pool, org_id, env_id, loop_name, candidates)
            await _record_run(
                pool, run_id, org_id, env_id, loop_name,
                "complete", signals_processed, inserted,
            )
            summary["loops"][loop_name] = {
                "status": "complete",
                "signals_processed":  signals_processed,
                "candidates_emitted": inserted,
            }
        except Exception as e:
            logger.error(f"[learning.tick] loop {loop_name} failed: {e}", exc_info=True)
            await _record_run(
                pool, run_id, org_id, env_id, loop_name,
                "error", 0, 0, error_message=str(e)[:500],
            )
            summary["loops"][loop_name] = {"status": "error", "error": str(e)[:200]}

    return summary


@router.get("/engine/learning/patterns")
async def list_patterns(
    request: Request,
    org_id: str = Depends(get_org_id),
    pool: asyncpg.Pool = Depends(get_db_pool),
) -> dict:
    """List harvested patterns. Filters: env_id, status, source_loop."""
    env_id      = request.query_params.get("env_id")      or None
    status      = request.query_params.get("status")      or None
    source_loop = request.query_params.get("source_loop") or None

    rows = await pool.fetch(
        """
        SELECT pattern_id, env_id, name, description, severity, rule_type,
               rule_value, evidence_count, evidence_sample, source_loop, status,
               guardrail_id, decided_by, decided_at, created_at, updated_at
        FROM learned_patterns
        WHERE org_id = $1
          AND ($2::varchar IS NULL OR env_id      = $2)
          AND ($3::varchar IS NULL OR status      = $3)
          AND ($4::varchar IS NULL OR source_loop = $4)
        ORDER BY
          CASE status WHEN 'proposed' THEN 0 WHEN 'accepted' THEN 1 ELSE 2 END,
          created_at DESC
        LIMIT 500
        """,
        org_id, env_id, status, source_loop,
    )

    return {"patterns": [dict(r) for r in rows]}


@router.post("/engine/learning/decide")
async def decide_pattern(
    req: DecisionRequest,
    org_id: str = Depends(get_org_id),
    pool: asyncpg.Pool = Depends(get_db_pool),
) -> dict:
    """
    Accept or dismiss a candidate. On accept, inserts into policy_guardrails
    (env-scoped) and stores the resulting guardrail_id on the pattern.
    """
    if req.decision not in ("accepted", "dismissed"):
        raise HTTPException(status_code=400, detail="decision must be 'accepted' or 'dismissed'")

    pattern = await pool.fetchrow(
        """
        SELECT pattern_id, env_id, name, description, severity, rule_type,
               rule_value, status
        FROM learned_patterns
        WHERE pattern_id = $1 AND org_id = $2
        """,
        req.pattern_id, org_id,
    )
    if not pattern:
        raise HTTPException(status_code=404, detail="pattern not found")
    if pattern["status"] != "proposed":
        raise HTTPException(status_code=409, detail=f"pattern is already {pattern['status']}")

    guardrail_id: str | None = None

    if req.decision == "accepted":
        guardrail_id = str(uuid.uuid4())
        rule_value = pattern["rule_value"]
        rule_value_json = rule_value if isinstance(rule_value, str) else json.dumps(rule_value)

        try:
            await pool.execute(
                """
                INSERT INTO policy_guardrails
                    (guardrail_id, org_id, env_id, name, severity, category,
                     rule_type, rule_value, is_active, created_at, updated_at)
                VALUES ($1, $2, $3, $4, $5, 'enforcement',
                        $6, CAST($7 AS jsonb), TRUE, NOW(), NOW())
                """,
                guardrail_id, org_id, pattern["env_id"], pattern["name"],
                pattern["severity"], pattern["rule_type"], rule_value_json,
            )
        except Exception as e:
            logger.error(f"[learning.decide] guardrail insert failed: {e}")
            raise HTTPException(status_code=500, detail=f"guardrail insert failed: {e}")

    await pool.execute(
        """
        UPDATE learned_patterns
        SET status        = $1,
            guardrail_id  = $2,
            decided_by    = $3,
            decided_at    = NOW(),
            updated_at    = NOW()
        WHERE pattern_id  = $4 AND org_id = $5
        """,
        req.decision, guardrail_id, req.decided_by, req.pattern_id, org_id,
    )

    return {
        "pattern_id":    req.pattern_id,
        "status":        req.decision,
        "guardrail_id":  guardrail_id,
    }


@router.get("/engine/learning/runs")
async def list_runs(
    request: Request,
    org_id: str = Depends(get_org_id),
    pool: asyncpg.Pool = Depends(get_db_pool),
) -> dict:
    """
    Loop status dashboard data. Returns the latest run per loop, plus
    rolling counts over the last 24 hours.
    """
    env_id = request.query_params.get("env_id") or None

    latest = await pool.fetch(
        """
        SELECT DISTINCT ON (loop_name)
            run_id, env_id, loop_name, status,
            signals_processed, candidates_emitted, error_message,
            started_at, completed_at
        FROM learning_runs
        WHERE org_id = $1
          AND ($2::varchar IS NULL OR env_id = $2)
        ORDER BY loop_name, started_at DESC
        """,
        org_id, env_id,
    )

    rolling = await pool.fetch(
        """
        SELECT loop_name,
               COUNT(*)                                   AS runs_24h,
               COALESCE(SUM(signals_processed), 0)        AS signals_24h,
               COALESCE(SUM(candidates_emitted), 0)       AS candidates_24h,
               COUNT(*) FILTER (WHERE status = 'error')   AS errors_24h
        FROM learning_runs
        WHERE org_id = $1
          AND started_at >= NOW() - INTERVAL '24 hours'
          AND ($2::varchar IS NULL OR env_id = $2)
        GROUP BY loop_name
        """,
        org_id, env_id,
    )

    return {
        "latest_per_loop": [dict(r) for r in latest],
        "rolling_24h":     [dict(r) for r in rolling],
    }
