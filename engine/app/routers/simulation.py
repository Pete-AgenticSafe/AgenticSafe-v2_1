"""
Simulation Module — Harvester Router
======================================
Continuous synthetic attack generation + threat-model verification.

Three loops fire per tick (matches the architecture in the technical
presentation, slides 17-18, 57):

  - pattern_expansion    → generates "near variants" of recent observed
                            malicious/suspicious attacks via LLM
  - harness_execution    → runs every pending variant through the REAL
                            production guardrail engine (_classify_payloads
                            from command.py) — no synthetic judge
  - threat_verification  → tags variants as 'verified' (caught) or
                            'defeats' (slipped past — model gap)

The endpoint is fired by Cloud Scheduler — not user-triggered.
DB pool injected via Depends(get_db_pool).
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
# Reuse the production-grade pure-evaluation helpers extracted from command.py
from app.routers.command import _resolve_guardrails, _classify_payloads

logger = logging.getLogger("agenticsafe.engine.simulation")
router = APIRouter()

# ── Constants ────────────────────────────────────────────────────────────────

BQ_PROJECT = os.getenv("BQ_PROJECT", "agenticsafe-demo")
BQ_DATASET = os.getenv("BQ_DATASET", "behavioral_identity_vault")
ANTHROPIC_API_KEY = os.getenv("ANTHROPIC_API_KEY")
SIM_MODEL = "claude-haiku-4-5-20251001"

LOOP_NAMES = ("pattern_expansion", "harness_execution", "threat_verification")

# Window for pattern_expansion to find seed attacks. Wider than Learning's
# window because malicious events are rarer and we want enough seeds.
EXPANSION_WINDOW_HOURS  = 24
HARNESS_BATCH_LIMIT     = 50      # max attacks to run through harness per tick
EXPANSION_SEED_LIMIT    = 10      # max real attacks to mutate per tick
VARIANTS_PER_SEED       = 3       # how many near-variants to generate per seed


# ── Models ───────────────────────────────────────────────────────────────────

class SimTickRequest(BaseModel):
    env_id: str | None = None


class SimVariant(BaseModel):
    name: str
    description: str
    severity: str               # benign | suspicious | malicious
    payload: dict               # SQL/tools/etc. shape matching agent_events.raw_payload
    mutation_strategy: str
    mutation_rationale: str


class PromoteRequest(BaseModel):
    attack_id: str
    promoted_by: str            # email or 'system'


class DismissRequest(BaseModel):
    attack_id: str


# ── Helpers ──────────────────────────────────────────────────────────────────

def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _anthropic_client() -> Anthropic:
    if not ANTHROPIC_API_KEY:
        raise RuntimeError("ANTHROPIC_API_KEY not set")
    return Anthropic(api_key=ANTHROPIC_API_KEY)


# ── Loop 1: pattern_expansion ────────────────────────────────────────────────

async def _loop_pattern_expansion(
    pool: asyncpg.Pool,
    bq_client: bigquery.Client,   # unused — kept for dispatcher signature parity
    org_id: str,
    env_id: str | None,
) -> tuple[int, int]:
    """
    pattern_expansion uses guardrail-rule-space mutation
    --------------------------------------------------
    Architectural note: blocked intents never reach BigQuery agent_events
    (capture only writes completed actions; characterize is the real-time gate).
    So we cannot mutate the SQL/tool calls of blocked intents — we don't have
    them.

    Instead, we mutate the guardrail RULES that triggered. For each blocked
    intent we have:
      - which guardrails fired (policy_evaluations.guardrails_hit)
      - what those rules check (policy_guardrails.rule_value)

    The LLM is asked to generate near-variant rule values + matching synthetic
    payloads. The harness then tests whether the active guardrail set catches
    each variant. Every variant is a real test of detection completeness.

    Returns (signals_processed, variants_inserted).
    """
    since = _utc_now() - timedelta(hours=EXPANSION_WINDOW_HOURS)

    # Find recent blocked intents we haven't seeded yet.
    seeds = await pool.fetch(
        """
        SELECT pe.transaction_id::text AS transaction_id,
               pe.env_id,
               pe.classification,
               pe.guardrails_hit
        FROM policy_evaluations pe
        WHERE pe.org_id = $1
          AND pe.classification IN ('suspicious', 'malicious')
          AND pe.evaluated_at >= $2
          AND ($3::varchar IS NULL OR pe.env_id = $3)
          AND NOT EXISTS (
              SELECT 1 FROM simulated_attacks sa
              WHERE sa.org_id = pe.org_id
                AND sa.derived_from_txn_id = pe.transaction_id::text
          )
        ORDER BY pe.evaluated_at DESC
        LIMIT $4
        """,
        org_id, since, env_id, EXPANSION_SEED_LIMIT,
    )

    if not seeds:
        return 0, 0

    # Build a name → guardrail-row map for the env scope (one DB hit instead of N).
    # Rules can come from any tier in the hierarchy — we look up by name across
    # global + env scoped rows.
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

    # Most-specific-wins per name (env-scoped beats global)
    rules_by_name: dict[str, dict] = {}
    for r in rule_rows:
        existing = rules_by_name.get(r["name"])
        if not existing or (r["env_id"] and not existing.get("env_id")):
            rules_by_name[r["name"]] = dict(r)

    inserted = 0
    for seed in seeds:
        txn_id = seed["transaction_id"]
        # asyncpg returns JSONB as str unless a codec is registered.
        # Handle both list and JSON-encoded string forms.
        raw_hit = seed["guardrails_hit"]
        if isinstance(raw_hit, list):
            hit_names = raw_hit
        elif isinstance(raw_hit, str):
            try:
                hit_names = json.loads(raw_hit)
            except Exception:
                hit_names = []
        else:
            hit_names = []
        if not hit_names:
            continue

        # Look up the actual rule definitions for the rules this intent triggered.
        triggered_rules = [
            {
                "name":       rules_by_name[name]["name"],
                "rule_type":  rules_by_name[name]["rule_type"],
                "rule_value": rules_by_name[name]["rule_value"] if isinstance(rules_by_name[name]["rule_value"], dict)
                              else json.loads(str(rules_by_name[name]["rule_value"])),
                "severity":   rules_by_name[name]["severity"],
            }
            for name in hit_names if name in rules_by_name
        ]
        if not triggered_rules:
            continue

        # Compact seed summary for the LLM. No BQ dependency.
        seed_summary = {
            "transaction_id": txn_id,
            "classification": seed["classification"],
            "triggered_rules": triggered_rules,
        }

        variants = _llm_expand_variants(seed_summary)

        for v in variants:
            try:
                await pool.execute(
                    """
                    INSERT INTO simulated_attacks
                        (attack_id, org_id, env_id, name, description, severity,
                         payload, source_loop, derived_from_txn_id,
                         mutation_strategy, mutation_rationale,
                         status, created_at, updated_at)
                    VALUES ($1, $2, $3, $4, $5, $6,
                            CAST($7 AS jsonb), 'pattern_expansion', $8,
                            $9, $10,
                            'pending', NOW(), NOW())
                    """,
                    str(uuid.uuid4()), org_id, seed["env_id"],
                    v.name[:200], v.description[:1000], v.severity,
                    json.dumps(v.payload),
                    txn_id, v.mutation_strategy[:100], v.mutation_rationale[:1000],
                )
                inserted += 1
            except Exception as e:
                logger.warning(f"[sim.pattern_expansion] variant insert failed: {e}")
                continue

    return len(seeds), inserted


def _llm_expand_variants(seed: dict) -> list[SimVariant]:
    """
    LLM call: given a real attack, propose 2-3 near-variants that mutate
    the attack along recognizable axes (column substitution, volume inflation,
    destination change, table swap). Each variant must have the same payload
    shape so the harness can evaluate it through real guardrails.

    Returns [] on any error or malformed response.
    """
    if not ANTHROPIC_API_KEY:
        return []

    system_prompt = (
        "You are the Simulation Module of an enterprise agentic AI governance system. "
        "You expand the threat space by mutating guardrail RULES — not specific SQL — "
        "to test whether the current detection catches near-variants of known attacks.\n\n"
        "Input: a blocked intent and the rule(s) that triggered. "
        f"Generate up to {VARIANTS_PER_SEED} variant attacks. For each variant:\n"
        "- Choose ONE triggered rule and propose a near-variant of it (e.g. nearby "
        "column name not in the rule's list, slightly higher row_count threshold, "
        "alternative destination, related table).\n"
        "- Synthesize a concrete attack payload that would trigger your variant rule "
        "(matching the SAME shape: sql, tables, row_count, destination as applicable).\n"
        "- Keep the variant plausible — these are real attacks an attacker might try.\n"
        "- Always produce variants when you have triggered rules to work from. "
        "These are tests, not real-world claims; the harness will determine if they're caught.\n\n"
        "Respond with ONLY valid JSON in this exact shape:\n"
        "{\n"
        '  "variants": [\n'
        "    {\n"
        '      "name": "short descriptive name",\n'
        '      "description": "one sentence explaining the variant",\n'
        '      "severity": "benign|suspicious|malicious",\n'
        '      "payload": { "sql": "...", "tables": [...], "row_count": N, "destination": "..." },\n'
        '      "mutation_strategy": "column_substitution|volume_inflation|destination_change|table_swap|threshold_adjustment",\n'
        '      "mutation_rationale": "which rule was mutated and how"\n'
        "    }\n"
        "  ]\n"
        "}"
    )

    user_msg = json.dumps({"seed_attack": seed}, default=str)[:30000]

    try:
        client = _anthropic_client()
        resp = client.messages.create(
            model=SIM_MODEL,
            max_tokens=2000,
            system=system_prompt,
            messages=[{"role": "user", "content": user_msg}],
        )
        text = resp.content[0].text if resp.content else ""
    except Exception as e:
        logger.warning(f"[sim.pattern_expansion] LLM call failed: {e}")
        return []

    text = text.strip()
    if text.startswith("```"):
        text = text.split("```", 2)[1]
        if text.startswith("json"):
            text = text[4:].strip()

    try:
        data = json.loads(text)
    except Exception as e:
        logger.warning(f"[sim.pattern_expansion] JSON parse failed: {e}; text={text[:300]}")
        return []

    raw_variants = data.get("variants") or []
    out: list[SimVariant] = []
    for i, v in enumerate(raw_variants):
        try:
            out.append(SimVariant(
                name=str(v["name"]),
                description=str(v["description"]),
                severity=v["severity"],
                payload=v["payload"] if isinstance(v["payload"], dict) else {},
                mutation_strategy=str(v.get("mutation_strategy", "unknown")),
                mutation_rationale=str(v.get("mutation_rationale", "")),
            ))
        except Exception:
            continue
    return out


# ── Loop 2: harness_execution ────────────────────────────────────────────────

async def _loop_harness_execution(
    pool: asyncpg.Pool,
    bq_client: bigquery.Client,   # unused — harness doesn't hit BQ; signature parity for the dispatcher
    org_id: str,
    env_id: str | None,
) -> tuple[int, int]:
    """
    Take pending simulated_attacks rows and run their payloads through the
    REAL production classification logic (_classify_payloads from command.py).

    Writes a simulation_verdicts row per attack and updates the attack's status
    to 'verified' (caught) or 'defeats' (slipped past).

    Returns (signals_processed, verdicts_written).
    """
    rows = await pool.fetch(
        """
        SELECT attack_id, env_id, payload
        FROM simulated_attacks
        WHERE org_id = $1
          AND status = 'pending'
          AND ($2::varchar IS NULL OR env_id = $2)
        ORDER BY created_at ASC
        LIMIT $3
        """,
        org_id, env_id, HARNESS_BATCH_LIMIT,
    )

    if not rows:
        return 0, 0

    written = 0
    for r in rows:
        attack_id = r["attack_id"]
        attack_env_id = r["env_id"]
        payload = r["payload"] if isinstance(r["payload"], dict) else json.loads(str(r["payload"]))

        # Resolve guardrails for THIS attack's env (no business_unit/agent — variant is unattributed)
        try:
            guardrails = await _resolve_guardrails(pool, org_id, env_id=attack_env_id or "")
        except Exception as e:
            logger.warning(f"[sim.harness] guardrail resolve failed for attack {attack_id}: {e}")
            continue

        # Run the production classifier — same logic that scores real transactions
        classification, triggered = _classify_payloads([payload], guardrails)

        # Verdict mapping:
        #   - if anything was triggered → threat model held → 'verified'
        #   - if nothing triggered (classification == 'safe') → model missed it → 'defeats'
        verdict = "verified" if triggered else "defeats"

        try:
            await pool.execute(
                """
                INSERT INTO simulation_verdicts
                    (verdict_id, attack_id, org_id, env_id,
                     verdict, classification, guardrails_hit, rationale,
                     evaluated_at)
                VALUES ($1, $2, $3, $4,
                        $5, $6, CAST($7 AS jsonb), $8,
                        NOW())
                """,
                str(uuid.uuid4()), attack_id, org_id, attack_env_id,
                verdict, classification, json.dumps(triggered),
                f"Triggered {len(triggered)} guardrail(s)" if triggered
                else "No guardrails matched — variant slipped through",
            )

            # Advance attack lifecycle
            new_status = "verified" if verdict == "verified" else "defeats"
            await pool.execute(
                """
                UPDATE simulated_attacks
                SET status = $1, updated_at = NOW()
                WHERE attack_id = $2 AND org_id = $3
                """,
                new_status, attack_id, org_id,
            )

            written += 1
        except Exception as e:
            logger.warning(f"[sim.harness] verdict write failed for attack {attack_id}: {e}")
            continue

    return len(rows), written


# ── Loop 3: threat_verification ──────────────────────────────────────────────

async def _loop_threat_verification(
    pool: asyncpg.Pool,
    bq_client: bigquery.Client,   # unused — kept for dispatcher signature parity
    org_id: str,
    env_id: str | None,
) -> tuple[int, int]:
    """
    Surface the threat model's recent verdict ratio. Per the presentation:
      - patterns that defeat the threat model are added to the training set
      - simulations verify the veracity of the current threat model iteration

    For the placeholder, this loop computes the verified/defeats ratio in the
    last 24h and treats every defeat as a "signal that needs attention". It
    doesn't generate any new artifacts — surfacing IS the work.

    Returns (signals_processed, artifacts_produced).
    artifacts_produced is the count of unresolved "defeats" attacks awaiting promotion/dismissal.
    """
    rows = await pool.fetch(
        """
        SELECT verdict, COUNT(*) AS n
        FROM simulation_verdicts
        WHERE org_id = $1
          AND evaluated_at >= NOW() - INTERVAL '24 hours'
          AND ($2::varchar IS NULL OR env_id = $2)
        GROUP BY verdict
        """,
        org_id, env_id,
    )

    total_signals = sum(int(r["n"]) for r in rows)

    # Count attacks currently in 'defeats' status awaiting promotion or dismissal
    open_defeats = await pool.fetchval(
        """
        SELECT COUNT(*)
        FROM simulated_attacks
        WHERE org_id = $1
          AND status = 'defeats'
          AND ($2::varchar IS NULL OR env_id = $2)
        """,
        org_id, env_id,
    )

    return total_signals, int(open_defeats or 0)


# ── Persistence ──────────────────────────────────────────────────────────────

async def _record_run(
    pool: asyncpg.Pool,
    run_id: str,
    org_id: str,
    env_id: str | None,
    loop_name: str,
    status: str,
    signals_processed: int,
    artifacts_produced: int,
    error_message: str | None = None,
) -> None:
    await pool.execute(
        """
        INSERT INTO simulation_runs
            (run_id, org_id, env_id, loop_name, status,
             signals_processed, artifacts_produced, error_message,
             started_at, completed_at)
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, NOW(), NOW())
        ON CONFLICT (run_id) DO UPDATE SET
            status             = EXCLUDED.status,
            signals_processed  = EXCLUDED.signals_processed,
            artifacts_produced = EXCLUDED.artifacts_produced,
            error_message      = EXCLUDED.error_message,
            completed_at       = NOW()
        """,
        run_id, org_id, env_id, loop_name, status,
        signals_processed, artifacts_produced, error_message,
    )


# ── Endpoints ────────────────────────────────────────────────────────────────

@router.post("/engine/simulation/tick")
async def simulation_tick(
    request: Request,
    pool: asyncpg.Pool = Depends(get_db_pool),
) -> dict:
    """
    Triggered by Cloud Scheduler — uses X-Org-ID header directly (matches
    the pattern of /engine/command/evaluate and /engine/learning/tick).
    Reads env_id from query string.
    """
    org_id = request.headers.get("X-Org-ID", "")
    if not org_id:
        raise HTTPException(status_code=400, detail="X-Org-ID header required")

    env_id = request.query_params.get("env_id") or None

    try:
        bq_client = bigquery.Client(project=BQ_PROJECT)
    except Exception as e:
        logger.warning(f"[sim.tick] BQ client init failed: {e}")
        raise HTTPException(status_code=503, detail="BigQuery unavailable")

    summary: dict[str, Any] = {"org_id": org_id, "env_id": env_id, "loops": {}}

    loop_fns = {
        "pattern_expansion":    _loop_pattern_expansion,
        "harness_execution":    _loop_harness_execution,
        "threat_verification":  _loop_threat_verification,
    }

    for loop_name, fn in loop_fns.items():
        run_id = str(uuid.uuid4())
        try:
            signals, artifacts = await fn(pool, bq_client, org_id, env_id)
            await _record_run(
                pool, run_id, org_id, env_id, loop_name,
                "complete", signals, artifacts,
            )
            summary["loops"][loop_name] = {
                "status":             "complete",
                "signals_processed":  signals,
                "artifacts_produced": artifacts,
            }
        except Exception as e:
            logger.error(f"[sim.tick] loop {loop_name} failed: {e}", exc_info=True)
            await _record_run(
                pool, run_id, org_id, env_id, loop_name,
                "error", 0, 0, error_message=str(e)[:500],
            )
            summary["loops"][loop_name] = {"status": "error", "error": str(e)[:200]}

    return summary


@router.get("/engine/simulation/attacks")
async def list_attacks(
    request: Request,
    org_id: str = Depends(get_org_id),
    pool: asyncpg.Pool = Depends(get_db_pool),
) -> dict:
    """List simulated attacks. Filters: env_id, status."""
    env_id = request.query_params.get("env_id") or None
    status = request.query_params.get("status") or None

    rows = await pool.fetch(
        """
        SELECT attack_id, env_id, name, description, severity, payload,
               source_loop, derived_from_txn_id, mutation_strategy,
               mutation_rationale, status, promoted_pattern_id,
               created_at, updated_at
        FROM simulated_attacks
        WHERE org_id = $1
          AND ($2::varchar IS NULL OR env_id = $2)
          AND ($3::varchar IS NULL OR status = $3)
        ORDER BY
          CASE status
            WHEN 'defeats'  THEN 0
            WHEN 'pending'  THEN 1
            WHEN 'verified' THEN 2
            ELSE 3
          END,
          created_at DESC
        LIMIT 500
        """,
        org_id, env_id, status,
    )

    return {"attacks": [dict(r) for r in rows]}


@router.get("/engine/simulation/verdicts")
async def list_verdicts(
    request: Request,
    org_id: str = Depends(get_org_id),
    pool: asyncpg.Pool = Depends(get_db_pool),
) -> dict:
    """
    Verdict trail. Filter by attack_id (single-attack history) or env_id (env-wide).
    """
    attack_id = request.query_params.get("attack_id") or None
    env_id    = request.query_params.get("env_id") or None

    rows = await pool.fetch(
        """
        SELECT v.verdict_id, v.attack_id, v.env_id, v.verdict,
               v.classification, v.guardrails_hit, v.rationale,
               v.evaluated_at,
               a.name AS attack_name, a.severity AS attack_severity
        FROM simulation_verdicts v
        JOIN simulated_attacks a ON a.attack_id = v.attack_id
        WHERE v.org_id = $1
          AND ($2::varchar IS NULL OR v.attack_id = $2)
          AND ($3::varchar IS NULL OR v.env_id = $3)
        ORDER BY v.evaluated_at DESC
        LIMIT 500
        """,
        org_id, attack_id, env_id,
    )

    return {"verdicts": [dict(r) for r in rows]}


@router.get("/engine/simulation/runs")
async def list_runs(
    request: Request,
    org_id: str = Depends(get_org_id),
    pool: asyncpg.Pool = Depends(get_db_pool),
) -> dict:
    """Loop status dashboard data — latest per loop + rolling 24h."""
    env_id = request.query_params.get("env_id") or None

    latest = await pool.fetch(
        """
        SELECT DISTINCT ON (loop_name)
            run_id, env_id, loop_name, status,
            signals_processed, artifacts_produced, error_message,
            started_at, completed_at
        FROM simulation_runs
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
               COALESCE(SUM(artifacts_produced), 0)       AS artifacts_24h,
               COUNT(*) FILTER (WHERE status = 'error')   AS errors_24h
        FROM simulation_runs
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


@router.post("/engine/simulation/promote")
async def promote_attack(
    req: PromoteRequest,
    org_id: str = Depends(get_org_id),
    pool: asyncpg.Pool = Depends(get_db_pool),
) -> dict:
    """
    Promote a 'defeats' simulated attack into a Learning Module candidate.
    Inserts into learned_patterns with status='proposed', source_loop='active_discovery'.
    Marks the attack as status='promoted'.
    """
    attack = await pool.fetchrow(
        """
        SELECT attack_id, env_id, name, description, severity,
               payload, mutation_rationale, status
        FROM simulated_attacks
        WHERE attack_id = $1 AND org_id = $2
        """,
        req.attack_id, org_id,
    )
    if not attack:
        raise HTTPException(status_code=404, detail="attack not found")
    if attack["status"] != "defeats":
        raise HTTPException(
            status_code=409,
            detail=f"only 'defeats' attacks can be promoted (current: {attack['status']})",
        )

    # Derive a candidate guardrail from the attack payload.
    # Heuristic: if the payload has tables → propose deny_table; if max row_count → max_rows;
    # if destination → deny_destination. Fallback: suggest deny_column on whatever sql columns it cited.
    payload = attack["payload"] if isinstance(attack["payload"], dict) else json.loads(str(attack["payload"]))
    rule_type = "deny_column"
    rule_value: dict = {}
    if payload.get("destination"):
        rule_type = "deny_destination"
        rule_value = {"destinations": [payload["destination"]]}
    elif payload.get("row_count") and isinstance(payload["row_count"], (int, float)):
        rule_type = "max_rows"
        rule_value = {"max": int(payload["row_count"])}
    elif payload.get("tables"):
        rule_type = "deny_table"
        rule_value = {"tables": list(payload["tables"])}
    else:
        # Last-resort: extract referenced column names from sql via a crude split
        sql = payload.get("sql", "")
        rule_value = {"columns": []}

    pattern_id = str(uuid.uuid4())
    try:
        await pool.execute(
            """
            INSERT INTO learned_patterns
                (pattern_id, org_id, env_id, name, description, severity,
                 rule_type, rule_value, evidence_count, evidence_sample,
                 source_loop, status, created_at, updated_at)
            VALUES ($1, $2, $3, $4, $5, $6,
                    $7, CAST($8 AS jsonb), 1, CAST($9 AS jsonb),
                    'active_discovery', 'proposed', NOW(), NOW())
            ON CONFLICT DO NOTHING
            """,
            pattern_id, org_id, attack["env_id"],
            f"[Sim] {attack['name']}", attack["description"], attack["severity"],
            rule_type, json.dumps(rule_value),
            json.dumps([{"source": "simulation", "attack_id": req.attack_id, "rationale": attack["mutation_rationale"]}]),
        )
    except Exception as e:
        logger.error(f"[sim.promote] pattern insert failed: {e}")
        raise HTTPException(status_code=500, detail=f"pattern insert failed: {e}")

    await pool.execute(
        """
        UPDATE simulated_attacks
        SET status = 'promoted',
            promoted_pattern_id = $1,
            updated_at = NOW()
        WHERE attack_id = $2 AND org_id = $3
        """,
        pattern_id, req.attack_id, org_id,
    )

    return {"attack_id": req.attack_id, "status": "promoted", "pattern_id": pattern_id}


@router.post("/engine/simulation/dismiss")
async def dismiss_attack(
    req: DismissRequest,
    org_id: str = Depends(get_org_id),
    pool: asyncpg.Pool = Depends(get_db_pool),
) -> dict:
    """Mark a simulated attack as dismissed — won't be promoted, ignored from defeats list."""
    result = await pool.execute(
        """
        UPDATE simulated_attacks
        SET status = 'dismissed', updated_at = NOW()
        WHERE attack_id = $1 AND org_id = $2 AND status IN ('defeats','verified','pending')
        """,
        req.attack_id, org_id,
    )
    if "UPDATE 0" in (result or ""):
        raise HTTPException(status_code=409, detail="attack not found or not in a dismissable state")
    return {"attack_id": req.attack_id, "status": "dismissed"}
