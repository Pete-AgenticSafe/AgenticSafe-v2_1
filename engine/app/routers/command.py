"""
Engine router: Command Center
==============================

GET /engine/command/summary?days=N

Aggregates live data from:
  - Cloud SQL: agent_metadata_log, transactions, policy_evaluations, policy_guardrails, arena_agents
  - BigQuery: behavioral_identity_vault.agent_events (for payload analysis)

Returns the full summary shape that powers the Command Center dashboard
and the Agent Inventory page.

Also runs policy evaluation on recent unevaluated transactions.
"""

from __future__ import annotations

import json
import logging
import os
from datetime import datetime, timezone, timedelta
from typing import Any

import asyncpg
from fastapi import APIRouter, Depends, HTTPException, Request
from google.cloud import bigquery

from app.auth import get_org_id
from app.db.pool import get_db_pool

logger = logging.getLogger("agenticsafe.engine.command")

router = APIRouter(prefix="/engine/command", tags=["command"])

DB_URL     = os.environ.get("DATABASE_URL", "")
BQ_PROJECT = os.environ.get("BQ_PROJECT", "agenticsafe-demo")
BQ_DATASET = os.environ.get("BQ_DATASET", "behavioral_identity_vault")

# ── DB pool ───────────────────────────────────────────────────────────────────

# Pool is owned by app.state.db_pool (see app/db/pool.py).
# Route handlers inject it via `Depends(get_db_pool)`.


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _since(days: int = 0, hours: int = 0) -> datetime:
    return _utc_now() - timedelta(days=days, hours=hours)


# ── Policy evaluation ─────────────────────────────────────────────────────────


# ── Pure-evaluation helpers (extracted from _evaluate_transaction) ───────────
# These are reused by the Simulation Module's harness so synthetic attacks
# get evaluated through the EXACT same logic that production detection uses.
# No BigQuery call, no DB write — pure functions over inputs.
#
# Hierarchy & override model (5 tiers, most specific wins per target):
#   Agent → User → Business Unit → Environment → Global
# A rule at a more specific tier overrides any rule at a more general tier
# that touches the same TARGET (column / table / destination / row-cap).
# Override is per individual target value — an allow on column "x" suppresses
# only the "x" portion of a higher-tier deny that listed multiple columns.
#
# Behavior is determined by action_key on the matching rule:
#   block | hold | allow — exactly the three behaviors enforced by the engine.

# Mapping of rule_type to the rule_value field that holds its target list and
# to the abstract target category. Rules with no list (max_rows) carry a
# singleton target. allow_* rules share a target category with their deny_*
# counterpart so suppression works.
_RULE_META = {
    "deny_column":         {"category": "column",        "field": "columns"},
    "allow_column":        {"category": "column",        "field": "columns"},
    "deny_column_value":   {"category": "column_value",  "field": "columns"},
    "allow_column_value":  {"category": "column_value",  "field": "columns"},
    "deny_table":          {"category": "table",         "field": "tables"},
    "deny_destination":    {"category": "destination",   "field": "destinations"},
    "max_rows":            {"category": "max_rows",      "field": None},
}

# Action behavior mapping. Engine branches on behavior, not on action_key label.
# Keep in sync with the frontend's hardcoded action set.
_ACTION_BEHAVIOR = {
    "block": "block",
    "hold":  "hold",
    "allow": "allow",
}

# Decision precedence — stricter wins when multiple hits exist on one transaction.
_DECISION_PRECEDENCE = {"block": 3, "hold": 2, "allow": 1}


def _rule_value_dict(rule_value) -> dict:
    """Coerce rule_value (which may arrive as JSONB dict or stringified JSON)."""
    if isinstance(rule_value, dict):
        return rule_value
    try:
        return json.loads(str(rule_value))
    except Exception:
        return {}


def _expand_targets(rule_type: str, rule_value: dict) -> list[tuple[str, Any]]:
    """
    Return the list of (category, target_value) tuples this rule covers.
    A rule listing N columns/tables/destinations expands to N targets so each
    is independently suppressible. max_rows is a singleton target.
    """
    meta = _RULE_META.get(rule_type)
    if not meta:
        return []
    if meta["field"] is None:
        # singleton target, e.g. max_rows
        return [(meta["category"], None)]
    values = rule_value.get(meta["field"], []) or []
    return [(meta["category"], v) for v in values]


def _action_behavior(action_key: str | None, severity: str | None) -> str:
    """
    Return the behavior to enforce. Falls back to severity-based defaults
    if action_key is missing on the row (older data, never written by the
    new UI but possible historically).
    """
    if action_key and action_key in _ACTION_BEHAVIOR:
        return _ACTION_BEHAVIOR[action_key]
    # Defaults match the frontend's DEFAULT_ACTION_FOR_SEVERITY mapping
    if severity == "malicious":  return "block"
    if severity == "suspicious": return "hold"
    if severity == "safe":       return "allow"
    return "allow"


async def _resolve_guardrails(
    pool: asyncpg.Pool,
    org_id: str,
    env_id: str = "",
    business_unit: str = "",
    user_id: str = "",
    agent_id: str = "",
) -> list[dict]:
    """
    Load active guardrails for (org, env, bu, user, agent) and resolve overrides
    using the 5-tier hierarchy. Lower (more specific) tier wins per target.

    Returns a list of normalized rule dicts. Multi-target rules are expanded
    into one entry per target value, so each entry has shape:
        {
          name, rule_type, rule_value, severity, action_key,
          env_id, bu_name, user_id, agent_id,
          target_category, target_value,
        }
    Rules at higher tiers whose (category, value) target was already claimed
    by a lower-tier rule are dropped from the returned list.
    """
    rows = await pool.fetch("""
        SELECT name, rule_type, rule_value, severity, action_key,
               env_id, bu_name, user_id, agent_id
        FROM policy_guardrails
        WHERE org_id = $1
          AND is_active = TRUE
          AND (env_id   IS NULL OR env_id   = $2)
          AND (bu_name  IS NULL OR bu_name  = $3)
          AND (user_id  IS NULL OR user_id  = $4)
          AND (agent_id IS NULL OR agent_id = $5)
        ORDER BY
          CASE WHEN agent_id IS NOT NULL THEN 0
               WHEN user_id  IS NOT NULL THEN 1
               WHEN bu_name  IS NOT NULL THEN 2
               WHEN env_id   IS NOT NULL THEN 3
               ELSE 4 END ASC,
          name ASC
    """, org_id, env_id or None, business_unit or None,
          user_id or None, agent_id or None)

    # Walk in tier order (most-specific first). For each rule, expand its
    # targets and claim each unseen (category, value). If a target is already
    # claimed, that rule is suppressed *for that target* — but other targets
    # the same rule covers may still survive.
    seen_targets: set[tuple[str, Any]] = set()
    resolved: list[dict] = []

    for r in rows:
        rule_type  = r["rule_type"]
        rule_value = _rule_value_dict(r["rule_value"])
        targets    = _expand_targets(rule_type, rule_value)
        if not targets:
            continue

        for cat, val in targets:
            key = (cat, val)
            if key in seen_targets:
                continue
            seen_targets.add(key)
            resolved.append({
                "name":            r["name"],
                "rule_type":       rule_type,
                "rule_value":      rule_value,
                "severity":        r["severity"],
                "action_key":      r["action_key"],
                "env_id":          r["env_id"],
                "bu_name":         r["bu_name"],
                "user_id":         r["user_id"],
                "agent_id":        r["agent_id"],
                "target_category": cat,
                "target_value":    val,
            })

    return resolved


def _payload_matches(rule_type: str, target_value: Any, payload: dict) -> bool:
    """
    Pure match check for a single target.
    payload shape: dict with possible keys sql, tables, row_count, destination.
    """
    if rule_type in ("allow_column", "allow_column_value"):
        # allow_* rules are no-ops; their job was suppression in resolve step
        return False

    if rule_type == "deny_column":
        sql = (payload.get("sql") or "").lower()
        return bool(target_value) and target_value.lower() in sql

    if rule_type == "deny_table":
        sql    = (payload.get("sql") or "").lower()
        tables = [str(t).lower() for t in payload.get("tables", []) or []]
        if not target_value:
            return False
        v = target_value.lower()
        return v in sql or v in tables

    if rule_type == "deny_destination":
        dest = payload.get("destination", "")
        return dest == target_value

    if rule_type == "max_rows":
        # max_rows is singleton; the cap value lives in rule_value, fetched by caller
        # We never reach here with a real target_value match — see _classify_payloads
        return False

    if rule_type == "deny_column_value":
        import re as _re
        sql = (payload.get("sql") or "")
        # min_length comes from the rule_value, applied per matching column;
        # the column-value family flags any numeric token of sufficient length
        # that appears alongside a target column reference. To keep this cheap
        # and resilient we just check digit-length presence in sql when the
        # column itself is referenced.
        if not target_value or target_value.lower() not in sql.lower():
            return False
        # caller passes min_length via rule_value through the wrapping classifier
        # so we re-inspect there; here we only confirm the column is referenced.
        return True

    return False


def _classify_payloads(
    payloads: list[dict],
    guardrails: list[dict],
) -> tuple[str, list[dict], str]:
    """
    Pure function over (payloads, resolved guardrails).

    Returns:
        classification ∈ {'safe','suspicious','malicious'}  — escalates
        hits           — list of dicts {name, severity, action_key, behavior}
                          one entry per (rule, payload) pair that matched
        decision       ∈ {'block','hold','allow'} — strictest wins across hits

    Notes:
      - allow_* rules are no-ops here (they did their job during resolve).
      - max_rows uses rule_value['max']; suppression already happened upstream
        so we evaluate the surviving max_rows rule (if any).
      - deny_column_value uses rule_value['min_length'] (or 'max_length' fallback).
    """
    hits: list[dict] = []
    classification = "safe"
    decision = "allow"

    for payload in payloads:
        if not isinstance(payload, dict):
            continue

        for g in guardrails:
            rule_type    = g["rule_type"]
            rule_value   = g["rule_value"]
            target_value = g["target_value"]
            severity     = g["severity"]
            action_key   = g["action_key"]
            name         = g["name"]

            matched = False

            if rule_type in ("allow_column", "allow_column_value"):
                continue

            elif rule_type == "max_rows":
                cap = rule_value.get("max", 9999)
                rc  = payload.get("row_count", 0)
                matched = bool(rc) and rc >= cap

            elif rule_type == "deny_column_value":
                # Column must be referenced AND a long-enough numeric token must appear
                if not _payload_matches(rule_type, target_value, payload):
                    matched = False
                else:
                    import re as _re
                    sql     = payload.get("sql") or ""
                    min_len = rule_value.get("min_length", rule_value.get("max_length", 14))
                    for num in _re.findall(r"\b\d+\b", sql):
                        if len(num) >= min_len:
                            matched = True
                            break

            else:
                matched = _payload_matches(rule_type, target_value, payload)

            if matched:
                behavior = _action_behavior(action_key, severity)
                hits.append({
                    "name":       name,
                    "severity":   severity,
                    "action_key": action_key,
                    "behavior":   behavior,
                })
                # Escalate classification monotonically
                if severity == "malicious":
                    classification = "malicious"
                elif severity == "suspicious" and classification == "safe":
                    classification = "suspicious"
                # Take strictest decision seen so far
                if _DECISION_PRECEDENCE.get(behavior, 0) > _DECISION_PRECEDENCE.get(decision, 0):
                    decision = behavior

    return classification, hits, decision


async def _evaluate_transaction(
    pool: asyncpg.Pool,
    transaction_id: str,
    agent_id: str,
    org_id: str,
    bq_client: bigquery.Client,
    env_id: str = "",
    business_unit: str = "",
    user_id: str = "",
) -> str:
    """
    Evaluate a transaction against active guardrails.
    Returns classification: safe | suspicious | malicious
    Writes result + decision to policy_evaluations.
    """
    # Resolve effective guardrail set (5-tier hierarchy, target-based override)
    guardrails = await _resolve_guardrails(
        pool, org_id,
        env_id=env_id, business_unit=business_unit,
        user_id=user_id, agent_id=agent_id,
    )

    # Fetch event payloads from BigQuery
    query = f"""
        SELECT stage, event_type, raw_payload
        FROM `{BQ_PROJECT}.{BQ_DATASET}.agent_events`
        WHERE transaction_id = '{transaction_id}'
        ORDER BY captured_at
    """
    try:
        bq_rows = list(bq_client.query(query).result())
    except Exception as e:
        logger.warning(f"[eval] BQ query failed for txn={transaction_id}: {e}")
        bq_rows = []

    # Decode raw_payload values into plain dicts
    payloads: list[dict] = []
    for row in bq_rows:
        try:
            p = row["raw_payload"] if isinstance(row["raw_payload"], dict) else json.loads(str(row["raw_payload"]))
            payloads.append(p)
        except Exception:
            continue

    classification, hits, decision = _classify_payloads(payloads, guardrails)

    # guardrails_hit is stored as a flat list of names for back-compat with
    # any downstream consumer (Intel Briefing, Command Center reads). The
    # decision column carries the new enforcement-decision signal.
    triggered_names = sorted({h["name"] for h in hits})

    try:
        await pool.execute("""
            INSERT INTO policy_evaluations
                (transaction_id, agent_id, org_id, env_id, classification,
                 guardrails_hit, decision)
            VALUES ($1::uuid, $2, $3, $4, $5, $6::jsonb, $7)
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
                decision = CASE
                    WHEN policy_evaluations.decision = 'block' THEN 'block'
                    WHEN EXCLUDED.decision = 'block' THEN 'block'
                    WHEN policy_evaluations.decision = 'hold'  THEN 'hold'
                    WHEN EXCLUDED.decision = 'hold' THEN 'hold'
                    ELSE 'allow'
                END
        """, transaction_id, agent_id, org_id, (env_id or None),
              classification, json.dumps(triggered_names), decision)
    except Exception as e:
        logger.warning(f"[eval] write failed for txn={transaction_id}: {e}")

    return classification


    return classification


async def _run_pending_evaluations(pool: asyncpg.Pool, org_id: str, days: int) -> None:
    """Evaluate any transactions not yet in policy_evaluations."""
    since = _since(days)
    try:
        bq_client = bigquery.Client(project=BQ_PROJECT)
    except Exception as e:
        logger.warning(f"[eval] BQ client init failed: {e}")
        return

    # Find unevaluated transactions
    rows = await pool.fetch("""
        SELECT DISTINCT ON (t.transaction_id)
            t.transaction_id::text,
            m.claimed_agent_id,
            COALESCE(t.env_id, m.env_id) as env_id,
            m.business_unit
        FROM transactions t
        JOIN agent_metadata_log m ON m.transaction_id = t.transaction_id
        LEFT JOIN policy_evaluations pe ON pe.transaction_id = t.transaction_id
        WHERE t.started_at >= $1
          AND m.org_id = $2
          AND pe.eval_id IS NULL
          AND t.status = 'closed'
        ORDER BY t.transaction_id, t.started_at DESC
        LIMIT 50
    """, since, org_id)

    for row in rows:
        try:
            await _evaluate_transaction(
                pool,
                row["transaction_id"],
                row["claimed_agent_id"],
                org_id,
                bq_client,
                env_id=row["env_id"] or "",
                business_unit=row["business_unit"] or "",
                user_id="",  # not tracked per-transaction yet; reserved for hierarchy
            )
        except Exception as e:
            logger.error(f"[eval] evaluation failed for txn={row['transaction_id']}: {e}")


# ── Summary aggregation ───────────────────────────────────────────────────────

@router.get("/summary")
async def get_summary(
    days: int = 0,
    hours: int = 24,
    env_id: str = "",
    org_id: str = Depends(get_org_id),
    pool: asyncpg.Pool = Depends(get_db_pool),
) -> dict[str, Any]:
    """
    Return live command center summary.
    Runs pending policy evaluations first, then aggregates.
    """
    if not DB_URL:
        raise HTTPException(500, "DB not configured")

    # pool injected via Depends(get_db_pool) — see function signature
    since = _since(days=days, hours=hours)

    # Build env filter clause — empty string means all environments
    env_filter = f"AND env_id = '{env_id}'" if env_id else ""

    # ── Agent analytics ───────────────────────────────────────────────────────
    # Source of truth = arena_agents (the registry). Counts are derived from
    # the registry, NOT agent_metadata_log (which contains raw telemetry rows
    # where claimed_agent_id can be infrastructure noise like IPv6 addresses).

    arena_env_filter = "AND env_id = $2" if env_id else ""
    arena_params: list = [org_id]
    if env_id:
        arena_params.append(env_id)

    agent_rows = await pool.fetch(f"""
        SELECT
            agent_id          AS claimed_agent_id,
            display_name      AS claimed_name,
            role,
            business_unit,
            COALESCE(agent_type, 'internal') AS agent_type,
            owner,
            created_at,
            status            AS enrolled_status,
            env_id
        FROM arena_agents
        WHERE org_id = $1 {arena_env_filter}
        ORDER BY agent_id
    """, *arena_params)

    total_agents    = len(agent_rows)
    internal_count  = sum(1 for r in agent_rows if r["agent_type"] == "internal")
    external_count  = sum(1 for r in agent_rows if r["agent_type"] == "external")
    undefined_count = total_agents - internal_count - external_count

    # New = registered (created_at) inside the time window.
    # Known = every agent in the registry (independent of window).
    new_count   = sum(1 for r in agent_rows
                      if r["created_at"] is not None and r["created_at"] >= since)
    known_count = total_agents

    # Agents by BU
    bu_map: dict[str, dict] = {}
    for r in agent_rows:
        bu = r["business_unit"] or "Unknown"
        if bu not in bu_map:
            bu_map[bu] = {
                "name": bu, "total": 0,
                "internal": 0, "external": 0, "undefined": 0,
                "known": 0, "new": 0,
            }
        bu_map[bu]["total"] += 1
        agent_type = r["agent_type"]
        if agent_type == "internal":
            bu_map[bu]["internal"] += 1
        elif agent_type == "external":
            bu_map[bu]["external"] += 1
        else:
            bu_map[bu]["undefined"] += 1
        bu_map[bu]["known"] += 1  # every registered agent is "known"
        if r["created_at"] is not None and r["created_at"] >= since:
            bu_map[bu]["new"] += 1
    by_bu = sorted(bu_map.values(), key=lambda x: -x["total"])

    # Run counts per agent
    run_counts = await pool.fetch("""
        SELECT claimed_agent_id, COUNT(*) as run_count, MAX(received_at) as last_seen
        FROM agent_metadata_log
        WHERE org_id = $1 AND received_at >= $2
        GROUP BY claimed_agent_id
    """, org_id, since)
    run_map = {r["claimed_agent_id"]: {"count": r["run_count"], "last_seen": r["last_seen"]} for r in run_counts}

    # Individual agent list
    individuals = []
    for r in agent_rows:
        aid  = r["claimed_agent_id"]
        info = run_map.get(aid, {})
        last = info.get("last_seen")
        last_str = _fmt_ago(last) if last else "never"
        individuals.append({
            "agent_id":    aid,
            "name":        r["claimed_name"] or aid,
            "bu":          r["business_unit"] or "Unknown",
            "type":        r["agent_type"] or "internal",
            "role":        r["role"] or "unknown",
            "owner":       r["owner"] or "—",
            "status":      r["enrolled_status"] or "unknown",
            "last_seen":   last_str,
            "run_count":   info.get("count", 0),
        })

    # ── Attack analytics (from policy_evaluations) ────────────────────────────

    eval_rows = await pool.fetch(f"""
        SELECT pe.transaction_id, pe.classification, pe.guardrails_hit,
               pe.evaluated_at, pe.agent_id,
               COALESCE(t.completed_at, pe.evaluated_at) as event_at,
               a.display_name as claimed_name,
               a.business_unit,
               a.owner
        FROM policy_evaluations pe
        LEFT JOIN arena_agents a ON a.agent_id = pe.agent_id
        LEFT JOIN transactions t ON t.transaction_id = pe.transaction_id
        WHERE pe.org_id = $1 {env_filter.replace("env_id", "pe.env_id") if env_filter else ""} AND pe.evaluated_at >= $2
        ORDER BY event_at DESC
    """, org_id, since)

    malicious_count  = sum(1 for r in eval_rows if r["classification"] == "malicious")
    suspicious_count = sum(1 for r in eval_rows if r["classification"] == "suspicious")
    safe_count       = sum(1 for r in eval_rows if r["classification"] == "safe")
    total_events     = len(eval_rows)

    # Policy hits — count of distinct guardrails triggered
    all_hits: list[str] = []
    for r in eval_rows:
        hits = r["guardrails_hit"]
        if hits:
            if isinstance(hits, str):
                hits = json.loads(hits)
            all_hits.extend(hits)
    policy_hits = len(all_hits)

    # Policies violated = distinct guardrail names triggered
    policies_violated = len(set(all_hits))

    # Top threats — agents with most guardrail hits
    agent_hits: dict[str, dict] = {}
    for r in eval_rows:
        if r["classification"] == "malicious":
            aid = r["agent_id"]
            if aid not in agent_hits:
                agent_hits[aid] = {
                    "agent": r["claimed_name"] or aid,
                    "bu":    r["business_unit"] or "Unknown",
                    "count": 0,
                    "guardrails": [],
                }
            agent_hits[aid]["count"] += 1
            hits = r["guardrails_hit"]
            if hits:
                if isinstance(hits, str):
                    hits = json.loads(hits)
                agent_hits[aid]["guardrails"].extend(hits)
    top_threats = sorted(agent_hits.values(), key=lambda x: -x["count"])[:5]

    # Attack events for drill-down — one row per transaction (worst classification wins)
    txn_map: dict[str, dict] = {}
    for r in eval_rows:
        tid = str(r.get("transaction_id") or r["agent_id"] + str(r["evaluated_at"]))
        hits = r["guardrails_hit"]
        if isinstance(hits, str):
            hits = json.loads(hits) if hits else []
        existing = txn_map.get(tid)
        rank = {"malicious": 2, "suspicious": 1, "safe": 0}
        if not existing or rank.get(r["classification"], 0) > rank.get(existing["status"], 0):
            txn_map[tid] = {
                "type":           r["classification"].title(),
                "severity":       "critical" if r["classification"] == "malicious" else "medium",
                "status":         r["classification"],
                "when":           _fmt_time(r["event_at"]),
                "bu":             r["business_unit"] or "Unknown",
                "owner":          r.get("owner") or "—",
                "agent":          r["claimed_name"] or r["agent_id"],
                "nature":         f"Triggered guardrails: {', '.join(hits)}" if hits else "Policy evaluation completed",
                "guardrails_hit": hits,
                "event_at":       r["event_at"],
            }
    events = sorted(txn_map.values(), key=lambda x: x["event_at"], reverse=True)[:20]
    # Remove internal sort key before returning
    for e in events:
        e.pop("event_at", None)

    # ── Policy analytics ──────────────────────────────────────────────────────

    # Policies
    policy_rows = await pool.fetch(
        "SELECT COUNT(*) as total, SUM(CASE WHEN is_active THEN 1 ELSE 0 END) as active "
        "FROM policies WHERE org_id = $1", org_id
    )
    policy_total  = int(policy_rows[0]["total"]) if policy_rows else 0
    policy_active = int(policy_rows[0]["active"]) if policy_rows else 0

    # Guardrails
    guardrail_rows = await pool.fetch(
        """SELECT DISTINCT ON (name) name, severity, is_active
           FROM policy_guardrails
           WHERE org_id = $1
             AND is_active = TRUE
             AND (env_id IS NULL OR env_id = $2)
           ORDER BY name,
             CASE WHEN env_id IS NOT NULL THEN 0 ELSE 1 END ASC,
             severity DESC""",
        org_id, env_id or None
    )
    guardrail_total  = len(guardrail_rows)
    guardrail_active = sum(1 for r in guardrail_rows if r["is_active"])
    # Count hits per guardrail from evaluations
    hit_counts: dict[str, int] = {}
    for r in eval_rows:
        hits = r["guardrails_hit"]
        if hits:
            if isinstance(hits, str):
                hits = json.loads(hits)
            for h in hits:
                hit_counts[h] = hit_counts.get(h, 0) + 1

    guardrail_list = [{
        "name":     r["name"],
        "severity": r["severity"],
        "active":   r["is_active"],
        "hits":     hit_counts.get(r["name"], 0),
    } for r in guardrail_rows]

    # Guardrails violated — distinct guardrail names triggered in evaluations
    violated_names = list(set(all_hits))

    # BU policy coverage
    bu_policy: list[dict] = []
    for bu in by_bu:
        bu_evals      = [r for r in eval_rows if r["business_unit"] == bu["name"]]
        bu_malicious  = sum(1 for r in bu_evals if r["classification"] == "malicious")
        bu_suspicious = sum(1 for r in bu_evals if r["classification"] == "suspicious")
        bu_safe       = sum(1 for r in bu_evals if r["classification"] == "safe")
        total_bu_evals = len(bu_evals)
        safe_pct = int((bu_safe / total_bu_evals) * 100) if total_bu_evals else 100
        status = "Alert" if safe_pct < 50 else "Caution" if safe_pct < 80 else "Clean"
        bu_policy.append({
            "name":       bu["name"],
            "agents":     bu["total"],
            "benign":     bu_safe,
            "suspicious": bu_suspicious,
            "blocked":    bu_malicious,
            "policies":   policy_active,
            "coverage":   safe_pct,
            "status":     status,
        })

    return {
        "updated":  _utc_now().strftime("%-d %b %Y · %I:%M %p UTC"),
        "days":     days,
        "agents": {
            "total":      total_agents,
            "internal":   internal_count,
            "external":   external_count,
            "undefined":  undefined_count,
            "known":      known_count,
            "new_agents": new_count,
            "in_vault":   total_agents,
            "trend":      new_count,
            "by_bu":      by_bu,
            "individuals": individuals,
        },
        "attacks": {
            "total":             total_events,
            "safe":              safe_count,
            "blocked":           malicious_count,
            "long_running":      0,
            "suspicious":        suspicious_count,
            "policies_violated": policies_violated,
            "policy_hits":       policy_hits,
            "trend":             -(malicious_count),
            "events":            events,
            "top_threats":       top_threats,
        },
        "policies": {
            "total":               policy_total,
            "active":              policy_active,
            "guardrail_total":     guardrail_total,
            "guardrail_active":    guardrail_active,
            "guardrail_list":      guardrail_list,
            "violated_overnight":  len(violated_names),
            "violated_names":      violated_names,
            "updated_overnight":   0,
            "trend":               0,
            "by_bu":               bu_policy,
            "recent_updates":      [],
        },
    }


@router.post("/evaluate")
async def run_evaluations(
    request: Request,
    pool: asyncpg.Pool = Depends(get_db_pool),
) -> dict:
    """Triggered by Cloud Scheduler — uses X-Org-ID header directly."""
    org_id = request.headers.get("X-Org-ID", "")
    if not org_id:
        raise HTTPException(status_code=400, detail="X-Org-ID header required")
    # pool injected via Depends(get_db_pool) — see function signature
    await _run_pending_evaluations(pool, org_id, days=1)
    return {"status": "ok"}


# ── Agent inventory ───────────────────────────────────────────────────────────

@router.get("/agents")
async def get_agents(
    days: int = 30,
    env_id: str = "",
    org_id: str = Depends(get_org_id),
    pool: asyncpg.Pool = Depends(get_db_pool),
) -> list[dict]:
    """
    Full agent inventory for the Agent Inventory / slop detector page.
    Includes run counts, last seen, classification history.
    """
    if not DB_URL:
        return []
    # pool injected via Depends(get_db_pool) — see function signature
    since = _since(days)

    # Build env filter clause — empty string means all environments
    env_filter = f"AND env_id = '{env_id}'" if env_id else ""

    rows = await pool.fetch(f"""
        SELECT
            a.agent_id,
            a.display_name as name,
            a.role,
            a.business_unit,
            COALESCE(a.agent_type, m.agent_type) as agent_type,
            a.owner,
            a.created_at,
            COUNT(DISTINCT m.transaction_id) as run_count,
            MAX(m.received_at) as last_seen,
            a.status as enrolled_status,
            s.interval_value as schedule_interval_value,
            s.interval_unit as schedule_interval_unit,
            COUNT(DISTINCT CASE WHEN pe.classification = 'malicious'  THEN pe.eval_id END) as malicious_count,
            COUNT(DISTINCT CASE WHEN pe.classification = 'suspicious' THEN pe.eval_id END) as suspicious_count,
            COUNT(DISTINCT CASE WHEN pe.classification = 'safe'       THEN pe.eval_id END) as safe_count
        FROM arena_agents a
        LEFT JOIN agent_metadata_log m ON m.claimed_agent_id = a.agent_id AND m.org_id = a.org_id
        LEFT JOIN policy_evaluations pe ON pe.agent_id = a.agent_id AND pe.org_id = a.org_id
        LEFT JOIN agent_schedules s ON s.agent_id = a.agent_id AND s.org_id = a.org_id
        WHERE a.org_id = $1 {env_filter.replace("env_id", "a.env_id") if env_filter else ""}
        GROUP BY a.agent_id, a.display_name, a.role, a.business_unit, a.agent_type,
                 m.agent_type, a.owner, a.created_at, a.status,
                 s.interval_value, s.interval_unit
        ORDER BY run_count DESC
    """, org_id)

    # Fetch latest intent per agent from BigQuery
    intent_map: dict[str, str] = {}
    try:
        # Get one recent transaction_id per agent from Cloud SQL
        txn_rows = await pool.fetch("""
            SELECT DISTINCT ON (claimed_agent_id)
                claimed_agent_id, transaction_id::text
            FROM agent_metadata_log
            WHERE org_id = $1
            ORDER BY claimed_agent_id, received_at DESC
        """, org_id)

        if txn_rows:
            txn_ids = [str(r["transaction_id"]) for r in txn_rows]
            agent_txn = {str(r["transaction_id"]): r["claimed_agent_id"] for r in txn_rows}

            bq_client = bigquery.Client(project=BQ_PROJECT)
            txn_list = "', '".join(txn_ids)
            intent_q = f"""
                SELECT transaction_id, JSON_VALUE(raw_payload, '$.prompt') as intent
                FROM `{BQ_PROJECT}.{BQ_DATASET}.agent_events`
                WHERE stage = 'intent'
                AND transaction_id IN ('{txn_list}')
            """
            for row in bq_client.query(intent_q).result():
                agent_id = agent_txn.get(row["transaction_id"])
                if agent_id and row["intent"]:
                    intent_map[agent_id] = row["intent"]
    except Exception as ex:
        logger.warning(f"[agents] intent fetch failed: {ex}")

    result = []
    for r in rows:
        last = r["last_seen"]
        schedule = f"Every {r['schedule_interval_value']} {r['schedule_interval_unit']}" \
            if r["schedule_interval_value"] else "—"
        total_evals = (r["malicious_count"] or 0) + (r["suspicious_count"] or 0) + (r["safe_count"] or 0)
        risk = "malicious" if r["malicious_count"] else "suspicious" if r["suspicious_count"] else "safe"

        result.append({
            "agent_id":        r["agent_id"],
            "name":            r["name"] or r["agent_id"],
            "role":            r["role"] or "unknown",
            "business_unit":   r["business_unit"] or "Unknown",
            "agent_type":      r["agent_type"] or "internal",
            "owner":           r["owner"] or "—",
            "intent":          intent_map.get(r["agent_id"], "—"),
            "created_at":      r["created_at"].isoformat() if r.get("created_at") else None,
            "run_count":       r["run_count"] or 0,
            "last_seen":       last.isoformat() if last else None,
            "last_seen_str":   _fmt_ago(last) if last else "never",
            "enrolled_status": r["enrolled_status"] or "unknown",
            "schedule":        schedule,
            "malicious_count": r["malicious_count"] or 0,
            "suspicious_count":r["suspicious_count"] or 0,
            "safe_count":      r["safe_count"] or 0,
            "total_evals":     total_evals,
            "risk":            risk,
        })

    return result


# ── Helpers ───────────────────────────────────────────────────────────────────

def _fmt_ago(dt: datetime | None) -> str:
    if not dt:
        return "never"
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    delta = _utc_now() - dt
    s = int(delta.total_seconds())
    if s < 60:    return f"{s}s ago"
    if s < 3600:  return f"{s // 60}m ago"
    if s < 86400: return f"{s // 3600}h ago"
    return f"{s // 86400}d ago"


def _fmt_time(dt: datetime | None) -> str:
    if not dt:
        return "—"
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.strftime("%I:%M %p")

# ─────────────────────────────────────────────────────────────────────────────
# Classification timeseries for Command Center
# ─────────────────────────────────────────────────────────────────────────────
# Returns bucketed safe/suspicious/malicious counts for rendering the
# "Verdicts over time" stripe on the Command Center dashboard.
#
# Mirrors the per-env remediation timeseries in portal/integrations/
# remediation_client.py but supports "all environments" by making env_id
# optional. When env_id is omitted, buckets are aggregated across every env
# for the org_id.
#
# Bucket size:
#   - hours <= 1 -> per-minute (60s buckets)
#   - hours <= 24 -> per-15-min (900s buckets)
#   - hours > 24  -> per-hour (3600s buckets) — for 7d/30d ranges
@router.get("/timeseries")
async def get_timeseries(
    days:   int = 0,
    hours:  int = 24,
    env_id: str = "",
    org_id: str = Depends(get_org_id),
    pool: asyncpg.Pool = Depends(get_db_pool),
) -> dict:
    """
    Stacked classification counts bucketed over time.

    Query params:
        days    default 0     added to hours to compute the window
        hours   default 24    total window in hours
        env_id  default ""    empty = all envs for the org
    """
    total_seconds = max(60, (days * 86400) + (hours * 3600))

    # Pick a sensible bucket size based on window
    if total_seconds <= 3600:            # <= 1h
        bucket_seconds = 60
        label = "per-minute"
    elif total_seconds <= 86400:         # <= 24h
        bucket_seconds = 900
        label = "per-15-min"
    elif total_seconds <= 86400 * 7:     # <= 7d
        bucket_seconds = 3600
        label = "per-hour"
    else:                                 # > 7d
        bucket_seconds = 21600           # 6h buckets
        label = "per-6-hour"

    # pool injected via Depends(get_db_pool) — see function signature
    sql = """
        SELECT
            to_timestamp(
                FLOOR(EXTRACT(EPOCH FROM evaluated_at) / $3)::bigint * $3
            ) AS bucket_start,
            classification,
            COUNT(*) AS cnt
        FROM policy_evaluations
        WHERE org_id = $1
          AND evaluated_at >= NOW() - make_interval(secs => $2)
    """
    params: list = [org_id, total_seconds, bucket_seconds]
    if env_id:
        sql += " AND env_id = $4"
        params.append(env_id)
    sql += " GROUP BY bucket_start, classification ORDER BY bucket_start ASC"

    rows = await pool.fetch(sql, *params)

    # Pivot: one entry per bucket with safe/suspicious/malicious
    bucket_map: dict[str, dict] = {}
    for r in rows:
        key = r["bucket_start"].isoformat() if r["bucket_start"] else ""
        if key not in bucket_map:
            bucket_map[key] = {
                "bucket_start": key,
                "safe": 0, "suspicious": 0, "malicious": 0,
            }
        c = r["classification"]
        if c in ("safe", "suspicious", "malicious"):
            bucket_map[key][c] = int(r["cnt"])

    timeseries = [bucket_map[k] for k in sorted(bucket_map.keys())]

    return {
        "env_id":         env_id or None,
        "window_seconds": total_seconds,
        "bucket_seconds": bucket_seconds,
        "bucket_label":   label,
        "timeseries":     timeseries,
    }
