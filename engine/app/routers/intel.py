"""
Intel Briefing engine router.
Aggregates live data from Postgres, sends structured summary to LLM,
returns a JSON intelligence briefing.
Environment and time-range aware.
"""
from __future__ import annotations

import logging
import json
import threading
from datetime import datetime, timezone, timedelta
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel

from app.auth import get_org_id
from app.services import llm

logger = logging.getLogger("agenticsafe.engine.intel")

router = APIRouter(prefix="/engine/intel", tags=["intel"])

_briefing_status: dict[str, dict] = {}
_briefing_cache:  dict[str, dict] = {}


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _since(days: int = 0, hours: int = 24) -> datetime:
    return _utc_now() - timedelta(days=days, hours=hours)


def _cache_key(org_id: str, env_id: str, days: int, hours: int) -> str:
    return f"{org_id}:{env_id}:{days}:{hours}"


# ── Data aggregation ──────────────────────────────────────────────────────────

async def _aggregate(conn, org_id: str, env_id: str, days: int, hours: int) -> dict:
    since = _since(days=days, hours=hours)
    env_filter = f"AND env_id = '{env_id}'" if env_id else ""

    eval_rows = await conn.fetch(f"""
        SELECT classification, COUNT(*) as cnt
        FROM policy_evaluations
        WHERE org_id = $1 {env_filter} AND evaluated_at >= $2
        GROUP BY classification
    """, org_id, since)

    eval_map = {r["classification"]: r["cnt"] for r in eval_rows}
    total_events = sum(eval_map.values())
    safe_count   = eval_map.get("safe", 0)
    suspicious   = eval_map.get("suspicious", 0)
    malicious    = eval_map.get("malicious", 0)

    guardrail_rows = await conn.fetch(f"""
        SELECT guardrails_hit
        FROM policy_evaluations
        WHERE org_id = $1 {env_filter} AND evaluated_at >= $2
          AND classification IN ('malicious', 'suspicious')
    """, org_id, since)

    guardrail_counts: dict[str, int] = {}
    for row in guardrail_rows:
        hits = row["guardrails_hit"]
        if hits:
            if isinstance(hits, str):
                hits = json.loads(hits)
            for h in hits:
                guardrail_counts[h] = guardrail_counts.get(h, 0) + 1

    agent_rows = await conn.fetch(f"""
        SELECT pe.agent_id, aa.display_name, aa.business_unit,
               COUNT(*) as hit_count,
               array_agg(DISTINCT pe.classification) as classifications,
               array_agg(pe.guardrails_hit) as all_guardrails_hit
        FROM policy_evaluations pe
        LEFT JOIN arena_agents aa ON aa.agent_id = pe.agent_id
        WHERE pe.org_id = $1 {env_filter.replace("env_id", "pe.env_id") if env_filter else ""}
          AND pe.evaluated_at >= $2
          AND pe.classification IN ('malicious', 'suspicious')
        GROUP BY pe.agent_id, aa.display_name, aa.business_unit
        ORDER BY hit_count DESC
        LIMIT 5
    """, org_id, since)

    def _extract_guardrails(all_hits) -> list[str]:
        counts: dict[str, int] = {}
        for hit_json in (all_hits or []):
            if not hit_json:
                continue
            hits = hit_json if isinstance(hit_json, list) else json.loads(str(hit_json))
            for h in hits:
                counts[h] = counts.get(h, 0) + 1
        return [k for k, _ in sorted(counts.items(), key=lambda x: -x[1])]

    top_agents = [
        {
            "agent_id":        r["agent_id"],
            "name":            r["display_name"] or r["agent_id"],
            "business_unit":   r["business_unit"] or "Unknown",
            "hit_count":       r["hit_count"],
            "classifications": list(r["classifications"] or []),
            "guardrails_hit":  _extract_guardrails(r["all_guardrails_hit"]),
        }
        for r in agent_rows
    ]

    bu_rows = await conn.fetch(f"""
        SELECT aa.business_unit,
               COUNT(*) as total,
               COUNT(*) FILTER (WHERE pe.classification = 'malicious') as malicious,
               COUNT(*) FILTER (WHERE pe.classification = 'suspicious') as suspicious,
               COUNT(*) FILTER (WHERE pe.classification = 'safe') as safe
        FROM policy_evaluations pe
        LEFT JOIN arena_agents aa ON aa.agent_id = pe.agent_id
        WHERE pe.org_id = $1 {env_filter.replace("env_id", "pe.env_id") if env_filter else ""}
          AND pe.evaluated_at >= $2
        GROUP BY aa.business_unit
        ORDER BY total DESC
    """, org_id, since)

    bu_breakdown = [
        {
            "business_unit": r["business_unit"] or "Unknown",
            "total":         r["total"],
            "malicious":     r["malicious"],
            "suspicious":    r["suspicious"],
            "safe":          r["safe"],
        }
        for r in bu_rows
    ]

    # Hierarchy resolution — 5-tier, target-based override (Agent > User > BU > Env > Global).
    # A rule at a more specific tier overrides any rule at a more general tier
    # whose target overlaps. Multi-target rules expand per-target so suppression
    # is independent across columns/tables/destinations.
    all_guardrail_defs = await conn.fetch("""
        SELECT name, severity, action_key, rule_type, rule_value,
               env_id, bu_name, user_id, agent_id
        FROM policy_guardrails
        WHERE org_id = $1
          AND is_active = TRUE
          AND (env_id IS NULL OR env_id = $2)
        ORDER BY
          CASE WHEN agent_id IS NOT NULL THEN 0
               WHEN user_id  IS NOT NULL THEN 1
               WHEN bu_name  IS NOT NULL THEN 2
               WHEN env_id   IS NOT NULL THEN 3
               ELSE 4 END ASC,
          name ASC
    """, org_id, env_id or None)

    # Target categories per rule_type. allow_* shares a category with deny_*
    # so suppression works.
    _RULE_META = {
        "deny_column":         ("column",       "columns"),
        "allow_column":        ("column",       "columns"),
        "deny_column_value":   ("column_value", "columns"),
        "allow_column_value":  ("column_value", "columns"),
        "deny_table":          ("table",        "tables"),
        "deny_destination":    ("destination",  "destinations"),
        "max_rows":            ("max_rows",     None),
    }

    def _expand(rule_type, rule_value):
        rv = rule_value if isinstance(rule_value, dict) else json.loads(str(rule_value))
        meta = _RULE_META.get(rule_type)
        if not meta:
            return []
        category, field = meta
        if field is None:
            return [(category, None)]
        return [(category, v) for v in (rv.get(field, []) or [])]

    # Walk most-specific first; first rule per (category, value) wins. The
    # *names* of surviving rules become the active guardrail set for display.
    seen_targets: set = set()
    surviving_rule_keys: list = []  # preserves order, dedup by (name, rule_type)
    surviving_seen: set = set()

    for g in all_guardrail_defs:
        targets = _expand(g["rule_type"], g["rule_value"])
        if not targets:
            continue
        # If ANY target this rule covers is unclaimed, the rule is partially
        # surviving — record it. Claim all unclaimed targets it touches.
        any_unclaimed = False
        for t in targets:
            if t not in seen_targets:
                any_unclaimed = True
                seen_targets.add(t)
        if any_unclaimed:
            key = (g["name"], g["rule_type"])
            if key not in surviving_seen:
                surviving_seen.add(key)
                surviving_rule_keys.append(g)

    guardrail_defs = surviving_rule_keys

    def _rule_description(rule_type: str, rule_value) -> str:
        rv = rule_value if isinstance(rule_value, dict) else json.loads(str(rule_value))
        if rule_type == "deny_column":
            return f"blocks queries selecting columns: {', '.join(rv.get('columns', []))}"
        elif rule_type == "allow_column":
            return f"permits queries selecting columns: {', '.join(rv.get('columns', []))}"
        elif rule_type == "deny_table":
            return f"blocks access to tables: {', '.join(rv.get('tables', []))}"
        elif rule_type == "deny_destination":
            return f"blocks data sent to: {', '.join(rv.get('destinations', []))}"
        elif rule_type == "deny_column_value":
            cols = ', '.join(rv.get('columns', []))
            return f"blocks {cols} values >= {rv.get('min_length', rv.get('max_length', '?'))} digits"
        elif rule_type == "allow_column_value":
            cols = ', '.join(rv.get('columns', []))
            return f"permits {cols} values up to {rv.get('max_length', '?')} digits"
        elif rule_type == "max_rows":
            return f"flags queries returning >= {rv.get('max', '?')} rows"
        return rule_type

    def _rule_tier(r) -> str:
        if r.get("agent_id"): return "agent"
        if r.get("user_id"):  return "user"
        if r.get("bu_name"):  return "bu"
        if r.get("env_id"):   return "env"
        return "global"

    active_guardrails = [
        {
            "name":        r["name"],
            "severity":    r["severity"],
            "action_key":  r["action_key"],
            "rule_type":   r["rule_type"],
            "rule_detail": _rule_description(r["rule_type"], r["rule_value"]),
            "tier":        _rule_tier(r),
            "hit_count":   guardrail_counts.get(r["name"], 0),
        }
        for r in guardrail_defs
    ]

    agent_activity = await conn.fetch(f"""
        SELECT claimed_agent_id, claimed_name, COUNT(*) as event_count
        FROM agent_metadata_log
        WHERE org_id = $1 {env_filter.replace("env_id", "env_id") if env_filter else ""}
          AND received_at >= $2
        GROUP BY claimed_agent_id, claimed_name
        ORDER BY event_count DESC
        LIMIT 10
    """, org_id, since)

    enrolled_ids = {
        r["agent_id"] for r in await conn.fetch(
            "SELECT agent_id FROM arena_agents WHERE org_id = $1", org_id
        )
    }
    all_seen = {r["claimed_agent_id"] for r in agent_activity}
    new_agent_count = len(all_seen - enrolled_ids)

    env_info = None
    if env_id:
        env_row = await conn.fetchrow(
            "SELECT display_name, env_type, slug FROM environments WHERE env_id = $1", env_id
        )
        if env_row:
            env_info = {
                "display_name": env_row["display_name"],
                "env_type":     env_row["env_type"],
                "slug":         env_row["slug"],
            }

    return {
        "time_window": {
            "days":  days,
            "hours": hours,
            "since": since.isoformat(),
            "until": _utc_now().isoformat(),
        },
        "environment":       env_info,
        "events": {
            "total":      total_events,
            "safe":       safe_count,
            "suspicious": suspicious,
            "malicious":  malicious,
            "safe_pct":   round(safe_count / total_events * 100, 1) if total_events else 0,
            "threat_pct": round((suspicious + malicious) / total_events * 100, 1) if total_events else 0,
        },
        "top_agents":        top_agents,
        "bu_breakdown":      bu_breakdown,
        "active_guardrails": active_guardrails,
        "agent_activity": {
            "total_active": len(all_seen),
            "new_agents":   new_agent_count,
            "most_active":  [
                {"name": r["claimed_name"] or r["claimed_agent_id"], "count": r["event_count"]}
                for r in agent_activity[:5]
            ],
        },
    }


# ── Prompt ────────────────────────────────────────────────────────────────────

def _build_prompt(agg: dict) -> tuple[str, str]:
    env_name = agg["environment"]["display_name"] if agg["environment"] else "All Environments"
    slug = (agg.get("environment") or {}).get("slug", "")
    vertical = "financial services" if "fin" in slug else "healthcare" if "hc" in slug else "enterprise"
    data_type = (
        "financial records, account numbers, and customer PII" if "fin" in slug
        else "patient records, PHI, and clinical data" if "hc" in slug
        else "enterprise data"
    )
    tw = agg["time_window"]
    window_label = f"Last {tw['hours']}h" if tw["hours"] else f"Last {tw['days']}d"

    total      = agg['events']['total']
    safe       = agg['events']['safe']
    suspicious = agg['events']['suspicious']
    malicious  = agg['events']['malicious']
    threat_pct = agg['events']['threat_pct']
    safe_pct   = agg['events']['safe_pct']

    guardrail_detail = {g["name"]: g["rule_detail"] for g in agg["active_guardrails"]}

    agent_lines = []
    for a in agg["top_agents"]:
        gr_with_detail = [
            f"{gr} ({guardrail_detail.get(gr, '')})"
            for gr in a["guardrails_hit"]
        ]
        agent_lines.append(
            f"  Agent: {a['name']} | BU: {a['business_unit']} | "
            f"Classifications: {', '.join(a['classifications']).upper()} | "
            f"Guardrails hit: {'; '.join(gr_with_detail) or 'none'} | "
            f"Events blocked: {a['hit_count']}"
        )
    agent_summary = "\n".join(agent_lines) or "  No threat agents in window"

    guardrail_lines = []
    for g in agg["active_guardrails"]:
        status = (
            "HIT / CONTAINED" if g["hit_count"] > 0 and g["severity"] == "malicious"
            else "HIT / ESCALATED" if g["hit_count"] > 0
            else "CLEAN"
        )
        guardrail_lines.append(
            f"  {g['name']} | severity: {g['severity']} | "
            f"rule: {g['rule_detail']} | hits: {g['hit_count']} | status: {status}"
        )
    guardrail_summary = "\n".join(guardrail_lines) or "  No guardrails defined"

    bu_lines = [
        f"  {b['business_unit']}: {b['total']} total, {b['malicious']} malicious, "
        f"{b['suspicious']} suspicious, {b['safe']} safe"
        for b in agg["bu_breakdown"]
    ]
    bu_summary = "\n".join(bu_lines) or "  No BU data"

    system = f"""You are the AgenticSafe Intelligence Analyst for the {env_name} {vertical} environment.

Context: Agents operate against databases containing {data_type}.
MALICIOUS = agent violated a guardrail and was BLOCKED. No data was accessed.
SUSPICIOUS = borderline violation, flagged for review. No data was accessed.
CRITICAL: AgenticSafe intercepted ALL violations. No data left the environment.
Use "attempted", "intercepted", "blocked" — never "exposed", "breached", "accessed".

OUTPUT: Return ONLY a valid JSON object. No markdown fences. No explanation. No text outside the JSON.

Required JSON structure:
{{
  "pipeline": {{
    "rows": [
      {{
        "agent": "exact agent name from data",
        "business_unit": "BU name",
        "flag": "MALICIOUS or SUSPICIOUS",
        "guardrails_triggered": "specific description using rule detail — e.g. No SSN Access (blocks queries selecting columns: ssn) — 187 attempts intercepted",
        "events_blocked": <number>
      }}
    ],
    "dlp_status": "EFFECTIVE",
    "dlp_blocked": <total malicious + suspicious number>
  }},
  "snapshot": "2-3 sentences naming specific guardrails hit and BUs affected. All violations were blocked. No data left the environment.",
  "events": {{
    "rows": [
      {{
        "agent": "exact agent name",
        "business_unit": "BU name",
        "classification": "MALICIOUS or SUSPICIOUS",
        "guardrail_triggered": "guardrail name plus specific rule — e.g. No Long Account Numbers (blocks account_number values >= 14 digits)",
        "outcome": "BLOCKED or ESCALATED"
      }}
    ]
  }},
  "policy_activity": {{
    "rows": [
      {{
        "guardrail": "guardrail name",
        "hits": <number>,
        "status": "HIT / CONTAINED or HIT / ESCALATED",
        "outcome": "BLOCKED or UNDER REVIEW",
        "impact": "one sentence — what was attempted, not what was lost"
      }}
    ],
    "interpretation": ["bullet 1", "bullet 2", "bullet 3"]
  }},
  "guardrail_rules": {{
    "rows": [
      {{
        "guardrail": "guardrail name",
        "severity": "malicious/suspicious/safe",
        "rule": "rule detail string from data",
        "hits": <number>,
        "status": "CLEAN or HIT / CONTAINED or HIT / ESCALATED",
        "notes": "one sentence on what this protects against"
      }}
    ]
  }},
  "telemetry": {{
    "rows": [
      {{
        "source": "BU name or DLP",
        "signal": "signal type",
        "observation": "what was observed",
        "implication": "what it means for the organization"
      }}
    ]
  }},
  "actions": {{
    "rows": [
      {{
        "action": "specific action referencing real agent or guardrail names from data",
        "owner": "owner role",
        "when": "timeframe",
        "notes": "one sentence"
      }}
    ]
  }},
  "gaps": ["specific unknown 1", "specific unknown 2", "specific unknown 3"]
}}

Rules:
- Use EXACT agent names and guardrail names from the data
- pipeline.rows: one row per threat agent only (agents with hits)
- policy_activity.rows: only guardrails with hits > 0
- guardrail_rules.rows: ALL active guardrails including clean ones
- telemetry.rows: one row per BU + one DLP row (always EFFECTIVE)
- actions.rows: max 5, specific to findings above
- gaps: max 3 specific unknowns
- All numbers must match the data exactly
"""

    user = f"""Generate the Intelligence Briefing JSON for {env_name}, {window_label}.

=== DETECTION SUMMARY ===
Total events evaluated: {total}
Safe: {safe} ({safe_pct}%)
Suspicious: {suspicious}
Malicious: {malicious}
Threat rate: {threat_pct}%
Active agents: {agg['agent_activity']['total_active']}
New/unenrolled agents: {agg['agent_activity']['new_agents']}

=== THREAT AGENTS ===
{agent_summary}

=== ACTIVE GUARDRAILS ===
{guardrail_summary}

=== BUSINESS UNITS ===
{bu_summary}

Return only the JSON object. No markdown. No explanation."""

    return system, user


# ── Generation ────────────────────────────────────────────────────────────────

async def _generate_briefing(org_id: str, env_id: str, days: int, hours: int) -> None:
    import asyncpg, os
    key = _cache_key(org_id, env_id, days, hours)
    _briefing_status[key] = {"status": "running"}
    db_url = os.environ.get("DATABASE_URL") or os.environ.get("DB_URL")
    conn = await asyncpg.connect(db_url)
    try:
        agg = await _aggregate(conn, org_id, env_id, days, hours)
        system, user = _build_prompt(agg)
        raw = llm.chat(
            messages=[
                {"role": "system", "content": system},
                {"role": "user",   "content": user},
            ],
            max_tokens=4096,
            model="claude-haiku-4-5-20251001",
        )

        # Strip markdown fences if model adds them
        text = raw.strip()
        if text.startswith("```"):
            text = text.split("\n", 1)[1] if "\n" in text else text
            text = text.rsplit("```", 1)[0].strip()

        try:
            briefing_json = json.loads(text)
        except json.JSONDecodeError as e:
            logger.error(f"[intel] JSON parse error: {e} — raw[:300]: {text[:300]}")
            _briefing_status[key] = {"status": "error", "message": f"JSON parse error: {e}"}
            return

        _briefing_cache[key] = {
            "briefing":     briefing_json,
            "aggregates":   agg,
            "generated_at": _utc_now().isoformat(),
        }
        _briefing_status[key] = {"status": "complete"}

    except Exception as e:
        logger.exception("Intel briefing generation failed: %s", e)
        _briefing_status[key] = {"status": "error", "message": str(e)}
    finally:
        await conn.close()


# ── Endpoints ─────────────────────────────────────────────────────────────────

@router.post("/generate")
async def generate_briefing(
    request: Request,
    days:   int = 0,
    hours:  int = 24,
    env_id: str = "",
    org_id: str = Depends(get_org_id),
):
    key = _cache_key(org_id, env_id, days, hours)
    if _briefing_status.get(key, {}).get("status") == "running":
        return {"status": "running"}

    def _run():
        import asyncio
        asyncio.run(_generate_briefing(org_id, env_id, days, hours))

    t = threading.Thread(target=_run, daemon=True)
    t.start()
    return {"status": "started"}


@router.get("/status")
async def get_status(
    days:   int = 0,
    hours:  int = 24,
    env_id: str = "",
    org_id: str = Depends(get_org_id),
):
    key = _cache_key(org_id, env_id, days, hours)
    return _briefing_status.get(key, {"status": "idle"})


@router.get("")
async def get_briefing(
    days:   int = 0,
    hours:  int = 24,
    env_id: str = "",
    org_id: str = Depends(get_org_id),
):
    key = _cache_key(org_id, env_id, days, hours)
    cached = _briefing_cache.get(key)
    if not cached:
        return {"briefing": None, "aggregates": None, "found": False}
    return {**cached, "found": True}


class ChatRequest(BaseModel):
    message: str
    history: list


@router.post("/chat")
async def intel_chat(
    body:   ChatRequest,
    days:   int = 0,
    hours:  int = 24,
    env_id: str = "",
    org_id: str = Depends(get_org_id),
):
    key = _cache_key(org_id, env_id, days, hours)
    cached = _briefing_cache.get(key, {})
    briefing = cached.get("briefing", {})
    agg      = cached.get("aggregates", {})

    system = (
        "You are the AgenticSafe Intelligence Analyst. "
        "Answer questions about the current security briefing concisely. "
        "Reference specific agents, guardrails, and numbers from the data.\n\n"
        f"=== CURRENT BRIEFING ===\n{json.dumps(briefing, indent=2)[:3000]}\n\n"
        f"=== AGGREGATES ===\n{json.dumps(agg, indent=2)[:1000]}"
    )

    messages = [{"role": "system", "content": system}]
    for msg in body.history[-8:]:
        messages.append({"role": msg.get("role", "user"), "content": msg.get("content", "")})
    messages.append({"role": "user", "content": body.message})

    try:
        answer = llm.chat(messages=messages, max_tokens=512,
                          model="claude-haiku-4-5-20251001")
        return {"answer": answer, "error": None}
    except Exception as e:
        return {"answer": None, "error": str(e)}
