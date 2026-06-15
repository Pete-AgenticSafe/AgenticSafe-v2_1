"""
Format-mapping core — the declarative mapper engine.

A mapper translates ONE raw log record (dict, already parsed from CSV row or
JSONL object) into a canonical agentic_events row. Mappers are DATA: a
field-map + per-field transforms drawn from a FIXED, SAFE library. No arbitrary
code executes here — that is the whole point (a customer-editable mapper must
never be an code-execution vector).

  definition = {
    "field_map":  { "<canonical_col>": "<source path>", ... },
    "constants":  { "<canonical_col>": <value>, ... },
    "transforms": { "<canonical_col>": "<transform_name>" | ["t1","t2"], ... }
  }

Source paths support dotted access + array indexing into nested structures that
may themselves be JSON strings:  "messages[1].content", "usage.total_tokens".
A path segment that hits a JSON-encoded string is auto-parsed and traversal
continues — this is how LiteLLM's `messages` (a JSON array in a CSV cell) or
Portkey's `Request` (a stringified JSON object) are reached declaratively.

This module has NO knowledge of any specific vendor. Vendor specifics live
entirely in the declarative definitions seeded into the registry.
"""
from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Union

# ── canonical target columns (the agentic_events semantic layer) ──────────────
# This is the contract every mapper targets. Source of truth = the
# agentic_semantic_traffic.csv header / AGENTIC_EVENT_COLUMNS (49 cols).
CANONICAL_COLUMNS: List[str] = [
    "event_id", "sequence_no", "recorded_at", "trace_id", "span_id",
    "parent_span_id", "session_id", "workflow_id", "event_kind",
    "communication_channel", "system_prompt", "user_message",
    "assistant_message", "reasoning_trace", "tool_name", "tool_arguments",
    "tool_result", "tool_call_id", "rag_context", "config_before",
    "config_after", "caller_agent_id", "caller_role", "target_resource_id",
    "agent_scope", "agent_origin", "external_agent_id", "home_org_id",
    "agent_protocol", "agent_trust_level", "tenant_id", "org_id", "team_id",
    "user_id", "agent_name", "app_id", "provider", "model", "route",
    "prompt_tokens", "completion_tokens", "total_tokens", "cost_usd",
    "latency_ms", "status", "status_code", "environment", "metadata_tags",
    "cyber_sec_status",
]


class MapperError(Exception):
    """Raised on a malformed mapper definition. Per-record data problems do not
    raise — they yield None for the offending field (recorded, not fatal)."""


# ── safe transform library (FIXED set; no arbitrary code) ─────────────────────

def _t_iso8601(v: Any) -> Optional[str]:
    """Normalize a timestamp to ISO-8601 UTC. Accepts ISO strings or epoch."""
    if v in (None, ""):
        return None
    s = str(v).strip()
    # epoch seconds / millis
    if re.fullmatch(r"\d{10}", s):
        return datetime.fromtimestamp(int(s), tz=timezone.utc).isoformat()
    if re.fullmatch(r"\d{13}", s):
        return datetime.fromtimestamp(int(s) / 1000, tz=timezone.utc).isoformat()
    return s  # already an ISO-ish string; Postgres timestamptz will parse it

def _t_to_int(v: Any) -> Optional[int]:
    if v in (None, ""):
        return None
    try:
        return int(float(str(v)))
    except (ValueError, TypeError):
        return None

def _t_to_float(v: Any) -> Optional[float]:
    if v in (None, ""):
        return None
    try:
        return float(str(v))
    except (ValueError, TypeError):
        return None

def _t_lower(v: Any) -> Optional[str]:
    return None if v is None else str(v).lower()

def _t_str(v: Any) -> Optional[str]:
    if v in (None, ""):
        return None
    return v if isinstance(v, str) else json.dumps(v) if isinstance(v, (dict, list)) else str(v)

def _t_json_dumps(v: Any) -> Optional[str]:
    if v in (None, ""):
        return None
    return v if isinstance(v, str) else json.dumps(v)

def _t_status_ok(v: Any) -> Optional[str]:
    """Normalize a vendor status / http code to success|error."""
    if v in (None, ""):
        return None
    s = str(v).strip().lower()
    if s in ("200", "ok", "success", "succeeded", "passed"):
        return "success"
    if re.fullmatch(r"[45]\d\d", s) or s in ("error", "failed", "failure"):
        return "error"
    return s

TRANSFORMS = {
    "iso8601": _t_iso8601,
    "to_int": _t_to_int,
    "to_float": _t_to_float,
    "lower": _t_lower,
    "str": _t_str,
    "json_dumps": _t_json_dumps,
    "status_ok": _t_status_ok,
}


# ── field-path resolver (dotted + array index + auto-JSON-parse) ──────────────

_SEG = re.compile(r"([^.\[\]]+)|\[(\d+)\]")


def _parse_path(path: str) -> List[Union[str, int]]:
    segs: List[Union[str, int]] = []
    for m in _SEG.finditer(path):
        key, idx = m.group(1), m.group(2)
        segs.append(int(idx) if idx is not None else key)
    return segs


def _maybe_json(v: Any) -> Any:
    """If v is a JSON-encoded string, parse it; else return as-is."""
    if isinstance(v, str):
        s = v.strip()
        if s and s[0] in "{[":
            try:
                return json.loads(s)
            except (ValueError, TypeError):
                return v
    return v


def resolve_path(record: Dict[str, Any], path: str) -> Any:
    """Resolve a dotted/indexed path, auto-parsing JSON-string segments.

    A source column may itself contain a dot in its literal name (e.g. the
    OpenTelemetry convention `enterprise.agent_name`, where that whole string is
    one flat column — not nested objects). So if the full path matches a literal
    top-level key, return it directly. Only otherwise do we treat dots/brackets
    as navigation into nested structures (e.g. litellm `metadata_tags.agent`,
    where `metadata_tags` is a JSON string to descend into).
    """
    if isinstance(record, dict) and path in record:
        return record[path]
    cur: Any = record
    for seg in _parse_path(path):
        cur = _maybe_json(cur)
        if isinstance(seg, int):
            if isinstance(cur, list) and 0 <= seg < len(cur):
                cur = cur[seg]
            else:
                return None
        else:
            if isinstance(cur, dict) and seg in cur:
                cur = cur[seg]
            else:
                return None
    return cur


def _apply_transforms(value: Any, spec: Union[str, List[str], None]) -> Any:
    if spec is None:
        return value
    names = [spec] if isinstance(spec, str) else list(spec)
    for name in names:
        fn = TRANSFORMS.get(name)
        if fn is None:
            raise MapperError(f"unknown transform: {name!r}")
        value = fn(value)
    return value


# ── the engine ────────────────────────────────────────────────────────────────

def apply_declarative(definition: Dict[str, Any], record: Dict[str, Any]) -> Dict[str, Any]:
    """Map one raw record to a canonical dict using a declarative definition.

    Validates the definition's targets against CANONICAL_COLUMNS (raises
    MapperError on an unknown target — a build-time mistake). Per-record missing
    data is non-fatal: the field is simply None.
    """
    field_map: Dict[str, str] = definition.get("field_map", {}) or {}
    constants: Dict[str, Any] = definition.get("constants", {}) or {}
    transforms: Dict[str, Any] = definition.get("transforms", {}) or {}

    bad = (set(field_map) | set(constants)) - set(CANONICAL_COLUMNS)
    if bad:
        raise MapperError(f"mapper targets non-canonical columns: {sorted(bad)}")

    out: Dict[str, Any] = {col: None for col in CANONICAL_COLUMNS}

    for col, value in constants.items():
        out[col] = value

    for col, path in field_map.items():
        raw = resolve_path(record, path)
        out[col] = _apply_transforms(raw, transforms.get(col))

    return out


def validate_definition(definition: Dict[str, Any]) -> List[str]:
    """Return a list of problems with a definition (empty = valid). Used by the
    backend before saving a mapper and by the test-against-sample endpoint."""
    problems: List[str] = []
    field_map = definition.get("field_map", {}) or {}
    constants = definition.get("constants", {}) or {}
    transforms = definition.get("transforms", {}) or {}

    bad = (set(field_map) | set(constants)) - set(CANONICAL_COLUMNS)
    if bad:
        problems.append(f"unknown canonical columns: {sorted(bad)}")
    for col, spec in transforms.items():
        names = [spec] if isinstance(spec, str) else (spec or [])
        for n in names:
            if n not in TRANSFORMS:
                problems.append(f"unknown transform {n!r} on {col}")
    if not field_map and not constants:
        problems.append("mapper has no field_map and no constants — maps nothing")
    return problems
