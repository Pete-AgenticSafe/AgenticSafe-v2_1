"""
Mapped ingest — the format-aware ingest path (STEP 3).

Replaces filename-classification as the PRIMARY ingest. The environment declares
its format (log_source.format); the resolver finds the mapper (org overrides
global); each raw record is:

    read  -> retained raw (raw_events) -> mapped to canonical (agentic_events)
          -> enterprise layers derived from REAL fields

Enterprise derivation is STRICTLY from data that actually exists in the record:
    - traces           : one per (trace_id) — real grouping
    - model_calls      : the real LLM call (tokens/model/prompt/completion)
    - messages         : the real system/user/assistant turns
    - tool_invocations : ONLY when the record carries a real tool call
    - spans            : ONLY when the source carries real span structure
                         (span_id present, e.g. opentelemetry). NEVER synthesized.

Filename-classification (loader.classify) remains available as a FALLBACK for
sources that use the drop-zone naming convention (our own generator), selected
when the env has no format configured.
"""
from __future__ import annotations

import csv
import io
import json
import logging
import uuid
from typing import Any, Dict, Iterator, List, Optional

import psycopg

from app import mapper_core
from app import mappers as mapper_defs
from app.sources.base import LogSourceAdapter

logger = logging.getLogger("agenticsafe.discover.mapped")

JSONL_BATCH = 500


class MapperUnavailable(Exception):
    """No mapper resolves for (org_id, format_name)."""


# ── read raw records uniformly (CSV row -> dict, JSONL line -> dict) ──────────

def _iter_raw_records(fh, record_shape: str) -> Iterator[Dict[str, Any]]:
    if record_shape == "csv":
        text = io.TextIOWrapper(fh, encoding="utf-8")
        for row in csv.DictReader(text):
            yield dict(row)
    elif record_shape == "jsonl":
        text = io.TextIOWrapper(fh, encoding="utf-8")
        for line in text:
            line = line.strip()
            if line:
                yield json.loads(line)
    else:
        raise MapperUnavailable(f"unsupported record_shape: {record_shape}")


# ── enterprise derivation — REAL fields only, never synthesized ───────────────

def _has(v: Any) -> bool:
    return v not in (None, "", "[]", "{}")


def _derive_enterprise(canonical: Dict[str, Any], raw: Dict[str, Any]) -> Dict[str, List[tuple]]:
    """Produce enterprise rows from canonical + raw, using ONLY real structure.

    Returns dict of table_name -> list of column-value dicts. Emits a span ONLY
    when the source record carries a real span_id; never invents planning/
    postprocess/etc. decomposition.
    """
    trace_id = canonical.get("trace_id") or canonical.get("event_id")
    if not trace_id:
        return {}

    out: Dict[str, List[Dict[str, Any]]] = {
        "agentic_traces": [], "agentic_spans": [], "agentic_messages": [],
        "agentic_model_calls": [], "agentic_tool_invocations": [],
    }

    # trace — real grouping
    out["agentic_traces"].append({
        "trace_id": trace_id,
        "tenant_id": canonical.get("tenant_id"),
        "app_id": canonical.get("app_id"),
        "environment": canonical.get("environment"),
        "session_id": canonical.get("session_id"),
        "user_id": canonical.get("user_id"),
        "agent_name": canonical.get("agent_name"),
        "agent_scope": canonical.get("agent_scope"),
        "agent_origin": canonical.get("agent_origin"),
        "start_time": canonical.get("recorded_at"),
        "status": canonical.get("status"),
        "total_tokens": canonical.get("total_tokens"),
        "total_cost": canonical.get("cost_usd"),
        "source_event_id": canonical.get("event_id"),
        "agent_trust_level": canonical.get("agent_trust_level"),
        "agent_protocol": canonical.get("agent_protocol"),
    })

    # span — ONLY if the source carried a real one
    real_span_id = canonical.get("span_id")
    span_id_for_children = real_span_id  # may be None
    if _has(real_span_id):
        out["agentic_spans"].append({
            "span_id": real_span_id,
            "trace_id": trace_id,
            "parent_span_id": canonical.get("parent_span_id") or None,
            "span_type": "llm_call" if not _has(canonical.get("tool_name")) else "tool_call",
            "span_name": canonical.get("event_kind"),
            "start_time": canonical.get("recorded_at"),
            "duration_ms": canonical.get("latency_ms"),
            "status": canonical.get("status"),
        })

    # model_call — the real LLM call
    if _has(canonical.get("model")) or _has(canonical.get("user_message")):
        out["agentic_model_calls"].append({
            "model_call_id": f"mc_{trace_id}",
            "trace_id": trace_id,
            "span_id": span_id_for_children,
            "provider": canonical.get("provider"),
            "model": canonical.get("model"),
            "prompt_text": canonical.get("user_message"),
            "completion_text": canonical.get("assistant_message"),
            "input_tokens": canonical.get("prompt_tokens"),
            "output_tokens": canonical.get("completion_tokens"),
            "total_tokens": canonical.get("total_tokens"),
            "latency_ms": canonical.get("latency_ms"),
            "cost": canonical.get("cost_usd"),
        })

    # messages — the real turns that exist
    midx = 0
    for role, key in (("system", "system_prompt"), ("user", "user_message"), ("assistant", "assistant_message")):
        content = canonical.get(key)
        if _has(content):
            out["agentic_messages"].append({
                "message_id": f"msg_{trace_id}_{midx}",
                "trace_id": trace_id,
                "span_id": span_id_for_children,
                "role": role,
                "content": content,
                "content_format": "text",
                "message_index": midx,
            })
            midx += 1

    # tool_invocation — ONLY if a real tool call is present
    if _has(canonical.get("tool_name")):
        out["agentic_tool_invocations"].append({
            "tool_call_id": canonical.get("tool_call_id") or f"tool_{trace_id}",
            "trace_id": trace_id,
            "span_id": span_id_for_children,
            "tool_name": canonical.get("tool_name"),
            "arguments_text": canonical.get("tool_arguments"),
            "result_text": canonical.get("tool_result"),
            "call_status": canonical.get("status"),
            "external_request_id": canonical.get("event_id"),
        })

    return {k: v for k, v in out.items() if v}


# ── DB helpers (sync psycopg) ─────────────────────────────────────────────────

def _columns(conn, table: str) -> List[str]:
    with conn.cursor() as cur:
        cur.execute(
            """SELECT column_name FROM information_schema.columns
               WHERE table_schema='public' AND table_name=%s""", (table,))
        return [r[0] for r in cur.fetchall()]


def _insert_row(conn, table: str, row: Dict[str, Any], env_id: str) -> None:
    """Insert a dict row, intersected with the table's real columns, env_id stamped."""
    cols_in_table = set(_columns(conn, table))
    row = {k: v for k, v in row.items() if k in cols_in_table}
    if "env_id" in cols_in_table:
        row["env_id"] = env_id
    if not row:
        return
    keys = list(row.keys())
    col_sql = ", ".join('"' + k + '"' for k in keys)
    ph = ", ".join(["%s"] * len(keys))
    with conn.cursor() as cur:
        cur.execute(
            f'INSERT INTO "{table}" ({col_sql}) VALUES ({ph}) ON CONFLICT DO NOTHING',
            [row[k] for k in keys],
        )


# ── per-file mapped ingest ────────────────────────────────────────────────────

def ingest_file_mapped(conn: psycopg.Connection, adapter: LogSourceAdapter,
                       org_id: str, env_id: str, format_name: str,
                       object_path: str) -> Dict[str, Any]:
    """Ingest one file via the resolved mapper. Writes raw_events + agentic_events
    + enterprise layers. Idempotent via raw_events UNIQUE + ON CONFLICT DO NOTHING."""
    resolved = mapper_defs.resolve_mapper_sync(conn, org_id, format_name)
    if resolved is None:
        raise MapperUnavailable(f"no mapper for format {format_name!r} (org={org_id})")

    if resolved["mapper_kind"] == "code":
        # code mappers dispatch by code_ref — reserved for gnarly future formats.
        raise MapperUnavailable(f"code mapper {resolved.get('code_ref')!r} not dispatched in v1")

    definition = resolved["definition"]
    record_shape = resolved["record_shape"]
    problems = mapper_core.validate_definition(definition)
    if problems:
        raise MapperUnavailable(f"invalid mapper for {format_name}: {problems}")

    loaded = 0
    with adapter.open_stream(object_path) as fh:
        idx = -1
        for raw in _iter_raw_records(fh, record_shape):
            idx += 1
            canonical = mapper_core.apply_declarative(definition, raw)
            # ensure an event_id exists (deterministic per source position)
            if not canonical.get("event_id"):
                canonical["event_id"] = f"{object_path}:{idx}"
            # sequence_no is a per-file ordering integer (NOT NULL in agentic_events).
            # It is a real ordering position, derived from the record's index in the
            # source file when the format doesn't carry its own sequence field.
            if canonical.get("sequence_no") in (None, ""):
                canonical["sequence_no"] = idx
            # communication_channel is NOT NULL with no default. Derive it truthfully
            # from real fields: a record with a tool call is a 'tool' channel, else 'llm'.
            # (Not a fabricated value — it reflects what the record actually contains.)
            if canonical.get("communication_channel") in (None, ""):
                canonical["communication_channel"] = "tool" if _has(canonical.get("tool_name")) else "llm"
            try:
                # 1. raw retention
                _insert_row(conn, "raw_events", {
                    "org_id": org_id, "format_name": format_name,
                    "source_file": object_path, "record_index": idx,
                    "raw_record": json.dumps(raw),
                    "canonical_event_id": canonical["event_id"],
                }, env_id)
                # 2. canonical
                row = dict(canonical)
                row["source_file"] = object_path
                _insert_row(conn, "agentic_events", row, env_id)
                # 3. enterprise (real structure only)
                for table, rows in _derive_enterprise(canonical, raw).items():
                    for r in rows:
                        _insert_row(conn, table, r, env_id)
                loaded += 1
            except Exception:
                conn.rollback()
                logger.exception("[mapped] record %d of %s failed", idx, object_path)
                raise
        conn.commit()

    return {"status": "loaded", "object_path": object_path, "format": format_name, "records": loaded}
