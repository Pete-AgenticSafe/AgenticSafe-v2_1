"""
Discover module — streaming bulk-load core (locator-driven).

CHANGE FROM PRIOR VERSION: the loader no longer reads from a hardcoded GCS
bucket. It receives a LogSourceAdapter (resolved from the environment's
configured log_source) and reads bytes through that. The bulk-load engine —
stage-then-transform, env_id stamping, ledger lifecycle, idempotency — is
UNCHANGED. Only the byte source moved behind the adapter seam.

The drop-zone contract (file naming -> table routing) is unchanged: the
classifier parses <layer>/<name>__<ts>.<ext> from each object path the adapter
returns. What changed is WHERE that path list comes from — the customer's
configured source, not our bucket.
"""
from __future__ import annotations

import csv
import io
import json
import logging
import os
from datetime import datetime, timezone
from typing import Dict, List, Optional, Tuple

import psycopg

from app.sources.base import LogSourceAdapter, LogSourceError

logger = logging.getLogger("agenticsafe.discover.loader")

COPY_CHUNK = 1 << 16
JSONL_BATCH = 1000

VENDOR_SPECS: Dict[str, Tuple[str, str]] = {
    "litellm":       ("vendor_litellm_logs",          "csv"),
    "portkey":       ("vendor_portkey_logs",          "jsonl"),
    "cloudflare":    ("vendor_cloudflare_logs",       "jsonl"),
    "opentelemetry": ("vendor_opentelemetry_spans",   "csv"),
    "helicone":      ("vendor_helicone_logs",         "csv"),
    "langfuse":      ("vendor_langfuse_observations", "csv"),
    "langsmith":     ("vendor_langsmith_runs",        "csv"),
}

ENT_FILE_TO_TABLE: Dict[str, str] = {
    "traces":           "agentic_traces",
    "spans":            "agentic_spans",
    "messages":         "agentic_messages",
    "model_calls":      "agentic_model_calls",
    "tool_invocations": "agentic_tool_invocations",
}

ENTERPRISE_LOAD_ORDER = ["traces", "spans", "messages", "model_calls", "tool_invocations"]


def connect() -> psycopg.Connection:
    dsn = os.environ.get("DATABASE_URL_RAW") or os.environ.get("DATABASE_URL")
    if not dsn:
        raise RuntimeError("DATABASE_URL_RAW not set")
    return psycopg.connect(dsn)


# ── path classification (unchanged drop-zone contract) ────────────────────────

class UnknownLayout(ValueError):
    pass


def classify(object_path: str) -> Tuple[str, Optional[str], str, str]:
    """Map an object path to (layer, key, table, ext).

    Accepts either the full drop-zone path or a path already relative to an
    'incoming/' root. The customer's source is expected to lay logs out as:
        [.../]incoming/<layer>/<name>__<ts>.<ext>
    """
    parts = [p for p in object_path.split("/") if p]
    if "incoming" in parts:
        i = parts.index("incoming")
        layer_parts = parts[i + 1:]
    else:
        # No 'incoming' segment — treat the path as already layer-relative
        # (customer source rooted directly at the layer dirs).
        layer_parts = parts
    if len(layer_parts) < 2:
        raise UnknownLayout(f"path too short to classify: {object_path}")

    layer = layer_parts[0]
    filename = layer_parts[-1]
    ext = filename.rsplit(".", 1)[-1].lower() if "." in filename else ""
    stem = filename.split("__", 1)[0]

    if layer == "vendor":
        spec = VENDOR_SPECS.get(stem)
        if not spec:
            raise UnknownLayout(f"unknown vendor '{stem}': {object_path}")
        table, expected_ext = spec
        return "vendor", stem, table, (ext or expected_ext)
    if layer == "semantic":
        return "semantic", None, "agentic_events", (ext or "csv")
    if layer == "enterprise":
        table = ENT_FILE_TO_TABLE.get(stem)
        if not table:
            raise UnknownLayout(f"unknown enterprise file '{stem}': {object_path}")
        return "enterprise", stem, table, (ext or "csv")
    raise UnknownLayout(f"unknown layer '{layer}': {object_path}")


# ── introspection / quoting ───────────────────────────────────────────────────

def _table_columns(conn: psycopg.Connection, table: str) -> List[str]:
    with conn.cursor() as cur:
        cur.execute(
            """SELECT column_name FROM information_schema.columns
               WHERE table_schema='public' AND table_name=%s ORDER BY ordinal_position""",
            (table,),
        )
        return [r[0] for r in cur.fetchall()]


def _quote(ident: str) -> str:
    return '"' + ident.replace('"', '""') + '"'


# ── CSV loader: stage-then-transform, env_id stamped ──────────────────────────

def _load_csv_staged(conn, target_table, fh, env_id, source_file, *, lift_trace_provenance=False) -> int:
    header_bytes = fh.readline()
    if not header_bytes:
        return 0
    header_text = header_bytes.decode("utf-8").rstrip("\r\n")
    file_cols = next(csv.reader([header_text]))
    col_sql = ", ".join(_quote(c) for c in file_cols)
    with conn.cursor() as cur:
        cur.execute(f'CREATE TEMP TABLE _stg (LIKE {_quote(target_table)} INCLUDING DEFAULTS) ON COMMIT DROP')
        with cur.copy(f'COPY _stg ({col_sql}) FROM STDIN WITH (FORMAT csv, HEADER false)') as copy:
            while True:
                chunk = fh.read(COPY_CHUNK)
                if not chunk:
                    break
                copy.write(chunk)
        cur.execute("UPDATE _stg SET env_id = %s, source_file = %s", (env_id, source_file))
        if lift_trace_provenance:
            cur.execute("""
                UPDATE _stg SET
                    agent_trust_level = COALESCE(agent_trust_level, metadata_json->>'agent_trust_level'),
                    agent_protocol    = COALESCE(agent_protocol, metadata_json->>'agent_protocol')
            """)
        cur.execute(f'INSERT INTO {_quote(target_table)} SELECT * FROM _stg ON CONFLICT DO NOTHING')
        inserted = cur.rowcount if cur.rowcount and cur.rowcount > 0 else 0
        cur.execute("DROP TABLE IF EXISTS _stg")
    return inserted


def _load_jsonl_batched(conn, target_table, fh, env_id, source_file) -> int:
    cols = [c for c in _table_columns(conn, target_table) if c != "ingested_at"]
    col_sql = ", ".join(_quote(c) for c in cols)
    placeholders = ", ".join(["%s"] * len(cols))
    insert_sql = f'INSERT INTO {_quote(target_table)} ({col_sql}) VALUES ({placeholders}) ON CONFLICT DO NOTHING'
    text_stream = io.TextIOWrapper(fh, encoding="utf-8")
    batch: List[tuple] = []
    seen = 0
    with conn.cursor() as cur:
        for line in text_stream:
            line = line.strip()
            if not line:
                continue
            row = json.loads(line)
            values = []
            for c in cols:
                if c == "env_id":
                    values.append(env_id)
                elif c == "source_file":
                    values.append(source_file)
                else:
                    v = row.get(c)
                    values.append(v if v not in ("", None) else None)
            batch.append(tuple(values))
            seen += 1
            if len(batch) >= JSONL_BATCH:
                cur.executemany(insert_sql, batch)
                batch.clear()
        if batch:
            cur.executemany(insert_sql, batch)
    return seen


# ── ledger ────────────────────────────────────────────────────────────────────

def _ledger_already_loaded(conn, env_id, object_path) -> bool:
    with conn.cursor() as cur:
        cur.execute("SELECT status FROM ingested_files WHERE env_id=%s AND object_path=%s",
                    (env_id, object_path))
        row = cur.fetchone()
    return bool(row and row[0] == "loaded")


def _ledger_begin(conn, env_id, object_path, vendor, layer) -> None:
    with conn.cursor() as cur:
        cur.execute("""
            INSERT INTO ingested_files (env_id, object_path, vendor, layer, status)
            VALUES (%s, %s, %s, %s, 'loading')
            ON CONFLICT (env_id, object_path) DO UPDATE SET
                status='loading', vendor=EXCLUDED.vendor, layer=EXCLUDED.layer,
                error_reason=NULL, ingested_at=now()
        """, (env_id, object_path, vendor, layer))
    conn.commit()


def _ledger_complete(conn, env_id, object_path, rows) -> None:
    with conn.cursor() as cur:
        cur.execute("""UPDATE ingested_files SET status='loaded', rows_loaded=%s,
                       error_reason=NULL, ingested_at=now()
                       WHERE env_id=%s AND object_path=%s""", (rows, env_id, object_path))
    conn.commit()


def _ledger_fail(conn, env_id, object_path, reason) -> None:
    with conn.cursor() as cur:
        cur.execute("""UPDATE ingested_files SET status='failed', error_reason=%s, ingested_at=now()
                       WHERE env_id=%s AND object_path=%s""", (reason[:2000], env_id, object_path))
    conn.commit()


# ── per-file orchestrator (now reads via the adapter) ─────────────────────────

def ingest_file(conn: psycopg.Connection, adapter: LogSourceAdapter,
                env_id: str, object_path: str) -> Dict[str, object]:
    """Load one object from the environment's configured log source."""
    if _ledger_already_loaded(conn, env_id, object_path):
        return {"status": "skipped", "object_path": object_path, "rows": 0}

    try:
        layer, key, table, ext = classify(object_path)
    except UnknownLayout as e:
        _ledger_begin(conn, env_id, object_path, None, "unknown")
        _ledger_fail(conn, env_id, object_path, f"unrecognised layout: {e}")
        logger.warning("[discover] skip unrecognised object %s: %s", object_path, e)
        return {"status": "failed", "object_path": object_path, "error": str(e)}

    _ledger_begin(conn, env_id, object_path, key, layer)
    try:
        with adapter.open_stream(object_path) as fh:
            if ext == "jsonl":
                rows = _load_jsonl_batched(conn, table, fh, env_id, object_path)
            else:
                rows = _load_csv_staged(conn, table, fh, env_id, object_path,
                                        lift_trace_provenance=(table == "agentic_traces"))
        conn.commit()
        _ledger_complete(conn, env_id, object_path, rows)
        logger.info("[discover] loaded %s -> %s (%d rows) env=%s", object_path, table, rows, env_id)
        return {"status": "loaded", "object_path": object_path, "table": table, "rows": rows}
    except Exception as e:
        conn.rollback()
        _ledger_fail(conn, env_id, object_path, str(e))
        logger.exception("[discover] FAILED %s env=%s", object_path, env_id)
        return {"status": "failed", "object_path": object_path, "error": str(e)}
