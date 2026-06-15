"""
Discover ingest worker — scan logic (locator-driven).

For an environment:
    1. Resolve org_id + the log_source config from the environments table.
    2. Build the source adapter (S3 / GCS / ...) from that config.
    3. List objects under the source's drop-zone, FK-order them, ingest each.

The customer configures WHERE their logs are (the log_source) via the portal.
The worker reads from THERE — never a hardcoded bucket.
"""
from __future__ import annotations

import json
import logging
from typing import Dict, List, Optional

import psycopg

from app import loader
from app import ingest_mapped
from app.sources.base import get_adapter, LogSourceError

logger = logging.getLogger("agenticsafe.discover.scan")

# Within the source, logs are expected under an 'incoming/' subtree. If the
# customer rooted their source directly at the layer dirs, the classifier also
# handles layer-relative paths (see loader.classify).
INCOMING_SUBPREFIX = "incoming/"

_ENT_RANK = {name: i for i, name in enumerate(loader.ENTERPRISE_LOAD_ORDER)}


def _coerce_json(v):
    if isinstance(v, str):
        try:
            return json.loads(v)
        except Exception:
            return None
    return v


def _resolve_env(conn: psycopg.Connection, env_id: str) -> Optional[Dict]:
    """Return {org_id, log_sources} for an env, or None if unknown.

    An environment can have MANY independent log sources (multiple gateways), each
    self-contained: {id, type, locator, format, secret_ref, region, status}. We read
    the plural log_sources. Soft-migration fallback: if log_sources is empty but the
    legacy singular log_source is set, wrap it into a one-element list in memory — so
    the worker behaves correctly whether or not migration 011 has run.
    """
    with conn.cursor() as cur:
        cur.execute(
            "SELECT org_id, log_sources, log_source FROM environments WHERE env_id = %s",
            (env_id,),
        )
        row = cur.fetchone()
    if not row:
        return None
    org_id = row[0]
    log_sources = _coerce_json(row[1]) or []
    legacy = _coerce_json(row[2]) or {}
    if not log_sources and legacy:
        log_sources = [legacy]
    return {"org_id": org_id, "log_sources": log_sources}


def _load_rank(object_path: str) -> int:
    try:
        layer, key, _t, _e = loader.classify(object_path)
    except loader.UnknownLayout:
        return 999
    if layer == "enterprise":
        return _ENT_RANK.get(key, 500)
    return 100


def _scan_one_source(conn, env_id, org_id, source, results, counts) -> Optional[str]:
    """Ingest all files for ONE source. Appends per-file results into `results`
    and updates `counts`. Returns an error string if the source itself failed
    (adapter/listing), else None. A source-level failure does not abort other
    sources."""
    source_id = source.get("id") or "(unnamed)"
    if not source.get("type"):
        return f"source {source_id}: no type configured"
    fmt = source.get("format")
    try:
        adapter = get_adapter(source)
    except LogSourceError as e:
        return f"source {source_id}: adapter init failed: {e}"
    try:
        object_paths = adapter.list_objects(INCOMING_SUBPREFIX)
    except LogSourceError as e:
        logger.warning("[discover] scan list failed env=%s source=%s: %s", env_id, source_id, e)
        return f"source {source_id}: source unreachable: {e}"

    object_paths.sort(key=_load_rank)
    for path in object_paths:
        if fmt:
            try:
                res = ingest_mapped.ingest_file_mapped(conn, adapter, org_id, env_id, fmt, path)
            except ingest_mapped.MapperUnavailable as e:
                res = {"status": "failed", "object_path": path, "error": str(e)}
        else:
            # no format on this source -> fallback to drop-zone filename classification
            res = loader.ingest_file(conn, adapter, env_id, path)
        res["source_id"] = source_id
        status = str(res.get("status", "failed"))
        counts[status] = counts.get(status, 0) + 1
        results.append(res)
    return None


def scan_env(conn: psycopg.Connection, env_id: str) -> Dict[str, object]:
    env = _resolve_env(conn, env_id)
    if env is None:
        return {"env_id": env_id, "error": "unknown env_id", "loaded": 0, "skipped": 0, "failed": 0, "files": []}

    log_sources = env["log_sources"]
    if not log_sources:
        return {"env_id": env_id, "error": "no log sources configured", "loaded": 0,
                "skipped": 0, "failed": 0, "files": []}

    results: List[Dict[str, object]] = []
    counts = {"loaded": 0, "skipped": 0, "failed": 0}
    org_id = env["org_id"]
    source_errors: List[str] = []

    # Each source is independent: own locator, credential, and FORMAT. A file's
    # format is known from its source — never guessed per file. One source failing
    # (bad adapter / unreachable) does not abort the others.
    for source in log_sources:
        err = _scan_one_source(conn, env_id, org_id, source, results, counts)
        if err:
            source_errors.append(err)

    logger.info("[discover] scan env=%s sources=%d loaded=%d skipped=%d failed=%d",
                env_id, len(log_sources), counts["loaded"], counts["skipped"], counts["failed"])
    out: Dict[str, object] = {"env_id": env_id, **counts, "files": results}
    if source_errors:
        out["source_errors"] = source_errors
    return out


def run_one(conn: psycopg.Connection, env_id: str, object_path: str,
            source_id: Optional[str] = None) -> Dict[str, object]:
    env = _resolve_env(conn, env_id)
    if env is None:
        return {"env_id": env_id, "object_path": object_path, "status": "failed", "error": "unknown env_id"}
    log_sources = env["log_sources"]
    if not log_sources:
        return {"env_id": env_id, "object_path": object_path, "status": "failed",
                "error": "no log sources configured"}
    # Pick the source: by explicit source_id, else the only source if there's one.
    if source_id:
        source = next((s for s in log_sources if s.get("id") == source_id), None)
        if source is None:
            return {"env_id": env_id, "object_path": object_path, "status": "failed",
                    "error": f"unknown source_id: {source_id}"}
    elif len(log_sources) == 1:
        source = log_sources[0]
    else:
        return {"env_id": env_id, "object_path": object_path, "status": "failed",
                "error": "env has multiple sources; source_id required"}
    if not source.get("type"):
        return {"env_id": env_id, "object_path": object_path, "status": "failed",
                "error": "source has no type configured"}
    try:
        adapter = get_adapter(source)
    except LogSourceError as e:
        return {"env_id": env_id, "object_path": object_path, "status": "failed", "error": str(e)}
    fmt = source.get("format")
    if fmt:
        try:
            res = ingest_mapped.ingest_file_mapped(conn, adapter, env["org_id"], env_id, fmt, object_path)
        except ingest_mapped.MapperUnavailable as e:
            return {"env_id": env_id, "object_path": object_path, "status": "failed", "error": str(e)}
        res["source_id"] = source.get("id")
        return res
    return loader.ingest_file(conn, adapter, env_id, object_path)


def test_source(conn: psycopg.Connection, env_id: str,
                source_id: Optional[str] = None) -> Dict[str, object]:
    """Test the env's configured source(s) without ingesting — for the UI 'Test'
    button. Tests one source if source_id given, else every source. Returns an
    aggregate {ok, sources: [{id, ok, detail, sample_count}], sample_count}."""
    env = _resolve_env(conn, env_id)
    if env is None:
        return {"ok": False, "detail": "unknown env_id", "sample_count": 0, "sources": []}
    log_sources = env["log_sources"]
    if not log_sources:
        return {"ok": False, "detail": "no log sources configured", "sample_count": 0, "sources": []}
    if source_id:
        log_sources = [s for s in log_sources if s.get("id") == source_id]
        if not log_sources:
            return {"ok": False, "detail": f"unknown source_id: {source_id}", "sample_count": 0, "sources": []}

    per_source: List[Dict[str, object]] = []
    total_samples = 0
    all_ok = True
    for source in log_sources:
        sid = source.get("id")
        if not source.get("type"):
            per_source.append({"id": sid, "ok": False, "detail": "no type configured", "sample_count": 0})
            all_ok = False
            continue
        try:
            adapter = get_adapter(source)
            r = adapter.test_connection()
        except LogSourceError as e:
            r = {"ok": False, "detail": str(e), "sample_count": 0}
        r["id"] = sid
        per_source.append(r)
        total_samples += int(r.get("sample_count", 0) or 0)
        all_ok = all_ok and bool(r.get("ok"))
    return {"ok": all_ok, "sample_count": total_samples, "sources": per_source}
