"""
BIS v2 — Orchestrator (ingest + catchup tick)

Two responsibilities:

A. Real-time ingest path
   Capture fires events to the engine via /engine/bis/ingest. Each event
   is buffered per-agent in bis_event_buffer. When an agent's buffer
   reaches DEFAULT_WINDOW_SIZE (100 events), the buffer drains and a
   signature is built, drift is computed, evidence appended, all in a
   single transaction. The 100th event takes longer than the previous 99
   (single-event ingest <5ms; buffer-drain ingest ~50-100ms) but well
   inside Capture's fire-and-forget budget.

B. Catchup tick path
   Cloud Scheduler fires /engine/bis/tick every N minutes. The tick
   reads BigQuery agent_events with timestamp_ms > last_high_water_ms,
   groups by agent, and for any agent that's accumulated enough events
   (in BQ) without a real-time signature, builds the signature here.
   This is the safety net: if the engine was down, network blipped, or
   ingest dropped, the tick replays from the canonical event log.

Both paths use the same primitive (build_window_signature) so signatures
are byte-identical regardless of which path produced them.

Determinism contract
--------------------
For the SAME 100 events:
  - features.extract_features produces the same dict
  - signature.build_signature produces the same vector + signature_id
  - signature_id is deterministic (sha256 over identifying inputs)

This means: if the real-time path AND the catchup path both happen to
process the same 100 events, the second INSERT collides on the PK or
on the (org, agent, window_fingerprint, ...) unique constraint and is
absorbed silently (ON CONFLICT DO NOTHING). No double-counting.

Concurrency model
-----------------
A buffer drain holds a per-agent advisory lock. Two ingest events
arriving simultaneously for the same agent that both bring the count
to 100+ won't both try to drain — one wins the lock, drains, and the
loser sees the buffer empty and proceeds without drain. Different
agents drain in parallel.

Window event ordering
---------------------
Events in the buffer are stored with received_at = when Capture sent
them. The agent's actual clock (timestamp_ms in event_data) can differ
from received_at — events can arrive out of order. When draining, we
sort the window by timestamp_ms before passing to extract_features so
cadence calculations make sense.

Module layout
-------------
ingest_event(pool, org_id, env_id, claimed_agent_id, event_data) -> dict
    Real-time ingest entry point. Buffers the event; drains if window
    is full. Returns a small status dict the router can echo back to
    Capture (mostly for diagnostics, not used by Capture itself).

run_catchup_tick(pool, bq_client, org_id, env_id) -> dict
    Catchup tick entry point. Reads BigQuery from last_high_water_ms,
    re-runs ingest for any events missed by the real-time path, updates
    high_water_mark. Returns a summary suitable for bis_runs.

build_window_signature(pool, org_id, bis_agent_id, env_id, events,
                       vocabulary_version) -> dict
    Internal primitive used by both paths. Given a sealed 100-event
    window, builds the signature, computes drift, inserts the signature
    row with drift stamped, appends evidence. Returns the full record
    that was written.
"""

from __future__ import annotations

import hashlib
import json
import logging
import time
import uuid
from typing import Any

import asyncpg

from . import constants
from . import drift as drift_module
from . import evidence as evidence_module
from . import features as features_module
from . import registry as registry_module
from . import signature as signature_module


logger = logging.getLogger("agenticsafe.engine.bis.store")


# ---------------------------------------------------------------------------
# Lock key derivation
# ---------------------------------------------------------------------------


def _drain_lock_key(org_id: str, bis_agent_id: uuid.UUID) -> int:
    """Per-(org, agent) advisory lock key for buffer drain serialization.
    Distinct from baseline's lock and vocabulary's lock so the three
    don't serialize against each other."""
    blob = f"bis_drain|{org_id}|{bis_agent_id}".encode("utf-8")
    digest = hashlib.sha256(blob).digest()[:8]
    return int.from_bytes(digest, byteorder="big", signed=True)


# ---------------------------------------------------------------------------
# Catchup tick configuration
# ---------------------------------------------------------------------------
# Hard cap on events the catchup tick will process per (org, env, run).
# Even if BigQuery has a million rows past the high-water mark, the tick
# only takes the oldest CATCHUP_MAX_EVENTS_PER_TICK and advances the
# water mark to that point. Subsequent ticks pick up where this one
# stopped. This prevents any single tick from consuming unbounded time.
CATCHUP_MAX_EVENTS_PER_TICK: int = 5000

# Lookback window when the high-water mark is 0 (initial bootstrap).
# Bootstraps the cursor to "events from the last N minutes" rather than
# "all events since the dawn of time", which would scan the entire table.
CATCHUP_BOOTSTRAP_LOOKBACK_MINUTES: int = 15


# ---------------------------------------------------------------------------
# Internal primitive — build a signature for a sealed window
# ---------------------------------------------------------------------------


async def build_window_signature(
    pool: asyncpg.Pool,
    org_id: str,
    bis_agent_id: uuid.UUID,
    env_id: str | None,
    events: list[dict],
    vocabulary_version: str = constants.INITIAL_VOCABULARY_VERSION,
) -> dict:
    """Given a sealed window of events for one agent, build and persist
    everything needed: signature, drift values, evidence record.

    Steps:
      1. Sort events by agent timestamp_ms (cadence determinism)
      2. Extract features (pure)
      3. Allocate sequence_number (max+1 for this agent under lock)
      4. Build signature dict (vocabulary lookups; no DB write yet)
      5. Compute short_term + lifetime drift (DB reads; no writes)
      6. INSERT signature row with drift stamped
      7. Append evidence record

    Returns the inserted signature row (or the existing one if a
    deterministic-id collision shows the signature was already written —
    this is how we get idempotency between real-time and catchup paths).

    Args:
        pool:               asyncpg pool
        org_id:             org owning the agent
        bis_agent_id:       agent UUID
        env_id:             env where this window belongs (may be None)
        events:             list of event dicts. Each dict must include
                            timestamp_ms (int) for sort ordering. Other
                            fields are used by features.extract_features.
        vocabulary_version: vocabulary scope (defaults to v1)

    Returns dict with shape:
        {
            "signature_id":         <text>,
            "sequence_number":      <int>,
            "short_term_drift":     <float|None>,
            "lifetime_drift":       <float|None>,
            "short_term_bucket":    <str>,
            "lifetime_bucket":      <str>,
            "event_count":          <int>,
            "evidence":             <evidence record dict>,
            "deduplicated":         <bool>,  # True if signature_id already existed
        }

    Idempotency:
        If signature_id already exists (catchup re-encountering the same
        events), we skip the INSERT and return deduplicated=True with
        the existing row's values. No evidence record is appended in
        this case (evidence already exists from the original write).
    """
    if not events:
        raise ValueError("events list must be non-empty")

    # Step 1 — sort by agent clock for cadence determinism.
    # Stable sort preserves per-timestamp ordering.
    events_sorted = sorted(events, key=lambda e: e.get("timestamp_ms", 0))

    # Step 2 — pure feature extraction.
    features_dict = features_module.extract_features(events_sorted)

    # Steps 3-7 — under per-agent drain lock, serialized vs concurrent
    # drains for the same agent.
    lock_key = _drain_lock_key(org_id, bis_agent_id)

    async with pool.acquire() as conn:
        async with conn.transaction():
            await conn.execute("SELECT pg_advisory_xact_lock($1)", lock_key)

            # Step 3 — allocate sequence_number under the lock so two
            # near-concurrent drains for this agent get distinct numbers.
            row = await conn.fetchrow(
                """
                SELECT COALESCE(MAX(sequence_number), 0) + 1 AS next_seq
                FROM bis_signatures
                WHERE org_id = $1
                  AND bis_agent_id = $2
                  AND vocabulary_version = $3
                """,
                org_id, bis_agent_id, vocabulary_version,
            )
            next_seq = int(row["next_seq"])

            # Step 4 — build signature dict (pure-ish; vocabulary lookups
            # auto-create new keys atomically inside).
            sig_record = await signature_module.build_signature(
                pool=pool,
                org_id=org_id,
                bis_agent_id=bis_agent_id,
                env_id=env_id,
                sequence_number=next_seq,
                events=events_sorted,
                features_dict=features_dict,
                vocabulary_version=vocabulary_version,
            )

            # Step 5 — compute drift. Both calls return verdict dicts;
            # the bucket key always exists; the distance value is None
            # while bootstrapping. We stamp NULL into the column when
            # not yet computable.
            #
            # NB: drift's centroid queries read bis_signatures filtered
            # by sequence_number. Our pending row hasn't been INSERTed
            # yet, so it doesn't contribute to either centroid — drift
            # is computed against the agent's PRIOR signatures, which
            # is exactly correct: "what does the new signature drift
            # toward, relative to history".
            short_verdict = await drift_module.short_term_drift(
                pool=pool,
                org_id=org_id,
                bis_agent_id=bis_agent_id,
                vocabulary_version=vocabulary_version,
            )
            lifetime_verdict = await drift_module.lifetime_drift(
                pool=pool,
                org_id=org_id,
                bis_agent_id=bis_agent_id,
                vocabulary_version=vocabulary_version,
            )

            short_distance = (
                short_verdict["distance"] if short_verdict["available"] else None
            )
            short_bucket = short_verdict["bucket"]
            lifetime_distance = (
                lifetime_verdict["distance"] if lifetime_verdict["available"] else None
            )
            lifetime_bucket = lifetime_verdict["bucket"]

            # Step 6 — INSERT signature with drift stamped.
            # ON CONFLICT DO NOTHING handles the catchup-re-encounter case.
            inserted = await conn.fetchrow(
                """
                INSERT INTO bis_signatures (
                    signature_id, org_id, bis_agent_id, env_id,
                    sequence_number, vector, feature_summary_jsonb,
                    window_fingerprint, extractor_version,
                    signature_version, vocabulary_version,
                    event_count, low_signal,
                    short_term_drift, lifetime_drift,
                    short_term_bucket, lifetime_bucket
                ) VALUES (
                    $1, $2, $3, $4,
                    $5, $6::vector, $7::jsonb,
                    $8, $9,
                    $10, $11,
                    $12, $13,
                    $14, $15,
                    $16, $17
                )
                ON CONFLICT (signature_id) DO NOTHING
                RETURNING signature_id
                """,
                sig_record["signature_id"],
                org_id,
                bis_agent_id,
                env_id,
                next_seq,
                sig_record["vector"],
                json.dumps(sig_record["feature_summary_jsonb"]),
                sig_record["window_fingerprint"],
                sig_record["extractor_version"],
                sig_record["signature_version"],
                vocabulary_version,
                sig_record["event_count"],
                sig_record["low_signal"],
                short_distance,
                lifetime_distance,
                short_bucket,
                lifetime_bucket,
            )

            if inserted is None:
                # Deduplicated — signature already existed. This is the
                # idempotent path between real-time and catchup. No
                # evidence record needed (the original write already
                # produced one).
                existing = await conn.fetchrow(
                    """
                    SELECT signature_id, sequence_number,
                           short_term_drift, lifetime_drift,
                           short_term_bucket, lifetime_bucket, event_count
                    FROM bis_signatures
                    WHERE signature_id = $1
                    """,
                    sig_record["signature_id"],
                )
                return {
                    "signature_id": existing["signature_id"],
                    "sequence_number": int(existing["sequence_number"]),
                    "short_term_drift": (
                        float(existing["short_term_drift"])
                        if existing["short_term_drift"] is not None else None
                    ),
                    "lifetime_drift": (
                        float(existing["lifetime_drift"])
                        if existing["lifetime_drift"] is not None else None
                    ),
                    "short_term_bucket": existing["short_term_bucket"],
                    "lifetime_bucket": existing["lifetime_bucket"],
                    "event_count": int(existing["event_count"]),
                    "evidence": None,
                    "deduplicated": True,
                }

    # Step 7 — append evidence record AFTER the signature commits.
    # Two transactions (signature + evidence) by design — same rationale
    # as baseline.py: avoid lock-ordering deadlocks across modules.
    evidence = await evidence_module.append_evidence(
        pool=pool,
        org_id=org_id,
        evidence_body={
            "type": "signature_built",
            "signature_id": sig_record["signature_id"],
            "bis_agent_id": str(bis_agent_id),
            "sequence_number": next_seq,
            "vocabulary_version": vocabulary_version,
            "event_count": sig_record["event_count"],
            "low_signal": sig_record["low_signal"],
            "window_fingerprint": sig_record["window_fingerprint"],
            "short_term_drift": short_distance,
            "lifetime_drift": lifetime_distance,
            "short_term_bucket": short_bucket,
            "lifetime_bucket": lifetime_bucket,
        },
    )

    return {
        "signature_id": sig_record["signature_id"],
        "sequence_number": next_seq,
        "short_term_drift": short_distance,
        "lifetime_drift": lifetime_distance,
        "short_term_bucket": short_bucket,
        "lifetime_bucket": lifetime_bucket,
        "event_count": sig_record["event_count"],
        "evidence": evidence,
        "deduplicated": False,
    }


# ---------------------------------------------------------------------------
# A. Real-time ingest path
# ---------------------------------------------------------------------------


async def ingest_event(
    pool: asyncpg.Pool,
    org_id: str,
    env_id: str | None,
    claimed_agent_id: str,
    event_id: str,
    event_data: dict,
    first_seen_event_id: str | None = None,
    vocabulary_version: str = constants.INITIAL_VOCABULARY_VERSION,
) -> dict:
    """Real-time event ingest entry point.

    Called by the engine router POST /engine/bis/ingest, which is in
    turn called by Capture's fire-and-forget after the BigQuery write.

    Steps:
      1. Resolve agent UUID (auto-register if first sight)
      2. INSERT into bis_event_buffer (idempotent on event_id PK)
      3. Count buffered events for this agent
      4. If count >= DEFAULT_WINDOW_SIZE, drain the oldest 100 and
         build a signature from them; otherwise return without drain.

    The drain step happens inline — the same request that brings the
    buffer count to 100 also triggers the signature build. The 100th
    event takes longer than the others but stays within Capture's
    fire-and-forget budget (~100ms tail latency, well below 50ms target
    for Capture's own response which doesn't wait for ours).

    Args:
        pool:                 asyncpg pool
        org_id:               org owning the agent
        env_id:               env where the event happened (may be None)
        claimed_agent_id:     text agent identifier from Capture
        event_id:             unique event identifier (PK of bis_event_buffer)
        event_data:           the full event body (raw_payload + metadata)
        first_seen_event_id:  for new agent auto-registration (defaults to event_id)
        vocabulary_version:   vocabulary scope

    Returns:
        {
            "event_id":         <text>,
            "bis_agent_id":     <uuid str>,
            "buffer_count":     <int>,         # after this insert
            "signature_built":  <bool>,
            "signature_id":     <text|None>,   # if built
            "drained":          <int>,         # events drained
            "deduplicated":     <bool>,        # if event_id was duplicate
        }
    """
    # Step 1 — resolve UUID. Auto-registers under bis_verified=false.
    bis_agent_id, _ = await registry_module.resolve_agent_uuid(
        pool=pool,
        org_id=org_id,
        claimed_agent_id=claimed_agent_id,
        env_id=env_id,
        first_seen_event_id=first_seen_event_id or event_id,
    )

    # Step 2 — buffer insert. Dedup naturally on event_id PK.
    inserted = await pool.fetchval(
        """
        INSERT INTO bis_event_buffer
            (event_id, org_id, bis_agent_id, env_id, event_data)
        VALUES ($1, $2, $3, $4, $5::jsonb)
        ON CONFLICT (event_id) DO NOTHING
        RETURNING event_id
        """,
        event_id, org_id, bis_agent_id, env_id, json.dumps(event_data),
    )
    deduplicated = inserted is None

    # Step 3 — count buffered events for this agent.
    buffer_count = int(await pool.fetchval(
        """
        SELECT COUNT(*) FROM bis_event_buffer
        WHERE org_id = $1 AND bis_agent_id = $2
        """,
        org_id, bis_agent_id,
    ))

    # Step 4 — drain if window full.
    signature_built = False
    signature_id: str | None = None
    drained_count = 0

    if buffer_count >= constants.DEFAULT_WINDOW_SIZE:
        result = await _drain_and_build(
            pool=pool,
            org_id=org_id,
            bis_agent_id=bis_agent_id,
            env_id=env_id,
            vocabulary_version=vocabulary_version,
        )
        if result is not None:
            signature_built = not result["deduplicated"]
            signature_id = result["signature_id"]
            drained_count = result["drained"]

    return {
        "event_id": event_id,
        "bis_agent_id": str(bis_agent_id),
        "buffer_count": buffer_count,
        "signature_built": signature_built,
        "signature_id": signature_id,
        "drained": drained_count,
        "deduplicated": deduplicated,
    }


# ---------------------------------------------------------------------------
# Internal — buffer drain
# ---------------------------------------------------------------------------


async def _drain_and_build(
    pool: asyncpg.Pool,
    org_id: str,
    bis_agent_id: uuid.UUID,
    env_id: str | None,
    vocabulary_version: str,
) -> dict | None:
    """Drain the oldest WINDOW_SIZE events from the buffer for this agent
    and build a signature from them.

    Returns:
        Result dict on successful drain (with drained count and
        signature info from build_window_signature), or None if there
        weren't enough events to drain (race with concurrent drain).

    Concurrency:
        Two near-concurrent drains for the same agent can't both succeed
        because the per-agent drain advisory lock is held for the
        signature build. Buffer rows are deleted at the end of the
        signature build's transaction, so the second drainer will see
        an empty (or sub-100) buffer and return None.
    """
    # Re-check buffer count and pull oldest WINDOW_SIZE events under
    # the same connection. If another drain raced us, count may be < 100
    # by now; in that case we bail.
    async with pool.acquire() as conn:
        rows = await conn.fetch(
            """
            SELECT event_id, event_data::text AS event_data_text
            FROM bis_event_buffer
            WHERE org_id = $1 AND bis_agent_id = $2
            ORDER BY received_at ASC
            LIMIT $3
            """,
            org_id, bis_agent_id, constants.DEFAULT_WINDOW_SIZE,
        )
        if len(rows) < constants.DEFAULT_WINDOW_SIZE:
            return None

        event_ids = [r["event_id"] for r in rows]
        # Merge buffer.event_id into each event dict — signature.build_signature
        # uses event_id to compute window_fingerprint (idempotency key).
        # The event_data JSONB stored in the buffer is the agent-side payload
        # only; event_id is a separate column on bis_event_buffer.
        events = []
        for r in rows:
            ev = json.loads(r["event_data_text"])
            ev["event_id"] = r["event_id"]
            events.append(ev)

    # Build signature (its own transaction, holds drain lock).
    sig_result = await build_window_signature(
        pool=pool,
        org_id=org_id,
        bis_agent_id=bis_agent_id,
        env_id=env_id,
        events=events,
        vocabulary_version=vocabulary_version,
    )

    # Delete the drained rows. Use a separate transaction so a failure
    # to delete after the signature has committed doesn't roll back the
    # signature. If this DELETE fails, the buffer still has 100+ rows
    # and the next ingest will re-trigger the drain — but the signature
    # already committed has the same signature_id and ON CONFLICT DO
    # NOTHING absorbs the duplicate.
    await pool.execute(
        """
        DELETE FROM bis_event_buffer
        WHERE event_id = ANY($1)
        """,
        event_ids,
    )

    return {
        "signature_id": sig_result["signature_id"],
        "drained": len(rows),
        "deduplicated": sig_result["deduplicated"],
    }


# ---------------------------------------------------------------------------
# B. Catchup tick path
# ---------------------------------------------------------------------------


async def run_catchup_tick(
    pool: asyncpg.Pool,
    bq_client: Any,
    bq_project: str,
    bq_dataset: str,
    org_id: str,
    env_id: str | None,
    vocabulary_version: str = constants.INITIAL_VOCABULARY_VERSION,
    bootstrap_floor_override_ms: int | None = None,
) -> dict:
    """Catchup tick — read BigQuery agent_events forward of last
    high-water mark, buffer them, drain agents that hit window size.

    Production-grade properties:
      - Partition pruning: BQ filter uses captured_at predicate so
        BigQuery only scans relevant partitions, not the full table
      - Row cap: at most CATCHUP_MAX_EVENTS_PER_TICK per tick;
        subsequent ticks pick up where this one stopped
      - Bootstrap protection: when last_high_water_ms is 0 (fresh state),
        only look back CATCHUP_BOOTSTRAP_LOOKBACK_MINUTES instead of
        scanning all history
      - Batch buffer insert (single SQL with VALUES + ON CONFLICT)
      - Batch drain decision: group by agent, find which need draining,
        drain each in parallel-friendly fashion
      - Per-checkpoint logging so observability isn't a black box

    The deterministic signature_id collision (ON CONFLICT DO NOTHING in
    build_window_signature) means re-encountering events that were
    already turned into signatures is a no-op, preserving idempotency.

    Returns a summary dict suitable for the bis_runs table:
        {
            "events_seen":         <int>,
            "events_ingested":     <int>,  # excludes dedupes
            "signatures_built":    <int>,
            "signatures_dedup":    <int>,
            "agents_touched":      <int>,
            "high_water_advanced": <bool>,
            "previous_high_water": <int>,
            "new_high_water":      <int>,
            "row_cap_hit":         <bool>,
        }
    """
    import time as _time
    t_start = _time.time()
    logger.info(
        "[bis.tick] start org=%s env=%s vocab=%s",
        org_id, env_id, vocabulary_version,
    )

    # -----------------------------------------------------------------------
    # Step 1 — Get current high-water mark.
    # -----------------------------------------------------------------------
    hw_row = await pool.fetchrow(
        """
        SELECT last_high_water_ms FROM bis_catchup_state
        WHERE org_id = $1 AND env_id IS NOT DISTINCT FROM $2
        """,
        org_id, env_id,
    )
    previous_high_water = int(hw_row["last_high_water_ms"]) if hw_row else 0

    # -----------------------------------------------------------------------
    # Step 2 — Bootstrap protection.
    # If the high-water mark is 0 (fresh state) or extremely old, clamp
    # the lookback to N minutes so we don't scan the entire table.
    # -----------------------------------------------------------------------
    now_ms = int(_time.time() * 1000)
    if bootstrap_floor_override_ms is not None:
        # Caller-supplied floor (backfill mode). The override REPLACES the
        # high-water mark for this iteration — it does NOT max with the
        # current HWM. This allows backfill to reach back to deliberately
        # earlier timestamps than where steady-state catchup currently sits.
        # Backfill also skips the HWM write at end of tick (see Step 11)
        # so concurrent regular ticks aren't disrupted.
        effective_high_water = bootstrap_floor_override_ms
        logger.info(
            "[bis.tick] backfill mode: previous_hw=%s override=%s -> effective_hw=%s",
            previous_high_water, bootstrap_floor_override_ms, effective_high_water,
        )
    else:
        # Normal operation: protect against scanning all history when
        # high-water mark is 0 (fresh state) or extremely old.
        bootstrap_floor_ms = now_ms - (CATCHUP_BOOTSTRAP_LOOKBACK_MINUTES * 60 * 1000)
        effective_high_water = max(previous_high_water, bootstrap_floor_ms)
        if effective_high_water != previous_high_water:
            logger.info(
                "[bis.tick] bootstrap clamp: previous_hw=%s -> effective_hw=%s "
                "(lookback %d min)",
                previous_high_water, effective_high_water,
                CATCHUP_BOOTSTRAP_LOOKBACK_MINUTES,
            )

    # -----------------------------------------------------------------------
    # Step 3 — Build BQ query with PARTITION PRUNING.
    # The table is partitioned by captured_at (DAY). Adding a captured_at
    # predicate enables partition pruning so BQ only scans relevant
    # partitions. We translate the timestamp_ms filter into an equivalent
    # captured_at filter (with a 1-day buffer for clock skew).
    # -----------------------------------------------------------------------
    bq_table = f"`{bq_project}.{bq_dataset}.agent_events`"
    if env_id is None:
        query = f"""
            SELECT event_id, bis_agent_id, env_id, captured_at,
                   timestamp_ms, raw_payload, channel, event_type, tool_name
            FROM {bq_table}
            WHERE org_id = @org_id
              AND captured_at >= TIMESTAMP_SUB(
                  TIMESTAMP_MILLIS(@hw), INTERVAL 1 DAY)
              AND timestamp_ms > @hw
            ORDER BY timestamp_ms ASC
            LIMIT @row_cap
        """
        params = [
            ("org_id", "STRING", org_id),
            ("hw", "INT64", effective_high_water),
            ("row_cap", "INT64", CATCHUP_MAX_EVENTS_PER_TICK),
        ]
    else:
        query = f"""
            SELECT event_id, bis_agent_id, env_id, captured_at,
                   timestamp_ms, raw_payload, channel, event_type, tool_name
            FROM {bq_table}
            WHERE org_id = @org_id
              AND env_id = @env_id
              AND captured_at >= TIMESTAMP_SUB(
                  TIMESTAMP_MILLIS(@hw), INTERVAL 1 DAY)
              AND timestamp_ms > @hw
            ORDER BY timestamp_ms ASC
            LIMIT @row_cap
        """
        params = [
            ("org_id", "STRING", org_id),
            ("env_id", "STRING", env_id),
            ("hw", "INT64", effective_high_water),
            ("row_cap", "INT64", CATCHUP_MAX_EVENTS_PER_TICK),
        ]

    # Build job_config (defer import; fall back to None for stub clients)
    try:
        from google.cloud import bigquery as bq_lib
        job_config = bq_lib.QueryJobConfig(
            query_parameters=[
                bq_lib.ScalarQueryParameter(name, t, v) for name, t, v in params
            ]
        )
    except ImportError:
        job_config = None

    t_bq_start = _time.time()
    rows = list(bq_client.query(query, job_config=job_config).result())
    t_bq_ms = int((_time.time() - t_bq_start) * 1000)

    events_seen = len(rows)
    row_cap_hit = events_seen >= CATCHUP_MAX_EVENTS_PER_TICK

    logger.info(
        "[bis.tick] BQ scan: %d rows in %dms (cap_hit=%s)",
        events_seen, t_bq_ms, row_cap_hit,
    )

    if events_seen == 0:
        # Nothing to do. Don't even update high-water mark — leave it
        # alone in case real-time events arrive shortly after this query
        # ran but before the next tick.
        elapsed_ms = int((_time.time() - t_start) * 1000)
        logger.info("[bis.tick] no new events; complete in %dms", elapsed_ms)
        return {
            "events_seen": 0,
            "events_ingested": 0,
            "signatures_built": 0,
            "signatures_dedup": 0,
            "agents_touched": 0,
            "high_water_advanced": False,
            "previous_high_water": previous_high_water,
            "new_high_water": previous_high_water,
            "row_cap_hit": False,
        }

    # -----------------------------------------------------------------------
    # Step 4 — Resolve agent UUIDs in batch.
    # We need bis_agent_id (UUID) for each row. The agent_registry has
    # one row per (org_id, claimed_agent_id). Auto-register any new
    # claimed_agent_ids so the FK on bis_event_buffer is satisfied.
    # -----------------------------------------------------------------------
    distinct_claimed_agents = list(
        set(r["bis_agent_id"] for r in rows if r["bis_agent_id"])
    )
    env_id_map = {claimed: env_id for claimed in distinct_claimed_agents}
    agent_uuid_by_claimed, newly_registered = await registry_module.resolve_agent_uuids(
        pool=pool,
        org_id=org_id,
        claimed_agent_ids=distinct_claimed_agents,
        env_id_by_claimed_id=env_id_map,
    )
    if newly_registered:
        logger.info(
            "[bis.tick] auto-registered %d new agents: %s",
            len(newly_registered), newly_registered[:5],
        )
    t_uuid_ms = int((_time.time() - t_bq_start) * 1000) - t_bq_ms
    logger.info(
        "[bis.tick] resolved %d distinct agents in %dms",
        len(distinct_claimed_agents), t_uuid_ms,
    )

    # -----------------------------------------------------------------------
    # Step 5 — Batch insert into bis_event_buffer with ON CONFLICT.
    # One SQL statement with VALUES of N rows. Conflict on event_id PK
    # silently dedupes events the real-time path already buffered.
    # -----------------------------------------------------------------------
    t_buf_start = _time.time()
    max_timestamp_ms = effective_high_water
    buffer_rows: list[tuple] = []
    for r in rows:
        claimed = r["bis_agent_id"]
        if not claimed:
            continue  # malformed; skip
        bis_uuid = agent_uuid_by_claimed.get(claimed)
        if not bis_uuid:
            logger.warning(
                "[bis.tick] no UUID for claimed_agent_id=%r; skipping event %s",
                claimed, r["event_id"],
            )
            continue

        # Normalize raw_payload — BQ may return string, dict, or other.
        raw_payload = r["raw_payload"]
        if isinstance(raw_payload, str):
            try:
                raw_payload = json.loads(raw_payload)
            except json.JSONDecodeError:
                raw_payload = {"__raw__": raw_payload}

        event_data = {
            "channel": r["channel"],
            "event_type": r["event_type"],
            "tool_name": r["tool_name"],
            "timestamp_ms": r["timestamp_ms"],
            "raw_payload": raw_payload,
        }

        buffer_rows.append((
            r["event_id"], org_id, bis_uuid, r["env_id"],
            json.dumps(event_data),
        ))
        if r["timestamp_ms"] and r["timestamp_ms"] > max_timestamp_ms:
            max_timestamp_ms = int(r["timestamp_ms"])

    inserted_count = 0
    if buffer_rows:
        async with pool.acquire() as conn:
            inserted_count = await conn.fetchval(
                """
                WITH ins AS (
                    INSERT INTO bis_event_buffer
                        (event_id, org_id, bis_agent_id, env_id, event_data)
                    SELECT * FROM unnest(
                        $1::text[], $2::text[], $3::uuid[],
                        $4::text[], $5::jsonb[]
                    )
                    ON CONFLICT (event_id) DO NOTHING
                    RETURNING 1
                )
                SELECT COUNT(*) FROM ins
                """,
                [r[0] for r in buffer_rows],   # event_ids
                [r[1] for r in buffer_rows],   # org_ids
                [r[2] for r in buffer_rows],   # bis_agent_ids (UUIDs)
                [r[3] for r in buffer_rows],   # env_ids
                [r[4] for r in buffer_rows],   # event_data (JSON strings)
            )
    t_buf_ms = int((_time.time() - t_buf_start) * 1000)
    events_ingested = inserted_count
    logger.info(
        "[bis.tick] buffer batch: %d rows attempted, %d in buffer post-insert in %dms",
        len(buffer_rows), inserted_count, t_buf_ms,
    )

    # -----------------------------------------------------------------------
    # Step 6 — For each agent, check if buffer has WINDOW_SIZE+ events.
    # Drain & build signature for each. Run sequentially to avoid lock
    # contention — drains for different agents take different per-agent
    # advisory locks so they don't actually contend, but sequential is
    # easier to reason about and the work per agent is bounded.
    # -----------------------------------------------------------------------
    t_drain_start = _time.time()
    signatures_built = 0
    signatures_dedup = 0
    agents_drained = 0
    distinct_agent_uuids = set(agent_uuid_by_claimed.values())

    for agent_uuid in distinct_agent_uuids:
        # Cheap COUNT to decide if drain is warranted
        buf_count = int(await pool.fetchval(
            """
            SELECT COUNT(*) FROM bis_event_buffer
            WHERE org_id = $1 AND bis_agent_id = $2
            """,
            org_id, agent_uuid,
        ))
        if buf_count < constants.DEFAULT_WINDOW_SIZE:
            continue

        try:
            drain_result = await _drain_and_build(
                pool=pool,
                org_id=org_id,
                bis_agent_id=agent_uuid,
                env_id=env_id,
                vocabulary_version=vocabulary_version,
            )
            if drain_result is not None:
                agents_drained += 1
                if drain_result["deduplicated"]:
                    signatures_dedup += 1
                else:
                    signatures_built += 1
        except Exception as e:
            # One agent's drain failure shouldn't kill the whole tick.
            logger.warning(
                "[bis.tick] drain failed for agent %s: %s",
                agent_uuid, e,
            )

    t_drain_ms = int((_time.time() - t_drain_start) * 1000)
    logger.info(
        "[bis.tick] drains: %d agents drained, %d signatures built, "
        "%d dedup in %dms",
        agents_drained, signatures_built, signatures_dedup, t_drain_ms,
    )

    # -----------------------------------------------------------------------
    # Step 7 — Advance high-water mark.
    # If the row cap was hit, advance to the timestamp_ms of the last
    # event we processed (not now_ms) so the next tick picks up where
    # this one left off. If the cap was NOT hit, we know we caught up
    # to the present, so advance to max_timestamp_ms.
    # -----------------------------------------------------------------------
    high_water_advanced = max_timestamp_ms > previous_high_water
    if high_water_advanced:
        # Backfill mode does NOT persist HWM updates — it would create a
        # race with the regular Cloud Scheduler /tick that's also writing
        # this row every minute. Backfill maintains its own cursor at the
        # endpoint level.
        if bootstrap_floor_override_ms is None:
            await pool.execute(
                """
                INSERT INTO bis_catchup_state
                    (org_id, env_id, last_high_water_ms, last_tick_at)
                VALUES ($1, $2, $3, NOW())
                ON CONFLICT (org_id, env_id) DO UPDATE
                    SET last_high_water_ms = EXCLUDED.last_high_water_ms,
                        last_tick_at = EXCLUDED.last_tick_at
                """,
                org_id, env_id, max_timestamp_ms,
            )

    elapsed_ms = int((_time.time() - t_start) * 1000)
    logger.info(
        "[bis.tick] complete: %d events seen, %d ingested, %d signatures "
        "(%d dedup), high_water=%s, total %dms",
        events_seen, events_ingested, signatures_built, signatures_dedup,
        max_timestamp_ms if (high_water_advanced or bootstrap_floor_override_ms is not None) else previous_high_water,
        elapsed_ms,
    )

    return {
        "events_seen": events_seen,
        "events_ingested": events_ingested,
        "signatures_built": signatures_built,
        "signatures_dedup": signatures_dedup,
        "agents_touched": len(distinct_agent_uuids),
        "high_water_advanced": high_water_advanced,
        "previous_high_water": previous_high_water,
        "new_high_water": max_timestamp_ms if (high_water_advanced or bootstrap_floor_override_ms is not None) else previous_high_water,
        "row_cap_hit": row_cap_hit,
    }
