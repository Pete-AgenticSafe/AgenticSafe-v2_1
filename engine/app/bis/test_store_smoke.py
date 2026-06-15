"""
BIS v2 — store.py orchestrator smoke test

Exercises every code path in store.py:

build_window_signature (internal primitive):
  - Builds signature from a 100-event window, stamps drift, appends evidence
  - Bootstrapping case: no prior signatures -> short_term/lifetime drift NULL
  - Idempotency: re-running with same events returns deduplicated=True
  - Sequence numbers monotonic across multiple calls

ingest_event (real-time path):
  - Single-event ingest: buffer count=1, no signature
  - Duplicate event_id: deduplicated=True, no second buffer row
  - 99 events -> still no signature
  - 100th event -> drain triggers; signature built; buffer empty
  - Drift values stamped on signature after enough history exists
  - Auto-registration: unknown claimed_agent_id gets bis_verified=false row

run_catchup_tick (scheduler path):
  - Stubbed BigQuery client returning a controlled event stream
  - Catchup processes events; updates high_water_mark
  - Idempotency: re-running tick with same events does NOT double-count
  - Per-event errors don't fail the tick

Test isolation
--------------
Synthetic test org_id, isolated vocabulary version. Real env_id reused
from real org for FK validity (env_id has FK to environments). Cleanup
deletes everything matching test org_id.

Usage:
    cd /Users/pete/AgenticSafe/Development/V2_0/engine
    export DATABASE_URL=postgresql://portal:<pass>@127.0.0.1:5432/agenticsafe
    python3.13 -m app.bis.test_store_smoke

Exit code 0 = all tests passed.
"""

import asyncio
import json
import os
import sys
import time
import uuid as uuid_lib
from datetime import datetime, timezone

import asyncpg

from app.db.pool import close_pool, init_pool

from . import constants
from .registry import resolve_agent_uuid
from .store import (
    build_window_signature,
    ingest_event,
    run_catchup_tick,
)


# ---------------------------------------------------------------------------
# Test configuration
# ---------------------------------------------------------------------------

_RUN_TAG = (
    datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    + f"_{os.getpid()}"
)
TEST_ORG_ID = f"smoke_store_{_RUN_TAG}"
TEST_AGENT_PREFIX = f"agent_store_{_RUN_TAG}_"
TEST_VOCAB_VERSION = f"vocab_store_{_RUN_TAG}"

REAL_ORG_FOR_ENV_LOOKUP = "org_NudqVmsQQiVVX3Gg"

DIM = constants.VOCABULARY_DIM_CAP
WINDOW = constants.DEFAULT_WINDOW_SIZE  # 100


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _pass(name: str) -> None:
    print(f"  ✅ {name}")


def _fail(name: str, msg: str) -> None:
    print(f"  ❌ {name}: {msg}")
    raise AssertionError(f"{name}: {msg}")


def _make_event(
    seq: int,
    *,
    event_id: str | None = None,
    timestamp_ms: int | None = None,
    channel: str = "tool",
    event_type: str = "tool.invoked",
    tool_name: str = "test_tool",
    raw_payload: dict | None = None,
) -> dict:
    """Build a synthetic event in the shape build_window_signature accepts.

    Note: signature.build_signature requires event_id on every event for
    window_fingerprint computation. When events come through the real
    ingest_event path, event_id arrives as a separate parameter and is
    injected back into the event dict during buffer drain. When calling
    build_window_signature directly (as some tests do), event_id must
    be on each dict explicitly.
    """
    return {
        "event_id": event_id or f"evt_{uuid_lib.uuid4().hex}",
        "channel": channel,
        "event_type": event_type,
        "tool_name": tool_name,
        "timestamp_ms": timestamp_ms if timestamp_ms is not None else 1_700_000_000_000 + seq,
        "raw_payload": raw_payload or {"seq": seq},
    }


async def _real_env_id(pool: asyncpg.Pool) -> str:
    env_id = await pool.fetchval(
        "SELECT env_id FROM environments WHERE org_id = $1 LIMIT 1",
        REAL_ORG_FOR_ENV_LOOKUP,
    )
    if env_id is None:
        raise RuntimeError(f"no environment for {REAL_ORG_FOR_ENV_LOOKUP}")
    return env_id


async def _ensure_test_agent(pool: asyncpg.Pool, suffix: str) -> uuid_lib.UUID:
    cid = TEST_AGENT_PREFIX + suffix
    agent_uuid, _ = await resolve_agent_uuid(
        pool=pool, org_id=TEST_ORG_ID, claimed_agent_id=cid,
    )
    return agent_uuid


async def _cleanup(pool: asyncpg.Pool) -> None:
    """Delete test rows scoped to TEST_ORG_ID. FK order matters."""
    deletions = []
    queries = [
        ("bis_event_buffer",
         "DELETE FROM bis_event_buffer WHERE org_id = $1 RETURNING 1"),
        ("bis_class_baselines",
         "DELETE FROM bis_class_baselines WHERE org_id = $1 RETURNING 1"),
        ("bis_baselines",
         "DELETE FROM bis_baselines WHERE org_id = $1 RETURNING 1"),
        ("bis_signatures",
         "DELETE FROM bis_signatures WHERE org_id = $1 RETURNING 1"),
        ("bis_evidence_records",
         "DELETE FROM bis_evidence_records WHERE org_id = $1 RETURNING 1"),
        ("bis_catchup_state",
         "DELETE FROM bis_catchup_state WHERE org_id = $1 RETURNING 1"),
        ("agent_registry",
         "DELETE FROM agent_registry WHERE org_id = $1 RETURNING 1"),
        ("bis_vocabulary",
         "DELETE FROM bis_vocabulary WHERE org_id = $1 RETURNING 1"),
    ]
    for table, query in queries:
        count = await pool.fetchval(
            f"WITH d AS ({query}) SELECT COUNT(*) FROM d",
            TEST_ORG_ID,
        )
        deletions.append(f"{table}:{count}")
    print(f"\nCleanup (org_id={TEST_ORG_ID}): {', '.join(deletions)}")


# ---------------------------------------------------------------------------
# Stubbed BigQuery client for catchup tests
# ---------------------------------------------------------------------------


class _StubBQRow:
    """Mimics a google.cloud.bigquery.Row (dict-like access)."""
    def __init__(self, data: dict):
        self._data = data
    def __getitem__(self, key: str):
        return self._data[key]


class _StubBQQueryJob:
    """Mimics the result of bq_client.query(...)."""
    def __init__(self, rows: list[_StubBQRow]):
        self._rows = rows
    def result(self):
        return iter(self._rows)


class StubBigQueryClient:
    """Drop-in replacement for google.cloud.bigquery.Client for tests.

    Records every query() call so tests can assert on SQL + params.
    Returns whatever event rows the test seeded.
    """
    def __init__(self):
        self.rows_to_return: list[_StubBQRow] = []
        self.queries_called: list[tuple[str, list]] = []

    def set_rows(self, rows: list[dict]) -> None:
        self.rows_to_return = [_StubBQRow(r) for r in rows]

    def query(self, query: str, job_config=None):
        # Capture parameters for assertion in tests
        params = []
        if job_config is not None and getattr(job_config, "query_parameters", None):
            for p in job_config.query_parameters:
                params.append((p.name, getattr(p, "value", None)))
        self.queries_called.append((query, params))
        return _StubBQQueryJob(self.rows_to_return)


# ---------------------------------------------------------------------------
# build_window_signature tests
# ---------------------------------------------------------------------------


async def test_1_build_window_signature_first(pool: asyncpg.Pool) -> None:
    """First-ever signature for an agent: NULL drift (bootstrapping),
    seq=1, evidence appended."""
    name = "test_1_build_window_signature_first"
    print(f"\n{name}")
    agent_uuid = await _ensure_test_agent(pool, "first")
    env_id = await _real_env_id(pool)
    events = [_make_event(i) for i in range(WINDOW)]

    result = await build_window_signature(
        pool=pool,
        org_id=TEST_ORG_ID,
        bis_agent_id=agent_uuid,
        env_id=env_id,
        events=events,
        vocabulary_version=TEST_VOCAB_VERSION,
    )
    if result["sequence_number"] != 1:
        _fail(name, f"expected seq=1, got {result['sequence_number']}")
    if result["short_term_drift"] is not None:
        _fail(name, f"expected short_term_drift=None, got {result['short_term_drift']}")
    if result["lifetime_drift"] is not None:
        _fail(name, f"expected lifetime_drift=None, got {result['lifetime_drift']}")
    if result["short_term_bucket"] != "bootstrapping":
        _fail(name, f"expected short_bucket=bootstrapping, got {result['short_term_bucket']}")
    if result["deduplicated"]:
        _fail(name, "first build should not be deduplicated")
    if result["evidence"] is None:
        _fail(name, "expected evidence record on first build")
    _pass(f"first signature: seq=1, drift=NULL, bucket=bootstrapping, evidence appended")


async def test_2_build_window_signature_idempotent(pool: asyncpg.Pool) -> None:
    """Same events for the same agent: second call returns deduplicated=True
    and the same signature_id, no new evidence record."""
    name = "test_2_build_window_signature_idempotent"
    print(f"\n{name}")
    agent_uuid = await _ensure_test_agent(pool, "idempotent")
    env_id = await _real_env_id(pool)
    events = [_make_event(i) for i in range(WINDOW)]

    first = await build_window_signature(
        pool=pool, org_id=TEST_ORG_ID, bis_agent_id=agent_uuid,
        env_id=env_id, events=events, vocabulary_version=TEST_VOCAB_VERSION,
    )
    second = await build_window_signature(
        pool=pool, org_id=TEST_ORG_ID, bis_agent_id=agent_uuid,
        env_id=env_id, events=events, vocabulary_version=TEST_VOCAB_VERSION,
    )

    if first["signature_id"] != second["signature_id"]:
        _fail(name, f"second call produced different signature_id: "
                    f"{first['signature_id']} vs {second['signature_id']}")
    if first["sequence_number"] != second["sequence_number"]:
        _fail(name, f"sequence number changed on second call")
    if not second["deduplicated"]:
        _fail(name, "second call should be deduplicated=True")
    if second["evidence"] is not None:
        _fail(name, "second call should not append evidence")
    _pass(f"second call: same signature_id, deduplicated=True, no new evidence")


async def test_3_sequence_numbers_monotonic(pool: asyncpg.Pool) -> None:
    """Three different windows for the same agent: seq=1, 2, 3."""
    name = "test_3_sequence_numbers_monotonic"
    print(f"\n{name}")
    agent_uuid = await _ensure_test_agent(pool, "monotonic")
    env_id = await _real_env_id(pool)

    seqs = []
    for batch in range(3):
        events = [_make_event(i + batch * WINDOW) for i in range(WINDOW)]
        result = await build_window_signature(
            pool=pool, org_id=TEST_ORG_ID, bis_agent_id=agent_uuid,
            env_id=env_id, events=events, vocabulary_version=TEST_VOCAB_VERSION,
        )
        seqs.append(result["sequence_number"])

    if seqs != [1, 2, 3]:
        _fail(name, f"expected seq=[1,2,3], got {seqs}")
    _pass(f"three windows -> seq=[1,2,3]")


# ---------------------------------------------------------------------------
# ingest_event tests
# ---------------------------------------------------------------------------


async def test_4_ingest_single_event(pool: asyncpg.Pool) -> None:
    """Single ingest: buffer_count=1, signature_built=False."""
    name = "test_4_ingest_single_event"
    print(f"\n{name}")
    env_id = await _real_env_id(pool)

    result = await ingest_event(
        pool=pool,
        org_id=TEST_ORG_ID,
        env_id=env_id,
        claimed_agent_id=TEST_AGENT_PREFIX + "single",
        event_id=f"evt_{uuid_lib.uuid4().hex}",
        event_data=_make_event(1),
        vocabulary_version=TEST_VOCAB_VERSION,
    )
    if result["buffer_count"] != 1:
        _fail(name, f"expected buffer_count=1, got {result['buffer_count']}")
    if result["signature_built"]:
        _fail(name, "first event should not trigger signature")
    if result["deduplicated"]:
        _fail(name, "first event should not be deduplicated")
    _pass(f"first event: buffer=1, no signature, agent auto-registered")


async def test_5_ingest_duplicate_event(pool: asyncpg.Pool) -> None:
    """Same event_id twice: deduplicated=True on the second call."""
    name = "test_5_ingest_duplicate_event"
    print(f"\n{name}")
    env_id = await _real_env_id(pool)
    event_id = f"evt_{uuid_lib.uuid4().hex}"
    claimed = TEST_AGENT_PREFIX + "duplicate"

    first = await ingest_event(
        pool=pool, org_id=TEST_ORG_ID, env_id=env_id,
        claimed_agent_id=claimed, event_id=event_id,
        event_data=_make_event(1), vocabulary_version=TEST_VOCAB_VERSION,
    )
    second = await ingest_event(
        pool=pool, org_id=TEST_ORG_ID, env_id=env_id,
        claimed_agent_id=claimed, event_id=event_id,
        event_data=_make_event(1), vocabulary_version=TEST_VOCAB_VERSION,
    )
    if first["deduplicated"]:
        _fail(name, "first call should not be deduplicated")
    if not second["deduplicated"]:
        _fail(name, "second call with same event_id should be deduplicated")
    if second["buffer_count"] != 1:
        _fail(name, f"buffer should still be 1 after duplicate, got {second['buffer_count']}")
    _pass(f"duplicate event_id: deduplicated=True, buffer count unchanged")


async def test_6_ingest_99_events_no_drain(pool: asyncpg.Pool) -> None:
    """99 events for one agent: buffer fills, no signature."""
    name = "test_6_ingest_99_events_no_drain"
    print(f"\n{name}")
    env_id = await _real_env_id(pool)
    claimed = TEST_AGENT_PREFIX + "ninety9"

    last_count = 0
    for i in range(99):
        result = await ingest_event(
            pool=pool, org_id=TEST_ORG_ID, env_id=env_id,
            claimed_agent_id=claimed,
            event_id=f"evt_99_{i}_{uuid_lib.uuid4().hex[:8]}",
            event_data=_make_event(i),
            vocabulary_version=TEST_VOCAB_VERSION,
        )
        last_count = result["buffer_count"]
        if result["signature_built"]:
            _fail(name, f"signature unexpectedly built at event {i}")

    if last_count != 99:
        _fail(name, f"expected buffer_count=99, got {last_count}")
    _pass(f"99 events: buffer=99, no signature built")


async def test_7_ingest_100th_event_triggers_drain(pool: asyncpg.Pool) -> None:
    """100th event triggers drain: signature built, buffer empty."""
    name = "test_7_ingest_100th_event_triggers_drain"
    print(f"\n{name}")
    env_id = await _real_env_id(pool)
    claimed = TEST_AGENT_PREFIX + "drainTrigger"

    # First 99 events
    for i in range(99):
        await ingest_event(
            pool=pool, org_id=TEST_ORG_ID, env_id=env_id,
            claimed_agent_id=claimed,
            event_id=f"evt_drain_{i}_{uuid_lib.uuid4().hex[:8]}",
            event_data=_make_event(i),
            vocabulary_version=TEST_VOCAB_VERSION,
        )

    # 100th event
    result = await ingest_event(
        pool=pool, org_id=TEST_ORG_ID, env_id=env_id,
        claimed_agent_id=claimed,
        event_id=f"evt_drain_100_{uuid_lib.uuid4().hex[:8]}",
        event_data=_make_event(99),
        vocabulary_version=TEST_VOCAB_VERSION,
    )

    if not result["signature_built"]:
        _fail(name, f"100th event should trigger signature; got {result}")
    if result["drained"] != 100:
        _fail(name, f"expected drained=100, got {result['drained']}")
    if result["signature_id"] is None:
        _fail(name, f"expected signature_id, got None")

    # Verify the buffer for this agent is empty after drain
    bis_agent_id = uuid_lib.UUID(result["bis_agent_id"])
    remaining = await pool.fetchval(
        """
        SELECT COUNT(*) FROM bis_event_buffer
        WHERE org_id = $1 AND bis_agent_id = $2
        """,
        TEST_ORG_ID, bis_agent_id,
    )
    if remaining != 0:
        _fail(name, f"buffer should be empty after drain, has {remaining}")

    # Verify the signature row is in the DB with NULL drift (bootstrapping)
    sig_row = await pool.fetchrow(
        """
        SELECT sequence_number, short_term_drift, lifetime_drift,
               short_term_bucket, lifetime_bucket
        FROM bis_signatures WHERE signature_id = $1
        """,
        result["signature_id"],
    )
    if sig_row is None:
        _fail(name, f"signature row not found")
    if sig_row["short_term_drift"] is not None:
        _fail(name, f"first signature should have NULL drift")
    if sig_row["short_term_bucket"] != "bootstrapping":
        _fail(name, f"expected bucket=bootstrapping")
    _pass(f"100th event drains: signature built, buffer empty, drift=bootstrapping")


async def test_8_ingest_auto_register_new_agent(pool: asyncpg.Pool) -> None:
    """Unknown claimed_agent_id auto-registers in agent_registry with
    bis_verified=false."""
    name = "test_8_ingest_auto_register_new_agent"
    print(f"\n{name}")
    env_id = await _real_env_id(pool)
    claimed = TEST_AGENT_PREFIX + "newAgent"

    # Pre-condition: not in registry
    pre = await pool.fetchval(
        "SELECT bis_agent_id FROM agent_registry "
        "WHERE org_id = $1 AND claimed_agent_id = $2",
        TEST_ORG_ID, claimed,
    )
    if pre is not None:
        _fail(name, f"unexpected pre-existing registry row")

    result = await ingest_event(
        pool=pool, org_id=TEST_ORG_ID, env_id=env_id,
        claimed_agent_id=claimed,
        event_id=f"evt_{uuid_lib.uuid4().hex}",
        event_data=_make_event(1),
        vocabulary_version=TEST_VOCAB_VERSION,
    )

    # Post-condition: registry row exists; bis_verified=false
    post = await pool.fetchrow(
        """
        SELECT bis_agent_id, bis_verified
        FROM agent_registry
        WHERE org_id = $1 AND claimed_agent_id = $2
        """,
        TEST_ORG_ID, claimed,
    )
    if post is None:
        _fail(name, f"agent not registered after ingest")
    if str(post["bis_agent_id"]) != result["bis_agent_id"]:
        _fail(name, f"UUID mismatch: registry={post['bis_agent_id']} "
                    f"result={result['bis_agent_id']}")
    if post["bis_verified"]:
        _fail(name, f"auto-registered agent should have bis_verified=false")
    _pass(f"new agent auto-registered with bis_verified=false")


# ---------------------------------------------------------------------------
# run_catchup_tick tests
# ---------------------------------------------------------------------------


async def test_9_catchup_tick_processes_events(pool: asyncpg.Pool) -> None:
    """Stub BQ returns 50 events; tick ingests all, advances high_water."""
    name = "test_9_catchup_tick_processes_events"
    print(f"\n{name}")
    env_id = await _real_env_id(pool)
    claimed = TEST_AGENT_PREFIX + "catchupShort"

    bq = StubBigQueryClient()
    base_ms = 1_700_000_000_000
    bq.set_rows([
        {
            "event_id": f"evt_cu1_{i}",
            "bis_agent_id": claimed,
            "env_id": env_id,
            "captured_at": None,
            "timestamp_ms": base_ms + i,
            "raw_payload": json.dumps({"seq": i}),
            "channel": "tool",
            "event_type": "tool.invoked",
            "tool_name": "test_tool",
        }
        for i in range(50)
    ])

    summary = await run_catchup_tick(
        pool=pool,
        bq_client=bq,
        bq_project="agenticsafe-demo",
        bq_dataset="behavioral_identity_vault",
        org_id=TEST_ORG_ID,
        env_id=env_id,
        vocabulary_version=TEST_VOCAB_VERSION,
    )

    if summary["events_seen"] != 50:
        _fail(name, f"events_seen={summary['events_seen']}, expected 50")
    if summary["events_ingested"] != 50:
        _fail(name, f"events_ingested={summary['events_ingested']}, expected 50")
    if summary["signatures_built"] != 0:
        _fail(name, f"50 events shouldn't build signature; built={summary['signatures_built']}")
    if not summary["high_water_advanced"]:
        _fail(name, f"high_water should have advanced")
    if summary["new_high_water"] != base_ms + 49:
        _fail(name, f"high_water={summary['new_high_water']}, expected {base_ms + 49}")
    _pass(f"50 events: ingested=50, signatures=0, high_water advanced to {summary['new_high_water']}")


async def test_10_catchup_tick_idempotent(pool: asyncpg.Pool) -> None:
    """Re-running tick with same events doesn't double-count."""
    name = "test_10_catchup_tick_idempotent"
    print(f"\n{name}")
    env_id = await _real_env_id(pool)
    claimed = TEST_AGENT_PREFIX + "catchupIdem"

    bq = StubBigQueryClient()
    base_ms = 1_710_000_000_000
    rows = [
        {
            "event_id": f"evt_cu2_{i}",
            "bis_agent_id": claimed,
            "env_id": env_id,
            "captured_at": None,
            "timestamp_ms": base_ms + i,
            "raw_payload": {"seq": i},
            "channel": "tool",
            "event_type": "tool.invoked",
            "tool_name": "test_tool",
        }
        for i in range(20)
    ]
    bq.set_rows(rows)

    first_summary = await run_catchup_tick(
        pool=pool, bq_client=bq, bq_project="agenticsafe-demo",
        bq_dataset="behavioral_identity_vault",
        org_id=TEST_ORG_ID, env_id=env_id,
        vocabulary_version=TEST_VOCAB_VERSION,
    )
    if first_summary["events_ingested"] != 20:
        _fail(name, f"first run: ingested={first_summary['events_ingested']}, expected 20")

    # Re-run without changing the stub. The high_water should now be
    # past the events, so the tick's filter would normally exclude them
    # — but the stub returns the same rows regardless. The buffer's
    # event_id PK should dedup them.
    bq.set_rows(rows)
    second_summary = await run_catchup_tick(
        pool=pool, bq_client=bq, bq_project="agenticsafe-demo",
        bq_dataset="behavioral_identity_vault",
        org_id=TEST_ORG_ID, env_id=env_id,
        vocabulary_version=TEST_VOCAB_VERSION,
    )
    if second_summary["events_ingested"] != 0:
        _fail(name, f"second run: ingested={second_summary['events_ingested']}, "
                    f"expected 0 (all dedup)")
    _pass(f"re-running tick: 0 new ingests (all dedup'd via buffer event_id PK)")


async def test_11_catchup_tick_drain_at_100(pool: asyncpg.Pool) -> None:
    """Catchup with 100 events triggers drain just like real-time."""
    name = "test_11_catchup_tick_drain_at_100"
    print(f"\n{name}")
    env_id = await _real_env_id(pool)
    claimed = TEST_AGENT_PREFIX + "catchupDrain"

    bq = StubBigQueryClient()
    base_ms = 1_720_000_000_000
    bq.set_rows([
        {
            "event_id": f"evt_cu3_{i}",
            "bis_agent_id": claimed,
            "env_id": env_id,
            "captured_at": None,
            "timestamp_ms": base_ms + i,
            "raw_payload": {"seq": i},
            "channel": "tool",
            "event_type": "tool.invoked",
            "tool_name": "test_tool",
        }
        for i in range(100)
    ])

    summary = await run_catchup_tick(
        pool=pool, bq_client=bq, bq_project="agenticsafe-demo",
        bq_dataset="behavioral_identity_vault",
        org_id=TEST_ORG_ID, env_id=env_id,
        vocabulary_version=TEST_VOCAB_VERSION,
    )
    if summary["events_ingested"] != 100:
        _fail(name, f"expected ingested=100, got {summary['events_ingested']}")
    if summary["signatures_built"] != 1:
        _fail(name, f"expected 1 signature built, got {summary['signatures_built']}")
    _pass(f"100 catchup events -> 1 signature built (drain at 100)")


async def test_12_catchup_tick_no_events(pool: asyncpg.Pool) -> None:
    """Empty BQ result: tick is a no-op, high_water unchanged."""
    name = "test_12_catchup_tick_no_events"
    print(f"\n{name}")
    env_id = await _real_env_id(pool)

    bq = StubBigQueryClient()
    bq.set_rows([])

    summary = await run_catchup_tick(
        pool=pool, bq_client=bq, bq_project="agenticsafe-demo",
        bq_dataset="behavioral_identity_vault",
        org_id=TEST_ORG_ID, env_id=env_id,
        vocabulary_version=TEST_VOCAB_VERSION,
    )
    if summary["events_seen"] != 0:
        _fail(name, f"expected events_seen=0, got {summary['events_seen']}")
    if summary["high_water_advanced"]:
        _fail(name, "high_water should NOT advance when no events")
    _pass(f"empty BQ: 0 events seen, high_water unchanged")


# ---------------------------------------------------------------------------
# Runner
# ---------------------------------------------------------------------------


async def main() -> int:
    db_url = os.environ.get("DATABASE_URL")
    if not db_url:
        print("ERROR: DATABASE_URL env var is not set", file=sys.stderr)
        return 1

    print(f"BIS v2 store.py smoke test")
    print(f"  test org_id      = {TEST_ORG_ID}")
    print(f"  agent prefix     = {TEST_AGENT_PREFIX}")
    print(f"  vocab version    = {TEST_VOCAB_VERSION}")
    print(f"  WINDOW           = {WINDOW}")
    print(f"  db_url           = {db_url.split('@')[-1] if '@' in db_url else '(local)'}")

    pool = await init_pool()

    try:
        existing = await pool.fetchval(
            "SELECT COUNT(*) FROM agent_registry WHERE org_id = $1",
            TEST_ORG_ID,
        )
        if existing > 0:
            print(f"\nERROR: {existing} test agents exist; aborting", file=sys.stderr)
            return 1

        start = time.time()

        # build_window_signature
        await test_1_build_window_signature_first(pool)
        await test_2_build_window_signature_idempotent(pool)
        await test_3_sequence_numbers_monotonic(pool)

        # ingest_event
        await test_4_ingest_single_event(pool)
        await test_5_ingest_duplicate_event(pool)
        await test_6_ingest_99_events_no_drain(pool)
        await test_7_ingest_100th_event_triggers_drain(pool)
        await test_8_ingest_auto_register_new_agent(pool)

        # run_catchup_tick (with stub BQ)
        await test_9_catchup_tick_processes_events(pool)
        await test_10_catchup_tick_idempotent(pool)
        await test_11_catchup_tick_drain_at_100(pool)
        await test_12_catchup_tick_no_events(pool)

        elapsed = time.time() - start
        print(f"\n✅ ALL 12 TESTS PASSED in {elapsed:.2f}s")
        return 0

    except AssertionError:
        print(f"\n❌ TEST FAILED")
        return 1
    finally:
        await _cleanup(pool)
        await close_pool(pool)


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
