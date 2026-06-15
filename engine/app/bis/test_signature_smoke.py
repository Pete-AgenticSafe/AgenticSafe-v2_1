"""
BIS v2 — Signature module smoke test

Exercises every code path in signature.py:
  - compute_window_fingerprint (pure)
  - compute_signature_id (pure)
  - build_signature (orchestrator — vocabulary auto-create + vector math)
  - Full INSERT roundtrip into bis_signatures (proves pgvector serialization
    and that the dict shape matches the table schema)

Test isolation
--------------
  - Real org_id (org_NudqVmsQQiVVX3Gg)
  - Real env_id resolved at runtime from environments table
  - Auto-registered test agent (claimed_agent_id prefix bis_smoke_test_<TS>_<pid>_)
  - Isolated vocabulary_version (smoke_test_<TS>_<pid>) so vocab rows don't
    pollute the real v1 vocabulary
  - Cleanup deletes test signatures, test agents, and test vocabulary rows
    by org+prefix/version match. No real data is touched.

Usage:
    cd /Users/pete/AgenticSafe/Development/V2_0/engine
    export DATABASE_URL=postgresql://portal:<pass>@127.0.0.1:5432/agenticsafe
    python3.13 -m app.bis.test_signature_smoke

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
from .signature import (
    build_signature,
    compute_signature_id,
    compute_window_fingerprint,
)


# ---------------------------------------------------------------------------
# Test configuration
# ---------------------------------------------------------------------------

ORG_ID = "org_NudqVmsQQiVVX3Gg"

_RUN_TAG = (
    datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    + f"_{os.getpid()}"
)
TEST_AGENT_PREFIX = f"bis_smoke_test_{_RUN_TAG}_"
TEST_VOCAB_VERSION = f"smoke_test_{_RUN_TAG}"


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _pass(name: str) -> None:
    print(f"  ✅ {name}")


def _fail(name: str, msg: str) -> None:
    print(f"  ❌ {name}: {msg}")
    raise AssertionError(f"{name}: {msg}")


def _make_event(event_id: str, channel: str = "tool", ts: int = 0) -> dict:
    return {
        "event_id": event_id,
        "channel": channel,
        "event_type": "tool.invoked",
        "timestamp_ms": ts,
        "tool_name": "X",
        "raw_payload": {},
    }


async def _ensure_test_agent(pool: asyncpg.Pool, suffix: str) -> uuid_lib.UUID:
    """Auto-register a test agent and return its UUID."""
    cid = TEST_AGENT_PREFIX + suffix
    agent_uuid, _ = await resolve_agent_uuid(
        pool=pool,
        org_id=ORG_ID,
        claimed_agent_id=cid,
    )
    return agent_uuid


async def _real_env_id(pool: asyncpg.Pool) -> str:
    """Find a real env_id for this org so signatures can satisfy the FK."""
    env_id = await pool.fetchval(
        "SELECT env_id FROM environments WHERE org_id = $1 LIMIT 1",
        ORG_ID,
    )
    if env_id is None:
        raise RuntimeError(f"no environment row found for org {ORG_ID}")
    return env_id


async def _cleanup(pool: asyncpg.Pool) -> None:
    """Delete signatures, then agents, then vocabulary rows. Order matters
    because of FKs (signatures reference agents)."""
    # 1. signatures for our test agents (prefix match)
    sigs_deleted = await pool.fetchval(
        """
        WITH d AS (
            DELETE FROM bis_signatures
            WHERE org_id = $1
              AND bis_agent_id IN (
                  SELECT bis_agent_id FROM agent_registry
                  WHERE org_id = $1 AND claimed_agent_id LIKE $2
              )
            RETURNING 1
        )
        SELECT COUNT(*) FROM d
        """,
        ORG_ID,
        f"{TEST_AGENT_PREFIX}%",
    )
    # 2. agent rows
    agents_deleted = await pool.fetchval(
        """
        WITH d AS (
            DELETE FROM agent_registry
            WHERE org_id = $1 AND claimed_agent_id LIKE $2
            RETURNING 1
        )
        SELECT COUNT(*) FROM d
        """,
        ORG_ID,
        f"{TEST_AGENT_PREFIX}%",
    )
    # 3. test vocabulary rows
    vocab_deleted = await pool.fetchval(
        """
        WITH d AS (
            DELETE FROM bis_vocabulary
            WHERE org_id = $1 AND vocabulary_version = $2
            RETURNING 1
        )
        SELECT COUNT(*) FROM d
        """,
        ORG_ID,
        TEST_VOCAB_VERSION,
    )
    print(
        f"\nCleanup: {sigs_deleted} signatures, {agents_deleted} agents, "
        f"{vocab_deleted} vocab rows deleted"
    )


# ---------------------------------------------------------------------------
# Pure helper tests
# ---------------------------------------------------------------------------


def test_1_window_fingerprint_empty() -> None:
    name = "test_1_window_fingerprint_empty"
    print(f"\n{name}")
    fp = compute_window_fingerprint([])
    # sha256 of empty bytes is a fixed value
    expected = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    if fp != expected:
        _fail(name, f"empty fingerprint mismatch: got {fp}")
    _pass(f"empty events -> {fp[:16]}...")


def test_2_window_fingerprint_order_independence() -> None:
    name = "test_2_window_fingerprint_order_independence"
    print(f"\n{name}")
    events_a = [_make_event(f"evt_{i}", ts=i * 100) for i in range(5)]
    events_b = list(reversed(events_a))
    fp_a = compute_window_fingerprint(events_a)
    fp_b = compute_window_fingerprint(events_b)
    if fp_a != fp_b:
        _fail(name, f"fingerprints differ for same events different order: "
                    f"{fp_a} vs {fp_b}")
    _pass(f"same events different order -> identical fingerprint")


def test_3_window_fingerprint_changes_with_events() -> None:
    name = "test_3_window_fingerprint_changes_with_events"
    print(f"\n{name}")
    events_a = [_make_event(f"evt_{i}") for i in range(5)]
    events_b = [_make_event(f"evt_{i}") for i in range(4)]  # one fewer
    if compute_window_fingerprint(events_a) == compute_window_fingerprint(events_b):
        _fail(name, "different events produced same fingerprint")
    _pass(f"different events -> different fingerprints")


def test_4_signature_id_deterministic() -> None:
    name = "test_4_signature_id_deterministic"
    print(f"\n{name}")
    args = dict(
        org_id=ORG_ID,
        bis_agent_id=uuid_lib.UUID("11111111-1111-1111-1111-111111111111"),
        window_fingerprint="abc123",
        extractor_version="v1",
        signature_version="v1",
        vocabulary_version="v1",
    )
    sig_a = compute_signature_id(**args)
    sig_b = compute_signature_id(**args)
    if sig_a != sig_b:
        _fail(name, f"non-deterministic: {sig_a} vs {sig_b}")
    _pass(f"same inputs -> {sig_a[:16]}... (twice)")


def test_5_signature_id_changes_with_inputs() -> None:
    name = "test_5_signature_id_changes_with_inputs"
    print(f"\n{name}")
    base = dict(
        org_id=ORG_ID,
        bis_agent_id=uuid_lib.UUID("11111111-1111-1111-1111-111111111111"),
        window_fingerprint="abc123",
        extractor_version="v1",
        signature_version="v1",
        vocabulary_version="v1",
    )
    sig_base = compute_signature_id(**base)
    # Vary every input one at a time
    perturbations = [
        ("org_id", "different_org"),
        ("bis_agent_id", uuid_lib.UUID("22222222-2222-2222-2222-222222222222")),
        ("window_fingerprint", "def456"),
        ("extractor_version", "v2"),
        ("signature_version", "v2"),
        ("vocabulary_version", "v2"),
    ]
    for field, new_value in perturbations:
        modified = {**base, field: new_value}
        if compute_signature_id(**modified) == sig_base:
            _fail(name, f"changing {field} produced same signature_id")
    _pass(f"6 input fields perturbed -> all produced different ids")


# ---------------------------------------------------------------------------
# Orchestrator tests (require DB)
# ---------------------------------------------------------------------------


async def test_6_build_signature_basic_shape(pool: asyncpg.Pool) -> None:
    """build_signature returns dict with all expected keys, vector length
    is 4096 (text literal), event_count and low_signal correct."""
    name = "test_6_build_signature_basic_shape"
    print(f"\n{name}")

    agent_uuid = await _ensure_test_agent(pool, "shape")
    env_id = await _real_env_id(pool)

    events = [_make_event(f"evt_shape_{i}", ts=i * 100) for i in range(20)]
    features_dict = {
        "event_count": 20.0,
        "channel_count.tool": 20.0,
        "tool_unigram.X": 20.0,
        "cadence_p95_ms": 100.0,
        "cadence_burstiness": 0.0,
    }

    result = await build_signature(
        pool=pool,
        org_id=ORG_ID,
        bis_agent_id=agent_uuid,
        env_id=env_id,
        sequence_number=1,
        events=events,
        features_dict=features_dict,
        vocabulary_version=TEST_VOCAB_VERSION,
    )

    expected_keys = {
        "signature_id", "org_id", "bis_agent_id", "env_id", "sequence_number",
        "vector", "feature_summary_jsonb", "window_fingerprint",
        "extractor_version", "signature_version", "vocabulary_version",
        "event_count", "low_signal",
    }
    if set(result.keys()) != expected_keys:
        _fail(name, f"key mismatch: missing={expected_keys - set(result.keys())} "
                    f"extra={set(result.keys()) - expected_keys}")
    if result["event_count"] != 20:
        _fail(name, f"event_count: expected 20, got {result['event_count']}")
    if not result["low_signal"]:
        _fail(name, f"low_signal: expected True (20 < {constants.LOW_SIGNAL_THRESHOLD}), got False")
    if not result["vector"].startswith("[") or not result["vector"].endswith("]"):
        _fail(name, f"vector not in pgvector text literal format")
    # Count commas to verify dimension
    vector_dim = result["vector"].count(",") + 1
    if vector_dim != constants.VOCABULARY_DIM_CAP:
        _fail(name, f"vector dim mismatch: expected {constants.VOCABULARY_DIM_CAP}, "
                    f"got {vector_dim}")
    _pass(f"all keys present, dim={vector_dim}, low_signal=True for 20 events")


async def test_7_build_signature_determinism(pool: asyncpg.Pool) -> None:
    """Running build_signature twice with identical inputs produces
    byte-identical signature_id, vector, feature_summary_jsonb."""
    name = "test_7_build_signature_determinism"
    print(f"\n{name}")

    agent_uuid = await _ensure_test_agent(pool, "determinism")
    env_id = await _real_env_id(pool)

    events = [_make_event(f"evt_det_{i}", ts=i * 50) for i in range(150)]
    features_dict = {
        "event_count": 150.0,
        "channel_count.tool": 150.0,
        "tool_unigram.A": 50.0,
        "tool_unigram.B": 30.0,
        "tool_bigram.A|B": 25.0,
        "cadence_mean_ms": 50.0,
        "cadence_p95_ms": 100.0,
        "cadence_burstiness": -0.382,
        "llm_calls": 0.0,
    }

    result_a = await build_signature(
        pool=pool, org_id=ORG_ID, bis_agent_id=agent_uuid, env_id=env_id,
        sequence_number=1, events=events, features_dict=features_dict,
        vocabulary_version=TEST_VOCAB_VERSION,
    )
    result_b = await build_signature(
        pool=pool, org_id=ORG_ID, bis_agent_id=agent_uuid, env_id=env_id,
        sequence_number=1, events=events, features_dict=features_dict,
        vocabulary_version=TEST_VOCAB_VERSION,
    )

    if result_a["signature_id"] != result_b["signature_id"]:
        _fail(name, f"signature_id differs: {result_a['signature_id']} vs "
                    f"{result_b['signature_id']}")
    if result_a["vector"] != result_b["vector"]:
        _fail(name, "vector text differs between runs")
    if result_a["feature_summary_jsonb"] != result_b["feature_summary_jsonb"]:
        _fail(name, "feature_summary_jsonb differs between runs")
    if result_a["window_fingerprint"] != result_b["window_fingerprint"]:
        _fail(name, "window_fingerprint differs between runs")
    _pass(f"two runs over 150 events -> byte-identical "
          f"signature_id={result_a['signature_id'][:16]}...")


async def test_8_l2_norm_after_normalize(pool: asyncpg.Pool) -> None:
    """After L2 normalization the vector's L2 norm is ~1.0 (within 6dp
    rounding tolerance). All-zero vector stays at zero (no division)."""
    name = "test_8_l2_norm_after_normalize"
    print(f"\n{name}")

    agent_uuid = await _ensure_test_agent(pool, "l2norm")
    env_id = await _real_env_id(pool)

    events = [_make_event(f"evt_l2_{i}") for i in range(150)]
    features_dict = {
        "event_count": 150.0,
        "tool_unigram.A": 50.0,
        "tool_unigram.B": 30.0,
        "tool_unigram.C": 20.0,
    }

    result = await build_signature(
        pool=pool, org_id=ORG_ID, bis_agent_id=agent_uuid, env_id=env_id,
        sequence_number=1, events=events, features_dict=features_dict,
        vocabulary_version=TEST_VOCAB_VERSION,
    )

    # Parse the pgvector text literal back into floats
    vec_text = result["vector"][1:-1]  # strip brackets
    floats = [float(x) for x in vec_text.split(",")]
    norm_squared = sum(v * v for v in floats)
    norm = norm_squared ** 0.5
    # After 6dp rounding, the norm won't be exactly 1.0; allow ±1e-3 tolerance
    if abs(norm - 1.0) > 1e-3:
        _fail(name, f"L2 norm should be ~1.0, got {norm}")

    # Check all-zero case: empty features dict -> all-zero vector, norm=0
    result_zero = await build_signature(
        pool=pool, org_id=ORG_ID, bis_agent_id=agent_uuid, env_id=env_id,
        sequence_number=2, events=events, features_dict={},
        vocabulary_version=TEST_VOCAB_VERSION,
    )
    vec_text_zero = result_zero["vector"][1:-1]
    floats_zero = [float(x) for x in vec_text_zero.split(",")]
    if any(v != 0.0 for v in floats_zero):
        _fail(name, "empty features should produce all-zero vector")
    _pass(f"populated vector L2 norm={norm:.6f}, empty -> all zeros")


async def test_9_burstiness_not_log_scaled(pool: asyncpg.Pool) -> None:
    """cadence_burstiness should be stored raw (after L2 normalize),
    not log-scaled. Negative values must survive."""
    name = "test_9_burstiness_not_log_scaled"
    print(f"\n{name}")

    agent_uuid = await _ensure_test_agent(pool, "burstiness")
    env_id = await _real_env_id(pool)

    # ONLY emit cadence_burstiness so we can inspect that single dimension.
    # If it's the only key, after L2 norm the vector is just [-1, 0, ...] -> 1.
    # Negative input must produce a negative vector value.
    events = [_make_event(f"evt_bst_{i}") for i in range(150)]
    features_dict = {"cadence_burstiness": -0.5}

    result = await build_signature(
        pool=pool, org_id=ORG_ID, bis_agent_id=agent_uuid, env_id=env_id,
        sequence_number=1, events=events, features_dict=features_dict,
        vocabulary_version=TEST_VOCAB_VERSION,
    )

    floats = [float(x) for x in result["vector"][1:-1].split(",")]
    nonzero = [v for v in floats if v != 0.0]
    # Single-key vector after L2 norm -> the one nonzero value is sign(input)
    if len(nonzero) != 1:
        _fail(name, f"expected 1 nonzero element, got {len(nonzero)}")
    if nonzero[0] >= 0:
        _fail(name, f"negative input -> positive vector value ({nonzero[0]}); "
                    f"burstiness was incorrectly log-scaled")
    if abs(nonzero[0] + 1.0) > 1e-3:
        _fail(name, f"expected -1.0 after L2 norm (sign preservation), "
                    f"got {nonzero[0]}")
    _pass(f"burstiness={-0.5} -> single nonzero={nonzero[0]:.6f} "
          f"(sign preserved, not log-scaled)")


async def test_10_vocabulary_auto_create(pool: asyncpg.Pool) -> None:
    """Feature keys absent from vocabulary before build_signature are
    present after."""
    name = "test_10_vocabulary_auto_create"
    print(f"\n{name}")

    agent_uuid = await _ensure_test_agent(pool, "vocab_create")
    env_id = await _real_env_id(pool)

    fresh_keys = ["fresh_key_alpha", "fresh_key_beta", "fresh_key_gamma"]
    # Confirm none exist yet in the test vocabulary version
    pre_count = await pool.fetchval(
        """
        SELECT COUNT(*) FROM bis_vocabulary
        WHERE org_id = $1 AND vocabulary_version = $2
          AND feature_key = ANY($3::text[])
        """,
        ORG_ID, TEST_VOCAB_VERSION, fresh_keys,
    )
    if pre_count != 0:
        _fail(name, f"expected 0 fresh keys before build, got {pre_count}")

    events = [_make_event(f"evt_vc_{i}") for i in range(150)]
    features_dict = {k: float(i + 1) for i, k in enumerate(fresh_keys)}

    await build_signature(
        pool=pool, org_id=ORG_ID, bis_agent_id=agent_uuid, env_id=env_id,
        sequence_number=1, events=events, features_dict=features_dict,
        vocabulary_version=TEST_VOCAB_VERSION,
    )

    post_count = await pool.fetchval(
        """
        SELECT COUNT(*) FROM bis_vocabulary
        WHERE org_id = $1 AND vocabulary_version = $2
          AND feature_key = ANY($3::text[])
        """,
        ORG_ID, TEST_VOCAB_VERSION, fresh_keys,
    )
    if post_count != 3:
        _fail(name, f"expected 3 fresh keys after build, got {post_count}")
    _pass(f"3 fresh keys absent before -> all 3 present after build")


async def test_11_low_signal_flag_threshold(pool: asyncpg.Pool) -> None:
    """low_signal=True when event_count < threshold, False when ≥."""
    name = "test_11_low_signal_flag_threshold"
    print(f"\n{name}")

    agent_uuid = await _ensure_test_agent(pool, "low_signal")
    env_id = await _real_env_id(pool)
    threshold = constants.LOW_SIGNAL_THRESHOLD

    # Below threshold
    events_low = [_make_event(f"evt_lo_{i}") for i in range(threshold - 1)]
    result_low = await build_signature(
        pool=pool, org_id=ORG_ID, bis_agent_id=agent_uuid, env_id=env_id,
        sequence_number=10, events=events_low,
        features_dict={"event_count": float(threshold - 1)},
        vocabulary_version=TEST_VOCAB_VERSION,
    )
    if not result_low["low_signal"]:
        _fail(name, f"event_count={threshold - 1} should be low_signal=True")

    # Exactly at threshold
    events_at = [_make_event(f"evt_at_{i}") for i in range(threshold)]
    result_at = await build_signature(
        pool=pool, org_id=ORG_ID, bis_agent_id=agent_uuid, env_id=env_id,
        sequence_number=11, events=events_at,
        features_dict={"event_count": float(threshold)},
        vocabulary_version=TEST_VOCAB_VERSION,
    )
    if result_at["low_signal"]:
        _fail(name, f"event_count={threshold} should be low_signal=False")
    _pass(f"low_signal: True at {threshold-1} events, False at {threshold}")


async def test_12_signature_id_consistency_with_helper(pool: asyncpg.Pool) -> None:
    """The signature_id returned by build_signature matches the standalone
    compute_signature_id() called with the same inputs."""
    name = "test_12_signature_id_consistency_with_helper"
    print(f"\n{name}")

    agent_uuid = await _ensure_test_agent(pool, "consistency")
    env_id = await _real_env_id(pool)

    events = [_make_event(f"evt_cs_{i}") for i in range(20)]
    features_dict = {"event_count": 20.0, "tool_unigram.X": 20.0}

    result = await build_signature(
        pool=pool, org_id=ORG_ID, bis_agent_id=agent_uuid, env_id=env_id,
        sequence_number=1, events=events, features_dict=features_dict,
        vocabulary_version=TEST_VOCAB_VERSION,
    )

    standalone_sig = compute_signature_id(
        org_id=ORG_ID,
        bis_agent_id=agent_uuid,
        window_fingerprint=result["window_fingerprint"],
        extractor_version=constants.EXTRACTOR_VERSION,
        signature_version=constants.SIGNATURE_VERSION,
        vocabulary_version=TEST_VOCAB_VERSION,
    )
    if result["signature_id"] != standalone_sig:
        _fail(name, f"build_signature id {result['signature_id']} differs from "
                    f"standalone {standalone_sig}")
    _pass(f"build_signature output matches standalone helper")


async def test_13_insert_roundtrip(pool: asyncpg.Pool) -> None:
    """The dict returned by build_signature can be INSERTed into
    bis_signatures, and reading it back returns the same vector + summary."""
    name = "test_13_insert_roundtrip"
    print(f"\n{name}")

    agent_uuid = await _ensure_test_agent(pool, "roundtrip")
    env_id = await _real_env_id(pool)

    events = [_make_event(f"evt_rt_{i}", ts=i * 100) for i in range(150)]
    features_dict = {
        "event_count": 150.0,
        "tool_unigram.alpha": 60.0,
        "tool_unigram.beta": 40.0,
        "tool_unigram.gamma": 30.0,
        "channel_count.tool": 150.0,
        "cadence_p95_ms": 100.0,
        "cadence_burstiness": 0.05,
    }

    sig = await build_signature(
        pool=pool, org_id=ORG_ID, bis_agent_id=agent_uuid, env_id=env_id,
        sequence_number=1, events=events, features_dict=features_dict,
        vocabulary_version=TEST_VOCAB_VERSION,
    )

    # INSERT into bis_signatures using the dict directly. pgvector accepts
    # the text literal we built. JSONB column accepts the JSON string.
    await pool.execute(
        """
        INSERT INTO bis_signatures (
            signature_id, org_id, bis_agent_id, env_id, sequence_number,
            vector, feature_summary_jsonb, window_fingerprint,
            extractor_version, signature_version, vocabulary_version,
            event_count, low_signal
        ) VALUES (
            $1, $2, $3, $4, $5,
            $6::vector, $7::jsonb, $8,
            $9, $10, $11,
            $12, $13
        )
        """,
        sig["signature_id"], sig["org_id"], sig["bis_agent_id"], sig["env_id"],
        sig["sequence_number"],
        sig["vector"], sig["feature_summary_jsonb"], sig["window_fingerprint"],
        sig["extractor_version"], sig["signature_version"], sig["vocabulary_version"],
        sig["event_count"], sig["low_signal"],
    )

    # Read it back
    row = await pool.fetchrow(
        """
        SELECT signature_id, org_id, bis_agent_id, env_id, sequence_number,
               vector::text AS vector_text, feature_summary_jsonb::text AS feat_text,
               window_fingerprint, extractor_version, signature_version,
               vocabulary_version, event_count, low_signal
        FROM bis_signatures
        WHERE signature_id = $1
        """,
        sig["signature_id"],
    )
    if row is None:
        _fail(name, f"row not found after insert")

    # Identity columns must match exactly
    if row["signature_id"] != sig["signature_id"]:
        _fail(name, f"signature_id mismatch")
    if row["bis_agent_id"] != sig["bis_agent_id"]:
        _fail(name, f"bis_agent_id mismatch")
    if row["window_fingerprint"] != sig["window_fingerprint"]:
        _fail(name, f"window_fingerprint mismatch")
    if row["event_count"] != sig["event_count"]:
        _fail(name, f"event_count mismatch")
    if row["low_signal"] != sig["low_signal"]:
        _fail(name, f"low_signal mismatch")

    # Vector roundtrip — pgvector::text format may differ from our literal
    # in trailing zeros / brackets, so we parse and compare as floats.
    sent_floats = [float(x) for x in sig["vector"][1:-1].split(",")]
    read_floats = [float(x) for x in row["vector_text"][1:-1].split(",")]
    if len(sent_floats) != len(read_floats):
        _fail(name, f"vector length mismatch: sent {len(sent_floats)}, "
                    f"read {len(read_floats)}")
    # Within FLOAT_DECIMALS-precision tolerance
    tol = 10 ** -(constants.FINGERPRINT_FLOAT_DECIMALS - 1)
    max_diff = max(abs(a - b) for a, b in zip(sent_floats, read_floats))
    if max_diff > tol:
        _fail(name, f"vector content drift: max_diff={max_diff} > tol={tol}")

    # Feature summary JSONB roundtrip — parse both and compare
    sent_summary = json.loads(sig["feature_summary_jsonb"])
    read_summary = json.loads(row["feat_text"])
    if sent_summary != read_summary:
        _fail(name, f"feature_summary_jsonb content mismatch")
    _pass(f"INSERT + read back OK: vector max_diff={max_diff:.2e}, "
          f"summary keys={len(read_summary)}")


# ---------------------------------------------------------------------------
# Runner
# ---------------------------------------------------------------------------


async def main() -> int:
    db_url = os.environ.get("DATABASE_URL")
    if not db_url:
        print("ERROR: DATABASE_URL env var is not set", file=sys.stderr)
        return 1

    print(f"BIS v2 signature.py smoke test")
    print(f"  org_id           = {ORG_ID}")
    print(f"  agent prefix     = {TEST_AGENT_PREFIX}")
    print(f"  vocab version    = {TEST_VOCAB_VERSION}")
    print(f"  db_url           = {db_url.split('@')[-1] if '@' in db_url else '(local)'}")

    # Pure tests run before any DB connection
    try:
        test_1_window_fingerprint_empty()
        test_2_window_fingerprint_order_independence()
        test_3_window_fingerprint_changes_with_events()
        test_4_signature_id_deterministic()
        test_5_signature_id_changes_with_inputs()
    except AssertionError:
        print("\n❌ PURE TEST FAILED")
        return 1

    pool = await init_pool()

    try:
        # Sanity check — no test data should pre-exist
        existing_agents = await pool.fetchval(
            "SELECT COUNT(*) FROM agent_registry "
            "WHERE org_id = $1 AND claimed_agent_id LIKE $2",
            ORG_ID, f"{TEST_AGENT_PREFIX}%",
        )
        if existing_agents > 0:
            print(f"\nERROR: {existing_agents} agents already exist with prefix; "
                  f"aborting", file=sys.stderr)
            return 1

        start = time.time()
        await test_6_build_signature_basic_shape(pool)
        await test_7_build_signature_determinism(pool)
        await test_8_l2_norm_after_normalize(pool)
        await test_9_burstiness_not_log_scaled(pool)
        await test_10_vocabulary_auto_create(pool)
        await test_11_low_signal_flag_threshold(pool)
        await test_12_signature_id_consistency_with_helper(pool)
        await test_13_insert_roundtrip(pool)
        elapsed = time.time() - start

        print(f"\n✅ ALL 13 TESTS PASSED in {elapsed:.2f}s")
        return 0

    except AssertionError:
        print(f"\n❌ TEST FAILED")
        return 1
    finally:
        await _cleanup(pool)
        await close_pool(pool)


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
