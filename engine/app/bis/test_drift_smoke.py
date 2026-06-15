"""
BIS v2 — Drift module smoke test

Exercises every code path in drift.py:
  - Pure helpers (cosine_distance, attribute_drift, bucket_for_distance)
  - short_term_drift orchestrator (DB-backed)
  - lifetime_drift orchestrator (DB-backed)
  - mid_term_drift orchestrator (DB-backed)
  - Bootstrapping (insufficient signatures) cases for each mode

Test isolation
--------------
  - Real org_id (org_NudqVmsQQiVVX3Gg)
  - Real env_id resolved at runtime
  - Auto-registered test agent (claimed_agent_id prefix bis_smoke_test_<TS>_<pid>_)
  - Isolated vocabulary_version per run (smoke_test_<TS>_<pid>) so test
    vocabulary doesn't pollute real v1 vocabulary
  - Synthetic signatures inserted directly via the same vector text-literal
    format build_signature would produce (we don't go through build_signature
    here — we control the vectors precisely so we can verify drift math).
  - Cleanup deletes signatures + agents + test vocabulary rows in FK order

Usage:
    cd /Users/pete/AgenticSafe/Development/V2_0/engine
    export DATABASE_URL=postgresql://portal:<pass>@127.0.0.1:5432/agenticsafe
    python3.13 -m app.bis.test_drift_smoke

Exit code 0 = all tests passed.
"""

import asyncio
import math
import os
import sys
import time
import uuid as uuid_lib
from datetime import datetime, timezone

import asyncpg

from app.db.pool import close_pool, init_pool

from . import constants
from .drift import (
    _renormalize,                     # noqa: PLC2701 — testing internal helper
    attribute_drift,
    bucket_for_distance,
    cosine_distance,
    lifetime_drift,
    mid_term_drift,
    short_term_drift,
)
from .registry import resolve_agent_uuid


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

DIM = constants.VOCABULARY_DIM_CAP  # 4096


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _pass(name: str) -> None:
    print(f"  ✅ {name}")


def _fail(name: str, msg: str) -> None:
    print(f"  ❌ {name}: {msg}")
    raise AssertionError(f"{name}: {msg}")


def _vector_to_pgvector_literal(vector: list[float]) -> str:
    """Match signature.py's serialization format."""
    fmt = f".{constants.FINGERPRINT_FLOAT_DECIMALS}f"
    return "[" + ",".join(format(v, fmt) for v in vector) + "]"


def _make_unit_vector_at(index: int, value: float = 1.0) -> list[float]:
    """Create a 4096-dim vector with all zeros except `value` at `index`."""
    v = [0.0] * DIM
    v[index] = value
    return v


def _make_blended_vector(weight_a: float, idx_a: int,
                         weight_b: float, idx_b: int) -> list[float]:
    """Two-dimension non-zero vector at idx_a and idx_b. Will be L2-
    normalized before insertion."""
    v = [0.0] * DIM
    v[idx_a] = weight_a
    v[idx_b] = weight_b
    norm = math.sqrt(sum(x * x for x in v))
    if norm > 0:
        v = [x / norm for x in v]
    return [round(x, constants.FINGERPRINT_FLOAT_DECIMALS) for x in v]


async def _ensure_test_agent(pool: asyncpg.Pool, suffix: str) -> uuid_lib.UUID:
    cid = TEST_AGENT_PREFIX + suffix
    agent_uuid, _ = await resolve_agent_uuid(
        pool=pool, org_id=ORG_ID, claimed_agent_id=cid,
    )
    return agent_uuid


async def _real_env_id(pool: asyncpg.Pool) -> str:
    env_id = await pool.fetchval(
        "SELECT env_id FROM environments WHERE org_id = $1 LIMIT 1",
        ORG_ID,
    )
    if env_id is None:
        raise RuntimeError(f"no environment row found for org {ORG_ID}")
    return env_id


async def _ensure_test_vocab_keys(
    pool: asyncpg.Pool,
    keys_with_indices: list[tuple[str, int]],
) -> None:
    """Insert vocabulary rows directly so attribute_drift can map indices
    back to names. Bypasses vocabulary.py because we want exact control
    over which (index, key) pairs exist for the test."""
    rows = [
        (ORG_ID, key, idx, TEST_VOCAB_VERSION)
        for key, idx in keys_with_indices
    ]
    await pool.executemany(
        """
        INSERT INTO bis_vocabulary
            (org_id, feature_key, feature_index, vocabulary_version)
        VALUES ($1, $2, $3, $4)
        ON CONFLICT DO NOTHING
        """,
        rows,
    )


async def _insert_signature(
    pool: asyncpg.Pool,
    bis_agent_id: uuid_lib.UUID,
    env_id: str,
    sequence_number: int,
    vector: list[float],
) -> None:
    """Insert a synthetic signature row directly. Tests have full control
    over the vector contents."""
    sig_id = f"smoke_sig_{bis_agent_id}_{sequence_number}_{uuid_lib.uuid4().hex[:8]}"
    await pool.execute(
        """
        INSERT INTO bis_signatures (
            signature_id, org_id, bis_agent_id, env_id, sequence_number,
            vector, feature_summary_jsonb, window_fingerprint,
            extractor_version, signature_version, vocabulary_version,
            event_count, low_signal
        ) VALUES (
            $1, $2, $3, $4, $5,
            $6::vector, '{}'::jsonb, $7,
            'v1', 'v1', $8,
            100, FALSE
        )
        """,
        sig_id,
        ORG_ID,
        bis_agent_id,
        env_id,
        sequence_number,
        _vector_to_pgvector_literal(vector),
        f"smoke_wf_{bis_agent_id}_{sequence_number}",
        TEST_VOCAB_VERSION,
    )


async def _cleanup(pool: asyncpg.Pool) -> None:
    """Delete signatures, then agents, then vocabulary rows."""
    sigs = await pool.fetchval(
        """
        WITH d AS (
            DELETE FROM bis_signatures
            WHERE org_id = $1
              AND vocabulary_version = $2
            RETURNING 1
        )
        SELECT COUNT(*) FROM d
        """,
        ORG_ID, TEST_VOCAB_VERSION,
    )
    agents = await pool.fetchval(
        """
        WITH d AS (
            DELETE FROM agent_registry
            WHERE org_id = $1 AND claimed_agent_id LIKE $2
            RETURNING 1
        )
        SELECT COUNT(*) FROM d
        """,
        ORG_ID, f"{TEST_AGENT_PREFIX}%",
    )
    vocab = await pool.fetchval(
        """
        WITH d AS (
            DELETE FROM bis_vocabulary
            WHERE org_id = $1 AND vocabulary_version = $2
            RETURNING 1
        )
        SELECT COUNT(*) FROM d
        """,
        ORG_ID, TEST_VOCAB_VERSION,
    )
    print(
        f"\nCleanup: {sigs} signatures, {agents} agents, "
        f"{vocab} vocab rows deleted"
    )


# ---------------------------------------------------------------------------
# Pure helper tests (no DB)
# ---------------------------------------------------------------------------


def test_1_cosine_identical() -> None:
    name = "test_1_cosine_identical"
    print(f"\n{name}")
    a = _make_unit_vector_at(5)
    d = cosine_distance(a, a)
    if d is None or abs(d) > 1e-6:
        _fail(name, f"identical vectors should give distance 0, got {d}")
    _pass(f"identical vectors -> distance ≈ 0 ({d})")


def test_2_cosine_orthogonal() -> None:
    name = "test_2_cosine_orthogonal"
    print(f"\n{name}")
    a = _make_unit_vector_at(5)
    b = _make_unit_vector_at(10)
    d = cosine_distance(a, b)
    if d is None or abs(d - 1.0) > 1e-6:
        _fail(name, f"orthogonal vectors should give distance 1, got {d}")
    _pass(f"orthogonal vectors -> distance ≈ 1 ({d})")


def test_3_cosine_zero_vector() -> None:
    name = "test_3_cosine_zero_vector"
    print(f"\n{name}")
    a = [0.0] * DIM
    b = _make_unit_vector_at(5)
    d = cosine_distance(a, b)
    if d is not None:
        _fail(name, f"zero vector should give None, got {d}")
    _pass(f"zero vector -> None (undefined)")


def test_4_cosine_length_mismatch() -> None:
    name = "test_4_cosine_length_mismatch"
    print(f"\n{name}")
    try:
        cosine_distance([1.0, 0.0], [1.0, 0.0, 0.0])
        _fail(name, "expected ValueError for length mismatch")
    except ValueError:
        _pass(f"length mismatch -> ValueError")


def test_5_attribute_drift_basic() -> None:
    name = "test_5_attribute_drift_basic"
    print(f"\n{name}")
    early = [1.0, 0.0, 0.0, 0.0]
    late = [0.0, 1.0, 0.0, 0.0]
    keys = {0: "a", 1: "b", 2: "c", 3: "d"}
    result = attribute_drift(early, late, keys, top_n=4)
    # Squared diffs: a=1, b=1, c=0, d=0. total=2. shares: 0.5, 0.5, 0, 0.
    # Result should contain only a and b (zero-contribution dims excluded).
    if len(result) != 2:
        _fail(name, f"expected 2 contributing features, got {len(result)}")
    keys_returned = {r["feature_key"] for r in result}
    if keys_returned != {"a", "b"}:
        _fail(name, f"expected keys a,b; got {keys_returned}")
    if abs(result[0]["share"] - 0.5) > 1e-6:
        _fail(name, f"expected share 0.5, got {result[0]['share']}")
    _pass(f"attribute_drift returns top-2 with shares 0.5/0.5")


def test_6_attribute_drift_zero_diff() -> None:
    name = "test_6_attribute_drift_zero_diff"
    print(f"\n{name}")
    early = [1.0, 0.0, 0.0]
    late = [1.0, 0.0, 0.0]
    keys = {0: "a", 1: "b", 2: "c"}
    result = attribute_drift(early, late, keys, top_n=10)
    if result != []:
        _fail(name, f"expected empty list for identical vectors, got {result}")
    _pass(f"identical vectors -> empty attribution list")


def test_7_bucket_thresholds() -> None:
    name = "test_7_bucket_thresholds"
    print(f"\n{name}")
    if bucket_for_distance(0.05) != "healthy":
        _fail(name, "0.05 should be healthy")
    if bucket_for_distance(0.10) != "warning":
        _fail(name, "0.10 (boundary) should be warning")
    if bucket_for_distance(0.20) != "warning":
        _fail(name, "0.20 should be warning")
    if bucket_for_distance(0.25) != "high":
        _fail(name, "0.25 (boundary) should be high")
    if bucket_for_distance(0.50) != "high":
        _fail(name, "0.50 should be high")
    if bucket_for_distance(None) != "bootstrapping":
        _fail(name, "None should be bootstrapping")
    _pass(f"buckets: 0.05=healthy, 0.10=warning, 0.25=high, None=bootstrapping")


def test_8_renormalize() -> None:
    name = "test_8_renormalize"
    print(f"\n{name}")
    v = [3.0, 4.0]  # norm = 5
    rn = _renormalize(v)
    norm = math.sqrt(sum(x * x for x in rn))
    if abs(norm - 1.0) > 1e-9:
        _fail(name, f"renormalized vector should have norm 1, got {norm}")
    # Zero vector -> unchanged
    z = [0.0, 0.0]
    if _renormalize(z) != z:
        _fail(name, "zero vector should be unchanged by renormalize")
    _pass(f"[3,4] -> norm 1; zero vector unchanged")


# ---------------------------------------------------------------------------
# DB-backed orchestrator tests
# ---------------------------------------------------------------------------


async def test_9_short_term_bootstrapping(pool: asyncpg.Pool) -> None:
    """Agent with < 2*K_SHORT signatures returns available=False with
    bootstrapping bucket."""
    name = "test_9_short_term_bootstrapping"
    print(f"\n{name}")

    agent_uuid = await _ensure_test_agent(pool, "shortbootstrap")
    env_id = await _real_env_id(pool)

    # Insert only 5 signatures (need 20 for short-term)
    for seq in range(1, 6):
        v = _make_unit_vector_at(0)
        await _insert_signature(pool, agent_uuid, env_id, seq, v)

    verdict = await short_term_drift(
        pool, ORG_ID, agent_uuid, vocabulary_version=TEST_VOCAB_VERSION,
    )
    if verdict["available"]:
        _fail(name, f"expected available=False, got {verdict}")
    if verdict["bucket"] != "bootstrapping":
        _fail(name, f"expected bucket=bootstrapping, got {verdict['bucket']}")
    if "needs 20" not in verdict["reason"]:
        _fail(name, f"expected 'needs 20' in reason, got {verdict['reason']}")
    _pass(f"5 signatures -> bootstrapping ({verdict['reason']})")


async def test_10_short_term_no_drift(pool: asyncpg.Pool) -> None:
    """20 identical signatures -> short-term drift should be ~0
    (healthy bucket)."""
    name = "test_10_short_term_no_drift"
    print(f"\n{name}")

    agent_uuid = await _ensure_test_agent(pool, "shortzero")
    env_id = await _real_env_id(pool)

    # All 20 signatures identical (the same unit vector)
    v = _make_unit_vector_at(7)
    for seq in range(1, 21):
        await _insert_signature(pool, agent_uuid, env_id, seq, v)

    verdict = await short_term_drift(
        pool, ORG_ID, agent_uuid, vocabulary_version=TEST_VOCAB_VERSION,
    )
    if not verdict["available"]:
        _fail(name, f"expected available=True, got {verdict}")
    if verdict["distance"] > 0.001:
        _fail(name, f"expected distance ≈ 0, got {verdict['distance']}")
    if verdict["bucket"] != "healthy":
        _fail(name, f"expected bucket=healthy, got {verdict['bucket']}")
    if verdict["sample_size"] != constants.K_SHORT:
        _fail(name, f"expected sample_size={constants.K_SHORT}, "
                    f"got {verdict['sample_size']}")
    _pass(f"20 identical sigs -> distance={verdict['distance']}, "
          f"bucket=healthy, sample_size={verdict['sample_size']}")


async def test_11_short_term_high_drift(pool: asyncpg.Pool) -> None:
    """Sigs 1-10 at index 0, sigs 11-20 at index 1 (orthogonal) ->
    distance ≈ 1, bucket=high."""
    name = "test_11_short_term_high_drift"
    print(f"\n{name}")

    agent_uuid = await _ensure_test_agent(pool, "shorthigh")
    env_id = await _real_env_id(pool)

    # Need vocabulary rows so attribute_drift can name the dimensions
    await _ensure_test_vocab_keys(pool, [
        ("feature_zero", 0),
        ("feature_one", 1),
    ])

    # Early window: sigs 1-10 at index 0
    early_v = _make_unit_vector_at(0)
    for seq in range(1, 11):
        await _insert_signature(pool, agent_uuid, env_id, seq, early_v)

    # Late window: sigs 11-20 at index 1 (orthogonal to early)
    late_v = _make_unit_vector_at(1)
    for seq in range(11, 21):
        await _insert_signature(pool, agent_uuid, env_id, seq, late_v)

    verdict = await short_term_drift(
        pool, ORG_ID, agent_uuid, vocabulary_version=TEST_VOCAB_VERSION,
    )
    if not verdict["available"]:
        _fail(name, f"expected available=True, got {verdict}")
    if abs(verdict["distance"] - 1.0) > 0.001:
        _fail(name, f"expected distance ≈ 1.0, got {verdict['distance']}")
    if verdict["bucket"] != "high":
        _fail(name, f"expected bucket=high, got {verdict['bucket']}")
    # Top features should mention feature_zero and feature_one with shares ≈ 0.5
    feature_keys = {f["feature_key"] for f in verdict["top_features"]}
    if {"feature_zero", "feature_one"} != feature_keys:
        _fail(name, f"expected top features feature_zero/feature_one, "
                    f"got {feature_keys}")
    shares = sorted(f["share"] for f in verdict["top_features"])
    if abs(shares[0] - 0.5) > 0.001 or abs(shares[1] - 0.5) > 0.001:
        _fail(name, f"expected shares ≈ 0.5/0.5, got {shares}")
    _pass(f"orthogonal early/late -> distance={verdict['distance']}, "
          f"bucket=high, top features feature_zero/feature_one (shares ≈ 0.5)")


async def test_12_short_term_warning_drift(pool: asyncpg.Pool) -> None:
    """Partial drift to land in the warning bucket. Build vectors so the
    cosine distance falls in [0.10, 0.25)."""
    name = "test_12_short_term_warning_drift"
    print(f"\n{name}")

    agent_uuid = await _ensure_test_agent(pool, "shortwarn")
    env_id = await _real_env_id(pool)

    # Late vectors are blended: some weight on idx 0, some on idx 1.
    # cos(angle) between [1,0] and a blend of (a,b) where a^2+b^2=1 is just a.
    # We want distance = 1 - cos(angle) in [0.10, 0.25), so cos in (0.75, 0.90].
    # Pick cos = 0.85: a=0.85, b=sqrt(1-0.85^2) ≈ 0.527
    early_v = _make_unit_vector_at(0)
    for seq in range(1, 11):
        await _insert_signature(pool, agent_uuid, env_id, seq, early_v)

    a = 0.85
    b = math.sqrt(1.0 - a * a)
    late_v = [0.0] * DIM
    late_v[0] = round(a, constants.FINGERPRINT_FLOAT_DECIMALS)
    late_v[1] = round(b, constants.FINGERPRINT_FLOAT_DECIMALS)
    for seq in range(11, 21):
        await _insert_signature(pool, agent_uuid, env_id, seq, late_v)

    verdict = await short_term_drift(
        pool, ORG_ID, agent_uuid, vocabulary_version=TEST_VOCAB_VERSION,
    )
    expected_distance = 1.0 - 0.85
    if not verdict["available"]:
        _fail(name, f"expected available=True, got {verdict}")
    if abs(verdict["distance"] - expected_distance) > 0.005:
        _fail(name, f"expected distance ≈ {expected_distance}, got {verdict['distance']}")
    if verdict["bucket"] != "warning":
        _fail(name, f"expected bucket=warning, got {verdict['bucket']}")
    _pass(f"partial drift cos=0.85 -> distance={verdict['distance']}, bucket=warning")


async def test_13_lifetime_bootstrapping(pool: asyncpg.Pool) -> None:
    """Agent with < 2*K_LIFETIME signatures returns bootstrapping."""
    name = "test_13_lifetime_bootstrapping"
    print(f"\n{name}")

    agent_uuid = await _ensure_test_agent(pool, "lifebootstrap")
    env_id = await _real_env_id(pool)

    # 20 sigs (enough for short-term but not lifetime which needs 100)
    v = _make_unit_vector_at(0)
    for seq in range(1, 21):
        await _insert_signature(pool, agent_uuid, env_id, seq, v)

    verdict = await lifetime_drift(
        pool, ORG_ID, agent_uuid, vocabulary_version=TEST_VOCAB_VERSION,
    )
    if verdict["available"]:
        _fail(name, f"expected available=False, got {verdict}")
    if "needs 100" not in verdict["reason"]:
        _fail(name, f"expected 'needs 100' in reason, got {verdict['reason']}")
    _pass(f"20 signatures -> lifetime bootstrapping")


async def test_14_lifetime_drift_full(pool: asyncpg.Pool) -> None:
    """100 signatures: first 50 at idx 0, last 50 at idx 1 -> lifetime
    drift ≈ 1 (orthogonal early vs late)."""
    name = "test_14_lifetime_drift_full"
    print(f"\n{name}")

    agent_uuid = await _ensure_test_agent(pool, "lifefull")
    env_id = await _real_env_id(pool)

    # First 50: idx 0
    early_v = _make_unit_vector_at(0)
    for seq in range(1, 51):
        await _insert_signature(pool, agent_uuid, env_id, seq, early_v)
    # Last 50: idx 1
    late_v = _make_unit_vector_at(1)
    for seq in range(51, 101):
        await _insert_signature(pool, agent_uuid, env_id, seq, late_v)

    verdict = await lifetime_drift(
        pool, ORG_ID, agent_uuid, vocabulary_version=TEST_VOCAB_VERSION,
    )
    if not verdict["available"]:
        _fail(name, f"expected available=True, got {verdict}")
    if abs(verdict["distance"] - 1.0) > 0.001:
        _fail(name, f"expected distance ≈ 1.0, got {verdict['distance']}")
    if verdict["bucket"] != "high":
        _fail(name, f"expected bucket=high, got {verdict['bucket']}")
    if verdict["sample_size"] != constants.K_LIFETIME:
        _fail(name, f"expected sample_size={constants.K_LIFETIME}, "
                    f"got {verdict['sample_size']}")
    _pass(f"100 sigs (50 early idx 0, 50 late idx 1) -> "
          f"distance={verdict['distance']}, bucket=high")


async def test_15_mid_term_drift_basic(pool: asyncpg.Pool) -> None:
    """Operator-supplied range works correctly."""
    name = "test_15_mid_term_drift_basic"
    print(f"\n{name}")

    agent_uuid = await _ensure_test_agent(pool, "midterm")
    env_id = await _real_env_id(pool)

    # 50 sigs total; sigs 1-25 at idx 0, sigs 26-50 at idx 1
    early_v = _make_unit_vector_at(0)
    for seq in range(1, 26):
        await _insert_signature(pool, agent_uuid, env_id, seq, early_v)
    late_v = _make_unit_vector_at(1)
    for seq in range(26, 51):
        await _insert_signature(pool, agent_uuid, env_id, seq, late_v)

    # Compare seq 5-15 vs seq 35-45 — both inside their respective phases
    verdict = await mid_term_drift(
        pool, ORG_ID, agent_uuid,
        early_seq_range=(5, 15),
        late_seq_range=(35, 45),
        vocabulary_version=TEST_VOCAB_VERSION,
    )
    if not verdict["available"]:
        _fail(name, f"expected available=True, got {verdict}")
    if abs(verdict["distance"] - 1.0) > 0.001:
        _fail(name, f"expected distance ≈ 1.0, got {verdict['distance']}")
    if verdict["early_window"] != [5, 15]:
        _fail(name, f"early_window mismatch: {verdict['early_window']}")
    if verdict["late_window"] != [35, 45]:
        _fail(name, f"late_window mismatch: {verdict['late_window']}")
    _pass(f"mid-term [5-15] vs [35-45] -> distance={verdict['distance']}")


async def test_16_mid_term_invalid_range(pool: asyncpg.Pool) -> None:
    """Inverted range -> available=False with reason."""
    name = "test_16_mid_term_invalid_range"
    print(f"\n{name}")

    agent_uuid = await _ensure_test_agent(pool, "midbad")

    verdict = await mid_term_drift(
        pool, ORG_ID, agent_uuid,
        early_seq_range=(20, 10),  # inverted
        late_seq_range=(30, 40),
        vocabulary_version=TEST_VOCAB_VERSION,
    )
    if verdict["available"]:
        _fail(name, f"expected available=False, got {verdict}")
    if "invalid range" not in verdict["reason"]:
        _fail(name, f"expected 'invalid range' in reason, got {verdict['reason']}")
    _pass(f"inverted range -> available=False ({verdict['reason']})")


async def test_17_mid_term_window_cap(pool: asyncpg.Pool) -> None:
    """Window size > max_window_size -> available=False."""
    name = "test_17_mid_term_window_cap"
    print(f"\n{name}")

    agent_uuid = await _ensure_test_agent(pool, "midcap")

    verdict = await mid_term_drift(
        pool, ORG_ID, agent_uuid,
        early_seq_range=(1, 5000),  # 5000 wide, > default 1000 cap
        late_seq_range=(6000, 6010),
        vocabulary_version=TEST_VOCAB_VERSION,
    )
    if verdict["available"]:
        _fail(name, f"expected available=False, got {verdict}")
    if "window size exceeds cap" not in verdict["reason"]:
        _fail(name, f"expected cap-exceeded reason, got {verdict['reason']}")
    _pass(f"window > cap -> available=False ({verdict['reason']})")


async def test_18_mid_term_empty_range(pool: asyncpg.Pool) -> None:
    """Range with no signatures -> available=False."""
    name = "test_18_mid_term_empty_range"
    print(f"\n{name}")

    agent_uuid = await _ensure_test_agent(pool, "midempty")
    env_id = await _real_env_id(pool)

    # Insert one signature at seq 1 to satisfy general schema
    v = _make_unit_vector_at(0)
    await _insert_signature(pool, agent_uuid, env_id, 1, v)

    # Query a range that has no signatures
    verdict = await mid_term_drift(
        pool, ORG_ID, agent_uuid,
        early_seq_range=(1, 1),
        late_seq_range=(500, 600),  # no sigs in this range
        vocabulary_version=TEST_VOCAB_VERSION,
    )
    if verdict["available"]:
        _fail(name, f"expected available=False, got {verdict}")
    if "no signatures in one or both ranges" not in verdict["reason"]:
        _fail(name, f"expected 'no signatures' reason, got {verdict['reason']}")
    _pass(f"empty range -> available=False ({verdict['reason']})")


# ---------------------------------------------------------------------------
# Runner
# ---------------------------------------------------------------------------


async def main() -> int:
    db_url = os.environ.get("DATABASE_URL")
    if not db_url:
        print("ERROR: DATABASE_URL env var is not set", file=sys.stderr)
        return 1

    print(f"BIS v2 drift.py smoke test")
    print(f"  org_id           = {ORG_ID}")
    print(f"  agent prefix     = {TEST_AGENT_PREFIX}")
    print(f"  vocab version    = {TEST_VOCAB_VERSION}")
    print(f"  db_url           = {db_url.split('@')[-1] if '@' in db_url else '(local)'}")

    # Pure tests run before DB
    try:
        test_1_cosine_identical()
        test_2_cosine_orthogonal()
        test_3_cosine_zero_vector()
        test_4_cosine_length_mismatch()
        test_5_attribute_drift_basic()
        test_6_attribute_drift_zero_diff()
        test_7_bucket_thresholds()
        test_8_renormalize()
    except AssertionError:
        print("\n❌ PURE TEST FAILED")
        return 1

    pool = await init_pool()

    try:
        # Sanity check
        existing = await pool.fetchval(
            "SELECT COUNT(*) FROM agent_registry "
            "WHERE org_id = $1 AND claimed_agent_id LIKE $2",
            ORG_ID, f"{TEST_AGENT_PREFIX}%",
        )
        if existing > 0:
            print(f"\nERROR: {existing} test agents already exist; aborting",
                  file=sys.stderr)
            return 1

        start = time.time()
        await test_9_short_term_bootstrapping(pool)
        await test_10_short_term_no_drift(pool)
        await test_11_short_term_high_drift(pool)
        await test_12_short_term_warning_drift(pool)
        await test_13_lifetime_bootstrapping(pool)
        await test_14_lifetime_drift_full(pool)
        await test_15_mid_term_drift_basic(pool)
        await test_16_mid_term_invalid_range(pool)
        await test_17_mid_term_window_cap(pool)
        await test_18_mid_term_empty_range(pool)
        elapsed = time.time() - start

        print(f"\n✅ ALL 18 TESTS PASSED in {elapsed:.2f}s")
        return 0

    except AssertionError:
        print(f"\n❌ TEST FAILED")
        return 1
    finally:
        await _cleanup(pool)
        await close_pool(pool)


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
