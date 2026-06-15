"""
BIS v2 — Baseline module smoke test

Exercises every code path in baseline.py:

Per-agent baseline:
  - get_active_baseline returns None when not enrolled
  - enroll_baseline (first-time)
  - enroll_baseline refuses if already active
  - enroll_baseline refuses unknown signature
  - rotate_baseline (supersedes prior, archives old, increments version)
  - rotate_baseline refuses if no active baseline
  - evidence chain: every mutation appends one record

Per-class baseline:
  - compute_class_baseline (insufficient: < 2 members)
  - compute_class_baseline (insufficient: < K_LIFETIME signatures)
  - compute_class_baseline (sufficient: writes row, appends evidence)
  - get_latest_class_baseline (returns most recent row)
  - recompute_all_class_baselines (fan-out across multiple classes)

Test isolation
--------------
Uses a SYNTHETIC org_id for the entire run. This keeps the real org's
data — signatures, evidence chain, baselines — untouched. The synthetic
org is `smoke_baseline_<TS>_<pid>` and cleanup deletes everything
matching that exact org_id, leaving the real `org_NudqVmsQQiVVX3Gg`
data alone.

agent_registry.org_id is a plain text column (no FK to an orgs table),
so a synthetic org_id works for all queries — registry.resolve_agent_uuid,
baseline insert/select, signature insert, class baseline compute.
The real env_id is reused (env_id has FK to environments) but env_id
isn't joined on org_id in baseline queries, so this is safe.

Usage:
    cd /Users/pete/AgenticSafe/Development/V2_0/engine
    export DATABASE_URL=postgresql://portal:<pass>@127.0.0.1:5432/agenticsafe
    python3.13 -m app.bis.test_baseline_smoke

Exit code 0 = all tests passed.
"""

import asyncio
import os
import sys
import time
import uuid as uuid_lib
from datetime import datetime, timezone

import asyncpg

from app.db.pool import close_pool, init_pool

from . import constants
from .baseline import (
    compute_class_baseline,
    enroll_baseline,
    get_active_baseline,
    get_latest_class_baseline,
    recompute_all_class_baselines,
    rotate_baseline,
)
from .evidence import verify_chain_integrity
from .registry import resolve_agent_uuid


# ---------------------------------------------------------------------------
# Test configuration
# ---------------------------------------------------------------------------
# Single synthetic org for the entire run. Cleanup scoped exactly to this
# org_id, so real-org data stays untouched.
_RUN_TAG = (
    datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    + f"_{os.getpid()}"
)
TEST_ORG_ID = f"smoke_baseline_{_RUN_TAG}"
TEST_AGENT_PREFIX = f"agent_{_RUN_TAG}_"
TEST_VOCAB_VERSION = f"vocab_{_RUN_TAG}"
TEST_CLASS_PREFIX = f"class_{_RUN_TAG}_"

# We need a real env_id (FK constraint), so we look one up from the
# real org. Just for the FK; the env doesn't logically belong to our
# test org, but baseline queries don't care.
REAL_ORG_FOR_ENV_LOOKUP = "org_NudqVmsQQiVVX3Gg"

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
    fmt = f".{constants.FINGERPRINT_FLOAT_DECIMALS}f"
    return "[" + ",".join(format(v, fmt) for v in vector) + "]"


def _make_unit_vector_at(index: int, value: float = 1.0) -> list[float]:
    v = [0.0] * DIM
    v[index] = value
    return v


async def _ensure_test_agent(
    pool: asyncpg.Pool, suffix: str, class_id: str | None = None
) -> uuid_lib.UUID:
    """Auto-register a test agent under the synthetic test org."""
    cid = TEST_AGENT_PREFIX + suffix
    agent_uuid, _ = await resolve_agent_uuid(
        pool=pool,
        org_id=TEST_ORG_ID,
        claimed_agent_id=cid,
    )
    if class_id is not None:
        await pool.execute(
            "UPDATE agent_registry SET class_id = $1 WHERE bis_agent_id = $2",
            class_id, agent_uuid,
        )
    return agent_uuid


async def _real_env_id(pool: asyncpg.Pool) -> str:
    env_id = await pool.fetchval(
        "SELECT env_id FROM environments WHERE org_id = $1 LIMIT 1",
        REAL_ORG_FOR_ENV_LOOKUP,
    )
    if env_id is None:
        raise RuntimeError(
            f"no environment row found for org {REAL_ORG_FOR_ENV_LOOKUP}"
        )
    return env_id


async def _insert_signature(
    pool: asyncpg.Pool,
    bis_agent_id: uuid_lib.UUID,
    env_id: str,
    sequence_number: int,
    vector: list[float],
) -> str:
    """Insert a synthetic signature row. Returns signature_id."""
    sig_id = (
        f"smoke_basesig_{bis_agent_id}_{sequence_number}_"
        f"{uuid_lib.uuid4().hex[:8]}"
    )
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
        TEST_ORG_ID,
        bis_agent_id,
        env_id,
        sequence_number,
        _vector_to_pgvector_literal(vector),
        f"smoke_basewf_{bis_agent_id}_{sequence_number}",
        TEST_VOCAB_VERSION,
    )
    return sig_id


async def _cleanup(pool: asyncpg.Pool) -> None:
    """Delete test rows scoped exactly to TEST_ORG_ID. Real-org data
    is never touched."""
    deletions = []

    # FK order: class_baselines -> baselines -> signatures -> evidence -> agents -> vocab
    queries = [
        ("bis_class_baselines",
         "DELETE FROM bis_class_baselines WHERE org_id = $1 RETURNING 1"),
        ("bis_baselines",
         "DELETE FROM bis_baselines WHERE org_id = $1 RETURNING 1"),
        ("bis_signatures",
         "DELETE FROM bis_signatures WHERE org_id = $1 RETURNING 1"),
        ("bis_evidence_records",
         "DELETE FROM bis_evidence_records WHERE org_id = $1 RETURNING 1"),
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

    print(
        f"\nCleanup (org_id={TEST_ORG_ID}): {', '.join(deletions)}"
    )


# ---------------------------------------------------------------------------
# Per-agent baseline tests
# ---------------------------------------------------------------------------


async def test_1_get_active_baseline_none(pool: asyncpg.Pool) -> None:
    name = "test_1_get_active_baseline_none"
    print(f"\n{name}")
    agent_uuid = await _ensure_test_agent(pool, "noBaseline")
    result = await get_active_baseline(pool, TEST_ORG_ID, agent_uuid)
    if result is not None:
        _fail(name, f"expected None, got {result}")
    _pass(f"agent without baseline -> None")


async def test_2_enroll_first_baseline(pool: asyncpg.Pool) -> None:
    name = "test_2_enroll_first_baseline"
    print(f"\n{name}")
    agent_uuid = await _ensure_test_agent(pool, "enroll1")
    env_id = await _real_env_id(pool)
    sig_id = await _insert_signature(
        pool, agent_uuid, env_id, 1, _make_unit_vector_at(0),
    )

    result = await enroll_baseline(
        pool=pool,
        org_id=TEST_ORG_ID,
        bis_agent_id=agent_uuid,
        source_signature_id=sig_id,
        enrolled_by="smoke_test",
    )
    if result["baseline_version"] != 1:
        _fail(name, f"expected version=1, got {result['baseline_version']}")
    if result["status"] != "active":
        _fail(name, f"expected status=active, got {result['status']}")
    if result["baseline_signature_id"] != sig_id:
        _fail(name, f"signature_id mismatch")
    if "evidence" not in result or "evidence_fingerprint" not in result["evidence"]:
        _fail(name, f"missing evidence record in return")

    active = await get_active_baseline(pool, TEST_ORG_ID, agent_uuid)
    if active is None or active["baseline_id"] != result["baseline_id"]:
        _fail(name, f"get_active_baseline mismatch after enroll")
    _pass(f"enroll v1 active; evidence appended; get_active reflects it")


async def test_3_enroll_refuses_double(pool: asyncpg.Pool) -> None:
    name = "test_3_enroll_refuses_double"
    print(f"\n{name}")
    agent_uuid = await _ensure_test_agent(pool, "enroll2")
    env_id = await _real_env_id(pool)
    sig1 = await _insert_signature(
        pool, agent_uuid, env_id, 1, _make_unit_vector_at(0),
    )
    sig2 = await _insert_signature(
        pool, agent_uuid, env_id, 2, _make_unit_vector_at(1),
    )

    await enroll_baseline(
        pool=pool, org_id=TEST_ORG_ID, bis_agent_id=agent_uuid,
        source_signature_id=sig1, enrolled_by="smoke_test",
    )

    try:
        await enroll_baseline(
            pool=pool, org_id=TEST_ORG_ID, bis_agent_id=agent_uuid,
            source_signature_id=sig2, enrolled_by="smoke_test",
        )
        _fail(name, "expected ValueError on second enroll")
    except ValueError as e:
        if "already has an active baseline" not in str(e):
            _fail(name, f"unexpected error message: {e}")
    _pass(f"second enroll refused with ValueError")


async def test_4_enroll_refuses_unknown_signature(pool: asyncpg.Pool) -> None:
    name = "test_4_enroll_refuses_unknown_signature"
    print(f"\n{name}")
    agent_uuid = await _ensure_test_agent(pool, "enroll3")

    try:
        await enroll_baseline(
            pool=pool, org_id=TEST_ORG_ID, bis_agent_id=agent_uuid,
            source_signature_id="nonexistent_sig_id",
            enrolled_by="smoke_test",
        )
        _fail(name, "expected ValueError for unknown signature")
    except ValueError as e:
        if "not found" not in str(e):
            _fail(name, f"unexpected error message: {e}")
    _pass(f"unknown signature -> ValueError")


async def test_5_rotate_baseline(pool: asyncpg.Pool) -> None:
    name = "test_5_rotate_baseline"
    print(f"\n{name}")
    agent_uuid = await _ensure_test_agent(pool, "rotate1")
    env_id = await _real_env_id(pool)
    sig1 = await _insert_signature(
        pool, agent_uuid, env_id, 1, _make_unit_vector_at(0),
    )
    sig2 = await _insert_signature(
        pool, agent_uuid, env_id, 2, _make_unit_vector_at(1),
    )

    enrolled = await enroll_baseline(
        pool=pool, org_id=TEST_ORG_ID, bis_agent_id=agent_uuid,
        source_signature_id=sig1, enrolled_by="smoke_test",
    )
    rotated = await rotate_baseline(
        pool=pool, org_id=TEST_ORG_ID, bis_agent_id=agent_uuid,
        source_signature_id=sig2, enrolled_by="smoke_test",
    )

    if rotated["baseline_version"] != 2:
        _fail(name, f"expected version=2, got {rotated['baseline_version']}")
    if rotated["prior_baseline_id"] != enrolled["baseline_id"]:
        _fail(name, f"prior_baseline_id mismatch")
    if rotated["baseline_signature_id"] != sig2:
        _fail(name, f"new signature_id mismatch")

    old_row = await pool.fetchrow(
        "SELECT status, archived_at FROM bis_baselines WHERE baseline_id = $1",
        uuid_lib.UUID(enrolled["baseline_id"]),
    )
    if old_row["status"] != "archived":
        _fail(name, f"prior baseline status={old_row['status']}, expected archived")
    if old_row["archived_at"] is None:
        _fail(name, f"prior baseline archived_at is NULL")

    active = await get_active_baseline(pool, TEST_ORG_ID, agent_uuid)
    if active["baseline_id"] != rotated["baseline_id"]:
        _fail(name, f"get_active mismatch after rotate")
    if active["baseline_version"] != 2:
        _fail(name, f"active version={active['baseline_version']}, expected 2")
    _pass(f"rotate: archived v1, active v2; get_active reflects new")


async def test_6_rotate_refuses_no_active(pool: asyncpg.Pool) -> None:
    name = "test_6_rotate_refuses_no_active"
    print(f"\n{name}")
    agent_uuid = await _ensure_test_agent(pool, "rotate2")
    env_id = await _real_env_id(pool)
    sig1 = await _insert_signature(
        pool, agent_uuid, env_id, 1, _make_unit_vector_at(0),
    )

    try:
        await rotate_baseline(
            pool=pool, org_id=TEST_ORG_ID, bis_agent_id=agent_uuid,
            source_signature_id=sig1, enrolled_by="smoke_test",
        )
        _fail(name, "expected ValueError when no active baseline")
    except ValueError as e:
        if "no active baseline" not in str(e):
            _fail(name, f"unexpected error message: {e}")
    _pass(f"rotate without active -> ValueError")


async def test_7_evidence_chain_intact(pool: asyncpg.Pool) -> None:
    """After tests 2, 3, 5 each appended evidence to the test org's
    chain, verify_chain_integrity reports a valid chain."""
    name = "test_7_evidence_chain_intact"
    print(f"\n{name}")
    integrity = await verify_chain_integrity(pool, TEST_ORG_ID)
    if not integrity["valid"]:
        _fail(name, f"chain invalid: {integrity}")
    if integrity["chain_length"] < 3:
        _fail(name, f"expected >= 3 evidence records "
                    f"(enroll x2 + rotate), got {integrity['chain_length']}")
    _pass(f"chain valid; chain_length={integrity['chain_length']}")


# ---------------------------------------------------------------------------
# Per-class baseline tests
# ---------------------------------------------------------------------------


async def test_8_class_baseline_insufficient_members(pool: asyncpg.Pool) -> None:
    name = "test_8_class_baseline_insufficient_members"
    print(f"\n{name}")
    class_id = TEST_CLASS_PREFIX + "single"
    agent_uuid = await _ensure_test_agent(pool, "cls1", class_id=class_id)
    env_id = await _real_env_id(pool)

    for seq in range(1, 51):
        await _insert_signature(
            pool, agent_uuid, env_id, seq, _make_unit_vector_at(0),
        )

    result = await compute_class_baseline(
        pool=pool, org_id=TEST_ORG_ID,
        class_id=class_id, vocabulary_version=TEST_VOCAB_VERSION,
    )
    if result["available"]:
        _fail(name, f"expected available=False, got {result}")
    if "members=1" not in result["reason"]:
        _fail(name, f"expected member count in reason, got {result['reason']}")
    _pass(f"1 member -> insufficient ({result['reason'][:60]}...)")


async def test_9_class_baseline_insufficient_signatures(pool: asyncpg.Pool) -> None:
    name = "test_9_class_baseline_insufficient_signatures"
    print(f"\n{name}")
    class_id = TEST_CLASS_PREFIX + "fewSigs"
    a1 = await _ensure_test_agent(pool, "cls2a", class_id=class_id)
    a2 = await _ensure_test_agent(pool, "cls2b", class_id=class_id)
    env_id = await _real_env_id(pool)

    for agent in (a1, a2):
        for seq in range(1, 6):
            await _insert_signature(
                pool, agent, env_id, seq, _make_unit_vector_at(0),
            )

    result = await compute_class_baseline(
        pool=pool, org_id=TEST_ORG_ID,
        class_id=class_id, vocabulary_version=TEST_VOCAB_VERSION,
    )
    if result["available"]:
        _fail(name, f"expected available=False, got {result}")
    if "signatures=10" not in result["reason"]:
        _fail(name, f"expected signature count in reason, got {result['reason']}")
    _pass(f"2 members × 5 sigs -> insufficient ({result['reason'][:60]}...)")


async def test_10_class_baseline_compute_success(pool: asyncpg.Pool) -> None:
    name = "test_10_class_baseline_compute_success"
    print(f"\n{name}")
    class_id = TEST_CLASS_PREFIX + "good"
    a1 = await _ensure_test_agent(pool, "cls3a", class_id=class_id)
    a2 = await _ensure_test_agent(pool, "cls3b", class_id=class_id)
    a3 = await _ensure_test_agent(pool, "cls3c", class_id=class_id)
    env_id = await _real_env_id(pool)

    v = _make_unit_vector_at(0)
    for agent in (a1, a2, a3):
        for seq in range(1, 21):
            await _insert_signature(pool, agent, env_id, seq, v)

    result = await compute_class_baseline(
        pool=pool, org_id=TEST_ORG_ID,
        class_id=class_id, vocabulary_version=TEST_VOCAB_VERSION,
    )
    if not result["available"]:
        _fail(name, f"expected available=True, got {result}")
    if result["member_agent_count"] != 3:
        _fail(name, f"expected member_count=3, got {result['member_agent_count']}")
    if result["sample_signature_count"] != 60:
        _fail(name, f"expected sample_count=60, got {result['sample_signature_count']}")
    if "evidence" not in result:
        _fail(name, "expected evidence record in result")

    row = await pool.fetchrow(
        """
        SELECT class_id, member_agent_count, sample_signature_count
        FROM bis_class_baselines WHERE class_baseline_id = $1
        """,
        uuid_lib.UUID(result["class_baseline_id"]),
    )
    if row is None:
        _fail(name, "class_baseline row not found after compute")
    if row["class_id"] != class_id:
        _fail(name, f"class_id mismatch: {row['class_id']}")
    _pass(f"3 agents × 20 sigs -> class baseline written; "
          f"members=3, sigs=60, evidence appended")


async def test_11_get_latest_class_baseline(pool: asyncpg.Pool) -> None:
    name = "test_11_get_latest_class_baseline"
    print(f"\n{name}")
    class_id = TEST_CLASS_PREFIX + "latest"
    a1 = await _ensure_test_agent(pool, "cls4a", class_id=class_id)
    a2 = await _ensure_test_agent(pool, "cls4b", class_id=class_id)
    env_id = await _real_env_id(pool)

    v = _make_unit_vector_at(0)
    for agent in (a1, a2):
        for seq in range(1, 31):
            await _insert_signature(pool, agent, env_id, seq, v)

    first = await compute_class_baseline(
        pool=pool, org_id=TEST_ORG_ID,
        class_id=class_id, vocabulary_version=TEST_VOCAB_VERSION,
    )
    # 100ms ensures the unique constraint
    # (org, class, vocab, computed_at) doesn't collide
    await asyncio.sleep(0.1)
    second = await compute_class_baseline(
        pool=pool, org_id=TEST_ORG_ID,
        class_id=class_id, vocabulary_version=TEST_VOCAB_VERSION,
    )

    latest = await get_latest_class_baseline(
        pool=pool, org_id=TEST_ORG_ID,
        class_id=class_id, vocabulary_version=TEST_VOCAB_VERSION,
    )
    if latest is None:
        _fail(name, "expected latest baseline, got None")
    if latest["class_baseline_id"] != second["class_baseline_id"]:
        _fail(name, f"latest mismatch: expected {second['class_baseline_id']}, "
                    f"got {latest['class_baseline_id']}")
    _pass(f"two computes -> get_latest returns the second one")


async def test_12_recompute_all_class_baselines(pool: asyncpg.Pool) -> None:
    name = "test_12_recompute_all_class_baselines"
    print(f"\n{name}")
    class_a = TEST_CLASS_PREFIX + "fanA"
    class_b = TEST_CLASS_PREFIX + "fanB"
    class_lonely = TEST_CLASS_PREFIX + "fanLonely"

    a1 = await _ensure_test_agent(pool, "fan_a1", class_id=class_a)
    a2 = await _ensure_test_agent(pool, "fan_a2", class_id=class_a)
    b1 = await _ensure_test_agent(pool, "fan_b1", class_id=class_b)
    b2 = await _ensure_test_agent(pool, "fan_b2", class_id=class_b)
    lonely = await _ensure_test_agent(pool, "fan_lonely", class_id=class_lonely)

    env_id = await _real_env_id(pool)
    v = _make_unit_vector_at(0)
    for agent in (a1, a2, b1, b2, lonely):
        for seq in range(1, 31):
            await _insert_signature(pool, agent, env_id, seq, v)

    summary = await recompute_all_class_baselines(
        pool=pool, org_id=TEST_ORG_ID,
        vocabulary_version=TEST_VOCAB_VERSION,
    )

    success_class_ids = {s["class_id"] for s in summary["successes"]}
    insuff_class_ids = {s["class_id"] for s in summary["insufficient_classes"]}

    if class_a not in success_class_ids:
        _fail(name, f"class {class_a} should have computed; summary={summary}")
    if class_b not in success_class_ids:
        _fail(name, f"class {class_b} should have computed")
    if class_lonely not in insuff_class_ids:
        _fail(name, f"class {class_lonely} should be insufficient")
    if summary["errored"] != 0:
        _fail(name, f"unexpected errors: {summary['errors']}")

    _pass(f"recompute_all: computed={summary['computed']}, "
          f"insufficient={summary['insufficient']}, errored=0")


# ---------------------------------------------------------------------------
# Runner
# ---------------------------------------------------------------------------


async def main() -> int:
    db_url = os.environ.get("DATABASE_URL")
    if not db_url:
        print("ERROR: DATABASE_URL env var is not set", file=sys.stderr)
        return 1

    print(f"BIS v2 baseline.py smoke test")
    print(f"  test org_id      = {TEST_ORG_ID}")
    print(f"  agent prefix     = {TEST_AGENT_PREFIX}")
    print(f"  vocab version    = {TEST_VOCAB_VERSION}")
    print(f"  class prefix     = {TEST_CLASS_PREFIX}")
    print(f"  db_url           = {db_url.split('@')[-1] if '@' in db_url else '(local)'}")

    pool = await init_pool()

    try:
        # Sanity check: verify our synthetic test org has nothing in it yet
        existing = await pool.fetchval(
            "SELECT COUNT(*) FROM agent_registry WHERE org_id = $1",
            TEST_ORG_ID,
        )
        if existing > 0:
            print(f"\nERROR: {existing} test agents already exist in "
                  f"org {TEST_ORG_ID}; aborting", file=sys.stderr)
            return 1

        start = time.time()

        # Per-agent baseline
        await test_1_get_active_baseline_none(pool)
        await test_2_enroll_first_baseline(pool)
        await test_3_enroll_refuses_double(pool)
        await test_4_enroll_refuses_unknown_signature(pool)
        await test_5_rotate_baseline(pool)
        await test_6_rotate_refuses_no_active(pool)
        await test_7_evidence_chain_intact(pool)

        # Per-class baseline
        await test_8_class_baseline_insufficient_members(pool)
        await test_9_class_baseline_insufficient_signatures(pool)
        await test_10_class_baseline_compute_success(pool)
        await test_11_get_latest_class_baseline(pool)
        await test_12_recompute_all_class_baselines(pool)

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
