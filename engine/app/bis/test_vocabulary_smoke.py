"""
BIS v2 — Vocabulary smoke test

Exercises every code path in vocabulary.py against the real agenticsafe-pg.
Uses an isolated vocabulary_version so it cannot pollute the real v1
vocabulary. Cleans up its own data on success or failure.

Usage:
    cd /Users/pete/AgenticSafe/Development/V2_0/engine
    export DATABASE_URL=postgres://portal:<pass>@127.0.0.1:5432/agenticsafe
    python -m app.bis.test_vocabulary_smoke

Requires:
    - asyncpg installed (already in engine requirements.txt)
    - DATABASE_URL env var pointing at agenticsafe-pg
      (typically via cloud-sql-proxy on localhost)
    - portal user with INSERT/DELETE privileges on bis_vocabulary

Pool lifecycle uses app.db.pool.init_pool() / close_pool() — the engine's
canonical helpers — to honor the "no direct asyncpg.create_pool" rule.

Exit code 0 = all tests passed. Non-zero = failure (with traceback).
"""

import asyncio
import os
import sys
import time
from datetime import datetime, timezone

import asyncpg

# Import the module under test and the engine's canonical pool helpers.
# Per app/db/pool.py, no caller is allowed to invoke asyncpg.create_pool
# directly — even standalone scripts use init_pool() / close_pool().
# The bare `import asyncpg` above is for the asyncpg.Pool type annotation
# only; we never call create_pool here.
from app.db.pool import close_pool, init_pool

from . import constants
from .vocabulary import (
    VocabularyFullError,
    get_or_assign_index,
    get_or_assign_indices,
    load_vocabulary,
    vocabulary_size,
)


# ---------------------------------------------------------------------------
# Test configuration
# ---------------------------------------------------------------------------

ORG_ID = "org_NudqVmsQQiVVX3Gg"

# Unique per-run version so concurrent test runs don't collide and so we
# can surgically delete only this run's data on cleanup.
TEST_VERSION = (
    "smoke_test_"
    + datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    + f"_{os.getpid()}"
)


# ---------------------------------------------------------------------------
# Test helpers
# ---------------------------------------------------------------------------


def _pass(name: str) -> None:
    print(f"  ✅ {name}")


def _fail(name: str, msg: str) -> None:
    print(f"  ❌ {name}: {msg}")
    raise AssertionError(f"{name}: {msg}")


async def _cleanup(pool: asyncpg.Pool) -> None:
    """Delete every row this test wrote. Idempotent — safe to call twice."""
    deleted = await pool.fetchval(
        """
        WITH d AS (
            DELETE FROM bis_vocabulary
            WHERE org_id = $1 AND vocabulary_version = $2
            RETURNING 1
        )
        SELECT COUNT(*) FROM d
        """,
        ORG_ID,
        TEST_VERSION,
    )
    print(f"\nCleanup: deleted {deleted} test rows for version={TEST_VERSION}")


# ---------------------------------------------------------------------------
# Test cases
# ---------------------------------------------------------------------------


async def test_1_empty_vocabulary_first_key(pool: asyncpg.Pool) -> None:
    """First key in a fresh vocabulary gets index 0."""
    name = "test_1_empty_vocabulary_first_key"
    print(f"\n{name}")

    idx = await get_or_assign_index(pool, ORG_ID, "first_key", TEST_VERSION)
    if idx != 0:
        _fail(name, f"expected index 0, got {idx}")
    _pass(f"first_key -> index 0")


async def test_2_idempotent_same_key(pool: asyncpg.Pool) -> None:
    """Same key requested twice returns the same index, creates no new row."""
    name = "test_2_idempotent_same_key"
    print(f"\n{name}")

    size_before = await vocabulary_size(pool, ORG_ID, TEST_VERSION)
    idx = await get_or_assign_index(pool, ORG_ID, "first_key", TEST_VERSION)
    size_after = await vocabulary_size(pool, ORG_ID, TEST_VERSION)

    if idx != 0:
        _fail(name, f"expected idempotent index 0, got {idx}")
    if size_after != size_before:
        _fail(name, f"vocabulary size changed: {size_before} -> {size_after}")
    _pass(f"second call returns 0, no new row")


async def test_3_batch_new_keys(pool: asyncpg.Pool) -> None:
    """Batch of 5 new keys gets indices 1, 2, 3, 4, 5 (in input order)."""
    name = "test_3_batch_new_keys"
    print(f"\n{name}")

    keys = ["batch_a", "batch_b", "batch_c", "batch_d", "batch_e"]
    result = await get_or_assign_indices(pool, ORG_ID, keys, TEST_VERSION)

    expected = {"batch_a": 1, "batch_b": 2, "batch_c": 3, "batch_d": 4, "batch_e": 5}
    if result != expected:
        _fail(name, f"expected {expected}, got {result}")
    _pass(f"5 new keys assigned indices 1..5 in input order")


async def test_4_batch_mixed_existing_and_new(pool: asyncpg.Pool) -> None:
    """Mixed batch returns existing indices for known keys, new for unknown."""
    name = "test_4_batch_mixed_existing_and_new"
    print(f"\n{name}")

    keys = ["batch_b", "new_x", "first_key", "new_y"]
    result = await get_or_assign_indices(pool, ORG_ID, keys, TEST_VERSION)

    # Existing keys must keep their original indices
    if result["first_key"] != 0:
        _fail(name, f"first_key changed: {result['first_key']}")
    if result["batch_b"] != 2:
        _fail(name, f"batch_b changed: {result['batch_b']}")

    # New keys must get sequential indices starting after current max (5)
    if result["new_x"] != 6:
        _fail(name, f"new_x expected 6, got {result['new_x']}")
    if result["new_y"] != 7:
        _fail(name, f"new_y expected 7, got {result['new_y']}")
    _pass(f"existing keep indices, new keys assigned sequentially")


async def test_5_duplicate_keys_in_input(pool: asyncpg.Pool) -> None:
    """Duplicate keys in input collapse to one entry."""
    name = "test_5_duplicate_keys_in_input"
    print(f"\n{name}")

    size_before = await vocabulary_size(pool, ORG_ID, TEST_VERSION)
    keys = ["dup_a", "dup_a", "dup_b", "dup_a", "dup_b"]
    result = await get_or_assign_indices(pool, ORG_ID, keys, TEST_VERSION)
    size_after = await vocabulary_size(pool, ORG_ID, TEST_VERSION)

    if len(result) != 2:
        _fail(name, f"expected 2 unique entries, got {len(result)}: {result}")
    if size_after - size_before != 2:
        _fail(name, f"expected +2 rows, got +{size_after - size_before}")
    _pass(f"5 inputs with 2 unique -> 2 entries inserted")


async def test_6_load_vocabulary(pool: asyncpg.Pool) -> None:
    """load_vocabulary returns the full dict accumulated so far."""
    name = "test_6_load_vocabulary"
    print(f"\n{name}")

    vocab = await load_vocabulary(pool, ORG_ID, TEST_VERSION)
    expected_keys = {
        "first_key",
        "batch_a", "batch_b", "batch_c", "batch_d", "batch_e",
        "new_x", "new_y",
        "dup_a", "dup_b",
    }
    if set(vocab.keys()) != expected_keys:
        _fail(name, f"key mismatch — missing: {expected_keys - set(vocab.keys())}, "
                    f"extra: {set(vocab.keys()) - expected_keys}")

    # Indices must be unique and contiguous from 0
    indices = sorted(vocab.values())
    if indices != list(range(len(indices))):
        _fail(name, f"indices not contiguous from 0: {indices}")
    _pass(f"loaded {len(vocab)} keys, indices 0..{len(vocab)-1} contiguous")


async def test_7_vocabulary_size(pool: asyncpg.Pool) -> None:
    """vocabulary_size returns the exact count."""
    name = "test_7_vocabulary_size"
    print(f"\n{name}")

    n = await vocabulary_size(pool, ORG_ID, TEST_VERSION)
    if n != 10:
        _fail(name, f"expected size 10, got {n}")
    _pass(f"size = 10")


async def test_8_cap_enforcement(pool: asyncpg.Pool) -> None:
    """Pre-flight cap check raises VocabularyFullError cleanly when an
    insert would exceed VOCABULARY_DIM_CAP. The transaction rolls back —
    no partial assignments persist."""
    name = "test_8_cap_enforcement"
    print(f"\n{name}")

    # Use a separate isolated version for this test so we can synthesize
    # a near-full vocabulary without writing 4096 rows. We bulk-insert
    # rows directly and then ask the module to add a few more, expecting
    # the cap check to trip.
    cap_test_version = TEST_VERSION + "_cap"

    try:
        # Pre-populate with feature_index 0 .. CAP-3 (so 3 slots remain).
        # Bulk insert via raw asyncpg to bypass the lock — we own this
        # version, no concurrency, just want to set up the state quickly.
        rows = [
            (ORG_ID, f"prefill_{i}", i, cap_test_version)
            for i in range(constants.VOCABULARY_DIM_CAP - 3)
        ]
        await pool.executemany(
            """
            INSERT INTO bis_vocabulary
                (org_id, feature_key, feature_index, vocabulary_version)
            VALUES ($1, $2, $3, $4)
            """,
            rows,
        )

        size_before = await vocabulary_size(pool, ORG_ID, cap_test_version)

        # Try to add 4 keys when only 3 slots remain — must raise.
        try:
            await get_or_assign_indices(
                pool,
                ORG_ID,
                ["overflow_a", "overflow_b", "overflow_c", "overflow_d"],
                cap_test_version,
            )
            _fail(name, "expected VocabularyFullError, no exception raised")
        except VocabularyFullError as e:
            _pass(f"raised VocabularyFullError: {e}")

        # Verify rollback — no overflow_* keys should have been inserted.
        size_after = await vocabulary_size(pool, ORG_ID, cap_test_version)
        if size_after != size_before:
            _fail(name, f"rollback failed: size {size_before} -> {size_after}")
        _pass(f"transaction rolled back cleanly, size unchanged at {size_after}")

        # Adding 3 keys exactly fills the cap — must succeed.
        result = await get_or_assign_indices(
            pool,
            ORG_ID,
            ["fill_a", "fill_b", "fill_c"],
            cap_test_version,
        )
        if len(result) != 3:
            _fail(name, f"exact-fill failed: expected 3 entries, got {len(result)}")

        size_at_cap = await vocabulary_size(pool, ORG_ID, cap_test_version)
        if size_at_cap != constants.VOCABULARY_DIM_CAP:
            _fail(name, f"expected size at cap ({constants.VOCABULARY_DIM_CAP}), "
                        f"got {size_at_cap}")
        _pass(f"exact-fill to cap ({constants.VOCABULARY_DIM_CAP}) succeeded")

    finally:
        # Clean up the cap-test version regardless of pass/fail
        await pool.execute(
            "DELETE FROM bis_vocabulary WHERE org_id = $1 AND vocabulary_version = $2",
            ORG_ID,
            cap_test_version,
        )


# ---------------------------------------------------------------------------
# Runner
# ---------------------------------------------------------------------------


async def main() -> int:
    db_url = os.environ.get("DATABASE_URL")
    if not db_url:
        print("ERROR: DATABASE_URL env var is not set", file=sys.stderr)
        print("Set it to the agenticsafe-pg connection string before running.",
              file=sys.stderr)
        print(
            "Example (with cloud-sql-proxy on localhost:5432):\n"
            "  export DATABASE_URL=postgres://portal:<pass>@127.0.0.1:5432/agenticsafe",
            file=sys.stderr,
        )
        return 1

    print(f"BIS v2 vocabulary smoke test")
    print(f"  org_id             = {ORG_ID}")
    print(f"  vocabulary_version = {TEST_VERSION}")
    print(f"  db_url             = {db_url.split('@')[-1] if '@' in db_url else '(local)'}")

    pool = await init_pool()

    try:
        # Sanity check — the test version must not exist before we start
        existing = await vocabulary_size(pool, ORG_ID, TEST_VERSION)
        if existing != 0:
            print(f"\nERROR: test version {TEST_VERSION} already has "
                  f"{existing} rows — aborting to avoid pollution",
                  file=sys.stderr)
            return 1

        start = time.time()
        await test_1_empty_vocabulary_first_key(pool)
        await test_2_idempotent_same_key(pool)
        await test_3_batch_new_keys(pool)
        await test_4_batch_mixed_existing_and_new(pool)
        await test_5_duplicate_keys_in_input(pool)
        await test_6_load_vocabulary(pool)
        await test_7_vocabulary_size(pool)
        await test_8_cap_enforcement(pool)
        elapsed = time.time() - start

        print(f"\n✅ ALL TESTS PASSED in {elapsed:.2f}s")
        return 0

    except AssertionError:
        print(f"\n❌ TEST FAILED")
        return 1
    finally:
        await _cleanup(pool)
        await close_pool(pool)


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
