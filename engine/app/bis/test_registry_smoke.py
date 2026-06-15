"""
BIS v2 — Agent registry resolver smoke test

Exercises every code path in registry.py against the real agenticsafe-pg.

Test isolation
--------------
Rows are created in the real org's agent_registry table. Each test row
has claimed_agent_id starting with a unique per-run prefix:

    bis_smoke_test_<UTC>_<pid>_<...>

Cleanup runs in `finally` and is surgical:
    DELETE FROM agent_registry WHERE claimed_agent_id LIKE '<prefix>%'
                                AND org_id = <real_org>

Real production claimed_agent_ids never start with this prefix, so the
delete is safe even if it runs concurrently with real BIS activity.

Usage:
    cd /Users/pete/AgenticSafe/Development/V2_0/engine
    export DATABASE_URL=postgresql://portal:<pass>@127.0.0.1:5432/agenticsafe
    python3.13 -m app.bis.test_registry_smoke

Exit code 0 = all tests passed. Non-zero = failure (with traceback).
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

from .registry import (
    get_agent_class_id,
    resolve_agent_uuid,
    resolve_agent_uuids,
)


# ---------------------------------------------------------------------------
# Test configuration
# ---------------------------------------------------------------------------

ORG_ID = "org_NudqVmsQQiVVX3Gg"

# Unique per-run prefix so concurrent runs don't collide and so cleanup
# can surgically delete only this run's rows.
TEST_PREFIX = (
    "bis_smoke_test_"
    + datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    + f"_{os.getpid()}_"
)


# ---------------------------------------------------------------------------
# Test helpers
# ---------------------------------------------------------------------------


def _pass(name: str) -> None:
    print(f"  ✅ {name}")


def _fail(name: str, msg: str) -> None:
    print(f"  ❌ {name}: {msg}")
    raise AssertionError(f"{name}: {msg}")


def _cid(suffix: str) -> str:
    """Build a test-prefixed claimed_agent_id."""
    return f"{TEST_PREFIX}{suffix}"


async def _read_row(pool: asyncpg.Pool, claimed_id: str) -> asyncpg.Record | None:
    """Read the full agent_registry row for inspection."""
    return await pool.fetchrow(
        """
        SELECT bis_agent_id, org_id, claimed_agent_id, claimed_name, env_id,
               class_id, attributes, bis_verified, bis_confidence,
               bis_match_decision, bis_baseline_id, is_active
        FROM agent_registry
        WHERE org_id = $1 AND claimed_agent_id = $2
        """,
        ORG_ID,
        claimed_id,
    )


async def _cleanup(pool: asyncpg.Pool) -> None:
    """Delete every row this test wrote. Idempotent — safe to call twice."""
    deleted = await pool.fetchval(
        """
        WITH d AS (
            DELETE FROM agent_registry
            WHERE org_id = $1
              AND claimed_agent_id LIKE $2
            RETURNING 1
        )
        SELECT COUNT(*) FROM d
        """,
        ORG_ID,
        f"{TEST_PREFIX}%",
    )
    print(f"\nCleanup: deleted {deleted} test rows with prefix={TEST_PREFIX!r}")


# ---------------------------------------------------------------------------
# Test cases
# ---------------------------------------------------------------------------


async def test_1_first_sight_auto_register(pool: asyncpg.Pool) -> None:
    """Brand-new claimed_agent_id -> auto-registered, returns
    (uuid, was_new=True). Row has correct defaults."""
    name = "test_1_first_sight_auto_register"
    print(f"\n{name}")

    cid = _cid("first_sight")
    agent_uuid, was_new = await resolve_agent_uuid(
        pool=pool,
        org_id=ORG_ID,
        claimed_agent_id=cid,
        env_id=None,
        first_seen_event_id="evt_test_first_sight",
    )

    if not isinstance(agent_uuid, uuid_lib.UUID):
        _fail(name, f"expected UUID, got {type(agent_uuid).__name__}")
    if not was_new:
        _fail(name, "expected was_new=True for first sight")

    row = await _read_row(pool, cid)
    if row is None:
        _fail(name, "row not found after auto-register")
    if row["bis_agent_id"] != agent_uuid:
        _fail(name, f"row uuid mismatch: row={row['bis_agent_id']} returned={agent_uuid}")
    _pass(f"new agent auto-registered, was_new=True, uuid returned")


async def test_2_idempotent_second_call(pool: asyncpg.Pool) -> None:
    """Same claimed_agent_id again -> same uuid, was_new=False."""
    name = "test_2_idempotent_second_call"
    print(f"\n{name}")

    cid = _cid("first_sight")  # already exists from test 1
    agent_uuid_1, was_new_1 = await resolve_agent_uuid(
        pool=pool, org_id=ORG_ID, claimed_agent_id=cid,
    )
    agent_uuid_2, was_new_2 = await resolve_agent_uuid(
        pool=pool, org_id=ORG_ID, claimed_agent_id=cid,
    )

    if was_new_1 or was_new_2:
        _fail(name, f"expected was_new=False for both calls, got {was_new_1}/{was_new_2}")
    if agent_uuid_1 != agent_uuid_2:
        _fail(name, f"uuid changed between calls: {agent_uuid_1} vs {agent_uuid_2}")
    _pass(f"both calls return same uuid {agent_uuid_1}, was_new=False")


async def test_3_auto_registered_row_attributes(pool: asyncpg.Pool) -> None:
    """Auto-registered row has bis_verified=false, attributes JSONB tagged
    correctly, operator-fillable fields are NULL."""
    name = "test_3_auto_registered_row_attributes"
    print(f"\n{name}")

    cid = _cid("attrs_check")
    await resolve_agent_uuid(
        pool=pool,
        org_id=ORG_ID,
        claimed_agent_id=cid,
        first_seen_event_id="evt_attrs_test_xyz",
    )

    row = await _read_row(pool, cid)
    if row is None:
        _fail(name, "row not found")

    # bis_verified MUST be false (column default; we never set it)
    if row["bis_verified"]:
        _fail(name, "bis_verified should be false on auto-registered row")
    if row["bis_confidence"] is not None:
        _fail(name, f"bis_confidence should be NULL, got {row['bis_confidence']}")
    if row["bis_match_decision"] is not None:
        _fail(name, f"bis_match_decision should be NULL, got {row['bis_match_decision']}")
    if row["bis_baseline_id"] is not None:
        _fail(name, f"bis_baseline_id should be NULL, got {row['bis_baseline_id']}")

    # Operator-fillable fields should be NULL
    if row["claimed_name"] is not None:
        _fail(name, f"claimed_name should be NULL, got {row['claimed_name']}")
    if row["class_id"] is not None:
        _fail(name, f"class_id should be NULL, got {row['class_id']}")

    # is_active should be true (column default)
    if not row["is_active"]:
        _fail(name, "is_active should be true")

    # attributes JSONB — asyncpg returns it as a string here; parse to verify
    attrs_raw = row["attributes"]
    attrs = json.loads(attrs_raw) if isinstance(attrs_raw, str) else attrs_raw
    if attrs.get("auto_registered") is not True:
        _fail(name, f"attributes.auto_registered should be true, got {attrs}")
    if attrs.get("first_seen_event_id") != "evt_attrs_test_xyz":
        _fail(name, f"attributes.first_seen_event_id mismatch: {attrs}")
    _pass(f"row has correct defaults and provenance attributes")


async def test_4_env_id_stored(pool: asyncpg.Pool) -> None:
    """env_id from input is stored on the auto-registered row."""
    name = "test_4_env_id_stored"
    print(f"\n{name}")

    # Find a real env_id to reference (FK constraint requires it to exist)
    real_env = await pool.fetchval(
        "SELECT env_id FROM environments WHERE org_id = $1 LIMIT 1",
        ORG_ID,
    )
    if real_env is None:
        _fail(name, "no environment row found for test org; can't test env_id FK")

    cid = _cid("with_env")
    await resolve_agent_uuid(
        pool=pool,
        org_id=ORG_ID,
        claimed_agent_id=cid,
        env_id=real_env,
        first_seen_event_id="evt_env_test",
    )

    row = await _read_row(pool, cid)
    if row is None:
        _fail(name, "row not found")
    if row["env_id"] != real_env:
        _fail(name, f"env_id mismatch: expected {real_env}, got {row['env_id']}")
    _pass(f"env_id correctly stored: {real_env}")


async def test_5_no_first_seen_event_id(pool: asyncpg.Pool) -> None:
    """When first_seen_event_id is omitted, attributes still has
    auto_registered=true but no first_seen_event_id key."""
    name = "test_5_no_first_seen_event_id"
    print(f"\n{name}")

    cid = _cid("no_event_id")
    await resolve_agent_uuid(
        pool=pool, org_id=ORG_ID, claimed_agent_id=cid,
    )

    row = await _read_row(pool, cid)
    attrs_raw = row["attributes"]
    attrs = json.loads(attrs_raw) if isinstance(attrs_raw, str) else attrs_raw
    if attrs.get("auto_registered") is not True:
        _fail(name, f"auto_registered should be true: {attrs}")
    if "first_seen_event_id" in attrs:
        _fail(name, f"first_seen_event_id should be absent: {attrs}")
    _pass(f"attributes={attrs} (no event_id, as expected)")


async def test_6_batch_resolve(pool: asyncpg.Pool) -> None:
    """Batch of 3 fresh + 2 existing -> mapping has all 5 uuids,
    newly_registered has only the 3 fresh."""
    name = "test_6_batch_resolve"
    print(f"\n{name}")

    fresh_ids = [_cid(f"batch_fresh_{i}") for i in range(3)]
    existing_ids = [_cid("first_sight"), _cid("attrs_check")]
    all_ids = fresh_ids + existing_ids

    env_id_by_id = {cid: None for cid in all_ids}
    event_id_by_id = {cid: f"evt_batch_{cid}" for cid in all_ids}

    mapping, newly = await resolve_agent_uuids(
        pool=pool,
        org_id=ORG_ID,
        claimed_agent_ids=all_ids,
        env_id_by_claimed_id=env_id_by_id,
        first_seen_event_id_by_claimed_id=event_id_by_id,
    )

    if set(mapping.keys()) != set(all_ids):
        _fail(name, f"mapping missing ids: {set(all_ids) - set(mapping.keys())}")
    if set(newly) != set(fresh_ids):
        _fail(name, f"newly_registered should be {set(fresh_ids)}, got {set(newly)}")
    # All UUIDs should be unique
    if len(set(mapping.values())) != len(all_ids):
        _fail(name, "duplicate UUIDs returned in batch mapping")
    _pass(f"batch resolved 5 ids ({len(newly)} new, {len(all_ids) - len(newly)} existing)")


async def test_7_batch_dedupe(pool: asyncpg.Pool) -> None:
    """Duplicate claimed_agent_ids in batch input collapse to one entry,
    with one auto-register, not multiple."""
    name = "test_7_batch_dedupe"
    print(f"\n{name}")

    cid = _cid("dedupe")
    duplicate_input = [cid, cid, cid]

    mapping, newly = await resolve_agent_uuids(
        pool=pool,
        org_id=ORG_ID,
        claimed_agent_ids=duplicate_input,
    )

    if len(mapping) != 1:
        _fail(name, f"mapping should have 1 entry, got {len(mapping)}")
    if len(newly) != 1:
        _fail(name, f"newly_registered should be 1, got {len(newly)} entries: {newly}")
    if newly[0] != cid:
        _fail(name, f"newly_registered should contain {cid}, got {newly[0]}")
    _pass(f"3 duplicate inputs -> 1 entry, 1 auto-register")


async def test_8_get_class_id(pool: asyncpg.Pool) -> None:
    """get_agent_class_id returns NULL for new agent, returns assigned
    class after operator update."""
    name = "test_8_get_class_id"
    print(f"\n{name}")

    cid = _cid("class_test")
    agent_uuid, _ = await resolve_agent_uuid(
        pool=pool, org_id=ORG_ID, claimed_agent_id=cid,
    )

    # Initially NULL
    class_id = await get_agent_class_id(pool, ORG_ID, agent_uuid)
    if class_id is not None:
        _fail(name, f"expected NULL initially, got {class_id}")

    # Simulate operator setting class_id
    await pool.execute(
        "UPDATE agent_registry SET class_id = $1 WHERE bis_agent_id = $2",
        "treasury_analyst",
        agent_uuid,
    )

    # Now should return the assigned class
    class_id = await get_agent_class_id(pool, ORG_ID, agent_uuid)
    if class_id != "treasury_analyst":
        _fail(name, f"expected 'treasury_analyst', got {class_id}")
    _pass(f"NULL -> 'treasury_analyst' after update")


async def test_9_empty_batch(pool: asyncpg.Pool) -> None:
    """Empty batch input -> empty mapping, empty newly list (no errors)."""
    name = "test_9_empty_batch"
    print(f"\n{name}")

    mapping, newly = await resolve_agent_uuids(
        pool=pool, org_id=ORG_ID, claimed_agent_ids=[],
    )

    if mapping != {} or newly != []:
        _fail(name, f"expected empty results, got mapping={mapping} newly={newly}")
    _pass(f"empty input -> empty mapping, empty newly list")


async def test_10_empty_string_rejected(pool: asyncpg.Pool) -> None:
    """Empty claimed_agent_id raises ValueError, no row inserted."""
    name = "test_10_empty_string_rejected"
    print(f"\n{name}")

    try:
        await resolve_agent_uuid(
            pool=pool, org_id=ORG_ID, claimed_agent_id="",
        )
        _fail(name, "expected ValueError for empty claimed_agent_id, got success")
    except ValueError as e:
        _pass(f"raised ValueError as expected: {e}")


# ---------------------------------------------------------------------------
# Runner
# ---------------------------------------------------------------------------


async def main() -> int:
    db_url = os.environ.get("DATABASE_URL")
    if not db_url:
        print("ERROR: DATABASE_URL env var is not set", file=sys.stderr)
        return 1

    print(f"BIS v2 registry.py smoke test")
    print(f"  org_id      = {ORG_ID}")
    print(f"  test prefix = {TEST_PREFIX}")
    print(f"  db_url      = {db_url.split('@')[-1] if '@' in db_url else '(local)'}")

    pool = await init_pool()

    try:
        # Sanity check — no rows with this prefix should exist yet
        existing = await pool.fetchval(
            """
            SELECT COUNT(*) FROM agent_registry
            WHERE org_id = $1 AND claimed_agent_id LIKE $2
            """,
            ORG_ID,
            f"{TEST_PREFIX}%",
        )
        if existing > 0:
            print(f"\nERROR: {existing} rows already exist with prefix "
                  f"{TEST_PREFIX!r} — aborting to avoid pollution",
                  file=sys.stderr)
            return 1

        start = time.time()
        await test_1_first_sight_auto_register(pool)
        await test_2_idempotent_second_call(pool)
        await test_3_auto_registered_row_attributes(pool)
        await test_4_env_id_stored(pool)
        await test_5_no_first_seen_event_id(pool)
        await test_6_batch_resolve(pool)
        await test_7_batch_dedupe(pool)
        await test_8_get_class_id(pool)
        await test_9_empty_batch(pool)
        await test_10_empty_string_rejected(pool)
        elapsed = time.time() - start

        print(f"\n✅ ALL 10 TESTS PASSED in {elapsed:.2f}s")
        return 0

    except AssertionError:
        print(f"\n❌ TEST FAILED")
        return 1
    finally:
        await _cleanup(pool)
        await close_pool(pool)


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
