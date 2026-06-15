"""
BIS v2 — Evidence chain smoke test

Exercises every code path in evidence.py:
  - Pure helper: compute_evidence_fingerprint (genesis vs linked, determinism)
  - append_evidence orchestrator (genesis, subsequent, concurrent)
  - verify_chain_integrity (clean chain, tampered fingerprint, broken link,
    position gap, empty chain)

Test isolation
--------------
We use a synthetic test org_id rather than the real one because
agent_registry has no FK from bis_evidence_records — we don't need a real
org to be present, and we avoid any chance of interleaving with real
evidence records.

Cleanup deletes test rows by org_id LIKE prefix.

Usage:
    cd /Users/pete/AgenticSafe/Development/V2_0/engine
    export DATABASE_URL=postgresql://portal:<pass>@127.0.0.1:5432/agenticsafe
    python3.13 -m app.bis.test_evidence_smoke

Exit code 0 = all tests passed.
"""

import asyncio
import asyncio as _asyncio
import json
import os
import sys
import time
from datetime import datetime, timezone

import asyncpg

from app.db.pool import close_pool, init_pool

from .evidence import (
    append_evidence,
    compute_evidence_fingerprint,
    verify_chain_integrity,
)


# ---------------------------------------------------------------------------
# Test configuration
# ---------------------------------------------------------------------------

_RUN_TAG = (
    datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    + f"_{os.getpid()}"
)
TEST_ORG_PREFIX = f"smoke_evidence_{_RUN_TAG}"


def _org(suffix: str) -> str:
    """Generate a unique test org_id per test case."""
    return f"{TEST_ORG_PREFIX}_{suffix}"


# ---------------------------------------------------------------------------
# Test helpers
# ---------------------------------------------------------------------------


def _pass(name: str) -> None:
    print(f"  ✅ {name}")


def _fail(name: str, msg: str) -> None:
    print(f"  ❌ {name}: {msg}")
    raise AssertionError(f"{name}: {msg}")


async def _cleanup(pool: asyncpg.Pool) -> None:
    """Delete all evidence rows from any test org from this run."""
    deleted = await pool.fetchval(
        """
        WITH d AS (
            DELETE FROM bis_evidence_records
            WHERE org_id LIKE $1
            RETURNING 1
        )
        SELECT COUNT(*) FROM d
        """,
        f"{TEST_ORG_PREFIX}%",
    )
    print(f"\nCleanup: deleted {deleted} test evidence rows "
          f"with org_id prefix={TEST_ORG_PREFIX!r}")


# ---------------------------------------------------------------------------
# Pure helper tests (no DB)
# ---------------------------------------------------------------------------


def test_1_fingerprint_genesis() -> None:
    """Genesis record (prev_fingerprint=None) produces a stable hash."""
    name = "test_1_fingerprint_genesis"
    print(f"\n{name}")
    body = {"verdict": "test", "value": 1}
    fp_a = compute_evidence_fingerprint(body, None)
    fp_b = compute_evidence_fingerprint(body, None)
    if fp_a != fp_b:
        _fail(name, f"non-deterministic: {fp_a} vs {fp_b}")
    if len(fp_a) != 64:  # sha256 hex is 64 chars
        _fail(name, f"unexpected length: {len(fp_a)}")
    _pass(f"genesis fingerprint stable -> {fp_a[:16]}...")


def test_2_fingerprint_changes_with_prev() -> None:
    """Same body, different prev_fingerprint -> different output."""
    name = "test_2_fingerprint_changes_with_prev"
    print(f"\n{name}")
    body = {"x": 1}
    fp_genesis = compute_evidence_fingerprint(body, None)
    fp_linked = compute_evidence_fingerprint(body, "abc123")
    if fp_genesis == fp_linked:
        _fail(name, "prev_fingerprint had no effect on output")
    # Genesis (None) should also differ from prev=""
    fp_empty_prev = compute_evidence_fingerprint(body, "")
    if fp_genesis == fp_empty_prev:
        _fail(name, "prev=None should differ from prev=''")
    _pass(f"prev_fingerprint changes output; None != '' (corruption detection)")


def test_3_fingerprint_changes_with_body() -> None:
    """Different bodies -> different fingerprints."""
    name = "test_3_fingerprint_changes_with_body"
    print(f"\n{name}")
    fp_a = compute_evidence_fingerprint({"x": 1}, "prev")
    fp_b = compute_evidence_fingerprint({"x": 2}, "prev")
    if fp_a == fp_b:
        _fail(name, "body change had no effect on output")
    _pass(f"body delta -> different fingerprint")


def test_4_fingerprint_key_order_irrelevant() -> None:
    """sort_keys=True ensures key order in body dict doesn't matter."""
    name = "test_4_fingerprint_key_order_irrelevant"
    print(f"\n{name}")
    fp_a = compute_evidence_fingerprint({"a": 1, "b": 2}, "prev")
    fp_b = compute_evidence_fingerprint({"b": 2, "a": 1}, "prev")
    if fp_a != fp_b:
        _fail(name, f"key order changed fingerprint: {fp_a} vs {fp_b}")
    _pass(f"key reorder -> identical fingerprint")


def test_5_fingerprint_float_rounding() -> None:
    """Floats with same 6dp value but different precision produce
    identical fingerprints. Verified: round(0.1234564, 6) == round(0.1234562, 6)
    == 0.123456 — both genuinely round to the same 6dp value."""
    name = "test_5_fingerprint_float_rounding"
    print(f"\n{name}")
    # Both round to 0.123456 at 6dp
    fp_a = compute_evidence_fingerprint({"v": 0.1234564}, None)
    fp_b = compute_evidence_fingerprint({"v": 0.1234562}, None)
    if fp_a != fp_b:
        _fail(name, f"floats with same 6dp rounded value differ: {fp_a} vs {fp_b}")
    # 0.12345651 rounds to 0.123457 (genuinely different from 0.123456)
    fp_c = compute_evidence_fingerprint({"v": 0.12345651}, None)
    if fp_a == fp_c:
        _fail(name, "different 6dp floats produced same fingerprint")
    _pass(f"floats round to 6dp before hashing; real differences preserved")


def test_6_fingerprint_nested_floats() -> None:
    """Floats inside nested dicts/lists are also rounded recursively.
    Pairs chosen so each pair shares the same 6dp value:
      0.1234564 / 0.1234562 -> both 0.123456
      0.1111114 / 0.1111112 -> both 0.111111
      0.8888884 / 0.8888882 -> both 0.888888
    """
    name = "test_6_fingerprint_nested_floats"
    print(f"\n{name}")
    body_a = {
        "drift": {"distance": 0.1234564, "shares": [0.1111114, 0.8888884]},
    }
    body_b = {
        "drift": {"distance": 0.1234562, "shares": [0.1111112, 0.8888882]},
    }
    # All values round to identical 6dp values
    fp_a = compute_evidence_fingerprint(body_a, None)
    fp_b = compute_evidence_fingerprint(body_b, None)
    if fp_a != fp_b:
        _fail(name, f"nested floats not rounded: {fp_a} vs {fp_b}")
    _pass(f"nested float rounding works recursively")


# ---------------------------------------------------------------------------
# DB-backed tests
# ---------------------------------------------------------------------------


async def test_7_genesis_append(pool: asyncpg.Pool) -> None:
    """First append to a fresh org -> chain_position=1, prev=None."""
    name = "test_7_genesis_append"
    print(f"\n{name}")
    org_id = _org("genesis")
    body = {"verdict": "first_record", "agent": "alpha"}
    result = await append_evidence(pool, org_id, body)

    if result["chain_position"] != 1:
        _fail(name, f"expected chain_position=1, got {result['chain_position']}")
    if result["prev_evidence_fingerprint"] is not None:
        _fail(name, f"genesis should have prev=None, got {result['prev_evidence_fingerprint']}")
    if len(result["evidence_fingerprint"]) != 64:
        _fail(name, f"fingerprint length: {len(result['evidence_fingerprint'])}")
    _pass(f"genesis: chain_position=1, prev=None, fp={result['evidence_fingerprint'][:16]}...")


async def test_8_subsequent_append(pool: asyncpg.Pool) -> None:
    """Second append links to first; chain_position=2, prev=first's fp."""
    name = "test_8_subsequent_append"
    print(f"\n{name}")
    org_id = _org("subsequent")

    first = await append_evidence(pool, org_id, {"step": 1})
    second = await append_evidence(pool, org_id, {"step": 2})

    if second["chain_position"] != 2:
        _fail(name, f"expected chain_position=2, got {second['chain_position']}")
    if second["prev_evidence_fingerprint"] != first["evidence_fingerprint"]:
        _fail(name, f"prev_fingerprint mismatch: expected {first['evidence_fingerprint']}, "
                    f"got {second['prev_evidence_fingerprint']}")
    if second["evidence_fingerprint"] == first["evidence_fingerprint"]:
        _fail(name, "two different bodies produced same fingerprint")
    _pass(f"second record: position=2, prev links to first")


async def test_9_long_chain_intact(pool: asyncpg.Pool) -> None:
    """Append 25 records; verify_chain_integrity walks all of them OK."""
    name = "test_9_long_chain_intact"
    print(f"\n{name}")
    org_id = _org("long_chain")

    expected_positions = []
    for i in range(25):
        result = await append_evidence(pool, org_id, {"i": i, "data": f"record_{i}"})
        expected_positions.append(result["chain_position"])

    if expected_positions != list(range(1, 26)):
        _fail(name, f"chain positions not monotonic: {expected_positions}")

    integrity = await verify_chain_integrity(pool, org_id)
    if not integrity["valid"]:
        _fail(name, f"chain reported invalid: {integrity}")
    if integrity["checked"] != 25 or integrity["chain_length"] != 25:
        _fail(name, f"check counts wrong: {integrity}")
    _pass(f"25-record chain valid; checked={integrity['checked']}")


async def test_10_empty_chain_valid(pool: asyncpg.Pool) -> None:
    """Empty chain (org with no records) is reported valid."""
    name = "test_10_empty_chain_valid"
    print(f"\n{name}")
    org_id = _org("empty")
    integrity = await verify_chain_integrity(pool, org_id)
    if not integrity["valid"]:
        _fail(name, f"empty chain should be valid: {integrity}")
    if integrity["checked"] != 0 or integrity["chain_length"] != 0:
        _fail(name, f"counts: {integrity}")
    _pass(f"empty chain -> valid, checked=0")


async def test_11_tampered_fingerprint_detected(pool: asyncpg.Pool) -> None:
    """Manually corrupt a stored fingerprint -> integrity check catches it."""
    name = "test_11_tampered_fingerprint_detected"
    print(f"\n{name}")
    org_id = _org("tampered_fp")

    # Build a 5-record chain
    for i in range(5):
        await append_evidence(pool, org_id, {"i": i})

    # Tamper with record at position 3 (mid-chain)
    await pool.execute(
        """
        UPDATE bis_evidence_records
        SET evidence_fingerprint = $1
        WHERE org_id = $2 AND chain_position = 3
        """,
        "0" * 64,  # bogus sha256
        org_id,
    )

    integrity = await verify_chain_integrity(pool, org_id)
    if integrity["valid"]:
        _fail(name, f"tampered chain reported valid: {integrity}")
    if integrity["broken_at"] != 3:
        _fail(name, f"expected broken_at=3, got {integrity['broken_at']}")
    if "fingerprint mismatch" not in (integrity["break_reason"] or ""):
        _fail(name, f"expected fingerprint mismatch reason, got {integrity['break_reason']}")
    _pass(f"tampered fp at position 3 -> detected ({integrity['break_reason'][:60]}...)")


async def test_12_broken_link_detected(pool: asyncpg.Pool) -> None:
    """Manually overwrite prev_evidence_fingerprint -> integrity catches break."""
    name = "test_12_broken_link_detected"
    print(f"\n{name}")
    org_id = _org("broken_link")

    for i in range(5):
        await append_evidence(pool, org_id, {"i": i})

    # Break the prev-pointer at position 4
    await pool.execute(
        """
        UPDATE bis_evidence_records
        SET prev_evidence_fingerprint = $1
        WHERE org_id = $2 AND chain_position = 4
        """,
        "f" * 64,
        org_id,
    )

    integrity = await verify_chain_integrity(pool, org_id)
    if integrity["valid"]:
        _fail(name, f"broken chain reported valid: {integrity}")
    if integrity["broken_at"] != 4:
        _fail(name, f"expected broken_at=4, got {integrity['broken_at']}")
    # Could be detected as "prev mismatch" OR "fingerprint mismatch" depending
    # on which check runs first in the verifier — both are valid catches.
    reason = integrity["break_reason"] or ""
    if "mismatch" not in reason:
        _fail(name, f"expected mismatch reason, got {reason}")
    _pass(f"broken link at position 4 -> detected ({reason[:60]}...)")


async def test_13_position_gap_detected(pool: asyncpg.Pool) -> None:
    """Manually delete a mid-chain record -> integrity catches gap."""
    name = "test_13_position_gap_detected"
    print(f"\n{name}")
    org_id = _org("gap")

    for i in range(5):
        await append_evidence(pool, org_id, {"i": i})

    # Delete record at position 3, leaving 1, 2, 4, 5
    await pool.execute(
        "DELETE FROM bis_evidence_records WHERE org_id = $1 AND chain_position = 3",
        org_id,
    )

    integrity = await verify_chain_integrity(pool, org_id)
    if integrity["valid"]:
        _fail(name, f"chain with gap reported valid: {integrity}")
    if integrity["broken_at"] != 4:
        _fail(name, f"expected gap detected at position 4 (where 3 should have been), "
                    f"got broken_at={integrity['broken_at']}")
    if "chain_position gap" not in (integrity["break_reason"] or ""):
        _fail(name, f"expected gap reason, got {integrity['break_reason']}")
    _pass(f"position gap detected at 4 (record 3 missing)")


async def test_14_concurrent_appends_serialize(pool: asyncpg.Pool) -> None:
    """N concurrent appends to the same org produce a valid sequential chain.

    The advisory lock should serialize them; chain_position values must be
    1..N with no gaps, no duplicates, valid integrity.
    """
    name = "test_14_concurrent_appends_serialize"
    print(f"\n{name}")
    org_id = _org("concurrent")
    N = 20

    # Fire N appends concurrently
    tasks = [
        append_evidence(pool, org_id, {"task_index": i, "ts": time.time_ns()})
        for i in range(N)
    ]
    results = await _asyncio.gather(*tasks)

    positions = sorted(r["chain_position"] for r in results)
    if positions != list(range(1, N + 1)):
        _fail(name, f"positions not 1..{N}: {positions}")

    fingerprints = [r["evidence_fingerprint"] for r in results]
    if len(set(fingerprints)) != N:
        _fail(name, "duplicate fingerprints across concurrent appends")

    integrity = await verify_chain_integrity(pool, org_id)
    if not integrity["valid"]:
        _fail(name, f"concurrent appends produced invalid chain: {integrity}")
    if integrity["chain_length"] != N:
        _fail(name, f"expected chain_length={N}, got {integrity['chain_length']}")
    _pass(f"{N} concurrent appends -> positions 1..{N}, valid chain")


async def test_15_max_records_partial_walk(pool: asyncpg.Pool) -> None:
    """max_records limits how many records the verifier walks; checked
    reflects that, chain_length still reports total."""
    name = "test_15_max_records_partial_walk"
    print(f"\n{name}")
    org_id = _org("partial")

    for i in range(10):
        await append_evidence(pool, org_id, {"i": i})

    integrity = await verify_chain_integrity(pool, org_id, max_records=4)
    if not integrity["valid"]:
        _fail(name, f"clean chain reported invalid: {integrity}")
    if integrity["checked"] != 4:
        _fail(name, f"expected checked=4, got {integrity['checked']}")
    if integrity["chain_length"] != 10:
        _fail(name, f"expected chain_length=10, got {integrity['chain_length']}")
    _pass(f"max_records=4: checked=4, chain_length=10")


# ---------------------------------------------------------------------------
# Runner
# ---------------------------------------------------------------------------


async def main() -> int:
    db_url = os.environ.get("DATABASE_URL")
    if not db_url:
        print("ERROR: DATABASE_URL env var is not set", file=sys.stderr)
        return 1

    print(f"BIS v2 evidence.py smoke test")
    print(f"  test org prefix = {TEST_ORG_PREFIX}")
    print(f"  db_url          = {db_url.split('@')[-1] if '@' in db_url else '(local)'}")

    # Pure helper tests run before any DB connection
    try:
        test_1_fingerprint_genesis()
        test_2_fingerprint_changes_with_prev()
        test_3_fingerprint_changes_with_body()
        test_4_fingerprint_key_order_irrelevant()
        test_5_fingerprint_float_rounding()
        test_6_fingerprint_nested_floats()
    except AssertionError:
        print("\n❌ PURE TEST FAILED")
        return 1

    pool = await init_pool()

    try:
        # Sanity check
        existing = await pool.fetchval(
            "SELECT COUNT(*) FROM bis_evidence_records WHERE org_id LIKE $1",
            f"{TEST_ORG_PREFIX}%",
        )
        if existing > 0:
            print(f"\nERROR: {existing} test evidence rows exist; aborting",
                  file=sys.stderr)
            return 1

        start = time.time()
        await test_7_genesis_append(pool)
        await test_8_subsequent_append(pool)
        await test_9_long_chain_intact(pool)
        await test_10_empty_chain_valid(pool)
        await test_11_tampered_fingerprint_detected(pool)
        await test_12_broken_link_detected(pool)
        await test_13_position_gap_detected(pool)
        await test_14_concurrent_appends_serialize(pool)
        await test_15_max_records_partial_walk(pool)
        elapsed = time.time() - start

        print(f"\n✅ ALL 15 TESTS PASSED in {elapsed:.2f}s")
        return 0

    except AssertionError:
        print(f"\n❌ TEST FAILED")
        return 1
    finally:
        await _cleanup(pool)
        await close_pool(pool)


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
