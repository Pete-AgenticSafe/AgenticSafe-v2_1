"""
BIS v2 — Vocabulary management

The vocabulary is a per-(org_id, vocabulary_version) append-only dictionary
mapping feature_key -> integer feature_index. Every signature is built by
looking up its feature keys in the vocabulary and writing values into the
corresponding indices of a fixed-dimension vector(4096).

Concurrency model
-----------------
This module is the ONLY file in engine/app/bis/ that uses explicit
pool.acquire() + conn.transaction() blocks. The rest of BIS uses the
single-statement pool.execute() / pool.fetch() pattern that matches the
rest of the engine codebase (see simulation.py, queue.py, etc.).

The reason: get_or_assign_indices() needs three statements
(pg_advisory_xact_lock + SELECT MAX + INSERT) to share the same connection
and the same transaction so that the lock actually locks the subsequent
SELECT and INSERT. With pool.execute() each call gets a fresh connection
from the pool, the advisory lock has no effect on later statements, and
two concurrent ticks can assign the same feature_index to different keys.

If you find yourself wanting to "simplify" this module to match the rest
of the engine — don't. Read this comment again first. The transaction is
load-bearing.

API surface
-----------
get_or_assign_index(pool, org_id, feature_key, vocabulary_version) -> int
    Idempotent. Returns the integer index for the key in this (org, version).
    Inserts a new row if needed.

get_or_assign_indices(pool, org_id, feature_keys, vocabulary_version)
    -> dict[str, int]
    Batch version. Single transaction, single advisory lock acquisition.
    Required for the per-tick path which adds many keys at once.

load_vocabulary(pool, org_id, vocabulary_version) -> dict[str, int]
    Read-only. Returns the entire {feature_key: feature_index} mapping.

vocabulary_size(pool, org_id, vocabulary_version) -> int
    Read-only. Number of keys currently assigned.
"""

import hashlib
from typing import Iterable

import asyncpg

from . import constants


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------


class VocabularyFullError(Exception):
    """Raised when adding a key would exceed VOCABULARY_DIM_CAP for the
    (org_id, vocabulary_version). Operator action required: bump
    vocabulary_version to start a fresh dictionary."""


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------


def _advisory_lock_key(org_id: str, vocabulary_version: str) -> int:
    """Deterministic 64-bit signed int key for pg_advisory_xact_lock.

    Postgres advisory locks take a bigint. We hash (org_id, version) to a
    bigint so different (org, version) pairs get different locks and the
    same pair always gets the same lock across ticks.

    sha256 -> first 8 bytes -> signed int64. Collisions are astronomically
    unlikely; even if two pairs collide, the worst case is unnecessary
    serialization, never incorrectness.
    """
    blob = f"bis_vocab|{org_id}|{vocabulary_version}".encode("utf-8")
    digest = hashlib.sha256(blob).digest()[:8]
    # Postgres bigint is signed int64. Interpret first 8 bytes as such.
    return int.from_bytes(digest, byteorder="big", signed=True)


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


async def get_or_assign_index(
    pool: asyncpg.Pool,
    org_id: str,
    feature_key: str,
    vocabulary_version: str = constants.INITIAL_VOCABULARY_VERSION,
) -> int:
    """Return the feature_index for (org_id, feature_key, vocabulary_version),
    inserting a new row if needed. Idempotent and concurrency-safe."""
    result = await get_or_assign_indices(
        pool=pool,
        org_id=org_id,
        feature_keys=[feature_key],
        vocabulary_version=vocabulary_version,
    )
    return result[feature_key]


async def get_or_assign_indices(
    pool: asyncpg.Pool,
    org_id: str,
    feature_keys: Iterable[str],
    vocabulary_version: str = constants.INITIAL_VOCABULARY_VERSION,
) -> dict[str, int]:
    """Batch resolve a set of feature_keys to their indices.

    For each key:
      - if it already exists in (org_id, vocabulary_version), return its index
      - otherwise, assign the next available index and insert it

    Concurrency: holds a Postgres advisory lock keyed on (org_id, version)
    for the transaction's duration. Two ticks for the same (org, version)
    serialize on this lock; ticks for different orgs or versions proceed
    in parallel.

    Raises VocabularyFullError if assigning the requested keys would exceed
    VOCABULARY_DIM_CAP. The transaction rolls back; no partial assignments
    persist.

    Returns a dict mapping every input key to its assigned index. Duplicate
    keys in the input collapse to one entry.
    """
    # De-duplicate while preserving order so the assigned indices are
    # deterministic for a given input order.
    unique_keys: list[str] = []
    seen: set[str] = set()
    for key in feature_keys:
        if key not in seen:
            seen.add(key)
            unique_keys.append(key)

    if not unique_keys:
        return {}

    lock_key = _advisory_lock_key(org_id, vocabulary_version)

    # Explicit pool.acquire() + conn.transaction() is required here — see
    # module docstring. Do not refactor to plain pool.execute() calls.
    async with pool.acquire() as conn:
        async with conn.transaction():
            # Hold lock for rest of this transaction. Released on commit.
            await conn.execute("SELECT pg_advisory_xact_lock($1)", lock_key)

            # Fetch existing assignments for all requested keys in one query.
            existing_rows = await conn.fetch(
                """
                SELECT feature_key, feature_index
                FROM bis_vocabulary
                WHERE org_id = $1
                  AND vocabulary_version = $2
                  AND feature_key = ANY($3::text[])
                """,
                org_id,
                vocabulary_version,
                unique_keys,
            )
            result: dict[str, int] = {
                row["feature_key"]: row["feature_index"] for row in existing_rows
            }

            # Determine which keys are missing and need assignment.
            missing_keys = [k for k in unique_keys if k not in result]
            if not missing_keys:
                return result

            # Find the current max index. Empty vocab -> start at 0.
            current_max = await conn.fetchval(
                """
                SELECT COALESCE(MAX(feature_index), -1)
                FROM bis_vocabulary
                WHERE org_id = $1
                  AND vocabulary_version = $2
                """,
                org_id,
                vocabulary_version,
            )

            # Pre-flight cap check — fail loud BEFORE insert with a typed
            # exception, instead of letting the DB CHECK constraint throw.
            new_count_after_insert = current_max + 1 + len(missing_keys)
            if new_count_after_insert > constants.VOCABULARY_DIM_CAP:
                raise VocabularyFullError(
                    f"vocabulary full for org_id={org_id} "
                    f"vocabulary_version={vocabulary_version}: "
                    f"current size {current_max + 1}, "
                    f"need to add {len(missing_keys)}, "
                    f"cap {constants.VOCABULARY_DIM_CAP}"
                )

            # Build batch insert rows: (org_id, key, index, version)
            insert_rows = []
            for offset, key in enumerate(missing_keys):
                new_index = current_max + 1 + offset
                insert_rows.append(
                    (org_id, key, new_index, vocabulary_version)
                )
                result[key] = new_index

            # Batch insert via executemany. Advisory lock guarantees no
            # concurrent writer is choosing the same indices.
            #
            # Note: deliberately no ON CONFLICT — under the advisory lock,
            # conflicts on (org_id, feature_key, version) cannot happen.
            # Any conflict here indicates a real bug (lock not held) and
            # we want to fail loud, not mask it.
            await conn.executemany(
                """
                INSERT INTO bis_vocabulary
                    (org_id, feature_key, feature_index, vocabulary_version)
                VALUES ($1, $2, $3, $4)
                """,
                insert_rows,
            )

            return result


async def load_vocabulary(
    pool: asyncpg.Pool,
    org_id: str,
    vocabulary_version: str = constants.INITIAL_VOCABULARY_VERSION,
) -> dict[str, int]:
    """Return the full {feature_key: feature_index} map for this
    (org_id, vocabulary_version). Read-only; no lock needed."""
    rows = await pool.fetch(
        """
        SELECT feature_key, feature_index
        FROM bis_vocabulary
        WHERE org_id = $1 AND vocabulary_version = $2
        """,
        org_id,
        vocabulary_version,
    )
    return {row["feature_key"]: row["feature_index"] for row in rows}


async def vocabulary_size(
    pool: asyncpg.Pool,
    org_id: str,
    vocabulary_version: str = constants.INITIAL_VOCABULARY_VERSION,
) -> int:
    """Return the number of feature keys currently assigned in this
    (org_id, vocabulary_version)."""
    n = await pool.fetchval(
        """
        SELECT COUNT(*)
        FROM bis_vocabulary
        WHERE org_id = $1 AND vocabulary_version = $2
        """,
        org_id,
        vocabulary_version,
    )
    return int(n)
