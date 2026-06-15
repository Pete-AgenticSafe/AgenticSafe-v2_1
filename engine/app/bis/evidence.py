"""
BIS v2 — Tamper-evident evidence chain

Every drift verdict and every baseline enrollment produces an evidence
record. Each record stores prev_evidence_fingerprint = sha256 of the
prior record's body. Chain integrity is verified by walking from
genesis to head and recomputing each fingerprint.

Append-only enforcement is at the role/grant level in production (see
the migration's §11 commented block). This module always treats the
ledger as append-only — no UPDATE, no DELETE — even if the database
permits it during development.

Concurrency model
-----------------
Appending an evidence record requires three coordinated steps:
  1. SELECT current chain head (latest evidence_fingerprint per org)
  2. Compute new fingerprint = sha256(prev_fingerprint || canonical_body)
  3. INSERT with chain_position = (prior chain_position + 1)

These three steps must happen as a single atomic unit. Two concurrent
appends could otherwise produce two records both claiming to follow the
same prior, breaking the chain.

We use a Postgres advisory lock keyed on org_id, same pattern as
vocabulary.py. Held for the transaction duration. Released on commit.
Different orgs append in parallel; same-org appends serialize.

Determinism contract
--------------------
The fingerprint is byte-identical for the same input on every machine,
every Python version, every Postgres version. Critical pieces:
  - canonical JSON body: sort_keys=True, separators=(',', ':')
  - float values rounded to FINGERPRINT_FLOAT_DECIMALS before serialization
  - prev_fingerprint concatenated with '|' delimiter (does not appear in
    sha256 hex digests, so no escaping needed)
  - sha256 of UTF-8 bytes
  - genesis record uses the literal string 'GENESIS' for prev (so a
    record with prev=None is distinguishable from one with prev="")
"""

import hashlib
import json
from typing import Any

import asyncpg

from . import constants


# ---------------------------------------------------------------------------
# Lock key derivation
# ---------------------------------------------------------------------------


def _advisory_lock_key(org_id: str) -> int:
    """Deterministic 64-bit signed int key for pg_advisory_xact_lock.
    Keyed on (org_id, "evidence") — different from vocabulary's lock so
    the two never serialize against each other."""
    blob = f"bis_evidence|{org_id}".encode("utf-8")
    digest = hashlib.sha256(blob).digest()[:8]
    return int.from_bytes(digest, byteorder="big", signed=True)


# ---------------------------------------------------------------------------
# Canonical serialization
# ---------------------------------------------------------------------------


def _round_floats(value: Any) -> Any:
    """Recursively round all floats in a structure to FINGERPRINT_FLOAT_DECIMALS.

    Without this, IEEE 754 platform variation breaks byte-identity of
    fingerprints. Recursion handles nested dicts/lists/tuples.
    Ints are NOT rounded — they're already exact.
    """
    if isinstance(value, float):
        return round(value, constants.FINGERPRINT_FLOAT_DECIMALS)
    if isinstance(value, dict):
        return {k: _round_floats(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_round_floats(v) for v in value]
    return value


def _canonical_json(body: dict) -> str:
    """Serialize a body dict to canonical JSON for fingerprinting.

    sort_keys=True ensures deterministic key order across runs and
    Python versions. separators=(',', ':') strips whitespace for
    byte-stable output.
    """
    rounded = _round_floats(body)
    return json.dumps(rounded, sort_keys=True, separators=(",", ":"))


# ---------------------------------------------------------------------------
# Pure helper — fingerprint computation
# ---------------------------------------------------------------------------


def compute_evidence_fingerprint(
    evidence_body: dict,
    prev_fingerprint: str | None,
) -> str:
    """sha256 hex fingerprint for an evidence record.

    Composition:
        sha256( prev_fingerprint_or_'GENESIS' || '|' || canonical_json(body) )

    For genesis records (no prior in the chain), prev_fingerprint is None
    and is represented in the hash input as the literal string 'GENESIS'.
    This keeps the hash domain consistent (always a string before the '|')
    and ensures a record with prev=None has a different fingerprint than
    one with prev="" (the latter would be a real chain corruption).
    """
    canonical_body = _canonical_json(evidence_body)
    prev = prev_fingerprint if prev_fingerprint is not None else "GENESIS"
    blob = f"{prev}|{canonical_body}".encode("utf-8")
    return hashlib.sha256(blob).hexdigest()


# ---------------------------------------------------------------------------
# Append
# ---------------------------------------------------------------------------


async def append_evidence(
    pool: asyncpg.Pool,
    org_id: str,
    evidence_body: dict,
) -> dict:
    """Atomically append an evidence record to this org's chain.

    Args:
        pool:           asyncpg pool
        org_id:         org owning the chain
        evidence_body:  the record body (any JSON-serializable dict).
                        Caller decides shape — typically includes verdict
                        type, agent_id, drift values, signature_id, etc.

    Returns:
        {
            "evidence_id":               "<uuid>",
            "evidence_fingerprint":      "<sha256 hex>",
            "prev_evidence_fingerprint": "<sha256 hex or None>",
            "chain_position":            <int>,
        }

    Concurrency: holds a Postgres advisory lock keyed on org_id for the
    transaction duration. Two concurrent appends for the same org
    serialize. Different orgs append in parallel.
    """
    lock_key = _advisory_lock_key(org_id)

    async with pool.acquire() as conn:
        async with conn.transaction():
            # Hold lock — released on commit.
            await conn.execute("SELECT pg_advisory_xact_lock($1)", lock_key)

            # Fetch the current chain head for this org. Empty chain -> None.
            head_row = await conn.fetchrow(
                """
                SELECT evidence_fingerprint, chain_position
                FROM bis_evidence_records
                WHERE org_id = $1
                ORDER BY chain_position DESC
                LIMIT 1
                """,
                org_id,
            )
            if head_row is None:
                prev_fingerprint = None
                next_chain_position = 1
            else:
                prev_fingerprint = head_row["evidence_fingerprint"]
                next_chain_position = head_row["chain_position"] + 1

            # Compute the new fingerprint. Pure function of body + prev.
            new_fingerprint = compute_evidence_fingerprint(
                evidence_body=evidence_body,
                prev_fingerprint=prev_fingerprint,
            )

            # Round floats in the stored body so what's recomputed during
            # integrity verification matches what was originally hashed.
            # Without this, the database round-trip could change float
            # representations and break the chain.
            stored_body = _round_floats(evidence_body)
            body_json = json.dumps(stored_body, sort_keys=True)

            # INSERT. The unique constraint on (org_id, chain_position) is
            # the hard guard against two concurrent inserts at the same
            # position; the advisory lock prevents that case from arising,
            # and the constraint catches the impossible-by-design case as
            # a backstop.
            row = await conn.fetchrow(
                """
                INSERT INTO bis_evidence_records (
                    org_id, evidence_fingerprint, prev_evidence_fingerprint,
                    chain_position, evidence_jsonb
                ) VALUES (
                    $1, $2, $3, $4, $5::jsonb
                )
                RETURNING evidence_id, chain_position
                """,
                org_id,
                new_fingerprint,
                prev_fingerprint,
                next_chain_position,
                body_json,
            )

            return {
                "evidence_id": str(row["evidence_id"]),
                "evidence_fingerprint": new_fingerprint,
                "prev_evidence_fingerprint": prev_fingerprint,
                "chain_position": int(row["chain_position"]),
            }


# ---------------------------------------------------------------------------
# Chain integrity verification
# ---------------------------------------------------------------------------


async def verify_chain_integrity(
    pool: asyncpg.Pool,
    org_id: str,
    max_records: int | None = None,
) -> dict:
    """Walk the org's chain from genesis to head, recompute each fingerprint,
    and verify the prev-pointer links.

    Returns:
        {
            "valid":            bool,
            "checked":          <int>,    # records walked
            "chain_length":     <int>,    # total records in chain
            "broken_at":        <int|None>,  # chain_position where break detected
            "break_reason":     <str|None>,  # human-readable failure cause
        }

    A chain is valid when every record's evidence_fingerprint matches
    sha256(prev || '|' || canonical_json(body)) AND every record's
    prev_evidence_fingerprint equals the immediately preceding record's
    evidence_fingerprint.

    The first record (chain_position=1) must have prev_evidence_fingerprint=NULL.

    Args:
        max_records: cap on records to walk. None = walk entire chain.
                     Useful for spot-checking very long chains in dev/test;
                     production calls should pass None to verify in full.
    """
    # Total chain length (independent of any walk cap)
    chain_length = await pool.fetchval(
        "SELECT COUNT(*) FROM bis_evidence_records WHERE org_id = $1",
        org_id,
    )
    chain_length = int(chain_length or 0)

    if chain_length == 0:
        return {
            "valid": True,
            "checked": 0,
            "chain_length": 0,
            "broken_at": None,
            "break_reason": None,
        }

    # Pull records in chain order. For very large chains, swap this to
    # cursor-based iteration. At our scale (one record per drift verdict
    # per agent per tick), entire-chain pull is fine.
    if max_records is not None:
        rows = await pool.fetch(
            """
            SELECT chain_position, evidence_fingerprint,
                   prev_evidence_fingerprint, evidence_jsonb::text AS body_text
            FROM bis_evidence_records
            WHERE org_id = $1
            ORDER BY chain_position ASC
            LIMIT $2
            """,
            org_id,
            max_records,
        )
    else:
        rows = await pool.fetch(
            """
            SELECT chain_position, evidence_fingerprint,
                   prev_evidence_fingerprint, evidence_jsonb::text AS body_text
            FROM bis_evidence_records
            WHERE org_id = $1
            ORDER BY chain_position ASC
            """,
            org_id,
        )

    expected_position = 1
    expected_prev_fingerprint: str | None = None
    checked = 0

    for row in rows:
        position = int(row["chain_position"])
        stored_fingerprint = row["evidence_fingerprint"]
        stored_prev = row["prev_evidence_fingerprint"]
        body_text = row["body_text"]

        # 1. Position monotonicity: each record's position must be exactly
        #    one greater than the previous (no gaps, no duplicates).
        if position != expected_position:
            return {
                "valid": False,
                "checked": checked,
                "chain_length": chain_length,
                "broken_at": position,
                "break_reason": (
                    f"chain_position gap: expected {expected_position}, "
                    f"got {position}"
                ),
            }

        # 2. prev_fingerprint must match the previous record's fingerprint
        #    (or NULL for genesis).
        if stored_prev != expected_prev_fingerprint:
            return {
                "valid": False,
                "checked": checked,
                "chain_length": chain_length,
                "broken_at": position,
                "break_reason": (
                    f"prev_evidence_fingerprint mismatch: "
                    f"expected {expected_prev_fingerprint!r}, "
                    f"got {stored_prev!r}"
                ),
            }

        # 3. Recompute fingerprint from body + prev and compare to stored.
        try:
            body_dict = json.loads(body_text)
        except json.JSONDecodeError as e:
            return {
                "valid": False,
                "checked": checked,
                "chain_length": chain_length,
                "broken_at": position,
                "break_reason": f"evidence_jsonb is not valid JSON: {e}",
            }

        recomputed = compute_evidence_fingerprint(
            evidence_body=body_dict,
            prev_fingerprint=stored_prev,
        )
        if recomputed != stored_fingerprint:
            return {
                "valid": False,
                "checked": checked,
                "chain_length": chain_length,
                "broken_at": position,
                "break_reason": (
                    f"fingerprint mismatch: stored={stored_fingerprint}, "
                    f"recomputed={recomputed}"
                ),
            }

        checked += 1
        expected_position = position + 1
        expected_prev_fingerprint = stored_fingerprint

    return {
        "valid": True,
        "checked": checked,
        "chain_length": chain_length,
        "broken_at": None,
        "break_reason": None,
    }
