"""
BIS v2 — Baseline management

Two scopes of baseline:

1. Per-agent baseline (bis_baselines table)
   Operator-enrolled snapshot. "This is what this agent looks like when
   it's behaving correctly." One active baseline per (org, agent) at a
   time, enforced by the partial unique index idx_active_baseline.
   Rotation archives the prior active row and inserts a new active one.
   Old archived rows are retained for evidence reproducibility — when an
   evidence record references baseline_id, that exact row must remain
   retrievable.

2. Per-class baseline (bis_class_baselines table)
   Computed centroid across all signatures of agents sharing a class_id.
   "This is what agents of class X collectively look like." Recomputed
   on schedule. Old rows are KEPT (not replaced) so evidence records
   referencing prior class baselines can still be resolved.

Every baseline mutation appends an evidence record. The audit trail is
the source of truth for which baseline was in effect at any point in time.

Concurrency
-----------
Per-agent baseline mutations (enroll/rotate) hold a Postgres advisory
lock keyed on (org_id, bis_agent_id, "baseline") so two operators can't
race on rotation. Class baseline computation is idempotent (one row per
(org, class, vocabulary_version, computed_at)) and doesn't lock.
"""

import hashlib
import math
import uuid
from typing import Any

import asyncpg

from . import constants
from . import evidence as evidence_module


# ---------------------------------------------------------------------------
# Lock key derivation
# ---------------------------------------------------------------------------


def _baseline_lock_key(org_id: str, bis_agent_id: uuid.UUID) -> int:
    """Per-(org, agent) advisory lock key. 64-bit signed int.
    Distinct from vocabulary's lock and evidence's lock so the three
    don't serialize against each other."""
    blob = f"bis_baseline|{org_id}|{bis_agent_id}".encode("utf-8")
    digest = hashlib.sha256(blob).digest()[:8]
    return int.from_bytes(digest, byteorder="big", signed=True)


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------


def _parse_pgvector_text(text: str) -> list[float]:
    """Parse pgvector's text representation '[0.1,0.2,...]' into list[float].

    Same parser used in drift.py — kept here too to avoid a cross-module
    import for a one-line helper."""
    if not text or not text.startswith("[") or not text.endswith("]"):
        raise ValueError(f"unexpected pgvector text format: {text[:60]!r}")
    body = text[1:-1].strip()
    if not body:
        return []
    return [float(x) for x in body.split(",")]


def _vector_to_pgvector_literal(vector: list[float]) -> str:
    """Serialize list[float] -> pgvector text literal '[v1,v2,...]'.

    Same format signature.py uses. Round to FINGERPRINT_FLOAT_DECIMALS
    for byte-stable representation, then format with the same precision.
    """
    fmt = f".{constants.FINGERPRINT_FLOAT_DECIMALS}f"
    return "[" + ",".join(format(round(v, constants.FINGERPRINT_FLOAT_DECIMALS), fmt) for v in vector) + "]"


# ---------------------------------------------------------------------------
# Per-agent baseline
# ---------------------------------------------------------------------------


async def get_active_baseline(
    pool: asyncpg.Pool,
    org_id: str,
    bis_agent_id: uuid.UUID,
) -> dict | None:
    """Return the currently active baseline for an agent, or None if not enrolled.

    Used by future verify/identification flows. The partial unique index
    idx_active_baseline guarantees zero or one row matches.
    """
    row = await pool.fetchrow(
        """
        SELECT baseline_id, baseline_signature_id, baseline_version,
               status, created_at
        FROM bis_baselines
        WHERE org_id = $1
          AND bis_agent_id = $2
          AND status = 'active'
        """,
        org_id,
        bis_agent_id,
    )
    if row is None:
        return None
    return {
        "baseline_id": str(row["baseline_id"]),
        "baseline_signature_id": row["baseline_signature_id"],
        "baseline_version": int(row["baseline_version"]),
        "status": row["status"],
        "created_at": row["created_at"].isoformat(),
    }


async def enroll_baseline(
    pool: asyncpg.Pool,
    org_id: str,
    bis_agent_id: uuid.UUID,
    source_signature_id: str,
    enrolled_by: str,
) -> dict:
    """Enroll a per-agent baseline against a specific signature.

    First-time enroll: inserts version 1 active row.
    Subsequent calls without rotation: raises ValueError ("agent already
        has an active baseline; use rotate_baseline").

    Args:
        org_id:               org owning the agent
        bis_agent_id:         agent UUID
        source_signature_id:  the signature_id this baseline pins to.
                              Must exist in bis_signatures and belong to
                              this (org, agent).
        enrolled_by:          operator identifier (Auth0 sub or email);
                              recorded in the evidence record.

    Returns the baseline metadata + the evidence record produced.

    Concurrency: holds advisory lock on (org_id, bis_agent_id, "baseline").
    """
    lock_key = _baseline_lock_key(org_id, bis_agent_id)

    async with pool.acquire() as conn:
        async with conn.transaction():
            await conn.execute("SELECT pg_advisory_xact_lock($1)", lock_key)

            # Verify source signature exists and belongs to this agent
            sig_row = await conn.fetchrow(
                """
                SELECT sequence_number, vocabulary_version
                FROM bis_signatures
                WHERE signature_id = $1
                  AND org_id = $2
                  AND bis_agent_id = $3
                """,
                source_signature_id,
                org_id,
                bis_agent_id,
            )
            if sig_row is None:
                raise ValueError(
                    f"signature_id {source_signature_id!r} not found for "
                    f"agent {bis_agent_id} in org {org_id}"
                )

            # Refuse to enroll if an active baseline already exists. Operator
            # must call rotate_baseline if they want to supersede.
            existing = await conn.fetchrow(
                """
                SELECT baseline_id
                FROM bis_baselines
                WHERE org_id = $1
                  AND bis_agent_id = $2
                  AND status = 'active'
                """,
                org_id,
                bis_agent_id,
            )
            if existing is not None:
                raise ValueError(
                    f"agent {bis_agent_id} already has an active baseline "
                    f"(baseline_id={existing['baseline_id']}); call "
                    "rotate_baseline to supersede"
                )

            inserted = await conn.fetchrow(
                """
                INSERT INTO bis_baselines (
                    org_id, bis_agent_id, baseline_signature_id,
                    baseline_version, status
                ) VALUES (
                    $1, $2, $3, 1, 'active'
                )
                RETURNING baseline_id, baseline_version, created_at
                """,
                org_id,
                bis_agent_id,
                source_signature_id,
            )
            baseline_id = str(inserted["baseline_id"])

    # Append evidence record AFTER the baseline insert commits.
    # Two separate transactions on purpose:
    #   - The baseline insert holds the per-agent advisory lock briefly
    #   - append_evidence holds the per-org evidence advisory lock briefly
    # If we held both at once, we'd risk lock-ordering deadlocks across
    # concurrent operations. The two-step pattern is safe because: the
    # baseline insert is durable as soon as it commits; if the evidence
    # append fails, an operator can re-trigger it (idempotency by
    # composition not yet implemented — Step 7+ concern).
    evidence = await evidence_module.append_evidence(
        pool=pool,
        org_id=org_id,
        evidence_body={
            "type": "baseline_enrolled",
            "bis_agent_id": str(bis_agent_id),
            "baseline_id": baseline_id,
            "baseline_signature_id": source_signature_id,
            "baseline_version": 1,
            "vocabulary_version": sig_row["vocabulary_version"],
            "source_signature_sequence_number": int(sig_row["sequence_number"]),
            "enrolled_by": enrolled_by,
        },
    )

    return {
        "baseline_id": baseline_id,
        "baseline_signature_id": source_signature_id,
        "baseline_version": int(inserted["baseline_version"]),
        "status": "active",
        "created_at": inserted["created_at"].isoformat(),
        "evidence": evidence,
    }


async def rotate_baseline(
    pool: asyncpg.Pool,
    org_id: str,
    bis_agent_id: uuid.UUID,
    source_signature_id: str,
    enrolled_by: str,
) -> dict:
    """Supersede an agent's active baseline with a new one.

    Archives the prior active row (sets status='archived', archived_at=NOW())
    and inserts a new active row with baseline_version = prior_version + 1.

    Old archived rows are NOT deleted — evidence records may reference
    them by baseline_id and must remain resolvable.

    Args:
        org_id:               org
        bis_agent_id:         agent UUID
        source_signature_id:  the signature_id the new baseline pins to
        enrolled_by:          operator identifier

    Returns new baseline metadata + the evidence record produced.

    Concurrency: holds advisory lock on (org_id, bis_agent_id, "baseline").
    """
    lock_key = _baseline_lock_key(org_id, bis_agent_id)

    async with pool.acquire() as conn:
        async with conn.transaction():
            await conn.execute("SELECT pg_advisory_xact_lock($1)", lock_key)

            sig_row = await conn.fetchrow(
                """
                SELECT sequence_number, vocabulary_version
                FROM bis_signatures
                WHERE signature_id = $1
                  AND org_id = $2
                  AND bis_agent_id = $3
                """,
                source_signature_id,
                org_id,
                bis_agent_id,
            )
            if sig_row is None:
                raise ValueError(
                    f"signature_id {source_signature_id!r} not found for "
                    f"agent {bis_agent_id} in org {org_id}"
                )

            # Look up current active baseline
            active = await conn.fetchrow(
                """
                SELECT baseline_id, baseline_version
                FROM bis_baselines
                WHERE org_id = $1
                  AND bis_agent_id = $2
                  AND status = 'active'
                """,
                org_id,
                bis_agent_id,
            )
            if active is None:
                raise ValueError(
                    f"agent {bis_agent_id} has no active baseline to rotate; "
                    "call enroll_baseline to create the first one"
                )

            prior_baseline_id = str(active["baseline_id"])
            prior_version = int(active["baseline_version"])
            new_version = prior_version + 1

            # Archive the old row
            await conn.execute(
                """
                UPDATE bis_baselines
                SET status = 'archived',
                    archived_at = NOW()
                WHERE baseline_id = $1
                """,
                active["baseline_id"],
            )

            # Insert the new active row
            inserted = await conn.fetchrow(
                """
                INSERT INTO bis_baselines (
                    org_id, bis_agent_id, baseline_signature_id,
                    baseline_version, status
                ) VALUES (
                    $1, $2, $3, $4, 'active'
                )
                RETURNING baseline_id, baseline_version, created_at
                """,
                org_id,
                bis_agent_id,
                source_signature_id,
                new_version,
            )
            new_baseline_id = str(inserted["baseline_id"])

    # Evidence record AFTER commit (same rationale as enroll_baseline)
    evidence = await evidence_module.append_evidence(
        pool=pool,
        org_id=org_id,
        evidence_body={
            "type": "baseline_rotated",
            "bis_agent_id": str(bis_agent_id),
            "prior_baseline_id": prior_baseline_id,
            "prior_baseline_version": prior_version,
            "new_baseline_id": new_baseline_id,
            "new_baseline_version": new_version,
            "new_baseline_signature_id": source_signature_id,
            "vocabulary_version": sig_row["vocabulary_version"],
            "source_signature_sequence_number": int(sig_row["sequence_number"]),
            "enrolled_by": enrolled_by,
        },
    )

    return {
        "baseline_id": new_baseline_id,
        "baseline_signature_id": source_signature_id,
        "baseline_version": new_version,
        "status": "active",
        "created_at": inserted["created_at"].isoformat(),
        "prior_baseline_id": prior_baseline_id,
        "prior_baseline_version": prior_version,
        "evidence": evidence,
    }


# ---------------------------------------------------------------------------
# Per-class baseline
# ---------------------------------------------------------------------------


async def compute_class_baseline(
    pool: asyncpg.Pool,
    org_id: str,
    class_id: str,
    vocabulary_version: str = constants.INITIAL_VOCABULARY_VERSION,
) -> dict:
    """Compute the centroid across all signatures of agents sharing class_id.

    Centroid = element-wise AVG of every signature in this vocabulary
    version belonging to any agent whose agent_registry.class_id = class_id.

    Writes a new row to bis_class_baselines (or returns no-data verdict
    if no signatures exist for this class). Old rows are retained.
    Appends an evidence record on successful write.

    Args:
        org_id:              org
        class_id:            agent class identifier (operator-set on agent_registry)
        vocabulary_version:  scope to a specific vocabulary version

    Returns:
        On success:
            {
                "available": True,
                "class_baseline_id": "<uuid>",
                "class_id": class_id,
                "vocabulary_version": vocabulary_version,
                "member_agent_count": <int>,
                "sample_signature_count": <int>,
                "computed_at": "<isoformat>",
                "evidence": <evidence record dict>,
            }
        When insufficient data:
            {
                "available": False,
                "reason": "<human-readable>",
                "class_id": class_id,
                "vocabulary_version": vocabulary_version,
                "member_agent_count": <int>,
                "sample_signature_count": <int>,
            }

    The minimum viable class baseline requires at least 2 member agents
    AND at least K_LIFETIME (50) total signatures across them. Below that,
    the centroid is too noisy to compare against.
    """
    # 1. Count members + signatures
    row = await pool.fetchrow(
        """
        SELECT
            COUNT(DISTINCT bs.bis_agent_id) AS member_count,
            COUNT(*)                        AS signature_count
        FROM bis_signatures bs
        JOIN agent_registry ar ON ar.bis_agent_id = bs.bis_agent_id
        WHERE bs.org_id = $1
          AND bs.vocabulary_version = $2
          AND ar.class_id = $3
        """,
        org_id,
        vocabulary_version,
        class_id,
    )
    member_count = int(row["member_count"]) if row else 0
    signature_count = int(row["signature_count"]) if row else 0

    MIN_MEMBERS = 2
    MIN_SIGNATURES = constants.K_LIFETIME  # 50

    if member_count < MIN_MEMBERS or signature_count < MIN_SIGNATURES:
        return {
            "available": False,
            "reason": (
                f"insufficient data: members={member_count} "
                f"(need >= {MIN_MEMBERS}), "
                f"signatures={signature_count} "
                f"(need >= {MIN_SIGNATURES})"
            ),
            "class_id": class_id,
            "vocabulary_version": vocabulary_version,
            "member_agent_count": member_count,
            "sample_signature_count": signature_count,
        }

    # 2. Compute centroid via pgvector AVG (server-side aggregation)
    centroid_row = await pool.fetchrow(
        """
        SELECT AVG(bs.vector)::text AS centroid_text
        FROM bis_signatures bs
        JOIN agent_registry ar ON ar.bis_agent_id = bs.bis_agent_id
        WHERE bs.org_id = $1
          AND bs.vocabulary_version = $2
          AND ar.class_id = $3
        """,
        org_id,
        vocabulary_version,
        class_id,
    )
    if centroid_row is None or centroid_row["centroid_text"] is None:
        # Should not happen given we already counted >0 signatures, but
        # be defensive — race with concurrent deletion of all rows.
        return {
            "available": False,
            "reason": "centroid AVG returned NULL despite signature_count > 0",
            "class_id": class_id,
            "vocabulary_version": vocabulary_version,
            "member_agent_count": member_count,
            "sample_signature_count": signature_count,
        }

    centroid_vector = _parse_pgvector_text(centroid_row["centroid_text"])
    centroid_literal = _vector_to_pgvector_literal(centroid_vector)

    # 3. Insert new bis_class_baselines row
    inserted = await pool.fetchrow(
        """
        INSERT INTO bis_class_baselines (
            org_id, class_id, centroid_vector,
            member_agent_count, sample_signature_count, vocabulary_version
        ) VALUES (
            $1, $2, $3::vector, $4, $5, $6
        )
        RETURNING class_baseline_id, computed_at
        """,
        org_id,
        class_id,
        centroid_literal,
        member_count,
        signature_count,
        vocabulary_version,
    )
    class_baseline_id = str(inserted["class_baseline_id"])
    computed_at = inserted["computed_at"]

    # 4. Append evidence record
    evidence = await evidence_module.append_evidence(
        pool=pool,
        org_id=org_id,
        evidence_body={
            "type": "class_baseline_computed",
            "class_id": class_id,
            "class_baseline_id": class_baseline_id,
            "vocabulary_version": vocabulary_version,
            "member_agent_count": member_count,
            "sample_signature_count": signature_count,
            "computed_at": computed_at.isoformat(),
        },
    )

    return {
        "available": True,
        "class_baseline_id": class_baseline_id,
        "class_id": class_id,
        "vocabulary_version": vocabulary_version,
        "member_agent_count": member_count,
        "sample_signature_count": signature_count,
        "computed_at": computed_at.isoformat(),
        "evidence": evidence,
    }


async def get_latest_class_baseline(
    pool: asyncpg.Pool,
    org_id: str,
    class_id: str,
    vocabulary_version: str = constants.INITIAL_VOCABULARY_VERSION,
) -> dict | None:
    """Return the most recent class baseline for (org, class, vocab_version),
    or None if none exists. Used by drift compare / verify flows."""
    row = await pool.fetchrow(
        """
        SELECT class_baseline_id, member_agent_count, sample_signature_count,
               computed_at
        FROM bis_class_baselines
        WHERE org_id = $1
          AND class_id = $2
          AND vocabulary_version = $3
        ORDER BY computed_at DESC
        LIMIT 1
        """,
        org_id,
        class_id,
        vocabulary_version,
    )
    if row is None:
        return None
    return {
        "class_baseline_id": str(row["class_baseline_id"]),
        "class_id": class_id,
        "vocabulary_version": vocabulary_version,
        "member_agent_count": int(row["member_agent_count"]),
        "sample_signature_count": int(row["sample_signature_count"]),
        "computed_at": row["computed_at"].isoformat(),
    }


async def recompute_all_class_baselines(
    pool: asyncpg.Pool,
    org_id: str,
    vocabulary_version: str = constants.INITIAL_VOCABULARY_VERSION,
) -> dict:
    """Recompute baselines for every class_id with active member agents.

    Intended to be invoked by Cloud Scheduler (post Step 9). Walks distinct
    class_id values from agent_registry, calls compute_class_baseline for
    each. Returns a summary.

    Best-effort: per-class failures are logged and skipped, not raised.
    A failure on one class doesn't abort the run.
    """
    rows = await pool.fetch(
        """
        SELECT DISTINCT class_id
        FROM agent_registry
        WHERE org_id = $1 AND class_id IS NOT NULL
        """,
        org_id,
    )

    successes: list[dict] = []
    insufficient: list[dict] = []
    errors: list[dict] = []

    for r in rows:
        class_id = r["class_id"]
        try:
            result = await compute_class_baseline(
                pool=pool,
                org_id=org_id,
                class_id=class_id,
                vocabulary_version=vocabulary_version,
            )
            if result["available"]:
                successes.append({
                    "class_id": class_id,
                    "class_baseline_id": result["class_baseline_id"],
                    "member_agent_count": result["member_agent_count"],
                    "sample_signature_count": result["sample_signature_count"],
                })
            else:
                insufficient.append({
                    "class_id": class_id,
                    "reason": result["reason"],
                })
        except Exception as e:
            errors.append({
                "class_id": class_id,
                "error": f"{type(e).__name__}: {e}",
            })

    return {
        "vocabulary_version": vocabulary_version,
        "classes_seen": len(rows),
        "computed": len(successes),
        "insufficient": len(insufficient),
        "errored": len(errors),
        "successes": successes,
        "insufficient_classes": insufficient,
        "errors": errors,
    }
