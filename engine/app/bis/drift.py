"""
BIS v2 — Drift module

Three drift modes:
  - short-term:  centroid(last K_short)    vs  centroid(K_short before that)
  - lifetime:    centroid(first K_lifetime) vs centroid(last K_lifetime)
  - mid-term:    operator-supplied sequence ranges

All three reduce to the same operation: take two centroid vectors, compute
cosine distance, attribute drift to top-N feature dimensions.

Storage model
-------------
short-term and lifetime drift are computed at signature-write time (when
store.py inserts a new signature) and stamped onto bis_signatures via the
short_term_drift / lifetime_drift columns. Reads at the Behavior page and
the Fleet DRI column are then trivial — no centroid math at read time.

Mid-term drift is operator-driven (Behavior page lets the user pick two
lineage points). Computed on demand, not stored.

Centroid computation strategy
-----------------------------
Centroids are computed server-side with pgvector's AVG(vector) aggregate
(available in pgvector 0.7+, confirmed 0.8.1 on agenticsafe-pg). One SQL
query returns one centroid; we issue two queries (early window, late
window), pull the two centroid vectors into Python, then:
  1. Re-normalize each centroid (L2 norm = 1)
  2. Compute cosine distance = 1 - dot(early, late)
  3. Round result to FINGERPRINT_FLOAT_DECIMALS (6dp) for determinism
  4. Compute feature attribution from per-dimension squared diffs

Feature attribution requires per-dimension diffing, which is much cleaner
in Python than in SQL — and we already have the two centroid vectors local.

Public API
----------
async def short_term_drift(pool, org_id, bis_agent_id, vocabulary_version, top_n)
    -> dict
    Used by store.py at signature-write time and by the Behavior page.

async def lifetime_drift(pool, org_id, bis_agent_id, vocabulary_version, top_n)
    -> dict
    Used by store.py at signature-write time and by the Behavior page.

async def mid_term_drift(pool, org_id, bis_agent_id,
                         early_seq_range, late_seq_range,
                         vocabulary_version, top_n, max_window_size)
    -> dict
    Used by the Behavior page mid-term explorer. Operator picks two
    sequence ranges. Bounded to max_window_size to prevent runaway queries.

def cosine_distance(a, b) -> float | None
    Pure helper. None if either vector is zero (undefined).

def attribute_drift(early, late, index_to_key, top_n) -> list[dict]
    Pure helper. Top-N contributing feature dimensions.

def bucket_for_distance(distance, mode) -> str
    Pure helper. Maps distance -> healthy|warning|high label for the DRI
    column and Behavior page status display.

Verdict shape
-------------
Available drift:
    {
        "mode": "short_term",
        "available": True,
        "distance": 0.184,
        "bucket": "warning",
        "early_window": [seq_first, seq_last],
        "late_window":  [seq_first, seq_last],
        "sample_size": 10,
        "vocabulary_version": "v1",
        "top_features": [
            {"feature_key": "tool_unigram.crm.query",
             "early": 0.12, "late": 0.38, "delta": 0.26, "share": 0.18},
            ...
        ],
    }

Not enough signatures yet:
    {
        "mode": "short_term",
        "available": False,
        "reason": "needs 20 signatures, has 7",
        "bucket": "bootstrapping",
        "vocabulary_version": "v1",
    }

Vocabulary version mismatch:
    {
        "mode": "short_term",
        "available": False,
        "reason": "no signatures in vocabulary_version=v2",
        "bucket": "bootstrapping",
        "vocabulary_version": "v2",
    }
"""

import hashlib
import json
import math
import uuid
from typing import Iterable

import asyncpg

from . import constants


# ---------------------------------------------------------------------------
# Bucket thresholds (operator-tunable later)
# ---------------------------------------------------------------------------
# These are placeholder thresholds. After we observe real production
# distributions of cosine distance values across drifting and stable
# agents, these will be re-calibrated. They live here (not constants.py)
# because they're drift-specific tuning knobs.
_BUCKET_HEALTHY_MAX: float = 0.10
_BUCKET_WARNING_MAX: float = 0.25
# >= _BUCKET_WARNING_MAX  -> 'high'

# Per-window resource cap for mid-term drift. Operator-supplied range can't
# exceed this — prevents runaway queries pulling 10K vectors into Python.
_MAX_MID_TERM_WINDOW_SIZE: int = 1000


# ---------------------------------------------------------------------------
# Pure helpers
# ---------------------------------------------------------------------------


def cosine_distance(a: list[float], b: list[float]) -> float | None:
    """Cosine distance between two equal-length float vectors.

    Returns 1 - dot(a_norm, b_norm). Result is in [0, 2] but for our
    L2-normalized signatures (mostly non-negative dimensions due to log-scaled
    counts), it's effectively in [0, 1].

    Returns None if either vector has L2 norm of 0 (undefined cosine).
    Length mismatch raises ValueError — programmer error, not data condition.
    """
    if len(a) != len(b):
        raise ValueError(
            f"vector length mismatch: len(a)={len(a)}, len(b)={len(b)}"
        )

    norm_a = math.sqrt(sum(x * x for x in a))
    norm_b = math.sqrt(sum(x * x for x in b))
    if norm_a == 0.0 or norm_b == 0.0:
        return None

    dot = sum(x * y for x, y in zip(a, b))
    similarity = dot / (norm_a * norm_b)
    # Clamp to [-1, 1] — float arithmetic can produce ε > 1 for identical
    # vectors. Without clamp, cosine_distance(v, v) can be slightly negative.
    similarity = max(-1.0, min(1.0, similarity))

    distance = 1.0 - similarity
    return round(distance, constants.FINGERPRINT_FLOAT_DECIMALS)


def attribute_drift(
    early: list[float],
    late: list[float],
    index_to_key: dict[int, str],
    top_n: int = 10,
) -> list[dict]:
    """Return the top-N feature dimensions contributing most to drift.

    For each dimension i, contribution = (early[i] - late[i])**2.
    Ranked descending. share is contribution / total_contribution so the
    list of shares sums to 1.0 across all dimensions (not just top-N).

    Returns [] if vectors are zero-length, all-zero, or if no dimensions
    have non-zero contribution.
    """
    if len(early) != len(late):
        raise ValueError(
            f"vector length mismatch: len(early)={len(early)}, len(late)={len(late)}"
        )

    if not early:
        return []

    # Per-dimension squared differences
    sq_diffs = [(early[i] - late[i]) ** 2 for i in range(len(early))]
    total = sum(sq_diffs)
    if total == 0.0:
        return []

    # Rank by squared diff descending, tie-break by index ascending for
    # determinism
    ranked: list[tuple[int, float]] = sorted(
        enumerate(sq_diffs),
        key=lambda iv: (-iv[1], iv[0]),
    )

    result: list[dict] = []
    for idx, sq_diff in ranked[:top_n]:
        if sq_diff == 0.0:
            break
        feature_key = index_to_key.get(idx, f"<unknown_index_{idx}>")
        share = sq_diff / total
        delta = late[idx] - early[idx]  # signed
        result.append({
            "feature_key": feature_key,
            "early": round(early[idx], constants.FINGERPRINT_FLOAT_DECIMALS),
            "late": round(late[idx], constants.FINGERPRINT_FLOAT_DECIMALS),
            "delta": round(delta, constants.FINGERPRINT_FLOAT_DECIMALS),
            "share": round(share, constants.FINGERPRINT_FLOAT_DECIMALS),
        })
    return result


def bucket_for_distance(distance: float | None) -> str:
    """Map a cosine distance value to an operator-facing bucket label.

    None -> 'bootstrapping' (caller should handle the not-enough-data
    case explicitly; this is a safety net only).
    """
    if distance is None:
        return "bootstrapping"
    if distance < _BUCKET_HEALTHY_MAX:
        return "healthy"
    if distance < _BUCKET_WARNING_MAX:
        return "warning"
    return "high"


def _renormalize(vector: list[float]) -> list[float]:
    """L2-normalize a vector. Returns the vector unchanged if its norm is 0
    (caller must handle the zero-vector case before computing distance).
    """
    norm = math.sqrt(sum(v * v for v in vector))
    if norm == 0.0:
        return vector
    return [v / norm for v in vector]


def _parse_pgvector_text(text: str) -> list[float]:
    """Parse pgvector's text representation '[0.1,0.2,...]' into list[float].

    pgvector returns vectors as text by default; we cast ::text in the SQL
    that fetches centroids and parse here.
    """
    if not text or not text.startswith("[") or not text.endswith("]"):
        raise ValueError(f"unexpected pgvector text format: {text[:60]!r}")
    body = text[1:-1].strip()
    if not body:
        return []
    return [float(x) for x in body.split(",")]


# ---------------------------------------------------------------------------
# Internal — centroid queries
# ---------------------------------------------------------------------------


async def _fetch_centroid(
    pool: asyncpg.Pool,
    org_id: str,
    bis_agent_id: uuid.UUID,
    vocabulary_version: str,
    seq_start_inclusive: int,
    seq_end_inclusive: int,
) -> tuple[list[float] | None, int]:
    """Compute the centroid (element-wise AVG) of signatures in the inclusive
    sequence range, all in pgvector server-side.

    Returns (centroid_vector, sample_size). centroid_vector is None if
    no signatures fell in the range.
    """
    row = await pool.fetchrow(
        """
        SELECT AVG(vector)::text AS centroid_text,
               COUNT(*)          AS sample_size
        FROM bis_signatures
        WHERE org_id = $1
          AND bis_agent_id = $2
          AND vocabulary_version = $3
          AND sequence_number >= $4
          AND sequence_number <= $5
        """,
        org_id,
        bis_agent_id,
        vocabulary_version,
        seq_start_inclusive,
        seq_end_inclusive,
    )
    sample_size = int(row["sample_size"]) if row else 0
    if sample_size == 0 or row["centroid_text"] is None:
        return None, 0
    return _parse_pgvector_text(row["centroid_text"]), sample_size


async def _agent_signature_count(
    pool: asyncpg.Pool,
    org_id: str,
    bis_agent_id: uuid.UUID,
    vocabulary_version: str,
) -> tuple[int, int, int]:
    """Return (count, min_seq, max_seq) for an agent's signatures in this
    vocabulary version. (0, 0, 0) if no signatures.
    """
    row = await pool.fetchrow(
        """
        SELECT COUNT(*) AS n,
               COALESCE(MIN(sequence_number), 0) AS min_seq,
               COALESCE(MAX(sequence_number), 0) AS max_seq
        FROM bis_signatures
        WHERE org_id = $1
          AND bis_agent_id = $2
          AND vocabulary_version = $3
        """,
        org_id,
        bis_agent_id,
        vocabulary_version,
    )
    if row is None:
        return 0, 0, 0
    return int(row["n"]), int(row["min_seq"]), int(row["max_seq"])


async def _load_index_to_key(
    pool: asyncpg.Pool,
    org_id: str,
    vocabulary_version: str,
) -> dict[int, str]:
    """Build the {feature_index: feature_key} map for attribution. Inverted
    form of vocabulary.load_vocabulary; we duplicate the query here so
    drift.py doesn't depend on vocabulary.py for a read-only operation."""
    rows = await pool.fetch(
        """
        SELECT feature_key, feature_index
        FROM bis_vocabulary
        WHERE org_id = $1 AND vocabulary_version = $2
        """,
        org_id,
        vocabulary_version,
    )
    return {int(r["feature_index"]): r["feature_key"] for r in rows}


# ---------------------------------------------------------------------------
# Public API — drift modes
# ---------------------------------------------------------------------------


async def short_term_drift(
    pool: asyncpg.Pool,
    org_id: str,
    bis_agent_id: uuid.UUID,
    vocabulary_version: str = constants.INITIAL_VOCABULARY_VERSION,
    top_n: int = 10,
) -> dict:
    """Short-term drift: centroid(last K_short) vs centroid(K_short before).

    Available once the agent has at least 2 * K_SHORT signatures in this
    vocabulary version.
    """
    K = constants.K_SHORT
    needed = 2 * K

    count, min_seq, max_seq = await _agent_signature_count(
        pool, org_id, bis_agent_id, vocabulary_version,
    )
    if count < needed:
        return {
            "mode": "short_term",
            "available": False,
            "reason": f"needs {needed} signatures, has {count}",
            "bucket": "bootstrapping",
            "vocabulary_version": vocabulary_version,
        }

    # Late window: last K signatures (highest sequence numbers)
    # Early window: K signatures immediately preceding the late window
    late_start = max_seq - K + 1
    late_end = max_seq
    early_start = max_seq - 2 * K + 1
    early_end = max_seq - K

    late_centroid, late_n = await _fetch_centroid(
        pool, org_id, bis_agent_id, vocabulary_version, late_start, late_end,
    )
    early_centroid, early_n = await _fetch_centroid(
        pool, org_id, bis_agent_id, vocabulary_version, early_start, early_end,
    )

    return await _build_verdict(
        pool=pool,
        mode="short_term",
        org_id=org_id,
        vocabulary_version=vocabulary_version,
        early_centroid=early_centroid,
        late_centroid=late_centroid,
        early_window=(early_start, early_end),
        late_window=(late_start, late_end),
        sample_size=K,
        top_n=top_n,
    )


async def lifetime_drift(
    pool: asyncpg.Pool,
    org_id: str,
    bis_agent_id: uuid.UUID,
    vocabulary_version: str = constants.INITIAL_VOCABULARY_VERSION,
    top_n: int = 10,
    k_override: int | None = None,
) -> dict:
    """Lifetime drift: centroid(first K_lifetime) vs centroid(last K_lifetime).

    Available once the agent has at least 2 * K_LIFETIME signatures in
    this vocabulary version.

    Early centroid locks at signature K_LIFETIME and never changes;
    late centroid rolls forward with new signatures.
    """
    K = k_override if k_override is not None else constants.K_LIFETIME
    needed = 2 * K

    count, min_seq, max_seq = await _agent_signature_count(
        pool, org_id, bis_agent_id, vocabulary_version,
    )
    if count < needed:
        return {
            "mode": "lifetime",
            "available": False,
            "reason": f"needs {needed} signatures, has {count}",
            "bucket": "bootstrapping",
            "vocabulary_version": vocabulary_version,
        }

    # Early window: first K signatures (lowest sequence numbers in this
    # vocab version). Locks once min_seq + K - 1 has been reached.
    early_start = min_seq
    early_end = min_seq + K - 1
    # Late window: last K signatures (highest sequence numbers).
    late_start = max_seq - K + 1
    late_end = max_seq

    early_centroid, _ = await _fetch_centroid(
        pool, org_id, bis_agent_id, vocabulary_version, early_start, early_end,
    )
    late_centroid, _ = await _fetch_centroid(
        pool, org_id, bis_agent_id, vocabulary_version, late_start, late_end,
    )

    return await _build_verdict(
        pool=pool,
        mode="lifetime",
        org_id=org_id,
        vocabulary_version=vocabulary_version,
        early_centroid=early_centroid,
        late_centroid=late_centroid,
        early_window=(early_start, early_end),
        late_window=(late_start, late_end),
        sample_size=K,
        top_n=top_n,
    )


async def mid_term_drift(
    pool: asyncpg.Pool,
    org_id: str,
    bis_agent_id: uuid.UUID,
    early_seq_range: tuple[int, int],
    late_seq_range: tuple[int, int],
    vocabulary_version: str = constants.INITIAL_VOCABULARY_VERSION,
    top_n: int = 10,
    max_window_size: int = _MAX_MID_TERM_WINDOW_SIZE,
) -> dict:
    """Mid-term drift: operator-supplied sequence ranges.

    The Behavior page lets the operator pick two lineage points (or two
    ranges) for exploratory drift comparison. This is the one drift mode
    not pre-computed; called on demand from the Behavior page.

    Args:
        early_seq_range: (start_inclusive, end_inclusive) in sequence_number space
        late_seq_range:  same shape, must be later in the lineage
        max_window_size: hard cap on either window's size to prevent
                         runaway queries (default 1000)

    Returns the verdict dict. available=False if either range is empty
    or invalid.
    """
    early_start, early_end = early_seq_range
    late_start, late_end = late_seq_range

    # Range validation — fail loud on obviously bad input
    if early_start > early_end or late_start > late_end:
        return {
            "mode": "mid_term",
            "available": False,
            "reason": (
                f"invalid range: early=({early_start},{early_end}) "
                f"late=({late_start},{late_end}); "
                "start must be <= end"
            ),
            "bucket": "bootstrapping",
            "vocabulary_version": vocabulary_version,
        }

    early_size = early_end - early_start + 1
    late_size = late_end - late_start + 1
    if early_size > max_window_size or late_size > max_window_size:
        return {
            "mode": "mid_term",
            "available": False,
            "reason": (
                f"window size exceeds cap: "
                f"early={early_size}, late={late_size}, max={max_window_size}"
            ),
            "bucket": "bootstrapping",
            "vocabulary_version": vocabulary_version,
        }

    early_centroid, early_n = await _fetch_centroid(
        pool, org_id, bis_agent_id, vocabulary_version, early_start, early_end,
    )
    late_centroid, late_n = await _fetch_centroid(
        pool, org_id, bis_agent_id, vocabulary_version, late_start, late_end,
    )

    if early_n == 0 or late_n == 0:
        return {
            "mode": "mid_term",
            "available": False,
            "reason": (
                f"no signatures in one or both ranges: "
                f"early_count={early_n}, late_count={late_n}"
            ),
            "bucket": "bootstrapping",
            "vocabulary_version": vocabulary_version,
        }

    return await _build_verdict(
        pool=pool,
        mode="mid_term",
        org_id=org_id,
        vocabulary_version=vocabulary_version,
        early_centroid=early_centroid,
        late_centroid=late_centroid,
        early_window=(early_start, early_end),
        late_window=(late_start, late_end),
        sample_size=min(early_n, late_n),
        top_n=top_n,
    )


# ---------------------------------------------------------------------------
# Range drift — operator brush-selected ranges with K-sampled centroids
# ---------------------------------------------------------------------------
#
# Range drift powers the Behavior page's Range Identity card. Operators
# brush-select two ranges on the Lineage Timeline; this endpoint computes
# cosine distance between the two range centroids.
#
# Why K-sampled (not all-in-range) centroids:
#   The Lineage Timeline can span hundreds of signatures. Operators want
#   to compare *typical behavior* in two ranges, not be dominated by which
#   range happens to be larger. K-sampling caps the centroid input at K
#   evenly distributed signatures per range, giving a representational
#   sample regardless of range width.
#
#   - range_size <= K  -> use every signature in range
#   - range_size >  K  -> sample K evenly distributed sequence numbers
#
# Determinism: identical (range, K, vocabulary_version) inputs produce
# byte-identical sampled seqs -> identical centroid -> identical distance.


def _evenly_sample(seqs: list[int], k: int) -> list[int]:
    """Pick K evenly distributed elements from a sorted seq list.

    Pure helper. If len(seqs) <= k, returns seqs unchanged. Otherwise
    selects K indices spread from 0 to len(seqs)-1 inclusive using a
    rounded linear formula. Deterministic.
    """
    n = len(seqs)
    if n <= k or k <= 0:
        return list(seqs)
    if k == 1:
        # Single sample: take the middle for stability
        return [seqs[n // 2]]
    # K >= 2: spread from index 0 to n-1 inclusive
    indices: list[int] = []
    seen: set[int] = set()
    for i in range(k):
        idx = round(i * (n - 1) / (k - 1))
        if idx not in seen:
            seen.add(idx)
            indices.append(idx)
    return [seqs[i] for i in indices]


async def _sequence_numbers_in_range(
    pool: asyncpg.Pool,
    org_id: str,
    bis_agent_id: uuid.UUID,
    vocabulary_version: str,
    seq_start_inclusive: int,
    seq_end_inclusive: int,
) -> list[int]:
    """Return sorted list of sequence_numbers that exist in range."""
    rows = await pool.fetch(
        """
        SELECT sequence_number
        FROM bis_signatures
        WHERE org_id = $1
          AND bis_agent_id = $2
          AND vocabulary_version = $3
          AND sequence_number >= $4
          AND sequence_number <= $5
        ORDER BY sequence_number ASC
        """,
        org_id,
        bis_agent_id,
        vocabulary_version,
        seq_start_inclusive,
        seq_end_inclusive,
    )
    return [int(r["sequence_number"]) for r in rows]


async def _fetch_centroid_for_seqs(
    pool: asyncpg.Pool,
    org_id: str,
    bis_agent_id: uuid.UUID,
    vocabulary_version: str,
    sequence_numbers: list[int],
) -> tuple[list[float] | None, int]:
    """Centroid (element-wise AVG) of signatures whose seq is in the supplied
    list. Returns (centroid_vector, sample_size). centroid_vector is None
    if no rows matched."""
    if not sequence_numbers:
        return None, 0
    row = await pool.fetchrow(
        """
        SELECT AVG(vector)::text AS centroid_text,
               COUNT(*)          AS sample_size
        FROM bis_signatures
        WHERE org_id = $1
          AND bis_agent_id = $2
          AND vocabulary_version = $3
          AND sequence_number = ANY($4::bigint[])
        """,
        org_id,
        bis_agent_id,
        vocabulary_version,
        sequence_numbers,
    )
    sample_size = int(row["sample_size"]) if row else 0
    if sample_size == 0 or row["centroid_text"] is None:
        return None, 0
    return _parse_pgvector_text(row["centroid_text"]), sample_size


def _range_fingerprint(payload: dict) -> str:
    """Deterministic SHA-256 over a sorted-key canonical JSON of the payload.

    Pure helper. Used to give operators a stable identifier for a Range
    Identity comparison without writing to the evidence chain. Two callers
    with byte-identical inputs (and identical underlying signatures) get
    identical fingerprints.
    """
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    return f"sha256:{hashlib.sha256(canonical.encode('utf-8')).hexdigest()}"


async def range_drift(
    pool: asyncpg.Pool,
    org_id: str,
    bis_agent_id: uuid.UUID,
    from_seq_range: tuple[int, int],
    to_seq_range: tuple[int, int],
    k: int,
    vocabulary_version: str = constants.INITIAL_VOCABULARY_VERSION,
) -> dict:
    """Compute drift between two operator-selected sequence ranges.

    K caps the per-range centroid input via even sampling. Returns the
    Range Identity verdict shape used by the Behavior page (see
    /engine/bis/drift/range endpoint).
    """
    from_start, from_end = from_seq_range
    to_start, to_end = to_seq_range

    # Range validation — fail loud on obviously bad input
    if from_start > from_end or to_start > to_end:
        return {
            "agent_id": str(bis_agent_id),
            "available": False,
            "reason": (
                f"invalid range: from=({from_start},{from_end}) "
                f"to=({to_start},{to_end}); start must be <= end"
            ),
            "bucket": "bootstrapping",
            "from_range": [from_start, from_end],
            "to_range": [to_start, to_end],
            "k": k,
            "vocabulary_version": vocabulary_version,
        }
    if k <= 0:
        return {
            "agent_id": str(bis_agent_id),
            "available": False,
            "reason": f"k must be positive; got {k}",
            "bucket": "bootstrapping",
            "from_range": [from_start, from_end],
            "to_range": [to_start, to_end],
            "k": k,
            "vocabulary_version": vocabulary_version,
        }

    from_seqs = await _sequence_numbers_in_range(
        pool, org_id, bis_agent_id, vocabulary_version, from_start, from_end,
    )
    to_seqs = await _sequence_numbers_in_range(
        pool, org_id, bis_agent_id, vocabulary_version, to_start, to_end,
    )

    if not from_seqs or not to_seqs:
        return {
            "agent_id": str(bis_agent_id),
            "available": False,
            "reason": (
                f"no signatures in one or both ranges: "
                f"from_count={len(from_seqs)}, to_count={len(to_seqs)}"
            ),
            "bucket": "bootstrapping",
            "from_range": [from_start, from_end],
            "to_range": [to_start, to_end],
            "k": k,
            "vocabulary_version": vocabulary_version,
        }

    from_sampled = _evenly_sample(from_seqs, k)
    to_sampled = _evenly_sample(to_seqs, k)

    from_centroid, from_n = await _fetch_centroid_for_seqs(
        pool, org_id, bis_agent_id, vocabulary_version, from_sampled,
    )
    to_centroid, to_n = await _fetch_centroid_for_seqs(
        pool, org_id, bis_agent_id, vocabulary_version, to_sampled,
    )

    if from_centroid is None or to_centroid is None:
        return {
            "agent_id": str(bis_agent_id),
            "available": False,
            "reason": "centroid computation returned no rows",
            "bucket": "bootstrapping",
            "from_range": [from_start, from_end],
            "to_range": [to_start, to_end],
            "k": k,
            "vocabulary_version": vocabulary_version,
        }

    from_norm = _renormalize(from_centroid)
    to_norm = _renormalize(to_centroid)

    distance = cosine_distance(from_norm, to_norm)
    if distance is None:
        return {
            "agent_id": str(bis_agent_id),
            "available": False,
            "reason": "one or both centroids are zero vectors",
            "bucket": "bootstrapping",
            "from_range": [from_start, from_end],
            "to_range": [to_start, to_end],
            "k": k,
            "vocabulary_version": vocabulary_version,
        }

    # Floor at 0.1% / cap at 99.9% — matches the frontend distanceToConsistency
    # transform so the % the operator reads here equals the % shown in the UI.
    raw_pct = (1.0 - distance) * 100.0
    consistent_pct = round(max(0.1, min(99.9, raw_pct)),
                           constants.FINGERPRINT_FLOAT_DECIMALS)

    payload = {
        "agent_id": str(bis_agent_id),
        "available": True,
        "drift": distance,
        "consistent_pct": consistent_pct,
        "bucket": bucket_for_distance(distance),
        "from_range": [from_start, from_end],
        "to_range": [to_start, to_end],
        "from_signature_count": from_n,
        "to_signature_count": to_n,
        "from_sampled_seqs": from_sampled,
        "to_sampled_seqs": to_sampled,
        "k": k,
        "vocabulary_version": vocabulary_version,
    }
    payload["evidence_fingerprint"] = _range_fingerprint(payload)
    return payload


# ---------------------------------------------------------------------------
# Internal — verdict builder
# ---------------------------------------------------------------------------


async def _build_verdict(
    pool: asyncpg.Pool,
    mode: str,
    org_id: str,
    vocabulary_version: str,
    early_centroid: list[float] | None,
    late_centroid: list[float] | None,
    early_window: tuple[int, int],
    late_window: tuple[int, int],
    sample_size: int,
    top_n: int,
) -> dict:
    """Common path for all three drift modes after centroids are computed.

    Re-normalizes both centroids, computes cosine distance, attributes
    drift to top-N features, returns the standard verdict dict.
    """
    if early_centroid is None or late_centroid is None:
        return {
            "mode": mode,
            "available": False,
            "reason": "centroid computation returned no rows",
            "bucket": "bootstrapping",
            "vocabulary_version": vocabulary_version,
        }

    # Re-normalize each centroid before comparing — averaging unit vectors
    # produces a vector with norm <= 1, not exactly 1. Re-normalizing
    # makes the cosine distance interpretable as "comparison of typical
    # behavior directions."
    early_norm = _renormalize(early_centroid)
    late_norm = _renormalize(late_centroid)

    distance = cosine_distance(early_norm, late_norm)
    if distance is None:
        return {
            "mode": mode,
            "available": False,
            "reason": "one or both centroids are zero vectors",
            "bucket": "bootstrapping",
            "vocabulary_version": vocabulary_version,
        }

    # Feature attribution — load index_to_key once, then compute
    index_to_key = await _load_index_to_key(pool, org_id, vocabulary_version)
    top_features = attribute_drift(
        early=early_norm,
        late=late_norm,
        index_to_key=index_to_key,
        top_n=top_n,
    )

    return {
        "mode": mode,
        "available": True,
        "distance": distance,
        "bucket": bucket_for_distance(distance),
        "early_window": list(early_window),
        "late_window": list(late_window),
        "sample_size": sample_size,
        "vocabulary_version": vocabulary_version,
        "top_features": top_features,
    }
