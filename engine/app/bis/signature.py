"""
BIS v2 — Signature assembly

Bridges features.py (flat dict of feature_key -> value) to the bis_signatures
table by:
  1. Resolving every feature_key to its vocabulary index (auto-creating new
     keys via vocabulary.get_or_assign_indices)
  2. Building a vector(4096): log-scale counts, write into vocabulary indices,
     L2-normalize, round to 6dp for determinism
  3. Computing a deterministic signature_id (sha256 hex)
  4. Assembling all column values into a dict ready for INSERT into
     bis_signatures

Determinism contract
--------------------
Same (org_id, bis_agent_id, events, vocabulary state) -> byte-identical
signature_id and byte-identical vector. This is load-bearing for the entire
BIS v2 reproducibility guarantee. Critical pieces:
  - Vector elements rounded to 6 decimal places (FINGERPRINT_FLOAT_DECIMALS)
    BEFORE fingerprinting. IEEE 754 float platform variation is silenced.
  - Window fingerprint = sha256 of sorted event_id list. Same events,
    in any input order, produce the same fingerprint.
  - Signature id = sha256 of canonical concatenation of identity inputs
    (org_id, bis_agent_id, window_fingerprint, version strings).
  - feature_summary_jsonb is sorted-keys JSON for byte-stable serialization.

Why log-scale
-------------
Count features (event_count, tool_unigram.X, etc.) span many orders of
magnitude — a busy agent might emit 1000 events while another emits 10.
Without log-scaling, the busy agent's counts dominate every cosine
similarity and drift. log(1+x) compresses that range; L2 normalization
then balances the vector across all dimensions.

cadence_burstiness is excluded from log-scaling — it's already a normalized
ratio in [-1, 1]. log(1 + (-0.5)) is well-defined but semantically wrong:
the feature isn't a count.

Module dependencies
-------------------
Imports from:
  - app.bis.constants (versions, dim cap, float decimals)
  - app.bis.vocabulary (get_or_assign_indices)
DOES NOT import from:
  - app.bis.registry (caller resolves agent UUID first)
  - app.bis.drift, .baseline, .evidence (those depend on us)
"""

import hashlib
import json
import math
import uuid
from typing import Iterable

import asyncpg

from . import constants
from .vocabulary import get_or_assign_indices


# ---------------------------------------------------------------------------
# Feature keys NOT log-scaled (already-normalized ratios/scalars)
# ---------------------------------------------------------------------------

# These features are already in a meaningful range and should NOT be
# log-scaled. All other features are treated as counts/magnitudes and
# get log(1 + x) applied.
#
# If you add a new feature_key in features.py that is a ratio, mean, or
# already-normalized value, add it here. When in doubt, leave it as a
# "count" — log-scaling a non-negative scalar is harmless, log-scaling a
# signed ratio quietly distorts the signature.
_NO_LOG_SCALE_KEYS: frozenset[str] = frozenset({
    "cadence_burstiness",  # already in [-1, 1]
})


# ---------------------------------------------------------------------------
# Public API — pure helpers
# ---------------------------------------------------------------------------


def compute_window_fingerprint(events: list[dict]) -> str:
    """Deterministic sha256 hex of the sorted list of event_id values.

    Two calls with the same set of events produce the same fingerprint
    regardless of input order. Two calls with even one different event
    (or one missing event) produce different fingerprints.

    Used for:
      - Idempotency: bis_signatures has UNIQUE on
        (org_id, bis_agent_id, window_fingerprint, ...). Re-processing
        the same window of events does not create a duplicate row.
      - signature_id derivation: see compute_signature_id().
    """
    if not events:
        # Empty window has a stable fingerprint distinct from any non-empty
        # window. Useful for testing the "no events" path explicitly.
        return hashlib.sha256(b"").hexdigest()

    event_ids = sorted(str(e["event_id"]) for e in events)
    blob = "\n".join(event_ids).encode("utf-8")
    return hashlib.sha256(blob).hexdigest()


def compute_signature_id(
    org_id: str,
    bis_agent_id: uuid.UUID,
    window_fingerprint: str,
    extractor_version: str,
    signature_version: str,
    vocabulary_version: str,
) -> str:
    """Deterministic sha256 hex of the canonical identity inputs.

    Composition (pipe-separated for explicit boundaries):
        org_id | bis_agent_id | window_fingerprint |
        extractor_version | signature_version | vocabulary_version

    Pipe is used as the separator because it does not appear in any of
    the input values (UUIDs, hex digests, version strings like 'v1').

    Note that the VECTOR contents are NOT in this hash — vector contents
    are deterministic given the same inputs anyway, so including them is
    redundant. Two signatures with identical signature_id will have
    byte-identical vectors by construction.
    """
    blob = (
        f"{org_id}|{bis_agent_id}|{window_fingerprint}|"
        f"{extractor_version}|{signature_version}|{vocabulary_version}"
    ).encode("utf-8")
    return hashlib.sha256(blob).hexdigest()


# ---------------------------------------------------------------------------
# Public API — orchestrator
# ---------------------------------------------------------------------------


async def build_signature(
    pool: asyncpg.Pool,
    org_id: str,
    bis_agent_id: uuid.UUID,
    env_id: str | None,
    sequence_number: int,
    events: list[dict],
    features_dict: dict[str, float],
    vocabulary_version: str = constants.INITIAL_VOCABULARY_VERSION,
) -> dict:
    """Assemble a complete signature record ready for INSERT INTO bis_signatures.

    Args:
        pool:               asyncpg pool
        org_id:             org for this signature
        bis_agent_id:       agent UUID (already resolved by registry.py)
        env_id:             env where this tick fired (may be None)
        sequence_number:    per-agent monotonic; assigned by caller
        events:             the window of events used for this signature
                            (used for window_fingerprint + event_count +
                            low_signal flag)
        features_dict:      output of features.extract_features(events)
        vocabulary_version: which vocabulary version to look keys up in
                            (defaults to INITIAL_VOCABULARY_VERSION)

    Returns:
        dict with the exact column values for bis_signatures, ready to pass
        to a parameterized INSERT. Keys match the table column names:
            signature_id, org_id, bis_agent_id, env_id, sequence_number,
            vector, feature_summary_jsonb, window_fingerprint,
            extractor_version, signature_version, vocabulary_version,
            event_count, low_signal

    Side effects:
        Auto-creates new vocabulary entries for any feature_key not yet
        seen in this (org_id, vocabulary_version). The vocabulary table
        grows; bis_signatures is NOT written by this function (caller
        does the INSERT).

    Raises:
        VocabularyFullError if assigning new keys would exceed the
        4096 vocabulary cap. The vocabulary transaction rolls back —
        no partial state. Caller (tick handler) catches and surfaces
        as a tick error.
    """
    # ---- 1. Resolve every feature key to its vocabulary index -----------
    # This is the only DB call from this function; everything else is pure.
    # Auto-creates new keys atomically under the vocabulary's advisory lock.
    feature_keys = list(features_dict.keys())
    index_by_key = await get_or_assign_indices(
        pool=pool,
        org_id=org_id,
        feature_keys=feature_keys,
        vocabulary_version=vocabulary_version,
    )

    # ---- 2. Build the raw 4096-dim vector ------------------------------
    # Start with zeros; fill in indices that have data this tick.
    vector = [0.0] * constants.VOCABULARY_DIM_CAP

    for key, raw_value in features_dict.items():
        idx = index_by_key[key]
        if key in _NO_LOG_SCALE_KEYS:
            # Already a normalized ratio; pass through as-is.
            vector[idx] = float(raw_value)
        else:
            # Count/magnitude — log-scale to compress dynamic range.
            # log(1 + x) maps 0 -> 0, 1 -> ~0.69, 100 -> ~4.6, 1000 -> ~6.9.
            # Negative values shouldn't occur for counts; if they do, math.log1p
            # would raise ValueError on values <= -1. Clamp at 0 defensively.
            v = float(raw_value)
            if v < 0:
                v = 0.0
            vector[idx] = math.log1p(v)

    # ---- 3. L2 normalize -------------------------------------------------
    # After normalization, cosine_similarity(a, b) == dot(a, b) for unit
    # vectors. This makes drift queries cheap (drift = 1 - dot product).
    norm = math.sqrt(sum(v * v for v in vector))
    if norm > 0:
        vector = [v / norm for v in vector]
    # If norm == 0 (all-zero feature dict — shouldn't happen for real ticks
    # but is theoretically possible for an agent with no events), leave the
    # vector at zeros. Cosine similarity is undefined for zero vectors;
    # downstream drift code must guard against this.

    # ---- 4. Determinism rounding ---------------------------------------
    # Round each element to FINGERPRINT_FLOAT_DECIMALS decimal places.
    # This silences IEEE 754 platform variation; without it the same
    # input could produce slightly different vectors on different
    # hardware, breaking byte-identity guarantees.
    vector = [round(v, constants.FINGERPRINT_FLOAT_DECIMALS) for v in vector]

    # ---- 5. Compute fingerprints ----------------------------------------
    window_fingerprint = compute_window_fingerprint(events)
    signature_id = compute_signature_id(
        org_id=org_id,
        bis_agent_id=bis_agent_id,
        window_fingerprint=window_fingerprint,
        extractor_version=constants.EXTRACTOR_VERSION,
        signature_version=constants.SIGNATURE_VERSION,
        vocabulary_version=vocabulary_version,
    )

    # ---- 6. Build feature_summary_jsonb --------------------------------
    # Full fidelity — store the raw features dict for operator debugging
    # and evidence reproducibility. Round counts to FINGERPRINT_FLOAT_DECIMALS
    # for byte-stable serialization. sort_keys=True makes the resulting
    # JSON byte-stable across Python versions.
    feature_summary = {
        k: round(float(v), constants.FINGERPRINT_FLOAT_DECIMALS)
        for k, v in features_dict.items()
    }
    feature_summary_jsonb = json.dumps(feature_summary, sort_keys=True)

    # ---- 7. event_count + low_signal flag ------------------------------
    event_count = len(events)
    low_signal = event_count < constants.LOW_SIGNAL_THRESHOLD

    # ---- 8. Assemble the row dict --------------------------------------
    return {
        "signature_id": signature_id,
        "org_id": org_id,
        "bis_agent_id": bis_agent_id,
        "env_id": env_id,
        "sequence_number": sequence_number,
        "vector": _vector_to_pgvector_literal(vector),
        "feature_summary_jsonb": feature_summary_jsonb,
        "window_fingerprint": window_fingerprint,
        "extractor_version": constants.EXTRACTOR_VERSION,
        "signature_version": constants.SIGNATURE_VERSION,
        "vocabulary_version": vocabulary_version,
        "event_count": event_count,
        "low_signal": low_signal,
    }


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------


def _vector_to_pgvector_literal(vector: list[float]) -> str:
    """Serialize a Python list[float] to pgvector's text literal format.

    pgvector accepts vectors via INSERT in two ways:
      1. Native text literal: '[0.1,0.2,0.3]' (with the brackets)
      2. asyncpg with a registered codec — more efficient for large vectors

    For this build we use the text literal because (a) we control the
    formatting (rounded floats) and (b) it works with vanilla asyncpg
    without codec registration. The performance difference at our scale
    (one vector per agent per 10 minutes) is irrelevant.

    Format requirements per pgvector docs:
      - Square brackets at start and end
      - Comma-separated numeric values
      - No spaces between values

    Floats are formatted with up to FINGERPRINT_FLOAT_DECIMALS digits.
    repr() would produce variable-length output; format-string with the
    decimal cap gives stable text representation.
    """
    fmt = f".{constants.FINGERPRINT_FLOAT_DECIMALS}f"
    parts = (format(v, fmt) for v in vector)
    return "[" + ",".join(parts) + "]"
