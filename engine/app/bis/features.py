"""
BIS v2 — Feature extraction

Extracts a flat dict[str, float] of canonical feature_key -> value from a
window of agent events. Pure function: no DB calls, no I/O. Adapts BIS v1's
five-channel extraction logic but emits a flat keyspace suitable for
vocabulary-backed vectorization (instead of v1's nested dict + hashing-trick
vector).

Input
-----
events: list[dict]
    Each dict is a row from BigQuery agent_events. Required keys:
        channel:        str    e.g. "tool", "workflow", "llm_gateway"
        event_type:     str    e.g. "tool.invoked", "workflow.step", ...
        timestamp_ms:   int    epoch milliseconds
    Optional keys (channel-specific):
        tool_name:      str    pre-extracted tool name from BigQuery column
        raw_payload:    dict   parsed JSON payload (None if missing)
    Other BQ columns (event_id, transaction_id, payload_fingerprint, etc.)
    are not consumed by feature extraction but may be present in the row.

Events MUST be sorted by (timestamp_ms, event_id) ascending. The caller
(typically tick handler in store.py) is responsible for the sort.

Output
------
dict[str, float]
    Flat map of feature_key -> numeric value. Keys follow the canonical
    naming convention documented in the design doc:
        scalar names:     event_count, llm_calls, cadence_p95_ms, ...
        per-channel:      channel_count.<channel>
        per-type:         event_type_count.<event_type>
        tool n-grams:     tool_unigram.<tool>
                          tool_bigram.<a>|<b>
                          tool_trigram.<a>|<b>|<c>
        workflow:         workflow_step_type.<type>
                          workflow_step_bigram.<a>|<b>

The output dict is the input to vocabulary.get_or_assign_indices() — every
key present here will be looked up in the per-org vocabulary, then assembled
into a vector(4096) by signature.py.

Determinism contract
--------------------
- Same input list -> byte-identical output dict (Python 3.7+ dict order is
  insertion order, and we always insert in a deterministic order)
- All numeric values are pure-Python floats, no platform-dependent precision
- Top-K trimming uses (-count, key) sort key for stable tie-breaking
- Empty input lists, missing payload fields, None values all default to 0.0

Bounded cardinality
-------------------
Without trimming, a busy agent could produce thousands of unique tool
n-grams per window, blowing past the 4096 vector dimension cap. We trim:
    event_type_count.* -> top EVENT_TYPES_TOP_K
    tool_unigram.*     -> top TOOLS_TOP_K
    tool_bigram.*      -> top TOOLS_TOP_K
    tool_trigram.*     -> top TOOLS_TOP_K
Workflow step types are NOT trimmed (cardinality is naturally bounded by
the workflow's defined step types — typically <30 per agent).
Channel counts are NOT trimmed (only ~5 channels exist by design).
Scalar features (event_count, mem_reads, etc.) are not trimmed.
"""

import math
from collections import Counter
from typing import Any, Iterable

from .constants import EVENT_TYPES_TOP_K, TOOLS_TOP_K


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


def extract_features(events: list[dict]) -> dict[str, float]:
    """Extract a flat feature_key -> value mapping from a window of events.

    Pure function, deterministic, no I/O. See module docstring for full
    contract.
    """
    out: dict[str, float] = {}

    # ---- 1. Basic counts --------------------------------------------------
    out["event_count"] = float(len(events))

    channel_counter: Counter[str] = Counter()
    event_type_counter: Counter[str] = Counter()
    for e in events:
        channel_counter[e["channel"]] += 1
        event_type_counter[e["event_type"]] += 1

    # Channels are low-cardinality and unbounded across tenants but bounded
    # within a tenant (~5 channels). Emit all of them, sorted by name.
    for channel, count in sorted(channel_counter.items()):
        out[f"channel_count.{channel}"] = float(count)

    # Event types can be high-cardinality. Trim to top-K by count, ties
    # broken by event_type name ascending.
    for event_type, count in _top_k_items(event_type_counter, EVENT_TYPES_TOP_K):
        out[f"event_type_count.{event_type}"] = float(count)

    # ---- 2. Tool n-grams --------------------------------------------------
    tool_seq = _tool_sequence(events)

    for tool, count in _top_k_items(Counter(tool_seq), TOOLS_TOP_K):
        out[f"tool_unigram.{tool}"] = float(count)

    for bigram, count in _top_k_items(Counter(_ngrams(tool_seq, 2)), TOOLS_TOP_K):
        out[f"tool_bigram.{bigram}"] = float(count)

    for trigram, count in _top_k_items(Counter(_ngrams(tool_seq, 3)), TOOLS_TOP_K):
        out[f"tool_trigram.{trigram}"] = float(count)

    # ---- 3. Memory behavior -----------------------------------------------
    mem_reads = 0
    mem_writes = 0
    mem_read_bytes = 0
    mem_write_bytes = 0
    for e in events:
        if e["channel"] != "memory":
            continue
        payload = _payload(e)
        if e["event_type"] == "memory.read":
            mem_reads += 1
            mem_read_bytes += _safe_int(payload.get("read_size", 0))
        elif e["event_type"] == "memory.write":
            mem_writes += 1
            mem_write_bytes += _safe_int(payload.get("write_size", 0))

    out["mem_reads"] = float(mem_reads)
    out["mem_writes"] = float(mem_writes)
    out["mem_read_bytes"] = float(mem_read_bytes)
    out["mem_write_bytes"] = float(mem_write_bytes)

    # ---- 4. Workflow structure --------------------------------------------
    step_types = _workflow_step_sequence(events)
    step_type_counter = Counter(step_types)

    # Workflow step types are bounded by the workflow's design (~30 max
    # per agent in practice). Emit all of them, sorted by name.
    for step_type, count in sorted(step_type_counter.items()):
        out[f"workflow_step_type.{step_type}"] = float(count)

    # Step bigrams capture transition patterns. Also bounded — ~K^2 max
    # where K is the unique step count. Sorted by bigram string.
    step_bigram_counter = Counter(_ngrams(step_types, 2))
    for bigram, count in sorted(step_bigram_counter.items()):
        out[f"workflow_step_bigram.{bigram}"] = float(count)

    # ---- 5. Timing / cadence ----------------------------------------------
    times = [_safe_int(e["timestamp_ms"]) for e in events]
    if len(times) >= 2:
        deltas = [times[i + 1] - times[i] for i in range(len(times) - 1)]
        out["cadence_mean_ms"] = _mean(deltas)
        out["cadence_p95_ms"] = _percentile(deltas, 95)
        out["cadence_burstiness"] = _burstiness(deltas)
    else:
        out["cadence_mean_ms"] = 0.0
        out["cadence_p95_ms"] = 0.0
        out["cadence_burstiness"] = 0.0

    # ---- 6. LLM gateway usage ---------------------------------------------
    llm_calls = 0
    token_in = 0
    token_out = 0
    llm_latencies: list[int] = []
    for e in events:
        if e["channel"] != "llm_gateway":
            continue
        payload = _payload(e)
        llm_calls += 1
        token_in += _safe_int(payload.get("token_in", 0))
        token_out += _safe_int(payload.get("token_out", 0))
        llm_latencies.append(_safe_int(payload.get("latency_ms", 0)))

    out["llm_calls"] = float(llm_calls)
    out["token_in_total"] = float(token_in)
    out["token_out_total"] = float(token_out)
    out["llm_latency_mean"] = _mean(llm_latencies) if llm_latencies else 0.0

    return out


# ---------------------------------------------------------------------------
# Channel-specific sequence extractors
# ---------------------------------------------------------------------------


def _tool_sequence(events: list[dict]) -> list[str]:
    """Extract the ordered sequence of tool names from tool-channel events.

    Prefers the BigQuery-pre-extracted `tool_name` column. Falls back to
    payload["tool_name"] if the column is missing or null. Skips events
    where neither source has a tool_name.
    """
    seq: list[str] = []
    for e in events:
        if e["channel"] != "tool":
            continue
        # Pre-extracted column takes precedence — it's already validated
        # and indexed at the upstream service.
        tool = e.get("tool_name")
        if not tool:
            tool = _payload(e).get("tool_name")
        if tool:
            seq.append(str(tool))
    return seq


def _workflow_step_sequence(events: list[dict]) -> list[str]:
    """Extract the ordered sequence of workflow step types from
    workflow-channel events."""
    seq: list[str] = []
    for e in events:
        if e["channel"] != "workflow":
            continue
        step_type = _payload(e).get("step_type")
        if step_type:
            seq.append(str(step_type))
    return seq


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _payload(event: dict) -> dict:
    """Return event['raw_payload'] as a dict, defensively coerced.

    BigQuery's JSON column type is auto-parsed to a dict by the BQ client.
    However, defensive coding handles all of:
      - missing key entirely
      - explicit None
      - already a dict (most common path)
      - unexpected non-dict (e.g., a stray string) -> empty dict
    """
    raw = event.get("raw_payload")
    if isinstance(raw, dict):
        return raw
    return {}


def _ngrams(seq: list[str], n: int) -> list[str]:
    """Generate n-gram strings from a sequence. Joins items with '|'.

    Returns [] if seq is shorter than n.
    """
    if len(seq) < n:
        return []
    return ["|".join(seq[i : i + n]) for i in range(len(seq) - n + 1)]


def _safe_int(val: Any) -> int:
    """Coerce val to int; return 0 on TypeError, ValueError, or None."""
    if val is None:
        return 0
    try:
        return int(val)
    except (TypeError, ValueError):
        return 0


def _mean(vals: Iterable[float | int]) -> float:
    """Deterministic mean. Returns 0.0 for empty input."""
    materialized = list(vals)
    if not materialized:
        return 0.0
    return sum(materialized) / len(materialized)


def _percentile(vals: Iterable[float | int], pct: int) -> float:
    """Nearest-rank percentile. Sorts input first for determinism.

    Returns 0.0 for empty input. pct should be in [0, 100].
    """
    sorted_vals = sorted(vals)
    if not sorted_vals:
        return 0.0
    # Nearest-rank: index = ceil(pct/100 * N) - 1, clamped to [0, N-1].
    k = int(math.ceil(pct / 100.0 * len(sorted_vals))) - 1
    k = max(0, min(len(sorted_vals) - 1, k))
    return float(sorted_vals[k])


def _burstiness(deltas: Iterable[float | int]) -> float:
    """Burstiness metric: (std - mean) / (std + mean). Range [-1, 1].

    Returns 0.0 if input is empty or if (std + mean) == 0.
    """
    materialized = list(deltas)
    if not materialized:
        return 0.0
    m = _mean(materialized)
    variance = sum((d - m) ** 2 for d in materialized) / len(materialized)
    std = math.sqrt(variance)
    denom = std + m
    if denom == 0:
        return 0.0
    return (std - m) / denom


def _top_k_items(counter: Counter, k: int) -> list[tuple[str, int]]:
    """Return the top-K (key, count) pairs, sorted by:
       - count descending
       - key ascending (deterministic tie-break)

    Returns an empty list if counter is empty or k <= 0.
    """
    if not counter or k <= 0:
        return []
    sorted_items = sorted(counter.items(), key=lambda x: (-x[1], x[0]))
    return sorted_items[:k]
