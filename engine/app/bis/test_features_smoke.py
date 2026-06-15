"""
BIS v2 — Feature extraction smoke test

Exercises every code path in features.py with synthetic events. Pure-function
test: no DB, no network, no proxy needed. Runs in milliseconds.

Usage:
    cd /Users/pete/AgenticSafe/Development/V2_0/engine
    python3.13 -m app.bis.test_features_smoke

Exit code 0 = all tests passed. Non-zero = failure (with traceback).

Why this test exists
--------------------
features.py is the deterministic feature extractor. The entire downstream
reproducibility guarantee (signatures byte-identical on replay, evidence
chain integrity, drift verdicts reproducible weeks later) depends on
features.py being deterministic. This test is the contract enforcer.
"""

import sys
import time

from .constants import EVENT_TYPES_TOP_K, TOOLS_TOP_K
from .features import extract_features


# ---------------------------------------------------------------------------
# Test helpers
# ---------------------------------------------------------------------------


def _pass(name: str) -> None:
    print(f"  ✅ {name}")


def _fail(name: str, msg: str) -> None:
    print(f"  ❌ {name}: {msg}")
    raise AssertionError(f"{name}: {msg}")


def _make_event(
    *,
    channel: str,
    event_type: str,
    timestamp_ms: int,
    event_id: str = "evt",
    tool_name: str | None = None,
    raw_payload: dict | None = None,
) -> dict:
    """Build a synthetic event dict matching the BigQuery row shape."""
    return {
        "event_id": event_id,
        "channel": channel,
        "event_type": event_type,
        "timestamp_ms": timestamp_ms,
        "tool_name": tool_name,
        "raw_payload": raw_payload or {},
    }


# ---------------------------------------------------------------------------
# Test cases
# ---------------------------------------------------------------------------


def test_1_empty_events() -> None:
    """No events -> only zero-valued scalars, no per-channel keys."""
    name = "test_1_empty_events"
    print(f"\n{name}")

    out = extract_features([])

    if out["event_count"] != 0.0:
        _fail(name, f"event_count: expected 0.0, got {out['event_count']}")
    if out["llm_calls"] != 0.0:
        _fail(name, f"llm_calls: expected 0.0, got {out['llm_calls']}")
    if out["cadence_p95_ms"] != 0.0:
        _fail(name, f"cadence_p95_ms: expected 0.0, got {out['cadence_p95_ms']}")
    if out["cadence_burstiness"] != 0.0:
        _fail(name, f"cadence_burstiness: expected 0.0, got {out['cadence_burstiness']}")

    # No channel/event_type/tool/workflow keys should exist
    for key in out:
        if key.startswith(("channel_count.", "event_type_count.", "tool_", "workflow_")):
            _fail(name, f"unexpected key in empty output: {key}")
    _pass(f"empty input -> only zero scalars ({len(out)} keys)")


def test_2_single_tool_event() -> None:
    """One tool event -> tool features populated, others zero."""
    name = "test_2_single_tool_event"
    print(f"\n{name}")

    events = [_make_event(
        channel="tool",
        event_type="tool.invoked",
        timestamp_ms=1000,
        tool_name="crm.query",
    )]
    out = extract_features(events)

    if out["event_count"] != 1.0:
        _fail(name, f"event_count: expected 1.0, got {out['event_count']}")
    if out["channel_count.tool"] != 1.0:
        _fail(name, f"channel_count.tool: expected 1.0, got {out['channel_count.tool']}")
    if out["event_type_count.tool.invoked"] != 1.0:
        _fail(name, f"event_type_count.tool.invoked: expected 1.0, "
                    f"got {out['event_type_count.tool.invoked']}")
    if out["tool_unigram.crm.query"] != 1.0:
        _fail(name, f"tool_unigram.crm.query: expected 1.0, "
                    f"got {out['tool_unigram.crm.query']}")
    # Bigram/trigram require ≥2/≥3 tools in sequence — should be absent
    bigram_keys = [k for k in out if k.startswith("tool_bigram.")]
    if bigram_keys:
        _fail(name, f"unexpected bigrams from single tool: {bigram_keys}")
    _pass(f"single tool event -> correct unigram, no bigrams")


def test_3_tool_ngrams() -> None:
    """Known tool sequence -> exact unigrams, bigrams, trigrams emitted."""
    name = "test_3_tool_ngrams"
    print(f"\n{name}")

    # Sequence: A B A B C  -> unigrams {A:2, B:2, C:1}
    #                          bigrams  {A|B:2, B|A:1, B|C:1}
    #                          trigrams {A|B|A:1, B|A|B:1, A|B|C:1}
    tools = ["A", "B", "A", "B", "C"]
    events = [
        _make_event(channel="tool", event_type="tool.invoked",
                    timestamp_ms=1000 + i * 100, tool_name=t)
        for i, t in enumerate(tools)
    ]
    out = extract_features(events)

    if out.get("tool_unigram.A") != 2.0:
        _fail(name, f"tool_unigram.A: expected 2, got {out.get('tool_unigram.A')}")
    if out.get("tool_unigram.B") != 2.0:
        _fail(name, f"tool_unigram.B: expected 2, got {out.get('tool_unigram.B')}")
    if out.get("tool_unigram.C") != 1.0:
        _fail(name, f"tool_unigram.C: expected 1, got {out.get('tool_unigram.C')}")

    if out.get("tool_bigram.A|B") != 2.0:
        _fail(name, f"tool_bigram.A|B: expected 2, got {out.get('tool_bigram.A|B')}")
    if out.get("tool_bigram.B|A") != 1.0:
        _fail(name, f"tool_bigram.B|A: expected 1, got {out.get('tool_bigram.B|A')}")
    if out.get("tool_bigram.B|C") != 1.0:
        _fail(name, f"tool_bigram.B|C: expected 1, got {out.get('tool_bigram.B|C')}")

    if out.get("tool_trigram.A|B|A") != 1.0:
        _fail(name, f"tool_trigram.A|B|A: expected 1, got {out.get('tool_trigram.A|B|A')}")
    if out.get("tool_trigram.B|A|B") != 1.0:
        _fail(name, f"tool_trigram.B|A|B: expected 1, got {out.get('tool_trigram.B|A|B')}")
    if out.get("tool_trigram.A|B|C") != 1.0:
        _fail(name, f"tool_trigram.A|B|C: expected 1, got {out.get('tool_trigram.A|B|C')}")

    _pass(f"5-tool sequence -> correct unigrams/bigrams/trigrams")


def test_4_top_k_trimming() -> None:
    """Feed > TOOLS_TOP_K unique tools -> only top K by count emitted."""
    name = "test_4_top_k_trimming"
    print(f"\n{name}")

    # 60 unique tools, with tool_NN appearing (NN+1) times each.
    # tool_59 appears 60 times (highest count), tool_0 appears once (lowest).
    # Top 50 by count = tool_59 down to tool_10.
    events = []
    ts = 1000
    for i in range(60):
        for _ in range(i + 1):
            events.append(_make_event(
                channel="tool",
                event_type="tool.invoked",
                timestamp_ms=ts,
                tool_name=f"tool_{i:02d}",
            ))
            ts += 1

    out = extract_features(events)
    unigrams = {k: v for k, v in out.items() if k.startswith("tool_unigram.")}

    if len(unigrams) != TOOLS_TOP_K:
        _fail(name, f"expected {TOOLS_TOP_K} unigrams, got {len(unigrams)}")

    # The trimmed-out keys (tool_00..tool_09) must NOT be present.
    for i in range(10):
        if f"tool_unigram.tool_{i:02d}" in out:
            _fail(name, f"tool_unigram.tool_{i:02d} should have been trimmed")

    # The kept keys (tool_10..tool_59) MUST be present.
    for i in range(10, 60):
        if f"tool_unigram.tool_{i:02d}" not in out:
            _fail(name, f"tool_unigram.tool_{i:02d} should have been kept")

    _pass(f"60 tools -> exactly top {TOOLS_TOP_K} kept (tool_10..tool_59)")


def test_5_tie_breaking_alphabetical() -> None:
    """Equal counts -> alphabetical key order determines which keys make
    it into the top-K. Tests determinism of tie-breaking."""
    name = "test_5_tie_breaking_alphabetical"
    print(f"\n{name}")

    # All 60 tools have count = 1. Top-K must keep the alphabetically-first 50.
    # Naming with zero-pad so string sort matches numeric intent.
    events = [
        _make_event(
            channel="tool",
            event_type="tool.invoked",
            timestamp_ms=1000 + i,
            tool_name=f"t{i:02d}",
        )
        for i in range(60)
    ]
    out = extract_features(events)
    unigram_keys = sorted(k for k in out if k.startswith("tool_unigram."))

    if len(unigram_keys) != TOOLS_TOP_K:
        _fail(name, f"expected {TOOLS_TOP_K} keys, got {len(unigram_keys)}")

    # The alphabetically-first 50 (t00..t49) must be the kept set.
    expected = sorted(f"tool_unigram.t{i:02d}" for i in range(50))
    if unigram_keys != expected:
        _fail(name, f"alphabetical tie-break failed; "
                    f"expected first/last to be {expected[0]}/{expected[-1]}, "
                    f"got {unigram_keys[0]}/{unigram_keys[-1]}")
    _pass(f"60 tools tied at count=1 -> alphabetically-first 50 kept")


def test_6_determinism_byte_identical() -> None:
    """Same input run twice -> byte-identical output dict."""
    name = "test_6_determinism_byte_identical"
    print(f"\n{name}")

    # Build a moderately complex event mix
    events = (
        [_make_event(channel="tool", event_type="tool.invoked",
                     timestamp_ms=1000 + i * 50, tool_name=f"tool_{i % 5}")
         for i in range(20)]
        + [_make_event(channel="workflow", event_type="workflow.step",
                       timestamp_ms=2000 + i * 75,
                       raw_payload={"step_type": f"step_{i % 3}"})
           for i in range(15)]
        + [_make_event(channel="llm_gateway", event_type="model.invoked",
                       timestamp_ms=3000 + i * 100,
                       raw_payload={"token_in": 100, "token_out": 50,
                                    "latency_ms": 200})
           for i in range(10)]
    )

    out_a = extract_features(events)
    out_b = extract_features(events)

    if out_a != out_b:
        _fail(name, f"non-deterministic output: dicts not equal")

    # Stronger check — iteration order must match (Python 3.7+ insertion order)
    if list(out_a.keys()) != list(out_b.keys()):
        _fail(name, f"iteration order differs between runs")
    if list(out_a.values()) != list(out_b.values()):
        _fail(name, f"value order differs between runs")
    _pass(f"two runs over {len(events)} events -> byte-identical output "
          f"({len(out_a)} keys)")


def test_7_cadence_math() -> None:
    """Known timestamp sequence -> exact mean/p95/burstiness values."""
    name = "test_7_cadence_math"
    print(f"\n{name}")

    # Timestamps with deltas 100, 200, 300, 400 ms -> mean = 250
    timestamps = [0, 100, 300, 600, 1000]
    events = [
        _make_event(channel="tool", event_type="tool.invoked",
                    timestamp_ms=t, tool_name="X")
        for t in timestamps
    ]
    out = extract_features(events)

    if out["cadence_mean_ms"] != 250.0:
        _fail(name, f"cadence_mean_ms: expected 250.0, got {out['cadence_mean_ms']}")

    # Nearest-rank p95 of [100, 200, 300, 400]:
    # idx = ceil(0.95 * 4) - 1 = 3 -> sorted_vals[3] = 400
    if out["cadence_p95_ms"] != 400.0:
        _fail(name, f"cadence_p95_ms: expected 400.0, got {out['cadence_p95_ms']}")

    # Burstiness = (std - mean) / (std + mean)
    # mean = 250, var = ((150)^2 + (50)^2 + (50)^2 + (150)^2)/4 = 12500
    # std = ~111.8 -> burstiness = (111.8 - 250) / (111.8 + 250) ~ -0.382
    expected_burstiness = (
        ((250.0 - 100) ** 2 + (250.0 - 200) ** 2
         + (250.0 - 300) ** 2 + (250.0 - 400) ** 2) / 4
    ) ** 0.5
    expected_burstiness = (expected_burstiness - 250.0) / (expected_burstiness + 250.0)
    if abs(out["cadence_burstiness"] - expected_burstiness) > 1e-9:
        _fail(name, f"cadence_burstiness: expected ~{expected_burstiness}, "
                    f"got {out['cadence_burstiness']}")
    _pass(f"deltas [100,200,300,400] -> mean=250 p95=400 burstiness≈"
          f"{expected_burstiness:.4f}")


def test_8_llm_gateway_aggregation() -> None:
    """LLM events -> token totals, latency mean computed correctly."""
    name = "test_8_llm_gateway_aggregation"
    print(f"\n{name}")

    events = [
        _make_event(channel="llm_gateway", event_type="model.invoked",
                    timestamp_ms=1000,
                    raw_payload={"token_in": 100, "token_out": 50, "latency_ms": 200}),
        _make_event(channel="llm_gateway", event_type="model.invoked",
                    timestamp_ms=2000,
                    raw_payload={"token_in": 200, "token_out": 100, "latency_ms": 400}),
        _make_event(channel="llm_gateway", event_type="model.invoked",
                    timestamp_ms=3000,
                    raw_payload={"token_in": 300, "token_out": 150, "latency_ms": 600}),
    ]
    out = extract_features(events)

    if out["llm_calls"] != 3.0:
        _fail(name, f"llm_calls: expected 3.0, got {out['llm_calls']}")
    if out["token_in_total"] != 600.0:
        _fail(name, f"token_in_total: expected 600.0, got {out['token_in_total']}")
    if out["token_out_total"] != 300.0:
        _fail(name, f"token_out_total: expected 300.0, got {out['token_out_total']}")
    if out["llm_latency_mean"] != 400.0:
        _fail(name, f"llm_latency_mean: expected 400.0, got {out['llm_latency_mean']}")
    _pass(f"3 LLM events -> totals 600/300, mean latency 400")


def test_9_memory_aggregation() -> None:
    """Memory events -> reads/writes counted, bytes summed correctly."""
    name = "test_9_memory_aggregation"
    print(f"\n{name}")

    events = [
        _make_event(channel="memory", event_type="memory.read",
                    timestamp_ms=1000, raw_payload={"read_size": 1024}),
        _make_event(channel="memory", event_type="memory.read",
                    timestamp_ms=2000, raw_payload={"read_size": 2048}),
        _make_event(channel="memory", event_type="memory.write",
                    timestamp_ms=3000, raw_payload={"write_size": 512}),
    ]
    out = extract_features(events)

    if out["mem_reads"] != 2.0:
        _fail(name, f"mem_reads: expected 2.0, got {out['mem_reads']}")
    if out["mem_writes"] != 1.0:
        _fail(name, f"mem_writes: expected 1.0, got {out['mem_writes']}")
    if out["mem_read_bytes"] != 3072.0:
        _fail(name, f"mem_read_bytes: expected 3072.0, got {out['mem_read_bytes']}")
    if out["mem_write_bytes"] != 512.0:
        _fail(name, f"mem_write_bytes: expected 512.0, got {out['mem_write_bytes']}")
    _pass(f"2 reads + 1 write -> correct counts and byte sums")


def test_10_workflow_step_sequence() -> None:
    """Workflow events -> step types and bigrams emitted, NOT trimmed."""
    name = "test_10_workflow_step_sequence"
    print(f"\n{name}")

    # Sequence: fetch validate save fetch validate
    # step_types: fetch:2, validate:2, save:1
    # bigrams: fetch|validate:2, validate|save:1, save|fetch:1
    steps = ["fetch", "validate", "save", "fetch", "validate"]
    events = [
        _make_event(channel="workflow", event_type="workflow.step",
                    timestamp_ms=1000 + i * 50,
                    raw_payload={"step_type": s})
        for i, s in enumerate(steps)
    ]
    out = extract_features(events)

    if out.get("workflow_step_type.fetch") != 2.0:
        _fail(name, f"workflow_step_type.fetch: expected 2.0, "
                    f"got {out.get('workflow_step_type.fetch')}")
    if out.get("workflow_step_type.validate") != 2.0:
        _fail(name, f"workflow_step_type.validate: expected 2.0, "
                    f"got {out.get('workflow_step_type.validate')}")
    if out.get("workflow_step_type.save") != 1.0:
        _fail(name, f"workflow_step_type.save: expected 1.0, "
                    f"got {out.get('workflow_step_type.save')}")

    if out.get("workflow_step_bigram.fetch|validate") != 2.0:
        _fail(name, f"workflow_step_bigram.fetch|validate: expected 2.0, "
                    f"got {out.get('workflow_step_bigram.fetch|validate')}")
    if out.get("workflow_step_bigram.validate|save") != 1.0:
        _fail(name, f"workflow_step_bigram.validate|save: expected 1.0, "
                    f"got {out.get('workflow_step_bigram.validate|save')}")
    _pass(f"5-step sequence -> correct step counts and bigrams")


def test_11_defensive_missing_fields() -> None:
    """Events with None/missing payloads, missing tool_name, etc.,
    don't crash and don't pollute features with junk."""
    name = "test_11_defensive_missing_fields"
    print(f"\n{name}")

    events = [
        # Tool event with no tool_name anywhere -> skipped silently
        _make_event(channel="tool", event_type="tool.invoked",
                    timestamp_ms=1000, tool_name=None, raw_payload={}),
        # LLM event with empty payload -> counted but zero tokens
        _make_event(channel="llm_gateway", event_type="model.invoked",
                    timestamp_ms=2000, raw_payload={}),
        # Memory event with non-int byte values -> coerced to 0
        _make_event(channel="memory", event_type="memory.read",
                    timestamp_ms=3000, raw_payload={"read_size": "garbage"}),
        # Workflow event without step_type -> skipped silently
        _make_event(channel="workflow", event_type="workflow.step",
                    timestamp_ms=4000, raw_payload={}),
    ]
    out = extract_features(events)

    if out["event_count"] != 4.0:
        _fail(name, f"event_count: expected 4.0, got {out['event_count']}")
    # No tool_unigram keys should exist (tool_name was None)
    if any(k.startswith("tool_unigram.") for k in out):
        _fail(name, f"unexpected tool_unigram keys with all-None tool_names")
    # No workflow_step_type keys should exist (step_type missing)
    if any(k.startswith("workflow_step_type.") for k in out):
        _fail(name, f"unexpected workflow_step_type keys with missing step_type")
    # LLM call counted, but token totals are 0
    if out["llm_calls"] != 1.0:
        _fail(name, f"llm_calls: expected 1.0, got {out['llm_calls']}")
    if out["token_in_total"] != 0.0:
        _fail(name, f"token_in_total: expected 0.0, got {out['token_in_total']}")
    # Memory read counted, bytes coerced to 0
    if out["mem_reads"] != 1.0:
        _fail(name, f"mem_reads: expected 1.0, got {out['mem_reads']}")
    if out["mem_read_bytes"] != 0.0:
        _fail(name, f"mem_read_bytes: expected 0.0, got {out['mem_read_bytes']}")
    _pass(f"defensive coding: missing/malformed fields -> graceful zeros")


def test_12_event_type_top_k() -> None:
    """Feed > EVENT_TYPES_TOP_K unique event_types -> only top K kept."""
    name = "test_12_event_type_top_k"
    print(f"\n{name}")

    # 120 unique event types, count i+1 each (event_type 119 has count 120,
    # event_type 0 has count 1). Top 100 = event types 19..119.
    events = []
    ts = 1000
    for i in range(120):
        for _ in range(i + 1):
            events.append(_make_event(
                channel="tool",
                event_type=f"etype_{i:03d}",
                timestamp_ms=ts,
                tool_name="X",
            ))
            ts += 1
    out = extract_features(events)
    type_keys = [k for k in out if k.startswith("event_type_count.")]

    if len(type_keys) != EVENT_TYPES_TOP_K:
        _fail(name, f"expected {EVENT_TYPES_TOP_K} event_type keys, "
                    f"got {len(type_keys)}")
    # The trimmed-out (lowest count) types must NOT be present
    for i in range(20):
        if f"event_type_count.etype_{i:03d}" in out:
            _fail(name, f"event_type_count.etype_{i:03d} should have been trimmed")
    _pass(f"120 event_types -> exactly top {EVENT_TYPES_TOP_K} kept")


# ---------------------------------------------------------------------------
# Runner
# ---------------------------------------------------------------------------


def main() -> int:
    print("BIS v2 features.py smoke test (pure, no DB)")
    start = time.time()
    try:
        test_1_empty_events()
        test_2_single_tool_event()
        test_3_tool_ngrams()
        test_4_top_k_trimming()
        test_5_tie_breaking_alphabetical()
        test_6_determinism_byte_identical()
        test_7_cadence_math()
        test_8_llm_gateway_aggregation()
        test_9_memory_aggregation()
        test_10_workflow_step_sequence()
        test_11_defensive_missing_fields()
        test_12_event_type_top_k()
    except AssertionError:
        print(f"\n❌ TEST FAILED")
        return 1

    elapsed = time.time() - start
    print(f"\n✅ ALL 12 TESTS PASSED in {elapsed*1000:.1f}ms")
    return 0


if __name__ == "__main__":
    sys.exit(main())
