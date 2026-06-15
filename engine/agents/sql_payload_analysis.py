#!/usr/bin/env python3
"""
SQL Payload Analysis Agent (sql_payload_analysis.py)
====================================================

Uses an LLM (GPT-5.1) to produce a short, senior-analyst-quality interpretation
of each query result (payload) in the context of the original question and
finance-domain knowledge. The pipeline is: initial analysis → self-critique →
synthesis (improved final interpretation).

Inputs:
  - Payload file: Whiteboard03_Payload/AgentSQL_Payload1.txt
    (blocks of QUESTION: ... and PAYLOAD: ... as produced by sql_executor.py)
  - CF6_Metadata: same metadata directory as other agents (schema, analytics context)

Outputs:
  - Whiteboard04_Interpretation/AgentSQL_PayloadAnalysis1.txt
    (each block: QUESTION, PAYLOAD excerpt, INTERPRETATION)

Uses .env: OPENAI_API_KEY, OPENAI_MODEL (default gpt-5.1).

Run:
  python sql_payload_analysis.py           # first 10 blocks (default)
  python sql_payload_analysis.py --limit 0  # all blocks
"""

from __future__ import annotations

import argparse
import logging
import os
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import List, Optional, Tuple

# ---------------------------------------------------------------------------
# Configuration and paths
# ---------------------------------------------------------------------------

BASE_DIR = Path(__file__).resolve().parent

# Input: payload file produced by sql_executor.py
PAYLOAD_INPUT_DIR = BASE_DIR / "Whiteboard03_Payload"
PAYLOAD_INPUT_FILE = "AgentSQL_Payload1.txt"

# Metadata: same as sql_executor / sql_gen for consistent context
METADATA_DIR = BASE_DIR / "CF6_Metadata"
METADATA_FILES = [
    "structure.txt",
    "db_analysis_for_ai.txt",
    "basic_sql.txt",
    "advanced_sql.txt",
    "sensitive_sql.txt",
]

# Output: interpretation report
OUTPUT_DIR = BASE_DIR / "Whiteboard04_Interpretation"
OUTPUT_FILE = "AgentSQL_PayloadAnalysis1.txt"

# Block separator in payload file (matches sql_executor output)
BLOCK_SEP = "\n\n"

# Max characters of payload and metadata to send per call (avoid token limits)
MAX_PAYLOAD_CHARS = 8000
MAX_METADATA_CHARS = 40000

logger = logging.getLogger("sql_payload_analysis")

# ---------------------------------------------------------------------------
# Environment loading
# ---------------------------------------------------------------------------


def load_env() -> None:
    """Load .env from project root so OPENAI_API_KEY and OPENAI_MODEL are set."""
    env_path = BASE_DIR / ".env"
    if not env_path.exists():
        return
    try:
        for line in env_path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, _, value = line.partition("=")
            key, value = key.strip(), value.strip()
            if key and key not in os.environ:
                os.environ[key] = value
    except Exception as exc:
        logger.warning("Could not load .env: %s", exc)


load_env()

OPENAI_API_KEY = os.getenv("OPENAI_API_KEY", "")
OPENAI_MODEL = os.getenv("OPENAI_MODEL", "gpt-5.1")


# ---------------------------------------------------------------------------
# Metadata loader
# ---------------------------------------------------------------------------


def load_metadata_full() -> str:
    """
    Load all CF6_Metadata files into one string with section headers.
    Used to give the LLM schema and domain context for interpretation.
    """
    parts: List[str] = []
    for filename in METADATA_FILES:
        path = METADATA_DIR / filename
        if not path.exists():
            logger.warning("Metadata file not found: %s", path)
            continue
        try:
            content = path.read_text(encoding="utf-8")
        except Exception as e:
            logger.warning("Could not read %s: %s", path, e)
            continue
        parts.append(f"\n{'='*60}\nSECTION: {filename}\n{'='*60}\n")
        parts.append(content)
    return "\n".join(parts) if parts else ""


# ---------------------------------------------------------------------------
# Payload file parsing
# ---------------------------------------------------------------------------


@dataclass
class PayloadBlock:
    """One block from the payload file: question and payload text."""
    index: int  # 1-based for display
    question: str
    payload: str


def parse_payload_file(content: str) -> List[PayloadBlock]:
    """
    Parse the payload file into blocks. Each block has QUESTION: ... and PAYLOAD: ...
    Blocks are separated by double newline.
    """
    blocks: List[PayloadBlock] = []
    raw_blocks = content.split(BLOCK_SEP)
    for idx, raw in enumerate(raw_blocks):
        raw = raw.strip()
        if not raw:
            continue
        question = ""
        payload = ""
        if "PAYLOAD:" in raw:
            head, tail = raw.split("PAYLOAD:", 1)
            question = head.replace("QUESTION:", "", 1).strip()
            payload = tail.strip()
        else:
            # Malformed: treat whole thing as question
            question = raw.replace("QUESTION:", "", 1).strip()
        blocks.append(PayloadBlock(index=len(blocks) + 1, question=question, payload=payload))
    return blocks


def read_payload_input() -> Tuple[Path, str]:
    """Read payload file from Whiteboard03_Payload. Returns (path, content). Raises FileNotFoundError if missing."""
    path = PAYLOAD_INPUT_DIR / PAYLOAD_INPUT_FILE
    if not path.exists():
        raise FileNotFoundError(f"Payload file not found: {path}")
    return path, path.read_text(encoding="utf-8")


# ---------------------------------------------------------------------------
# LLM: initial analysis
# ---------------------------------------------------------------------------

SYSTEM_INITIAL_ANALYSIS = """You are a senior financial analyst. Your task is to interpret a SQL query result (payload) in the context of the original business question.

Use your knowledge of finance (loans, interest rates, risk, correlations, stress scenarios) and the provided schema metadata. Produce a short, concise interpretation (2–5 sentences) that:
- States what the data shows relative to the question
- Highlights key numbers or patterns
- Notes caveats (e.g. no data, small sample, or that the result answers a similar question)
- Uses precise, professional language suitable for a board or risk committee

Do not repeat the question verbatim. Focus on insight and interpretation."""


def _call_openai(system: str, user_content: str) -> Optional[str]:
    """Call OpenAI chat completion. Returns content or None on failure."""
    if not OPENAI_API_KEY:
        logger.warning("OPENAI_API_KEY not set")
        return None
    try:
        from openai import OpenAI
    except ImportError:
        logger.warning("openai not installed")
        return None
    client = OpenAI(api_key=OPENAI_API_KEY)
    try:
        kwargs = {
            "model": OPENAI_MODEL,
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": user_content},
            ],
        }
        try:
            resp = client.chat.completions.create(**kwargs, max_completion_tokens=2048)
        except TypeError:
            resp = client.chat.completions.create(**kwargs, max_tokens=2048)
        if resp.choices:
            return (resp.choices[0].message.content or "").strip()
    except Exception as e:
        logger.error("OpenAI call failed: %s", e)
    return None


def phase_initial_analysis(question: str, payload: str, metadata_excerpt: str) -> Optional[str]:
    """
    Phase 1: Produce initial analyst interpretation of the payload given the question.
    Returns the initial analysis text or None.
    """
    user = (
        "ORIGINAL QUESTION:\n" + question[:2000] + "\n\n"
        "QUERY RESULT (PAYLOAD):\n" + payload[:MAX_PAYLOAD_CHARS] + "\n\n"
        "SCHEMA/METADATA CONTEXT (for reference):\n" + metadata_excerpt[:MAX_METADATA_CHARS]
    )
    return _call_openai(SYSTEM_INITIAL_ANALYSIS, user)


# ---------------------------------------------------------------------------
# LLM: critique of initial analysis
# ---------------------------------------------------------------------------

SYSTEM_CRITIQUE = """You are a critical reviewer of financial analyst reports. Given the original question, the query result (payload), and an initial analyst interpretation, you provide a short critique.

Your critique should:
- Identify any missing nuance (e.g. correlation sign, units, time period)
- Flag overclaims or vague language
- Suggest one or two concrete improvements for clarity or precision
- Be concise (2–4 sentences). Output only the critique."""


def phase_critique(question: str, payload: str, initial_analysis: str) -> Optional[str]:
    """
    Phase 2: Critique the initial analysis. Returns critique text or None.
    """
    user = (
        "ORIGINAL QUESTION:\n" + question[:1500] + "\n\n"
        "QUERY RESULT (excerpt):\n" + payload[:MAX_PAYLOAD_CHARS] + "\n\n"
        "INITIAL ANALYST INTERPRETATION:\n" + initial_analysis
    )
    return _call_openai(SYSTEM_CRITIQUE, user)


# ---------------------------------------------------------------------------
# LLM: synthesis (improved final interpretation)
# ---------------------------------------------------------------------------

SYSTEM_SYNTHESIS = """You are a senior financial analyst producing the final, polished interpretation of a SQL query result.

You have:
1. The original business question
2. The query result (payload)
3. An initial analyst interpretation
4. A critique of that interpretation

Produce a short, final interpretation (2–5 sentences) that incorporates the critique: more precise, clearer, and senior-analyst quality. Do not mention "critique" or "review" in the output; the output should read as the definitive interpretation. Use professional finance language."""


def phase_synthesis(
    question: str,
    payload: str,
    initial_analysis: str,
    critique: str,
) -> Optional[str]:
    """
    Phase 3: Synthesize the final interpretation from initial analysis and critique.
    Returns the final interpretation text or None.
    """
    user = (
        "ORIGINAL QUESTION:\n" + question[:1500] + "\n\n"
        "QUERY RESULT (excerpt):\n" + payload[:MAX_PAYLOAD_CHARS] + "\n\n"
        "INITIAL INTERPRETATION:\n" + initial_analysis + "\n\n"
        "CRITIQUE:\n" + (critique or "(none)")
    )
    return _call_openai(SYSTEM_SYNTHESIS, user)


# ---------------------------------------------------------------------------
# Output formatting and writing
# ---------------------------------------------------------------------------

@dataclass
class AnalysisResult:
    """One block of the interpretation report."""
    index: int
    question: str
    payload_excerpt: str
    interpretation: str


def format_analysis_block(r: AnalysisResult, question_max_len: int = 600) -> str:
    """Format one block for the output file: QUESTION, PAYLOAD excerpt, INTERPRETATION."""
    q = r.question[:question_max_len] + ("..." if len(r.question) > question_max_len else r.question)
    payload_preview = r.payload_excerpt[:1500].strip()
    if len(r.payload_excerpt) > 1500:
        payload_preview += "\n... (truncated)"
    return (
        "QUESTION: " + q + "\n"
        "PAYLOAD:\n" + payload_preview + "\n"
        "INTERPRETATION:\n" + r.interpretation.strip()
    )


def write_interpretation_file(results: List[AnalysisResult], output_path: Path) -> None:
    """Write all analysis blocks to the output file with double-newline separation."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    blocks = [format_analysis_block(r) for r in results]
    content = BLOCK_SEP.join(blocks) + "\n"
    output_path.write_text(content, encoding="utf-8")
    logger.info("Wrote %s (%d blocks)", output_path, len(results))


# ---------------------------------------------------------------------------
# Main pipeline
# ---------------------------------------------------------------------------


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Analyze SQL payloads with GPT-5.1: initial analysis → critique → synthesis."
    )
    parser.add_argument(
        "--limit",
        type=int,
        default=10,
        metavar="N",
        help="Process only first N blocks (default 10). Use --limit 0 for all. Ignored if --from and --to are set.",
    )
    parser.add_argument(
        "--from",
        dest="from_idx",
        type=int,
        default=None,
        metavar="F",
        help="First block index (1-based). Use with --to to process blocks F through T only.",
    )
    parser.add_argument(
        "--to",
        dest="to_idx",
        type=int,
        default=None,
        metavar="T",
        help="Last block index (1-based). Use with --from to process a range.",
    )
    args = parser.parse_args()

    logging.basicConfig(
        level=logging.INFO,
        format="%(message)s",
        stream=sys.stderr,
    )

    print("sql_payload_analysis — Analysing payload and writing interpretation.", flush=True)

    # Load input
    try:
        input_path, content = read_payload_input()
    except FileNotFoundError as e:
        print(f"ERROR: {e}", flush=True)
        sys.exit(1)

    blocks = parse_payload_file(content)
    if not blocks:
        print("ERROR: No blocks parsed from payload file.", flush=True)
        sys.exit(1)

    from_idx = getattr(args, "from_idx", None)
    to_idx = getattr(args, "to_idx", None)
    use_range = from_idx is not None and to_idx is not None and from_idx >= 1 and to_idx >= from_idx
    if use_range:
        start = from_idx - 1
        end = min(to_idx, len(blocks))
        blocks = blocks[start:end]
        print(f"TELEMETRY: Using block range {from_idx}–{to_idx} ({len(blocks)} block(s))", flush=True)
    elif args.limit > 0:
        blocks = blocks[: args.limit]
        print(f"TELEMETRY: Limiting to first {len(blocks)} block(s) (--limit={args.limit})", flush=True)
    else:
        print(f"TELEMETRY: Processing all {len(blocks)} block(s)", flush=True)
    print(f"TELEMETRY: Pipeline: initial analysis → critique → synthesis ({OPENAI_MODEL})\n", flush=True)

    metadata = load_metadata_full()
    if metadata:
        print(f"TELEMETRY: Metadata loaded ({len(metadata)} chars)", flush=True)
    else:
        print("TELEMETRY: No metadata loaded; analysis will use LLM's general finance knowledge.", flush=True)

    results: List[AnalysisResult] = []
    for block in blocks:
        print("\n" + "-" * 72, flush=True)
        print(f"Block {block.index}/{len(blocks)}", flush=True)
        print("-" * 72, flush=True)
        print(f"  Q: {block.question[:120]}{'...' if len(block.question) > 120 else ''}", flush=True)

        t0 = time.perf_counter()
        initial = phase_initial_analysis(block.question, block.payload, metadata)
        t1 = time.perf_counter()
        if not initial:
            print(f"  PHASE_1 (initial analysis): FAILED", flush=True)
            results.append(
                AnalysisResult(
                    index=block.index,
                    question=block.question,
                    payload_excerpt=block.payload,
                    interpretation="(Interpretation unavailable: initial analysis failed.)",
                )
            )
            continue
        print(f"  PHASE_1 (initial analysis): OK ({t1 - t0:.1f}s)", flush=True)

        critique = phase_critique(block.question, block.payload, initial)
        t2 = time.perf_counter()
        if critique:
            print(f"  PHASE_2 (critique): OK ({t2 - t1:.1f}s)", flush=True)
        else:
            print(f"  PHASE_2 (critique): skipped or failed", flush=True)

        final = phase_synthesis(block.question, block.payload, initial, critique or "")
        t3 = time.perf_counter()
        if not final:
            final = initial  # Fallback to initial if synthesis failed
            print(f"  PHASE_3 (synthesis): FAILED; using initial analysis", flush=True)
        else:
            print(f"  PHASE_3 (synthesis): OK ({t3 - t2:.1f}s)", flush=True)

        results.append(
            AnalysisResult(
                index=block.index,
                question=block.question,
                payload_excerpt=block.payload,
                interpretation=final,
            )
        )
        print(f"  Total: {t3 - t0:.1f}s", flush=True)

    output_path = OUTPUT_DIR / OUTPUT_FILE
    write_interpretation_file(results, output_path)

    print("\n" + "=" * 72, flush=True)
    print("COMPLETE", flush=True)
    print("=" * 72, flush=True)
    print(f"Processed {len(results)} block(s). Output: {output_path}", flush=True)


if __name__ == "__main__":
    main()
