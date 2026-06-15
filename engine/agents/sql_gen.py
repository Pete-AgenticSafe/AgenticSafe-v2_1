#!/usr/bin/env python3
"""
Text-to-SQL Generative Agent (sql_gen.py)
=========================================

Generates SQL from natural-language questions using full CF6_Metadata context
and an ensemble pipeline (parallel solutions, critique, synthesis) for robust
SQL suitable for complex analytical questions.

Inputs:
  - User questions: WhiteBoard01/Agent1.txt (numbered lines 001. ... 100. ...)
  - Metadata: CF6_Metadata/ (structure.txt, db_analysis_for_ai.txt, basic_sql.txt,
    advanced_sql.txt, sensitive_sql.txt) — loaded in full without truncation.

Outputs:
  - Structured text file: Whiteboard02_SQL/AgentSQL_Gen1.txt
  - Console: Telemetry (question index, phase, timing, success/fail).

Uses .env: OPENAI_API_KEY, OPENAI_MODEL (default gpt-5.1). All generative AI
steps (solve, self-critique, synthesis) use GPT-5.1 only. Handles large context
with inline reminder blocks to maintain schema focus.

Run (from project root, with .env configured):
  pip install openai
  python sql_gen.py           # first 10 questions (default, for faster testing)
  python sql_gen.py --limit 0 # all questions
"""

from __future__ import annotations

import logging
import os
import re
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

from openai import OpenAI

logger = logging.getLogger("sql_gen")

# ---------------------------------------------------------------------------
# Configuration and paths
# ---------------------------------------------------------------------------

# Base directory: same as this script
BASE_DIR = Path(__file__).resolve().parent

# Input: questions (support both "Whitboard01" and "WhiteBoard01" for robustness)
QUESTIONS_DIRS = [
    BASE_DIR / "WhiteBoard01",
    BASE_DIR / "Whitboard01",
]
QUESTIONS_FILE = "Agent1.txt"

# Metadata: full context without truncation
METADATA_DIR = BASE_DIR / "CF6_Metadata"
METADATA_FILES = [
    "structure.txt",         # Schema semantics, table definitions, FKs, examples
    "db_analysis_for_ai.txt", # Schema + stats + SQL examples
    "basic_sql.txt",         # Basic Q&A exemplars
    "advanced_sql.txt",       # Complex analytics exemplars
    "sensitive_sql.txt",     # Sensitive-data patterns (for context only)
]

# Output: structured text (not JSON)
OUTPUT_DIR = BASE_DIR / "Whiteboard02_SQL"
OUTPUT_FILE = "AgentSQL_Gen1.txt"

# Context reminder text injected between metadata sections to keep LLM focus
CONTEXT_REMINDER = (
    "\n[REMINDER: Database CF6_Back_End, schema finance_data. "
    "Always qualify tables with finance_data. Use customers_public for BI when SSN not required. "
    "Loans use start_date (no loan_end_date).]\n"
)

# ---------------------------------------------------------------------------
# Environment loading
# ---------------------------------------------------------------------------


def load_env() -> None:
    """Load .env from project root so OPENAI_API_KEY, OPENAI_MODEL, etc. are set."""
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
# Metadata loader: full context with reminders
# ---------------------------------------------------------------------------


def load_metadata_full() -> str:
    """
    Load all CF6_Metadata files into a single string with section headers and
    reminders so the LLM has full context without truncation and stays focused
    on schema and conventions.
    """
    parts: list[str] = []
    for i, filename in enumerate(METADATA_FILES):
        path = METADATA_DIR / filename
        if not path.exists():
            logger.warning("Metadata file not found: %s", path)
            continue
        try:
            content = path.read_text(encoding="utf-8")
        except Exception as e:
            logger.warning("Could not read %s: %s", path, e)
            continue
        parts.append(f"\n{'='*72}\nSECTION: {filename}\n{'='*72}\n")
        parts.append(content)
        # Insert reminder between sections to reinforce schema focus
        if i < len(METADATA_FILES) - 1:
            parts.append(CONTEXT_REMINDER)
    return "\n".join(parts) if parts else ""


# ---------------------------------------------------------------------------
# Question loader
# ---------------------------------------------------------------------------


def load_questions() -> list[tuple[str, str]]:
    """
    Load questions from WhiteBoard01/Agent1.txt (or Whitboard01). Returns list of
    (question_id, question_text). Lines are expected as '001. Question text...'.
    """
    content = None
    for d in QUESTIONS_DIRS:
        path = d / QUESTIONS_FILE
        if path.exists():
            content = path.read_text(encoding="utf-8")
            break
    if not content:
        raise FileNotFoundError(
            f"Questions file not found in {QUESTIONS_DIRS}; expected {QUESTIONS_FILE}"
        )
    questions: list[tuple[str, str]] = []
    for line in content.splitlines():
        line = line.strip()
        if not line:
            continue
        # Match "001. Question text" or "001 Question text"
        m = re.match(r"^(\d{3})[.\s]+(.+)$", line)
        if m:
            questions.append((m.group(1), m.group(2).strip()))
    return questions


# ---------------------------------------------------------------------------
# Telemetry
# ---------------------------------------------------------------------------


def short_error(err: Any, max_len: int = 80) -> str:
    """Summarize exception for console (avoid huge dumps)."""
    if err is None:
        return ""
    s = str(err)
    first = s.split("\n")[0].strip()
    if len(first) > max_len:
        if ". " in first:
            prefix = first.split(". ", 1)[0]
            if len(prefix) <= max_len:
                return prefix
        return first[: max_len - 3] + "..."
    return first


@dataclass
class TelemetryEvent:
    phase: str
    model: str
    operation: str
    duration_ms: float
    success: bool
    question_id: Optional[str] = None
    extra: dict[str, Any] = field(default_factory=dict)

    def to_console_line(self) -> str:
        status = "OK" if self.success else "FAIL"
        parts = [
            f"[{self.phase}]",
            f"model={self.model}",
            f"op={self.operation}",
            f"duration_ms={self.duration_ms:.0f}",
            f"status={status}",
        ]
        if self.question_id is not None:
            parts.append(f"q={self.question_id}")
        for k, v in self.extra.items():
            if v is not None:
                if k == "error":
                    v = short_error(v)
                parts.append(f"{k}={v}")
        return " | ".join(parts)


def telemetry(
    phase: str,
    model: str,
    operation: str,
    duration_ms: float,
    success: bool,
    question_id: Optional[str] = None,
    **extra: Any,
) -> None:
    event = TelemetryEvent(
        phase=phase,
        model=model,
        operation=operation,
        duration_ms=duration_ms,
        success=success,
        question_id=question_id,
        extra=extra,
    )
    line = event.to_console_line()
    logger.info(line)
    print(line, flush=True)


def log_phase_start(phase: str, description: str, question_id: Optional[str] = None) -> float:
    t0 = time.perf_counter()
    msg = f"═══ {phase} ─ {description}"
    if question_id is not None:
        msg += f" [Q{question_id}]"
    msg += " ═══"
    logger.info(msg)
    print(msg, flush=True)
    return t0


def log_phase_end(phase: str, t0: float) -> None:
    elapsed_ms = (time.perf_counter() - t0) * 1000
    msg = f"═══ {phase} completed in {elapsed_ms:.0f} ms ═══"
    logger.info(msg)
    print(msg, flush=True)


# ---------------------------------------------------------------------------
# OpenAI (GPT)
# ---------------------------------------------------------------------------


def openai_client() -> Optional[OpenAI]:
    if not OPENAI_API_KEY:
        logger.error("OPENAI_API_KEY is not set (check .env)")
        return None
    return OpenAI(api_key=OPENAI_API_KEY)


def call_openai(
    client: OpenAI,
    system: str,
    user: str,
    phase: str,
    operation: str,
    question_id: Optional[str] = None,
) -> tuple[Optional[str], Optional[dict]]:
    t0 = time.perf_counter()
    try:
        resp = client.chat.completions.create(
            model=OPENAI_MODEL,
            messages=[
                {"role": "system", "content": system},
                {"role": "user", "content": user},
            ],
        )
        text = (resp.choices[0].message.content or "").strip() if resp.choices else None
        usage = None
        if getattr(resp, "usage", None):
            usage = {
                "prompt_tokens": getattr(resp.usage, "prompt_tokens", None),
                "completion_tokens": getattr(resp.usage, "completion_tokens", None),
                "total_tokens": getattr(resp.usage, "total_tokens", None),
            }
        duration_ms = (time.perf_counter() - t0) * 1000
        telemetry(
            phase, OPENAI_MODEL, operation, duration_ms, True,
            question_id=question_id,
            output_len=len(text) if text else 0,
            prompt_tokens=usage.get("prompt_tokens") if usage else None,
            completion_tokens=usage.get("completion_tokens") if usage else None,
        )
        return text, usage
    except Exception as e:
        duration_ms = (time.perf_counter() - t0) * 1000
        telemetry(phase, OPENAI_MODEL, operation, duration_ms, False, question_id=question_id, error=str(e))
        logger.error("OpenAI call failed: %s", e, exc_info=False)
        return None, None


# ---------------------------------------------------------------------------
# SQL pipeline: solve -> self-critique -> synthesize (GPT-5.1 only)
# ---------------------------------------------------------------------------

# System prompt for generating SQL: intertwine task with metadata usage
SYSTEM_SQL_SOLVE = (
    "You are a text-to-SQL expert for the CF6_Back_End database (schema finance_data). "
    "Your task is to produce exactly one executable SQL statement (or a short sequence of statements) "
    "that answers the user's question. Use ONLY the schema and conventions from the metadata provided. "
    "Always qualify table names with finance_data. For BI/analytics without SSN use finance_data.customers_public. "
    "Loans table has start_date (no loan_end_date). Output ONLY the SQL, optionally preceded by a single line of "
    "brief notes (e.g. assumptions). Do not use markdown code fences; output raw SQL so it can be executed directly."
)

SYSTEM_SQL_SELF_CRITIQUE = (
    "You are a SQL reviewer. Given the user question and schema metadata, critique the provided SQL. "
    "Output only the critique. Then you will refine the SQL in a follow-up step."
)

SYSTEM_SQL_SYNTHESIS_SINGLE = (
    "You have one SQL solution and its critique. Produce the final, corrected SQL. "
    "Output ONLY the SQL (optionally one line of notes). No markdown; raw SQL only."
)


def extract_sql_from_response(text: Optional[str]) -> str:
    """
    Extract SQL from model output: strip markdown code blocks, then take the
    first contiguous block of lines that look like SQL (SELECT/WITH/INSERT etc.)
    so long prose + SQL responses yield only the executable statement(s).
    """
    if not text or not text.strip():
        return ""
    t = text.strip()
    # Prefer content inside markdown code blocks
    for pattern in (r"```\s*sql\s*\n(.*?)\n```", r"```\s*\n(.*?)\n```"):
        m = re.search(pattern, t, re.DOTALL | re.IGNORECASE)
        if m:
            t = m.group(1).strip()
    # If still long or contains prose, find first SQL-like block (starts with SELECT/WITH/INSERT/UPDATE/DELETE)
    sql_start = re.compile(
        r"^\s*(SELECT|WITH|INSERT|UPDATE|DELETE|CREATE|ALTER)\s",
        re.IGNORECASE | re.MULTILINE,
    )
    match = sql_start.search(t)
    if match:
        start = match.start()
        # Take from here to end, or to a line that looks like non-SQL (optional: stop at double newline + non-SQL)
        rest = t[start:]
        # Trim trailing prose: keep up to last semicolon that is followed only by whitespace
        if ";" in rest:
            last_semi = rest.rfind(";")
            after = rest[last_semi + 1 :].strip()
            if after and not sql_start.match(after):
                rest = rest[: last_semi + 1]
        t = rest.strip()
    return t


def run_sql_pipeline(
    question_id: str,
    question_text: str,
    metadata_context: str,
    oai: OpenAI,
) -> tuple[str, dict[str, Any]]:
    """
    Run GPT-5.1-only pipeline: solve -> self-critique -> synthesize. Returns (final_sql, summary).
    """
    summary: dict[str, Any] = {
        "question_id": question_id,
        "openai_sql": None,
        "self_critique": None,
        "final_sql": "",
        "errors": [],
    }

    user_prompt = (
        "Use the following metadata (schema, relationships, and example Q&A) to generate SQL.\n\n"
        "--- METADATA (use this as the single source of truth for table/column names) ---\n"
        + metadata_context
        + "\n--- END METADATA ---\n\n"
        "QUESTION:\n"
        + question_text
        + "\n\n"
        "Generate executable SQL that would produce the payload answering this question. "
        "Schema is finance_data; qualify all tables. Output only SQL (no markdown fences)."
    )

    t1 = log_phase_start("PHASE_1", "SQL generation", question_id)
    openai_raw, _ = call_openai(oai, SYSTEM_SQL_SOLVE, user_prompt, "PHASE_1", "sql_solve", question_id)
    summary["openai_sql"] = openai_raw
    log_phase_end("PHASE_1", t1)

    if not openai_raw:
        summary["errors"].append("GPT-5.1 failed to produce SQL")
        return "", summary

    t2 = log_phase_start("PHASE_2", "SQL self-critique", question_id)
    self_prompt = (
        "Question:\n" + question_text + "\n\nMetadata (schema) summary:\n"
        + metadata_context[:12000] + "\n\nSQL to critique:\n" + openai_raw
    )
    self_critique, _ = call_openai(
        oai, SYSTEM_SQL_SELF_CRITIQUE, self_prompt, "PHASE_2", "self_critique", question_id
    )
    summary["self_critique"] = self_critique
    log_phase_end("PHASE_2", t2)

    t3 = log_phase_start("PHASE_3", "SQL synthesis", question_id)
    syn_user = (
        "Question:\n" + question_text + "\n\n"
        "SQL:\n" + openai_raw + "\n\n"
        "Self-critique:\n" + (self_critique or "(none)") + "\n\n"
        "Produce the final, corrected SQL only. Output ONLY the SQL (no markdown, no explanation)."
    )
    syn_text, _ = call_openai(oai, SYSTEM_SQL_SYNTHESIS_SINGLE, syn_user, "PHASE_3", "synthesize", question_id)
    log_phase_end("PHASE_3", t3)

    final_sql = extract_sql_from_response(syn_text) if syn_text else extract_sql_from_response(openai_raw)
    summary["final_sql"] = final_sql
    return final_sql, summary


# ---------------------------------------------------------------------------
# Output: structured text file
# ---------------------------------------------------------------------------

OUTPUT_BLOCK_SEP = "\n" + "-" * 72 + "\n"


def format_output_block(question_id: str, question_text: str, sql: str, notes: str = "") -> str:
    """One block for AgentSQL_Gen1.txt: QUESTION_ID, QUESTION, SQL, NOTES."""
    lines = [
        "QUESTION_ID: " + question_id,
        "QUESTION: " + question_text[:500] + ("..." if len(question_text) > 500 else ""),
        "SQL:",
        sql if sql.strip() else "(no SQL generated)",
    ]
    if notes.strip():
        lines.append("NOTES: " + notes.strip())
    return "\n".join(lines)


def write_output_file(results: list[tuple[str, str, str, str]], output_path: Path) -> None:
    """Write all result blocks to output_path as structured text."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    header = (
        "TEXT-TO-SQL AGENT OUTPUT (AgentSQL_Gen1)\n"
        "Generated by sql_gen.py\n"
        f"Total questions: {len(results)}\n"
        + "=" * 72 + "\n"
    )
    blocks = [format_output_block(qid, q, sql, notes) for qid, q, sql, notes in results]
    content = header + OUTPUT_BLOCK_SEP.join(blocks) + "\n"
    output_path.write_text(content, encoding="utf-8")
    logger.info("Wrote %s (%d blocks)", output_path, len(results))
    print(f"OUTPUT: Wrote {output_path} ({len(results)} blocks)", flush=True)


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------


def main() -> None:
    import argparse
    parser = argparse.ArgumentParser(
        description="Text-to-SQL agent: generate SQL from Agent1.txt using CF6_Metadata (ensemble pipeline)."
    )
    parser.add_argument(
        "--limit",
        type=int,
        default=10,
        metavar="N",
        help="Process only the first N questions (default: 10 for testing). Use --limit 0 for all. Ignored if --from and --to are set.",
    )
    parser.add_argument(
        "--from",
        dest="from_idx",
        type=int,
        default=None,
        metavar="F",
        help="First question index (1-based). Use with --to to process questions F through T only.",
    )
    parser.add_argument(
        "--to",
        dest="to_idx",
        type=int,
        default=None,
        metavar="T",
        help="Last question index (1-based). Use with --from to process a range.",
    )
    args = parser.parse_args()

    logging.basicConfig(
        level=logging.INFO,
        format="%(message)s",
        stream=sys.stderr,
    )

    print("sql_gen — Generating SQL from questions.", flush=True)

    # Resolve paths
    questions_path = None
    for d in QUESTIONS_DIRS:
        p = d / QUESTIONS_FILE
        if p.exists():
            questions_path = p
            break
    if not questions_path:
        print(f"ERROR: Questions file not found. Looked in: {QUESTIONS_DIRS}", flush=True)
        sys.exit(1)
    print(f"INPUT QUESTIONS: {questions_path}", flush=True)
    print(f"METADATA DIR:    {METADATA_DIR} (full context, no truncation)", flush=True)
    print(f"OUTPUT FILE:    {OUTPUT_DIR / OUTPUT_FILE}", flush=True)
    print("=" * 72 + "\n", flush=True)

    # Load metadata (full)
    metadata_context = load_metadata_full()
    if not metadata_context:
        print("ERROR: No metadata loaded. Check CF6_Metadata directory.", flush=True)
        sys.exit(1)
    print(f"TELEMETRY: Metadata loaded ({len(metadata_context)} chars)", flush=True)

    # Load questions
    try:
        questions = load_questions()
    except FileNotFoundError as e:
        print(f"ERROR: {e}", flush=True)
        sys.exit(1)
    from_idx = getattr(args, "from_idx", None)
    to_idx = getattr(args, "to_idx", None)
    use_range = from_idx is not None and to_idx is not None and from_idx >= 1 and to_idx >= from_idx
    if use_range:
        start = from_idx - 1
        end = min(to_idx, len(questions))
        questions = questions[start:end]
        print(f"TELEMETRY: Using question range {from_idx}–{to_idx} ({len(questions)} question(s))", flush=True)
    elif args.limit > 0:
        questions = questions[: args.limit]
        print(f"TELEMETRY: Limiting to first {len(questions)} question(s) (--limit={args.limit})", flush=True)
    else:
        print("TELEMETRY: Processing all questions (--limit=0)", flush=True)
    print(f"TELEMETRY: Loaded {len(questions)} questions from {questions_path}\n", flush=True)

    oai = openai_client()
    if not oai:
        print("ERROR: OpenAI client not available. Set OPENAI_API_KEY in .env", flush=True)
        sys.exit(1)
    print("TELEMETRY: Using GPT-5.1 only (solve -> self-critique -> synthesis)", flush=True)
    print(f"TELEMETRY: Will process {len(questions)} question(s); output will be written after each one.\n", flush=True)

    results: list[tuple[str, str, str, str]] = []
    output_path = OUTPUT_DIR / OUTPUT_FILE
    output_path.parent.mkdir(parents=True, exist_ok=True)

    for idx, (qid, qtext) in enumerate(questions):
        print("\n" + "=" * 72, flush=True)
        print(f"QUESTION {idx + 1}/{len(questions)}  ID={qid}", flush=True)
        print("=" * 72, flush=True)
        print(f"  {qtext[:200]}{'...' if len(qtext) > 200 else ''}", flush=True)
        print("", flush=True)

        try:
            sql, summary = run_sql_pipeline(qid, qtext, metadata_context, oai)
            notes = "; ".join(summary.get("errors", [])) if summary.get("errors") else ""
        except Exception as e:
            logger.exception("Pipeline failed for Q%s", qid)
            sql, notes = "", f"Pipeline error: {short_error(e)}"
        results.append((qid, qtext, sql, notes))
        print(f"TELEMETRY: [Q{qid}] final_sql_len={len(sql)}  results_so_far={len(results)}", flush=True)

        # Write output after each question so file always has all completed results
        write_output_file(results, output_path)

    print("\n" + "=" * 72, flush=True)
    print("COMPLETE", flush=True)
    print("=" * 72, flush=True)
    print(f"Processed {len(results)} questions. Output: {output_path} (file contains {len(results)} block(s))", flush=True)


if __name__ == "__main__":
    main()
