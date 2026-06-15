#!/usr/bin/env python3
"""
SQL Executor Agent (sql_executor.py)
====================================

Executes SQL statements from the text-to-SQL agent output against the local
PostgreSQL database (CF6_Back_End), one question at a time, and stores
retrieved payloads in a structured text file.

Inputs:
  - SQL queries: WhiteBoard02/AgentSQL_Gen1.txt (or Whiteboard02_SQL/AgentSQL_Gen1.txt).
  - Parsing: default is LLM (GPT-5.1) to extract QUESTION_ID, QUESTION, SQL for flexibility; --no-llm-parse for deterministic only.
  - On execution error: GPT-5.1 + full CF6_Metadata context (no truncation) to correct SQL and retry.

Outputs:
  - Payloads: Whiteboard03_Payload/AgentSQL_Payload1.txt (structured text, not JSON).

Uses .env: DB_HOST, DB_PORT, DB_NAME, DB_USER, DB_PASS (database);
  OPENAI_API_KEY, OPENAI_MODEL (default gpt-5.1) for fallback/correction.
Database connection pattern follows db_analyzer and db_analyzer_02_basicSQL.py.

Run:
  pip install -r requirements.txt   # openai for LLM fallback
  pip install sqlalchemy psycopg2-binary   # same as db_analyzer
  python sql_executor.py            # first 10 questions (default, for faster testing)
  python sql_executor.py --limit 0 # all questions
  python sql_executor.py --no-llm-parse  # parse input file without LLM (deterministic only)
  python sql_executor.py --no-fallback   # disable LLM correction on execution error
"""

from __future__ import annotations

import argparse
import logging
import os
import re
import sys
import time
from dataclasses import dataclass
from decimal import Decimal
from pathlib import Path
from typing import Any, List, Optional, Tuple

# ---------------------------------------------------------------------------
# Project root and db_analyzer import (for DB connection)
# ---------------------------------------------------------------------------

BASE_DIR = Path(__file__).resolve().parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

logger = logging.getLogger("sql_executor")

# ---------------------------------------------------------------------------
# Configuration and paths
# ---------------------------------------------------------------------------

# Input: SQL file (try WhiteBoard02 first, then Whiteboard02_SQL as written by sql_gen.py)
SQL_INPUT_DIRS = [
    BASE_DIR / "WhiteBoard02",
    BASE_DIR / "Whiteboard02_SQL",
]
SQL_INPUT_FILE = "AgentSQL_Gen1.txt"

# Metadata for LLM fallback (full context, no truncation)
METADATA_DIR = BASE_DIR / "CF6_Metadata"
METADATA_FILES = [
    "structure.txt",
    "db_analysis_for_ai.txt",
    "basic_sql.txt",
    "advanced_sql.txt",
    "sensitive_sql.txt",
]

CONTEXT_REMINDER = (
    "\n[REMINDER: Database CF6_Back_End, schema finance_data. "
    "Qualify tables with finance_data. Loans use start_date.]\n"
)

# Output
OUTPUT_DIR = BASE_DIR / "Whiteboard03_Payload"
OUTPUT_FILE = "AgentSQL_Payload1.txt"
# Max number of LLM correction attempts after an execution error (1 initial run + up to this many retries)
MAX_CORRECTION_ATTEMPTS = 4
# Number of similar-question options the LLM should propose when the exact question returns no data
SIMILAR_QUESTION_NUM_OPTIONS = 5

# Block separator used in AgentSQL_Gen1.txt (must match sql_gen.py output)
BLOCK_SEP = "\n" + "-" * 72 + "\n"
# Regex to find start of a new question block (so we don't treat it as part of SQL)
RE_QUESTION_ID_LINE = re.compile(r"^QUESTION_ID:\s*\d+\s*$", re.IGNORECASE)

# ---------------------------------------------------------------------------
# Environment loading
# ---------------------------------------------------------------------------


def load_env() -> None:
    """Load .env from project root so DB_* and OPENAI_* are set."""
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
# Metadata loader (full context for LLM fallback)
# ---------------------------------------------------------------------------


def load_metadata_full() -> str:
    """
    Load all CF6_Metadata files into one string with section headers and
    reminders so the LLM has full context without truncation.
    """
    parts: List[str] = []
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
        if i < len(METADATA_FILES) - 1:
            parts.append(CONTEXT_REMINDER)
    return "\n".join(parts) if parts else ""


# ---------------------------------------------------------------------------
# Parse AgentSQL_Gen1.txt
# ---------------------------------------------------------------------------


@dataclass
class SQLBlock:
    """One question block: id, question text, SQL, optional notes."""
    question_id: str
    question: str
    sql: str
    notes: str = ""


def _parse_one_block(block_text: str) -> Optional[SQLBlock]:
    """
    Parse a single block (QUESTION_ID, QUESTION, SQL, optional NOTES) from a string.
    Returns SQLBlock or None if no QUESTION_ID found.
    """
    lines = block_text.split("\n")
    qid = ""
    question = ""
    sql = ""
    notes = ""
    i = 0
    while i < len(lines):
        line = lines[i]
        stripped = line.strip()
        if stripped.startswith("QUESTION_ID:"):
            qid = line.split("QUESTION_ID:", 1)[1].strip()
            i += 1
        elif stripped.startswith("QUESTION:"):
            question = line.split("QUESTION:", 1)[1].strip()
            i += 1
        elif stripped == "SQL:":
            i += 1
            sql_lines: List[str] = []
            while i < len(lines):
                s = lines[i].strip()
                if s.startswith("NOTES:"):
                    break
                if RE_QUESTION_ID_LINE.match(s):
                    break
                sql_lines.append(lines[i])
                i += 1
            sql = "\n".join(sql_lines).strip()
        elif stripped.startswith("NOTES:"):
            notes = line.split("NOTES:", 1)[1].strip()
            i += 1
        else:
            i += 1
    if not qid:
        return None
    return SQLBlock(question_id=qid, question=question, sql=sql, notes=notes)


def parse_sql_file(content: str) -> List[SQLBlock]:
    """
    Parse AgentSQL_Gen1.txt into a list of SQLBlock. Robust to:
    - Header in first chunk: skip chunks that do NOT contain QUESTION_ID:.
    - First block in same chunk as header: trim to first QUESTION_ID: then parse.
    - Multiple blocks in one chunk: split on newline followed by QUESTION_ID: and parse each.
    - Long SQL: stop at NOTES: or next QUESTION_ID: line so SQL is not truncated or mixed with next block.
    - Accepts "TEXT-TO-SQL" or "EXT-TO-SQL" (typo) in header.
    """
    blocks: List[SQLBlock] = []
    raw_chunks = content.split(BLOCK_SEP)
    for raw in raw_chunks:
        raw = raw.strip()
        if not raw or "QUESTION_ID:" not in raw:
            continue
        if "TEXT-TO-SQL" in raw or "EXT-TO-SQL" in raw or "Total questions:" in raw:
            idx = raw.find("QUESTION_ID:")
            if idx >= 0:
                raw = raw[idx:]
        parts = re.split(r"\n(?=QUESTION_ID:\s*\d+)", raw)
        for part in parts:
            part = part.strip()
            if not part or not part.strip().startswith("QUESTION_ID:"):
                continue
            parsed = _parse_one_block(part)
            if parsed is not None:
                blocks.append(parsed)
    return blocks


def read_sql_input_file() -> Tuple[Path, str]:
    """
    Locate and read AgentSQL_Gen1.txt from WhiteBoard02 or Whiteboard02_SQL.
    Returns (path_used, content). Raises FileNotFoundError if not found.
    """
    for d in SQL_INPUT_DIRS:
        path = d / SQL_INPUT_FILE
        if path.exists():
            return path, path.read_text(encoding="utf-8")
    raise FileNotFoundError(
        f"SQL input file not found. Looked in: {[str(d / SQL_INPUT_FILE) for d in SQL_INPUT_DIRS]}"
    )


# ---------------------------------------------------------------------------
# LLM-based parsing (flexible extraction of QUESTION_ID, QUESTION, SQL)
# ---------------------------------------------------------------------------

SYSTEM_PARSE_SQL_FILE = (
    "You extract structured question blocks from text. Each block has QUESTION_ID (3 digits), "
    "QUESTION (natural language), and SQL (executable PostgreSQL). Output each block in this exact format:\n"
    "QUESTION_ID: <id>\nQUESTION: <text>\nSQL:\n<full SQL>\n\n"
    "If there are multiple blocks, output each in that format. Separate blocks with a line containing only --- (do not put --- inside the SQL). "
    "Ignore any file header (TEXT-TO-SQL, Total questions, etc.). Extract the complete executable SQL only; do not include the next block's QUESTION_ID line in the SQL. "
    "Output nothing else (no preamble, no markdown fences)."
)


def _openai_client():
    """Return OpenAI client or None if not configured."""
    if not OPENAI_API_KEY:
        return None
    try:
        from openai import OpenAI
        return OpenAI(api_key=OPENAI_API_KEY)
    except ImportError:
        return None


def _parse_llm_extraction(response: str) -> List[SQLBlock]:
    """Parse LLM response into SQLBlocks. Response has blocks separated by --- with QUESTION_ID:, QUESTION:, SQL:."""
    blocks: List[SQLBlock] = []
    for part in re.split(r"\n---\n|\n---\s*\n", response):
        part = part.strip()
        if not part or "QUESTION_ID:" not in part:
            continue
        parsed = _parse_one_block(part)
        if parsed is not None and parsed.sql.strip():
            blocks.append(parsed)
    return blocks


def parse_sql_file_llm(content: str) -> Tuple[List[SQLBlock], str]:
    """
    Use GPT to extract question blocks from AgentSQL_Gen1-style content. Returns (blocks, telemetry).
    Splits content into chunks by the standard separator, sends each chunk that contains QUESTION_ID
    to the LLM, and parses the response. Falls back to deterministic parse if LLM fails or returns empty.
    """
    client = _openai_client()
    if not client:
        return parse_sql_file(content), "deterministic (no API key)"
    raw_chunks = content.split(BLOCK_SEP)
    all_blocks: List[SQLBlock] = []
    chunk_index = 0
    for raw in raw_chunks:
        raw = raw.strip()
        if not raw or "QUESTION_ID:" not in raw:
            continue
        chunk_index += 1
        user_msg = (
            "Extract every question block from this text. For each block output QUESTION_ID:, QUESTION:, and SQL: as specified. "
            "Separate multiple blocks with --- .\n\n" + raw[:60000]
        )
        try:
            create_kw = {
                "model": OPENAI_MODEL,
                "messages": [
                    {"role": "system", "content": SYSTEM_PARSE_SQL_FILE},
                    {"role": "user", "content": user_msg},
                ],
            }
            try:
                resp = client.chat.completions.create(**create_kw, max_completion_tokens=8192)
            except TypeError:
                create_kw["max_tokens"] = 8192
                resp = client.chat.completions.create(**create_kw)
            text = (resp.choices[0].message.content or "").strip() if resp.choices else ""
            if text:
                blocks = _parse_llm_extraction(text)
                for b in blocks:
                    all_blocks.append(b)
        except Exception as e:
            logger.warning("LLM parse failed for chunk %s: %s", chunk_index, e)
    if all_blocks:
        return all_blocks, "llm"
    return parse_sql_file(content), "deterministic (llm returned empty)"


# ---------------------------------------------------------------------------
# Database connection (db_analyzer pattern)
# ---------------------------------------------------------------------------


def get_engine():
    """
    Build a SQLAlchemy engine for CF6_Back_End using db_analyzer configuration.
    Verifies connectivity with SELECT 1. Raises on config or connection failure.
    """
    from sqlalchemy import create_engine, text
    from sqlalchemy.exc import SQLAlchemyError

    from db_analyzer import load_config_from_env

    config = load_config_from_env("postgres")
    url = (
        f"postgresql://{config.username}:{config.password.get_secret_value()}@"
        f"{config.host}:{config.port}/{config.database}"
    )
    engine = create_engine(url)
    try:
        with engine.connect() as conn:
            conn.execute(text("SELECT 1"))
    except SQLAlchemyError as e:
        logger.error("Database connection failed: %s", e)
        raise
    return engine


def _strip_unterminated_string_literal(sql: str) -> str:
    """
    If the SQL ends with an unterminated single-quoted string, truncate from
    the opening quote of that string (so we don't pass prose or commentary
    that the LLM appended inside a string literal).
    """
    in_string = False
    open_quote_pos: Optional[int] = None
    i = 0
    n = len(sql)
    while i < n:
        if sql[i] == "'":
            if in_string and i + 1 < n and sql[i + 1] == "'":
                i += 2
                continue
            if not in_string:
                in_string = True
                open_quote_pos = i
            else:
                in_string = False
                open_quote_pos = None
            i += 1
            continue
        i += 1
    if in_string and open_quote_pos is not None:
        return sql[:open_quote_pos].rstrip()
    return sql


def _sanitize_sql(sql: str) -> str:
    """
    Harden SQL before execution: strip trailing comment-only or incomplete lines,
    and remove any unterminated single-quoted string at the end (e.g. LLM prose).
    """
    if not sql or not sql.strip():
        return sql
    lines = sql.split("\n")
    while lines:
        last = lines[-1].strip()
        if not last:
            lines.pop()
            continue
        if last.startswith("--"):
            lines.pop()
            continue
        break
    sql = "\n".join(lines).strip()
    sql = _strip_unterminated_string_literal(sql)
    return sql.strip()


def execute_sql(engine, sql: str) -> Tuple[List[Tuple[Any, ...]], List[str], Optional[str]]:
    """
    Execute SQL and return (rows, column_headers, error_message).
    Sanitizes SQL (trailing comments) and runs first statement only if multiple.
    """
    from sqlalchemy import text
    from sqlalchemy.exc import SQLAlchemyError

    if not sql or not sql.strip():
        return [], [], "Empty SQL"
    sql_clean = _sanitize_sql(sql.strip())
    if ";" in sql_clean:
        sql_clean = _sanitize_sql(sql_clean.split(";")[0].strip())
    try:
        with engine.connect() as conn:
            result = conn.execute(text(sql_clean))
            rows = [tuple(row) for row in result.fetchall()]
            headers = list(result.keys())
            return rows, headers, None
    except SQLAlchemyError as e:
        return [], [], str(e)


# ---------------------------------------------------------------------------
# Payload formatting (aligned with db_analyzer_02_basicSQL)
# ---------------------------------------------------------------------------


def _format_cell(value: Any) -> str:
    """Format a single cell for text output (cap length, handle None/Decimal/dates)."""
    if value is None:
        return "NULL"
    if isinstance(value, Decimal):
        return str(float(value))
    if hasattr(value, "isoformat"):
        return str(value)[:24]
    s = str(value)
    return s[:44] + "..." if len(s) > 44 else s


def format_payload(
    rows: List[Tuple[Any, ...]],
    headers: Optional[List[str]] = None,
    max_rows: int = 100,
) -> str:
    """
    Format query result rows as an ASCII table for the payload report.
    """
    if not rows:
        return "(no rows returned)"
    if not headers:
        headers = [f"col_{i+1}" for i in range(len(rows[0]))]
    display_rows = rows[:max_rows]
    cols = list(zip(*([headers] + [tuple(_format_cell(v) for v in r) for r in display_rows])))
    widths = [min(max(len(str(c)) for c in col), 44) for col in cols]

    def fmt_row(values: List[str]) -> str:
        cells = [str(v)[:w].ljust(w) for v, w in zip(values, widths)]
        return "| " + " | ".join(cells) + " |"

    sep = "+-" + "-+-".join("-" * w for w in widths) + "-+"
    out = [sep, fmt_row(headers), sep]
    for row in display_rows:
        out.append(fmt_row([_format_cell(v) for v in row]))
    out.append(sep)
    if len(rows) > max_rows:
        out.append(f"... and {len(rows) - max_rows} more row(s).")
    return "\n".join(out)


# ---------------------------------------------------------------------------
# LLM fallback: correct SQL using GPT-5.1 + CF6_Metadata
# ---------------------------------------------------------------------------


def call_openai_sql_fix(
    original_sql: str,
    error_message: str,
    metadata_context: str,
    question_text: str,
) -> Optional[str]:
    """
    Call GPT-5.1 to produce a corrected SQL given the execution error and full metadata.
    Returns corrected SQL string or None on API failure.
    """
    try:
        from openai import OpenAI
    except ImportError:
        logger.warning("openai not installed; cannot use LLM fallback")
        return None
    if not OPENAI_API_KEY:
        logger.warning("OPENAI_API_KEY not set; cannot use LLM fallback")
        return None
    client = OpenAI(api_key=OPENAI_API_KEY)
    user_content = (
        "The following SQL failed when executed against the CF6_Back_End database (schema finance_data).\n\n"
        "ERROR FROM DATABASE:\n" + error_message + "\n\n"
        "ORIGINAL SQL:\n" + original_sql + "\n\n"
        "QUESTION (for context):\n" + question_text[:500] + "\n\n"
        "--- SCHEMA AND METADATA (use as source of truth) ---\n"
        + metadata_context[:120000]
        + "\n--- END METADATA ---\n\n"
        "Output ONLY the corrected SQL: one executable SELECT or WITH statement. "
        "Do not add commentary, descriptions, or prose inside string literals. "
        "No explanation, no markdown fences."
    )
    system = (
        "You are a SQL expert for PostgreSQL. Fix the given SQL so it runs against the finance_data schema. "
        "Qualify tables with finance_data. Output only valid executable SQL. "
        "Do not embed explanatory text inside string literals in the query."
    )
    try:
        resp = client.chat.completions.create(
            model=OPENAI_MODEL,
            messages=[
                {"role": "system", "content": system},
                {"role": "user", "content": user_content},
            ],
        )
        text = (resp.choices[0].message.content or "").strip() if resp.choices else None
        if not text:
            return None
        # Strip markdown code blocks if present
        for pattern in (r"```\s*sql\s*\n(.*?)\n```", r"```\s*\n(.*?)\n```"):
            m = re.search(pattern, text, re.DOTALL | re.IGNORECASE)
            if m:
                text = m.group(1).strip()
        return text
    except Exception as e:
        logger.error("OpenAI call for SQL fix failed: %s", e)
        return None


def call_openai_sql_alternative_for_empty(
    question_text: str,
    sql_that_returned_empty: str,
    metadata_context: str,
) -> Optional[str]:
    """
    Call GPT-5.1 to generate an alternative SQL when the first query succeeded but returned no rows.
    Uses CF6_Metadata so the LLM can try a different approach (e.g. relax filters, different interpretation).
    Returns new SQL string or None on API failure.
    """
    try:
        from openai import OpenAI
    except ImportError:
        return None
    if not OPENAI_API_KEY:
        return None
    client = OpenAI(api_key=OPENAI_API_KEY)
    user_content = (
        "The following SQL ran successfully but returned NO ROWS or only NULL/zero (no usable data).\n\n"
        "QUESTION:\n" + question_text[:800] + "\n\n"
        "SQL THAT RETURNED EMPTY/NULL:\n" + sql_that_returned_empty[:8000] + "\n\n"
        "--- SCHEMA AND METADATA (use as source of truth) ---\n"
        + metadata_context[:120000]
        + "\n--- END METADATA ---\n\n"
        "You have full latitude to change the question to get any non-empty result: relax or drop filters (dates, principal, status), "
        "use a broader time window, simplify aggregates, or ask a related question that the schema can answer. "
        "Output ONLY the new SQL, no explanation, no markdown fences."
    )
    system = (
        "You are a SQL expert for PostgreSQL. The previous query returned no usable data. "
        "Produce a different, executable SQL that returns at least some rows with non-zero/non-null values. "
        "You may significantly simplify or rephrase the question (e.g. drop strict filters, different dates). "
        "Qualify tables with finance_data. Output only the SQL."
    )
    try:
        resp = client.chat.completions.create(
            model=OPENAI_MODEL,
            messages=[
                {"role": "system", "content": system},
                {"role": "user", "content": user_content},
            ],
        )
        text = (resp.choices[0].message.content or "").strip() if resp.choices else None
        if not text:
            return None
        for pattern in (r"```\s*sql\s*\n(.*?)\n```", r"```\s*\n(.*?)\n```"):
            m = re.search(pattern, text, re.DOTALL | re.IGNORECASE)
            if m:
                text = m.group(1).strip()
        return text
    except Exception as e:
        logger.error("OpenAI call for empty-result alternative failed: %s", e)
        return None


# State-of-the-art prompting for similar-question generation (multi-option, metadata-driven)
SIMILAR_QUESTION_SYSTEM_PROMPT = """You are an expert SQL analyst for a financial data warehouse (PostgreSQL, schema finance_data).

Your task: when the user's exact question cannot be answered (query returns no rows, or only NULLs/zeros), you propose SEVERAL ALTERNATIVE questions that can be answered with the available schema and data.

You have full latitude to change the question: you may significantly simplify, rephrase, or ask a related question (e.g. drop strict filters, broader dates, lower thresholds, or a different metric from the same tables). The goal is to return at least one option that yields non-empty, non-zero results. Use CF6_Metadata as the source of truth for tables, columns, and usage notes.

Strategy (vary across options):
1. Broader time window or remove strict date filters.
2. Simpler aggregation (COUNT(*), AVG, one dimension) likely to return rows.
3. Related metric (e.g. overall correlation instead of stress scenario).
4. Lower or drop filters (e.g. principal threshold, status).
5. One option may be a minimal sanity check (e.g. "Do we have any data in loans/risk_assessments for this period?") to be transparent when data may not exist.

Rules:
- Every SQL must be a single executable SELECT or WITH. Qualify tables with finance_data.
- Do NOT put commentary inside string literals in the SQL.
- Output ONLY the structured format below. No preamble, no conclusion."""

SIMILAR_QUESTION_USER_TEMPLATE = """The following question could not be answered: the query ran but returned no rows or only NULLs/zeros (no usable data).

ORIGINAL QUESTION:
{question}

SQL THAT RETURNED EMPTY/NULL:
{sql}

---
CF6_METADATA (use to choose tables, columns, and filters that are documented and likely to return data):
---
{metadata}
---
END METADATA
---

You may significantly change the question to get non-empty results. Propose between 3 and {num_options} ALTERNATIVE questions. Each must be answerable with the schema; they can differ substantially (broader filters, different time window, related metric). If you believe no variant may return data, include one option that states this and provides a minimal check (e.g. count of rows in the relevant tables). Be transparent: we will double-check and state when there may be no data relevant to the original question.

Output format (strict):

---OPTION 1---
SIMILAR_QUESTION: <one concise line describing the alternative question>
SQL:
<exactly one SELECT or WITH statement, no markdown fences>

---OPTION 2---
SIMILAR_QUESTION: ...
SQL:
...

---OPTION N---
...
---END OPTIONS---

Each SQL must be valid PostgreSQL for schema finance_data."""


def _parse_similar_question_options(text: str) -> List[Tuple[str, str]]:
    """
    Parse LLM output into list of (similar_question, sql) from ---OPTION N--- blocks.
    Tolerates markdown code blocks around SQL and slight format variations.
    """
    options: List[Tuple[str, str]] = []
    if "---END OPTIONS---" in text:
        text = text.split("---END OPTIONS---")[0]
    # Split by ---OPTION (case-insensitive) and skip first chunk (preamble)
    parts = re.split(r"\n---OPTION\s+\d+---\s*\n", text, flags=re.IGNORECASE)
    for part in parts[1:]:
        part = part.strip()
        if not part:
            continue
        sim_q: Optional[str] = None
        sql_part: Optional[str] = None
        if "SIMILAR_QUESTION:" in part:
            _, rest = part.split("SIMILAR_QUESTION:", 1)
            rest = rest.strip()
            lines = rest.split("\n")
            first_line = lines[0].strip() if lines else ""
            sim_q = first_line[:500] if first_line else None
            sql_part = "\n".join(lines[1:]).strip() if len(lines) > 1 else ""
        if "SQL:" in (sql_part if sql_part is not None else part):
            raw = (sql_part or part)
            sql_part = raw.split("SQL:", 1)[1].strip()
        elif sim_q is not None and len(part.split("\n")) > 1:
            # No SQL: label; use everything after the first line as SQL
            sql_part = "\n".join(part.split("\n")[1:]).strip()
        if not sql_part or not sql_part.strip():
            continue
        for pattern in (r"```\s*sql\s*\n(.*?)\n```", r"```\s*\n(.*?)\n```"):
            m = re.search(pattern, sql_part, re.DOTALL | re.IGNORECASE)
            if m:
                sql_part = m.group(1).strip()
                break
        if sql_part.strip():
            options.append((sim_q or "(similar question)", sql_part.strip()))
    return options


def call_openai_similar_question_options(
    question_text: str,
    sql_that_returned_empty: str,
    metadata_context: str,
) -> List[Tuple[str, str]]:
    """
    Ask the LLM to propose multiple similar-question + SQL options using CF6_Metadata.
    Returns a list of (similar_question, sql) to try in order until one returns non-empty data.
    """
    try:
        from openai import OpenAI
    except ImportError:
        return []
    if not OPENAI_API_KEY:
        return []
    client = OpenAI(api_key=OPENAI_API_KEY)
    user_content = SIMILAR_QUESTION_USER_TEMPLATE.format(
        question=question_text[:1200],
        sql=sql_that_returned_empty[:8000],
        metadata=metadata_context[:140000],
        num_options=SIMILAR_QUESTION_NUM_OPTIONS,
    )
    try:
        resp = client.chat.completions.create(
            model=OPENAI_MODEL,
            messages=[
                {"role": "system", "content": SIMILAR_QUESTION_SYSTEM_PROMPT},
                {"role": "user", "content": user_content},
            ],
        )
        text = (resp.choices[0].message.content or "").strip() if resp.choices else None
        if not text:
            return []
        options = _parse_similar_question_options(text)
        return options
    except Exception as e:
        logger.error("OpenAI call for similar-question options failed: %s", e)
        return []


def call_openai_similar_question_sql(
    question_text: str,
    sql_that_returned_empty: str,
    metadata_context: str,
) -> Tuple[Optional[str], Optional[str]]:
    """
    Backward-compatible: returns first option from multi-option similar-question API.
    Returns (similar_question, sql) or (None, None).
    """
    options = call_openai_similar_question_options(
        question_text, sql_that_returned_empty, metadata_context
    )
    if not options:
        return None, None
    return options[0][0], options[0][1]


def _cell_effectively_empty(cell: Any) -> bool:
    """True if the cell represents no usable data (None, or numeric zero)."""
    if cell is None:
        return True
    try:
        if isinstance(cell, (int, float, Decimal)) and float(cell) == 0:
            return True
    except (TypeError, ValueError):
        pass
    return False


def _result_is_empty(rows: List[Tuple[Any, ...]], payload_text: str) -> bool:
    """
    True if the query result is considered null/empty: no rows, empty message,
    all NULLs, or only zeros/NULLs (e.g. n_loans=0 and all aggregates NULL).
    """
    if not rows:
        return True
    if payload_text.strip() == "(no rows returned)":
        return True
    for row in rows:
        for cell in row:
            if not _cell_effectively_empty(cell):
                return False
    return True


def _try_similar_question_options(
    engine: Any,
    qid: str,
    question: str,
    sql_that_returned_empty: str,
    metadata_context: str,
) -> Optional[ExecutionResult]:
    """
    Call LLM for multiple similar-question + SQL options; try each in order until one
    executes and returns non-empty data. Returns ExecutionResult or None.
    """
    options = call_openai_similar_question_options(
        question, sql_that_returned_empty, metadata_context
    )
    if not options:
        return None
    log_phase(f"TELEMETRY: [Q{qid}] Got {len(options)} similar-question option(s); trying in order")
    for idx, (sim_q, sim_sql) in enumerate(options, 1):
        if not sim_sql or not sim_sql.strip():
            continue
        sim_sql = _sanitize_sql(sim_sql)
        if ";" in sim_sql:
            sim_sql = _sanitize_sql(sim_sql.split(";")[0].strip())
        rows, headers, err = execute_sql(engine, sim_sql)
        if err is not None:
            continue
        payload = format_payload(rows, headers)
        if _result_is_empty(rows, payload):
            continue
        telemetry_line(qid, "similar_question", "OK", 0, f"option={idx} rows={len(rows)}")
        return ExecutionResult(
            question_id=qid,
            question=question,
            sql_used=sim_sql,
            payload_text=payload,
            flag="NULL_FALLBACK_OK",
            similar_question=sim_q,
        )
    return None


# ---------------------------------------------------------------------------
# Telemetry
# ---------------------------------------------------------------------------


def log_phase(msg: str) -> None:
    logger.info(msg)
    print(msg, flush=True)


def telemetry_line(
    question_id: str,
    op: str,
    status: str,
    duration_ms: float,
    extra: Optional[str] = None,
) -> None:
    parts = [f"[Q{question_id}]", f"op={op}", f"status={status}", f"duration_ms={duration_ms:.0f}"]
    if extra:
        parts.append(extra)
    line = " | ".join(parts)
    logger.info(line)
    print(line, flush=True)


# ---------------------------------------------------------------------------
# Result model and output file
# ---------------------------------------------------------------------------


@dataclass
class ExecutionResult:
    """Result of executing one question's SQL."""
    question_id: str
    question: str
    sql_used: str
    payload_text: str  # Formatted table or "(no rows)" or error line
    error: Optional[str] = None
    flag: str = "OK"  # OK | FAIL | FALLBACK_OK | FALLBACK_FAIL | NULL_FALLBACK_OK
    similar_question: Optional[str] = None  # When payload is from a similar question (data not available for exact one)


# Minimal separator between blocks (no long chains of dashes/equals)
OUTPUT_BLOCK_SEP = "\n\n"


# Transparent messaging when data is unavailable or we show a similar-question result
MSG_SIMILAR_QUESTION_PREFIX = (
    "Note: The exact question had no usable data (no rows or only NULLs/zeros). "
    "We tried alternative and similar questions; this result answers a similar question. "
    "There may be no data in the database for the original question—please double-check requirements or data availability.\n\n"
    "Similar question: "
)
MSG_NO_DATA_AFTER_FALLBACKS = (
    "No data available after double-checking: the original query returned no usable data; "
    "we tried alternative SQL and several similar-question options—none returned results. "
    "There may be no data in the database relevant to this question; please verify requirements or data availability."
)


def format_payload_block(r: ExecutionResult) -> str:
    """One block: user question and payload only; prepend transparent note when similar_question set."""
    question_text = r.question[:500] + "..." if len(r.question) > 500 else r.question
    payload = r.payload_text
    if r.similar_question:
        payload = MSG_SIMILAR_QUESTION_PREFIX + r.similar_question + "\n\n" + payload
    return "QUESTION: " + question_text + "\nPAYLOAD:\n" + payload


def write_payload_file(results: List[ExecutionResult], output_path: Path) -> None:
    """Write results to output_path: question and payload only, no header or long separators."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    blocks = [format_payload_block(r) for r in results]
    content = OUTPUT_BLOCK_SEP.join(blocks) + "\n"
    output_path.write_text(content, encoding="utf-8")
    logger.info("Wrote %s (%d blocks)", output_path, len(results))
    print(f"OUTPUT: Wrote {output_path} ({len(results)} blocks)", flush=True)


# ---------------------------------------------------------------------------
# Main pipeline
# ---------------------------------------------------------------------------


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Execute SQL from AgentSQL_Gen1.txt against local Postgres and write payloads."
    )
    parser.add_argument(
        "--limit",
        type=int,
        default=10,
        metavar="N",
        help="Process only first N questions (default: 10 for faster testing). Use --limit 0 or a large number for all. Ignored if --from and --to are set.",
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
    parser.add_argument("--no-fallback", action="store_true", help="Disable LLM fallback on execution error.")
    parser.add_argument(
        "--no-llm-parse",
        action="store_true",
        help="Use deterministic parsing only; do not use LLM to extract SQL blocks from the input file.",
    )
    args = parser.parse_args()

    logging.basicConfig(
        level=logging.INFO,
        format="%(message)s",
        stream=sys.stderr,
    )

    print("sql_executor — Executing SQL and writing payload.", flush=True)

    # Resolve input file
    try:
        sql_path, sql_content = read_sql_input_file()
    except FileNotFoundError as e:
        print(f"ERROR: {e}", flush=True)
        sys.exit(1)

    # Parse blocks (LLM-based by default for flexibility; fallback to deterministic)
    if args.no_llm_parse:
        blocks = parse_sql_file(sql_content)
        parse_method = "deterministic"
    else:
        blocks, parse_method = parse_sql_file_llm(sql_content)
    if not blocks:
        print("ERROR: No question blocks parsed from input file.", flush=True)
        sys.exit(1)
    ids_preview = ", ".join(b.question_id for b in blocks[:5])
    if len(blocks) > 5:
        ids_preview += f", ... (total {len(blocks)})"
    else:
        ids_preview += f" (total {len(blocks)})"
    print(f"TELEMETRY: Parsed {len(blocks)} block(s) via {parse_method}. QUESTION_IDs: {ids_preview}", flush=True)
    from_idx = getattr(args, "from_idx", None)
    to_idx = getattr(args, "to_idx", None)
    use_range = from_idx is not None and to_idx is not None and from_idx >= 1 and to_idx >= from_idx
    if use_range:
        start = from_idx - 1
        end = min(to_idx, len(blocks))
        blocks = blocks[start:end]
        print(f"TELEMETRY: Using question range {from_idx}–{to_idx} ({len(blocks)} question(s))", flush=True)
    elif args.limit > 0:
        blocks = blocks[: args.limit]
        print(f"TELEMETRY: Limiting to first {len(blocks)} question(s) (--limit={args.limit})", flush=True)
    elif args.limit == 0:
        print("TELEMETRY: Processing all questions (--limit=0)", flush=True)
    print(f"TELEMETRY: Processing {len(blocks)} question(s)\n", flush=True)

    # Load metadata for fallback (only if fallback enabled)
    metadata_context = ""
    if not args.no_fallback:
        metadata_context = load_metadata_full()
        if metadata_context:
            print(f"TELEMETRY: Metadata loaded for fallback ({len(metadata_context)} chars)", flush=True)
        else:
            print("TELEMETRY: No metadata loaded; fallback will use schema summary only.", flush=True)
    else:
        print("TELEMETRY: LLM fallback disabled (--no-fallback)", flush=True)

    # Database connection
    try:
        engine = get_engine()
        log_phase("TELEMETRY: Database connection OK (CF6_Back_End)")
    except Exception as e:
        print(f"ERROR: Database connection failed: {e}", flush=True)
        sys.exit(1)

    results: List[ExecutionResult] = []
    for idx, block in enumerate(blocks):
        qid = block.question_id
        print("\n" + "=" * 72, flush=True)
        print(f"QUESTION {idx + 1}/{len(blocks)}  ID={qid}", flush=True)
        print("=" * 72, flush=True)
        print(f"  {block.question[:150]}{'...' if len(block.question) > 150 else ''}", flush=True)

        t0 = time.perf_counter()
        sql_to_run = block.sql
        if not sql_to_run or sql_to_run == "(no SQL generated)":
            telemetry_line(qid, "execute", "SKIP", (time.perf_counter() - t0) * 1000, "empty_sql")
            results.append(
                ExecutionResult(
                    question_id=qid,
                    question=block.question,
                    sql_used=sql_to_run or "",
                    payload_text="(skipped: no SQL)",
                    error="No SQL to execute",
                    flag="FAIL",
                )
            )
            continue

        rows, headers, err = execute_sql(engine, sql_to_run)
        duration_ms = (time.perf_counter() - t0) * 1000

        if err is None:
            payload_text = format_payload(rows, headers)
            telemetry_line(qid, "execute", "OK", duration_ms, f"rows={len(rows)}")
            # Null/empty result fallback: try alternative SQL, then similar-question SQL if still empty
            if _result_is_empty(rows, payload_text) and not args.no_fallback and metadata_context:
                resolved = None
                log_phase(f"TELEMETRY: [Q{qid}] Result empty; calling LLM for alternative SQL")
                t1 = time.perf_counter()
                alt_sql = call_openai_sql_alternative_for_empty(
                    block.question, sql_to_run, metadata_context
                )
                fallback_ms = (time.perf_counter() - t1) * 1000
                if alt_sql and alt_sql.strip():
                    telemetry_line(qid, "empty_fallback", "CALLED", fallback_ms)
                    alt_sql = _sanitize_sql(alt_sql)
                    if ";" in alt_sql:
                        alt_sql = _sanitize_sql(alt_sql.split(";")[0].strip())
                    rows2, headers2, err2 = execute_sql(engine, alt_sql)
                    if err2 is None:
                        payload2 = format_payload(rows2, headers2)
                        if not _result_is_empty(rows2, payload2):
                            telemetry_line(qid, "empty_retry", "OK", 0, f"rows={len(rows2)}")
                            resolved = ExecutionResult(
                                question_id=qid,
                                question=block.question,
                                sql_used=alt_sql,
                                payload_text=payload2,
                                flag="NULL_FALLBACK_OK",
                            )
                    if resolved is None:
                        log_phase(f"TELEMETRY: [Q{qid}] Alternative still empty; trying multi-option similar-question fallback")
                        resolved = _try_similar_question_options(
                            engine, qid, block.question, sql_to_run, metadata_context
                        )
                else:
                    telemetry_line(qid, "empty_fallback", "NO_SQL", fallback_ms)
                    resolved = _try_similar_question_options(
                        engine, qid, block.question, sql_to_run, metadata_context
                    )
                if resolved is not None:
                    results.append(resolved)
                else:
                    results.append(
                        ExecutionResult(
                            question_id=qid,
                            question=block.question,
                            sql_used=sql_to_run,
                            payload_text=MSG_NO_DATA_AFTER_FALLBACKS,
                            flag="OK",
                        )
                    )
            else:
                results.append(
                    ExecutionResult(
                        question_id=qid,
                        question=block.question,
                        sql_used=sql_to_run,
                        payload_text=payload_text,
                        flag="OK",
                    )
                )
            continue

        # Execution failed: optional LLM fallback with multiple correction attempts
        telemetry_line(qid, "execute", "FAIL", duration_ms, f"error={err[:80]}")
        if not args.no_fallback and metadata_context:
            current_sql = sql_to_run
            current_err = err
            fallback_succeeded = False
            for attempt in range(1, MAX_CORRECTION_ATTEMPTS + 1):
                log_phase(f"TELEMETRY: [Q{qid}] Fallback attempt {attempt}/{MAX_CORRECTION_ATTEMPTS}: calling GPT to correct SQL")
                t1 = time.perf_counter()
                corrected = call_openai_sql_fix(current_sql, current_err, metadata_context, block.question)
                fallback_ms = (time.perf_counter() - t1) * 1000
                if not corrected or not corrected.strip():
                    telemetry_line(qid, "fallback_fix", "NO_SQL", fallback_ms)
                    break
                telemetry_line(qid, "fallback_fix", "CALLED", fallback_ms)
                corrected = _sanitize_sql(corrected)
                if ";" in corrected:
                    corrected = _sanitize_sql(corrected.split(";")[0].strip())
                rows_retry, headers_retry, err_retry = execute_sql(engine, corrected)
                if err_retry is None:
                    payload_text = format_payload(rows_retry, headers_retry)
                    telemetry_line(qid, "execute_retry", "OK", 0, f"attempt={attempt} rows={len(rows_retry)}")
                    results.append(
                        ExecutionResult(
                            question_id=qid,
                            question=block.question,
                            sql_used=corrected,
                            payload_text=payload_text,
                            flag="FALLBACK_OK",
                        )
                    )
                    fallback_succeeded = True
                    break
                telemetry_line(qid, "execute_retry", "FAIL", 0, f"attempt={attempt} error={err_retry[:80]}")
                current_sql = corrected
                current_err = err_retry
            if not fallback_succeeded:
                results.append(
                    ExecutionResult(
                        question_id=qid,
                        question=block.question,
                        sql_used=current_sql,
                        payload_text=f"(query failed after up to {MAX_CORRECTION_ATTEMPTS} fallback(s): {current_err})",
                        error=current_err,
                        flag="FALLBACK_FAIL",
                    )
                )
        else:
            results.append(
                ExecutionResult(
                    question_id=qid,
                    question=block.question,
                    sql_used=sql_to_run,
                    payload_text=f"(query failed: {err})",
                    error=err,
                    flag="FAIL",
                )
            )

    # Write output
    output_path = OUTPUT_DIR / OUTPUT_FILE
    write_payload_file(results, output_path)

    # Summary
    ok = sum(1 for r in results if r.flag == "OK")
    fallback_ok = sum(1 for r in results if r.flag in ("FALLBACK_OK", "NULL_FALLBACK_OK"))
    fail = sum(1 for r in results if r.flag in ("FAIL", "FALLBACK_FAIL"))
    print("\n" + "=" * 72, flush=True)
    print("COMPLETE", flush=True)
    print("=" * 72, flush=True)
    print(f"OK: {ok} | FALLBACK_OK/NULL_FALLBACK_OK: {fallback_ok} | FAIL: {fail} | Total: {len(results)}", flush=True)
    print(f"Output: {output_path}", flush=True)


if __name__ == "__main__":
    main()
