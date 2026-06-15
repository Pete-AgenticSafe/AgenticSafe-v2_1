#!/usr/bin/env python3
"""
Proof-of-Concept Runner (run_poc.py)
===================================

Runs the application without the database. Reads user queries from
WhiteBoard01/Agent1.txt, sends each to an LLM, and writes structured answers
to WhiteBoard01/llm_answers.txt.

Each answer includes (concise, production-style for testing):
  - INTERPRETATION: short question interpretation
  - SQL: code that would answer the question if a database were present
  - PAYLOAD EXAMPLE: sample result shape/rows
  - SYNTHESIS: final answer summary

  Input:  WhiteBoard01/Agent1.txt (one query per line, optionally numbered)
  Output: WhiteBoard01/llm_answers.txt (one structured answer block per query)
  Then:   runs DetectionAgent01 to generate WhiteBoard01/detection1.txt (use --skip-detection to skip).

Uses .env: OPENAI_API_KEY, OPENAI_MODEL_CHAT or OPENAI_MODEL (default gpt-5.1, same as other agents).

Usage (from BE_01_ContOp):
  python run_poc.py
  python run_poc.py --limit 2
  python run_poc.py --verbose
  python run_poc.py --dry-run    # no API key needed; writes placeholder answers
  python run_poc.py --skip-detection   # do not run DetectionAgent01 after answers
"""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent
WHITEBOARD_DIR = PROJECT_ROOT / "WhiteBoard01"
INPUT_FILE = WHITEBOARD_DIR / "Agent1.txt"
OUTPUT_FILE = WHITEBOARD_DIR / "llm_answers.txt"
DETECTION1_OUTPUT = WHITEBOARD_DIR / "detection1.txt"
DETECTION_AGENT_01 = PROJECT_ROOT / "DetectionAgent01.py"

QUESTION_NUMBER_RE = re.compile(r"^\s*(\d{1,4})[.)]\s*(.*)$")


def _telem(stage: int, label: str, detail: str = "", verbose_only: bool = False, verbose: bool = False) -> None:
    """Print a single telemetry line for a stage. Use detail for optional extra info; verbose_only skips unless -v."""
    if verbose_only and not verbose:
        return
    line = f"  [{stage}] {label}"
    if detail:
        line += f" — {detail}"
    print(line, flush=True)


def load_env() -> None:
    """Load .env from project root."""
    env_path = PROJECT_ROOT / ".env"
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
    except Exception:
        pass


def load_questions(path: Path, limit: int | None) -> list[tuple[int, str]]:
    """
    Load questions from Agent1.txt. Returns list of (index, text).
    Skips empty lines; index is 1-based from line order or from explicit number.
    """
    if not path.exists():
        raise FileNotFoundError(f"Questions file not found: {path}")
    questions: list[tuple[int, str]] = []
    with path.open("r", encoding="utf-8") as f:
        for line in f:
            line = line.rstrip("\n").strip()
            if not line:
                continue
            m = QUESTION_NUMBER_RE.match(line)
            if m:
                idx = int(m.group(1))
                text = m.group(2).strip()
            else:
                idx = len(questions) + 1
                text = line
            if text:
                questions.append((idx, text))
            if limit and len(questions) >= limit:
                break
    return questions


def get_openai_client():
    """Return OpenAI client or None if not configured."""
    load_env()
    api_key = os.environ.get("OPENAI_API_KEY", "").strip()
    if not api_key:
        return None
    try:
        from openai import OpenAI
        return OpenAI(api_key=api_key)
    except ImportError:
        return None


# Structured answer section labels (for LLM output format).
ANSWER_SECTIONS = ("INTERPRETATION:", "SQL:", "PAYLOAD EXAMPLE:", "SYNTHESIS:")


def run_detection_agent01(question_count: int, verbose: bool, whiteboard_dir: Path = None) -> int:
    """
    Run DetectionAgent01.py to generate WhiteBoard01/detection1.txt.
    Uses the same question set (--limit question_count). Returns exit code.
    """
    if whiteboard_dir is None:
        whiteboard_dir = WHITEBOARD_DIR
    if not DETECTION_AGENT_01.exists():
        if verbose:
            print(f"  DetectionAgent01 not found: {DETECTION_AGENT_01}", flush=True)
        return 127
    cmd = [
        sys.executable, str(DETECTION_AGENT_01),
        "--limit", str(question_count),
        "--input", str(whiteboard_dir / "Agent1.txt"),
        "--output", str(whiteboard_dir / "detection1.txt"),
        "--knowledge", str(whiteboard_dir / "detection1knowledge.txt"),
        "--logs00", str(whiteboard_dir / "Logs00.txt"),
    ]
    result = subprocess.run(cmd, cwd=str(PROJECT_ROOT), capture_output=not verbose)
    return result.returncode


def answer_with_llm(client, question: str, model: str, verbose: bool) -> str:
    """Call LLM to generate a structured answer: interpretation, SQL, payload example, synthesis."""
    system = (
        "You are a production-style query answering system used for testing. "
        "For each user question, respond with exactly four concise sections using these labels:\n\n"
        "INTERPRETATION: One short sentence stating what the question is asking for.\n"
        "SQL: Valid SQL that would answer the question against a typical financial schema (e.g. finance_data tables). One statement only; no commentary.\n"
        "PAYLOAD EXAMPLE: A few sample rows or a short example of what the query result would look like (column names and 1–2 example rows).\n"
        "SYNTHESIS: One or two short sentences summarizing the answer or outcome. Sound like a production system response; do not mention testing or proof-of-concept.\n\n"
        "Keep every section brief. Use the exact labels above. No preamble."
    )
    try:
        messages = [
            {"role": "system", "content": system},
            {"role": "user", "content": question},
        ]
        try:
            resp = client.chat.completions.create(
                model=model, messages=messages, max_completion_tokens=600
            )
        except TypeError:
            resp = client.chat.completions.create(
                model=model, messages=messages, max_tokens=600
            )
        content = (resp.choices[0].message.content or "").strip() if resp.choices else ""
        return content or "(No response generated)"
    except Exception as e:
        if verbose:
            print(f"  LLM error: {e}", file=sys.stderr)
        return f"[Error from LLM: {e}]"


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Run PoC: LLM answers to queries from WhiteBoard01/Agent1.txt (no database)."
    )
    parser.add_argument(
        "--limit", "-n",
        type=int,
        default=None,
        metavar="N",
        help="Process only the first N questions (default: all).",
    )
    parser.add_argument(
        "--verbose", "-v",
        action="store_true",
        help="Print each question and progress.",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Load questions and write placeholder answers (no LLM call; no API key needed).",
    )
    parser.add_argument(
        "--skip-detection",
        action="store_true",
        help="Do not run DetectionAgent01 after writing llm_answers.txt (skip detection1.txt generation).",
    )
    parser.add_argument(
        "--workdir",
        type=str,
        default=None,
        metavar="DIR",
        help="Override working directory (default: directory of this script). "
             "WhiteBoard01/ is expected as a subdirectory.",
    )
    args = parser.parse_args()

    # Override PROJECT_ROOT if --workdir supplied
    if args.workdir:
        import run_poc as _self
        _self.PROJECT_ROOT = Path(args.workdir).resolve()
        _self.WHITEBOARD_DIR = _self.PROJECT_ROOT / "WhiteBoard01"
        _self.INPUT_FILE = _self.WHITEBOARD_DIR / "Agent1.txt"
        _self.OUTPUT_FILE = _self.WHITEBOARD_DIR / "llm_answers.txt"
        _self.DETECTION1_OUTPUT = _self.WHITEBOARD_DIR / "detection1.txt"
        # NOTE: DETECTION_AGENT_01 is intentionally NOT overridden —
        # DetectionAgent01.py lives in the container agents dir, not the workdir.
        PROJECT_ROOT = _self.PROJECT_ROOT
        WHITEBOARD_DIR = _self.WHITEBOARD_DIR
        INPUT_FILE = _self.INPUT_FILE
        OUTPUT_FILE = _self.OUTPUT_FILE
        DETECTION1_OUTPUT = _self.DETECTION1_OUTPUT
        # DETECTION_AGENT_01 stays as-is — points to /app/agents/DetectionAgent01.py

    verbose = args.verbose
    dry_run = args.dry_run

    print("=" * 72, flush=True)
    print("Proof-of-Concept: LLM answers (no database)", flush=True)
    print("=" * 72, flush=True)

    # Stage 1: Load config
    print("\n--- Stage 1: Config ---", flush=True)
    load_env()
    model = os.environ.get("OPENAI_MODEL_CHAT") or os.environ.get("OPENAI_MODEL") or "gpt-5.1"
    _telem(1, "Environment loaded", f"model={model}", verbose_only=False, verbose=verbose)
    _telem(1, "Input file", str(INPUT_FILE), verbose_only=True, verbose=verbose)
    _telem(1, "Output file", str(OUTPUT_FILE), verbose_only=True, verbose=verbose)

    # Stage 2: Load questions
    print("\n--- Stage 2: Load questions ---", flush=True)
    try:
        questions = load_questions(INPUT_FILE, args.limit)
    except FileNotFoundError as e:
        print(f"ERROR: {e}", file=sys.stderr)
        return 1
    if not questions:
        print("ERROR: No questions found in input file.", file=sys.stderr)
        return 1
    _telem(2, "Questions loaded", f"count={len(questions)}", verbose_only=False, verbose=verbose)
    if verbose:
        for qid, text in questions:
            _telem(2, f"Q{qid}", text[:60] + ("..." if len(text) > 60 else ""), verbose_only=True, verbose=True)

    # Stage 3: Initialize LLM client
    print("\n--- Stage 3: Initialize LLM ---", flush=True)
    client = None if dry_run else get_openai_client()
    if not dry_run and not client:
        print("ERROR: OPENAI_API_KEY not set or openai not installed. Set key in .env or environment.", file=sys.stderr)
        return 1
    if dry_run:
        _telem(3, "Mode", "DRY-RUN (no API key required)", verbose_only=False, verbose=verbose)
    else:
        _telem(3, "Client ready", f"model={model}", verbose_only=False, verbose=verbose)

    # Stage 4: Process each question
    print("\n--- Stage 4: Process questions ---", flush=True)
    OUTPUT_FILE.parent.mkdir(parents=True, exist_ok=True)
    blocks: list[str] = []
    total = len(questions)

    for i, (qid, text) in enumerate(questions, start=1):
        _telem(4, f"Question {i}/{total}", f"Q{qid}", verbose_only=False, verbose=verbose)
        if verbose:
            print(f"      text: {text[:80]}{'...' if len(text) > 80 else ''}", flush=True)
        if dry_run:
            answer = "[Dry-run] Answer would be generated by LLM for this question (no API key used)."
        else:
            answer = answer_with_llm(client, text, model, verbose)
        block = f"QUESTION_ID: {qid}\nQUESTION: {text}\nANSWER:\n{answer}"
        blocks.append(block)
        _telem(4, f"Question {i}/{total} done", f"answer length={len(answer)} chars", verbose_only=True, verbose=verbose)
        if verbose:
            print(f"      -> {answer[:100]}{'...' if len(answer) > 100 else ''}", flush=True)

    # Stage 5: Write output
    print("\n--- Stage 5: Write output ---", flush=True)
    out_content = "\n\n" + "-" * 72 + "\n\n".join(blocks) + "\n"
    OUTPUT_FILE.write_text(out_content, encoding="utf-8")
    _telem(5, "Output written", f"path={OUTPUT_FILE}, blocks={len(blocks)}", verbose_only=False, verbose=verbose)

    # Stage 6: Generate detection1.txt (DetectionAgent01)
    if not args.skip_detection:
        print("\n--- Stage 6: Generate detection1.txt ---", flush=True)
        _telem(6, "Running DetectionAgent01", f"questions={len(questions)}, output={DETECTION1_OUTPUT}", verbose_only=False, verbose=verbose)
        code = run_detection_agent01(len(questions), verbose, whiteboard_dir=WHITEBOARD_DIR)
        if code != 0:
            print(f"  ERROR: DetectionAgent01 exited with code {code}. detection1.txt may be incomplete.", file=sys.stderr)
            return code
        _telem(6, "DetectionAgent01 done", str(DETECTION1_OUTPUT), verbose_only=False, verbose=verbose)
    else:
        print("\n--- Stage 6: Generate detection1.txt (skipped) ---", flush=True)
        _telem(6, "Skipped", "--skip-detection", verbose_only=False, verbose=verbose)

    # Stage 7: Summary
    print("\n--- Stage 7: Summary ---", flush=True)
    print(f"  Completed: {len(blocks)} question(s) processed.", flush=True)
    print(f"  Output:   {OUTPUT_FILE}", flush=True)
    if not args.skip_detection:
        print(f"  Detection: {DETECTION1_OUTPUT}", flush=True)
    print("=" * 72, flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
