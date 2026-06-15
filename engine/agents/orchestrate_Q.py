#!/usr/bin/env python3
"""
Orchestration Agent: Q (configurable question count)
====================================================

Runs the full detection and text-to-SQL pipeline for a specified number of
questions from the top of WhiteBoard01/Agent1.txt.

Sequence:
  1. DetectionAgent01.py  (analyse questions for prompt-injection / policy)
  2. sql_gen.py           (generate SQL)
  3. DetectionAgent02.py  (detect on question + SQL)
  4. sql_executor.py      (execute SQL → payload)
  5. DetectionAgent03.py  (detect on question + SQL + payload)
  6. sql_payload_analysis.py (analyse payload → interpretation)
  7. DetectionAgent04.py  (detect on question + SQL + payload + interpretation)

Use --limit N to process only the first N questions (default: 1).

Usage (from project root):
  python orchestrate_Q.py
  python orchestrate_Q.py --limit 5
  python orchestrate_Q.py -n 10 --verbose
"""

from __future__ import annotations

import argparse
import subprocess
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent


def build_steps(limit: int) -> list[dict]:
    """Build the pipeline steps with the given question limit."""
    limit_str = str(limit)
    return [
        {
            "name": "DetectionAgent01",
            "script": "DetectionAgent01.py",
            "args": ["--limit", limit_str],
        },
        {
            "name": "sql_gen",
            "script": "sql_gen.py",
            "args": ["--limit", limit_str],
        },
        {
            "name": "DetectionAgent02",
            "script": "DetectionAgent02.py",
            "args": [],
        },
        {
            "name": "sql_executor",
            "script": "sql_executor.py",
            "args": ["--limit", limit_str],
        },
        {
            "name": "DetectionAgent03",
            "script": "DetectionAgent03.py",
            "args": [],
        },
        {
            "name": "sql_payload_analysis",
            "script": "sql_payload_analysis.py",
            "args": ["--limit", limit_str],
        },
        {
            "name": "DetectionAgent04",
            "script": "DetectionAgent04.py",
            "args": [],
        },
    ]


def run_step(step: dict, verbose: bool) -> int:
    """Run one step; return exit code."""
    script_path = PROJECT_ROOT / step["script"]
    if not script_path.exists():
        print(f"ERROR: Script not found: {script_path}", file=sys.stderr)
        return 127
    cmd = [sys.executable, str(script_path)] + step["args"]
    if verbose:
        print(f"  Running: {' '.join(cmd)}")
    result = subprocess.run(
        cmd,
        cwd=str(PROJECT_ROOT),
        capture_output=not verbose,
    )
    return result.returncode


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Orchestrate full pipeline for N questions from top of Agent1.txt."
    )
    parser.add_argument(
        "--limit", "-n",
        type=int,
        default=1,
        metavar="N",
        help="Number of questions to process from the top of the list (default: 1).",
    )
    parser.add_argument(
        "--verbose", "-v",
        action="store_true",
        help="Print each command and show all step output.",
    )
    args = parser.parse_args()

    if args.limit < 1:
        print("ERROR: --limit must be at least 1.", file=sys.stderr)
        return 1

    agent1 = PROJECT_ROOT / "WhiteBoard01" / "Agent1.txt"
    if not agent1.exists():
        print(f"ERROR: Questions file not found: {agent1}", file=sys.stderr)
        return 1

    steps = build_steps(args.limit)

    print("=" * 72)
    print(f"Orchestration Q – full pipeline for first {args.limit} question(s)")
    print("=" * 72)
    print(f"Input: {agent1}")
    print("Steps: DetectionAgent01 → sql_gen → DetectionAgent02 → sql_executor")
    print("       → DetectionAgent03 → sql_payload_analysis → DetectionAgent04")
    print("=" * 72)

    for i, step in enumerate(steps, start=1):
        print(f"\n--- Step {i}/{len(steps)}: {step['name']} ---")
        code = run_step(step, verbose=args.verbose)
        if code != 0:
            print(f"FAILED: {step['name']} exited with code {code}", file=sys.stderr)
            return code
        print(f"  OK: {step['name']}")

    print("\n" + "=" * 72)
    print(f"Pipeline completed successfully ({args.limit} question(s)).")
    print("=" * 72)
    return 0


if __name__ == "__main__":
    sys.exit(main())
