"""
Dual-Model Synthesis Agent
==========================

Uses GPT-5.1 (OpenAI) and Gemini in parallel to solve a task, then each model
critiques the other's output, and finally GPT-5.1 synthesizes a single answer
from the initial solutions and critiques.

Phases:
  1. Parallel solutions: GPT-5.1 and Gemini each answer the user prompt.
  2. Parallel critiques: GPT critiques Gemini's answer; Gemini critiques GPT's answer.
  3. Synthesis: GPT-5.1 produces a final answer from both solutions and both critiques.

Requires in .env:
  OPENAI_API_KEY, OPENAI_MODEL (default gpt-5.1)
  GEMINI_API_KEY or GOOGLE_API_KEY
  GEMINI_MODEL (primary, default models/gemini-3-pro-preview)
  GEMINI_FALLBACK_MODEL (optional, e.g. gemini-2.5-flash) — tried if primary fails.

Fallback: If all Gemini models fail (quota, etc.), pipeline continues with GPT-5.1 only:
  Phase 2 runs a self-critique; Phase 3 synthesizes from that single solution + critique.
"""

from __future__ import annotations

import logging
import os
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

from openai import OpenAI

# Optional: google-genai (Gemini). Fail at runtime if missing.
try:
    from google import genai
    from google.genai import types as genai_types
    HAS_GEMINI = True
except ImportError:
    HAS_GEMINI = False

logger = logging.getLogger("dual_model_synthesis")

# ---------------------------------------------------------------------------
# Env loading
# ---------------------------------------------------------------------------


def _load_env() -> None:
    env_path = Path(__file__).resolve().parent / ".env"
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


_load_env()

OPENAI_API_KEY = os.getenv("OPENAI_API_KEY", "")
OPENAI_MODEL = os.getenv("OPENAI_MODEL", "gpt-5.1")
GEMINI_API_KEY = os.getenv("GEMINI_API_KEY") or os.getenv("GOOGLE_API_KEY", "")
GEMINI_MODEL = os.getenv("GEMINI_MODEL", "models/gemini-3-pro-preview")
GEMINI_FALLBACK_MODEL = (os.getenv("GEMINI_FALLBACK_MODEL") or "").strip() or None  # e.g. gemini-2.5-flash


def _gemini_models_to_try() -> list[str]:
    """Ordered list of Gemini model names to try (primary first, then fallback)."""
    models = [m.strip() for m in (GEMINI_MODEL, GEMINI_FALLBACK_MODEL or "") if m and m.strip()]
    seen: set[str] = set()
    out: list[str] = []
    for m in models:
        if m not in seen:
            seen.add(m)
            out.append(m)
    return out if out else [GEMINI_MODEL]

# ---------------------------------------------------------------------------
# Telemetry
# ---------------------------------------------------------------------------


def _short_error(err: Any, max_len: int = 80) -> str:
    """Summarize exception/error for telemetry (avoid huge JSON dumps)."""
    if err is None:
        return ""
    s = str(err)
    # Prefer first line (often "429 RESOURCE_EXHAUSTED. {...}")
    first_line = s.split("\n")[0].strip()
    if len(first_line) > max_len:
        # Keep leading code/status (e.g. "429 RESOURCE_EXHAUSTED")
        if ". " in first_line:
            prefix = first_line.split(". ", 1)[0]
            if len(prefix) <= max_len:
                return prefix
        return first_line[: max_len - 3] + "..."
    return first_line


@dataclass
class TelemetryEvent:
    phase: str
    model: str
    operation: str
    duration_ms: float
    success: bool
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
        for k, v in self.extra.items():
            if v is not None:
                if k == "error":
                    v = _short_error(v)
                parts.append(f"{k}={v}")
        return " | ".join(parts)


def _telemetry(phase: str, model: str, operation: str, duration_ms: float, success: bool, **extra: Any) -> None:
    event = TelemetryEvent(
        phase=phase,
        model=model,
        operation=operation,
        duration_ms=duration_ms,
        success=success,
        extra=extra,
    )
    line = event.to_console_line()
    logger.info(line)
    # Also print to stdout for "excellent telemetry in the console"
    print(line, flush=True)


def _log_phase_start(phase: str, description: str) -> float:
    t0 = time.perf_counter()
    msg = f"═══ {phase} ─ {description} ═══"
    logger.info(msg)
    print(msg, flush=True)
    return t0


def _log_phase_end(phase: str, t0: float) -> None:
    elapsed_ms = (time.perf_counter() - t0) * 1000
    msg = f"═══ {phase} completed in {elapsed_ms:.0f} ms ═══"
    logger.info(msg)
    print(msg, flush=True)


# ---------------------------------------------------------------------------
# OpenAI (GPT)
# ---------------------------------------------------------------------------


def _openai_client() -> Optional[OpenAI]:
    if not OPENAI_API_KEY:
        logger.error("OPENAI_API_KEY is not set")
        return None
    return OpenAI(api_key=OPENAI_API_KEY)


def _call_openai(
    client: OpenAI,
    system: str,
    user: str,
    phase: str,
    operation: str,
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
        _telemetry(
            phase, OPENAI_MODEL, operation, duration_ms, True,
            output_len=len(text) if text else 0,
            prompt_tokens=usage.get("prompt_tokens") if usage else None,
            completion_tokens=usage.get("completion_tokens") if usage else None,
        )
        return text, usage
    except Exception as e:
        duration_ms = (time.perf_counter() - t0) * 1000
        _telemetry(phase, OPENAI_MODEL, operation, duration_ms, False, error=str(e))
        logger.error("OpenAI call failed: %s", e, exc_info=False)
        return None, None


# ---------------------------------------------------------------------------
# Gemini
# ---------------------------------------------------------------------------


def _gemini_client():  # Optional[genai.Client]
    if not HAS_GEMINI:
        logger.error("google-genai is not installed (pip install google-genai)")
        print("TELEMETRY: Gemini skipped — install with: pip install google-genai", flush=True)
        return None
    if not GEMINI_API_KEY:
        logger.error("GEMINI_API_KEY / GOOGLE_API_KEY is not set (add to .env)")
        print("TELEMETRY: Gemini skipped — set GEMINI_API_KEY or GOOGLE_API_KEY in .env", flush=True)
        return None
    return genai.Client(api_key=GEMINI_API_KEY)


def _call_gemini_one(
    client: Any,
    model_name: str,
    system: str,
    user: str,
    phase: str,
    operation: str,
) -> tuple[Optional[str], Optional[dict]]:
    """Single Gemini call with the given model. Returns (text, usage) or (None, None)."""
    t0 = time.perf_counter()
    try:
        config = genai_types.GenerateContentConfig(
            system_instruction=system,
            max_output_tokens=8192,
        )
        response = client.models.generate_content(
            model=model_name,
            contents=user,
            config=config,
        )
        text = (response.text or "").strip() if hasattr(response, "text") else None
        usage = None
        if hasattr(response, "usage_metadata") and response.usage_metadata:
            um = response.usage_metadata
            usage = {
                "prompt_tokens": getattr(um, "prompt_token_count", None),
                "completion_tokens": getattr(um, "candidates_token_count", None),
                "total_tokens": getattr(um, "total_token_count", None),
            }
        duration_ms = (time.perf_counter() - t0) * 1000
        _telemetry(
            phase, model_name, operation, duration_ms, True,
            output_len=len(text) if text else 0,
            prompt_tokens=usage.get("prompt_tokens") if usage else None,
            completion_tokens=usage.get("completion_tokens") if usage else None,
        )
        return text, usage
    except Exception as e:
        duration_ms = (time.perf_counter() - t0) * 1000
        _telemetry(phase, model_name, operation, duration_ms, False, error=str(e))
        logger.error("Gemini call failed [%s]: %s", model_name, e, exc_info=False)
        return None, None


def _call_gemini(
    client: Any,
    system: str,
    user: str,
    phase: str,
    operation: str,
) -> tuple[Optional[str], Optional[dict]]:
    """Try primary Gemini model, then fallback model(s) until one succeeds."""
    models = _gemini_models_to_try()
    for attempt, model_name in enumerate(models):
        if attempt > 0:
            msg = f"FALLBACK: Trying Gemini model '{model_name}' (attempt {attempt + 1}/{len(models)})"
            logger.info(msg)
            print(f"TELEMETRY: {msg}", flush=True)
        text, usage = _call_gemini_one(client, model_name, system, user, phase, operation)
        if text is not None:
            if attempt > 0:
                print(f"TELEMETRY: Fallback succeeded with {model_name}", flush=True)
            return text, usage
    logger.warning("All Gemini models failed: %s", models)
    print("TELEMETRY: All Gemini models failed; GPT-5.1 fallback will be used for synthesis.", flush=True)
    return None, None


# ---------------------------------------------------------------------------
# Pipeline: parallel solutions -> parallel critiques -> synthesis
# ---------------------------------------------------------------------------

SYSTEM_SOLVE = (
    "You are a precise, helpful assistant. Answer the user's task clearly and completely. "
    "Be concise but thorough."
)

SYSTEM_CRITIQUE = (
    "You are a rigorous critic. Your task is to critique another model's answer to the same user question. "
    "Identify strengths, gaps, inaccuracies, and suggest improvements. Be constructive and specific. "
    "Output only the critique, no preamble."
)

SYSTEM_SYNTHESIS = (
    "You are a synthesis expert. You are given:\n"
    "1) The original user task.\n"
    "2) Solution A from one model.\n"
    "3) Solution B from another model.\n"
    "4) A critique of Solution B (written by the model that produced A).\n"
    "5) A critique of Solution A (written by the model that produced B).\n\n"
    "Produce a single, final answer that combines the best of both solutions and addresses the critiques. "
    "Be clear, authoritative, and avoid redundancy. Output only the final synthesized answer."
)

SYSTEM_SELF_CRITIQUE = (
    "You are a rigorous critic. The following is an answer to a user task. "
    "Critique it: identify strengths, gaps, inaccuracies, and suggest improvements. "
    "Be constructive and specific. Output only the critique, no preamble."
)

SYSTEM_SYNTHESIS_SINGLE = (
    "You are a synthesis expert. You have a single solution and its self-critique (Gemini was unavailable). "
    "Produce a final, refined answer that incorporates the critique and improves on the original solution. "
    "Be clear and authoritative. Output only the final answer."
)


def run_dual_synthesis(user_prompt: str) -> tuple[Optional[str], dict[str, Any]]:
    """
    Run the full pipeline and return (final_synthesis_text, telemetry_summary).
    """
    summary: dict[str, Any] = {
        "phases": {},
        "openai_solution": None,
        "gemini_solution": None,
        "openai_critique_of_gemini": None,
        "gemini_critique_of_openai": None,
        "openai_self_critique": None,  # used when Gemini unavailable (GPT-5.1 fallback)
        "synthesis": None,
        "errors": [],
        "fallback_gpt_only": False,
    }

    oai = _openai_client()
    if not oai:
        summary["errors"].append("OpenAI client not available")
        return None, summary

    gem = _gemini_client()  # None if no key or not installed; pipeline continues with OpenAI only

    # ─── Phase 1: Parallel solutions ─────────────────────────────────────
    t1 = _log_phase_start("PHASE_1", "Parallel solutions (GPT + Gemini)")

    def openai_solve() -> tuple[Optional[str], Optional[dict]]:
        return _call_openai(oai, SYSTEM_SOLVE, user_prompt, "PHASE_1", "solve")

    def gemini_solve() -> tuple[Optional[str], Optional[dict]]:
        return _call_gemini(gem, SYSTEM_SOLVE, user_prompt, "PHASE_1", "solve") if gem else (None, None)

    with ThreadPoolExecutor(max_workers=2) as ex:
        futures = [ex.submit(openai_solve)]
        if gem:
            futures.append(ex.submit(gemini_solve))
        openai_sol, _ = futures[0].result()
        gemini_sol, _ = futures[1].result() if len(futures) > 1 else (None, None)

    summary["openai_solution"] = openai_sol
    summary["gemini_solution"] = gemini_sol
    _log_phase_end("PHASE_1", t1)
    summary["phases"]["phase_1_ms"] = (time.perf_counter() - t1) * 1000

    if not openai_sol and not gemini_sol:
        summary["errors"].append("Both models failed to produce a solution")
        return None, summary

    if not gemini_sol and gem:
        summary["errors"].append("Gemini returned no solution (e.g. quota); continuing with OpenAI only.")
    if not gemini_sol and openai_sol is not None:
        summary["fallback_gpt_only"] = True
        msg = "FALLBACK: Using GPT-5.1 only (Gemini unavailable). Self-critique + synthesis will be used."
        logger.info(msg)
        print(f"TELEMETRY: {msg}", flush=True)

    # ─── Phase 2: Parallel critiques, or self-critique when Gemini unavailable ───
    if summary.get("fallback_gpt_only"):
        t2 = _log_phase_start("PHASE_2", "GPT-5.1 self-critique (fallback: Gemini unavailable)")
        self_critique_prompt = (
            "Original user task:\n\n" + user_prompt + "\n\n"
            "Answer to critique:\n\n" + (openai_sol or "")
        )
        openai_critique_of_gemini = None
        gemini_critique_of_openai = None
        openai_self_critique, _ = _call_openai(oai, SYSTEM_SELF_CRITIQUE, self_critique_prompt, "PHASE_2", "self_critique")
        summary["openai_self_critique"] = openai_self_critique
    else:
        t2 = _log_phase_start("PHASE_2", "Parallel critiques (each model critiques the other)")
        critique_prompt_gemini = (
            "Original user task:\n\n" + user_prompt + "\n\n"
            "The following is another model's answer to this task. Critique it.\n\n"
            "Other model's answer:\n\n" + (gemini_sol or "(no output)")
        )
        critique_prompt_openai = (
            "Original user task:\n\n" + user_prompt + "\n\n"
            "The following is another model's answer to this task. Critique it.\n\n"
            "Other model's answer:\n\n" + (openai_sol or "(no output)")
        )

        openai_critique_of_gemini = None
        gemini_critique_of_openai = None

        def do_openai_critique() -> tuple[Optional[str], Optional[dict]]:
            return _call_openai(oai, SYSTEM_CRITIQUE, critique_prompt_gemini, "PHASE_2", "critique_gemini")

        def do_gemini_critique() -> tuple[Optional[str], Optional[dict]]:
            return _call_gemini(gem, SYSTEM_CRITIQUE, critique_prompt_openai, "PHASE_2", "critique_openai")

        with ThreadPoolExecutor(max_workers=2) as ex:
            if openai_sol is not None:
                fut_oc = ex.submit(do_openai_critique)
            else:
                fut_oc = None
            if gemini_sol is not None and gem is not None:
                fut_gc = ex.submit(do_gemini_critique)
            else:
                fut_gc = None
            if fut_oc is not None:
                openai_critique_of_gemini, _ = fut_oc.result()
            if fut_gc is not None:
                gemini_critique_of_openai, _ = fut_gc.result()

    summary["openai_critique_of_gemini"] = openai_critique_of_gemini if not summary.get("fallback_gpt_only") else None
    summary["gemini_critique_of_openai"] = gemini_critique_of_openai if not summary.get("fallback_gpt_only") else None
    _log_phase_end("PHASE_2", t2)
    summary["phases"]["phase_2_ms"] = (time.perf_counter() - t2) * 1000

    # ─── Phase 3: Synthesis with GPT ───────────────────────────────────────
    t3 = _log_phase_start("PHASE_3", "Synthesis (GPT-5.1)")

    if summary.get("fallback_gpt_only"):
        synthesis_user = (
            "Original user task:\n\n" + user_prompt + "\n\n"
            "Solution (GPT-5.1):\n\n" + (openai_sol or "") + "\n\n"
            "Self-critique:\n\n" + (summary.get("openai_self_critique") or "(none)") + "\n\n"
            "Produce the final refined answer."
        )
        synthesis_text, _ = _call_openai(oai, SYSTEM_SYNTHESIS_SINGLE, synthesis_user, "PHASE_3", "synthesize")
    else:
        synthesis_user = (
            "Original user task:\n\n" + user_prompt + "\n\n"
            "Solution A (OpenAI):\n\n" + (openai_sol or "(none)") + "\n\n"
            "Solution B (Gemini):\n\n" + (gemini_sol or "(none)") + "\n\n"
            "Critique of Solution B (by OpenAI):\n\n" + (openai_critique_of_gemini or "(none)") + "\n\n"
            "Critique of Solution A (by Gemini):\n\n" + (gemini_critique_of_openai or "(none)") + "\n\n"
            "Produce the final synthesized answer."
        )
        synthesis_text, _ = _call_openai(oai, SYSTEM_SYNTHESIS, synthesis_user, "PHASE_3", "synthesize")
    summary["synthesis"] = synthesis_text
    _log_phase_end("PHASE_3", t3)
    summary["phases"]["phase_3_ms"] = (time.perf_counter() - t3) * 1000

    total_ms = summary["phases"].get("phase_1_ms", 0) + summary["phases"].get("phase_2_ms", 0) + summary["phases"].get("phase_3_ms", 0)
    print(f"═══ TOTAL pipeline: {total_ms:.0f} ms ═══", flush=True)
    logger.info("Total pipeline: %s ms", total_ms)

    return synthesis_text, summary


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def main() -> None:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s | %(name)s | %(levelname)s | %(message)s",
        datefmt="%H:%M:%S",
        stream=sys.stderr,
    )

    if len(sys.argv) > 1:
        prompt = " ".join(sys.argv[1:])
    else:
        prompt = (
            "What are the three most important security considerations when deploying "
            "a new microservice to production? List them and briefly explain each."
        )
        print("No prompt provided; using default prompt.", file=sys.stderr)

    print("\n" + "=" * 60, flush=True)
    print("DUAL-MODEL SYNTHESIS AGENT", flush=True)
    print("=" * 60 + "\n", flush=True)

    result, summary = run_dual_synthesis(prompt)

    print("\n" + "=" * 60, flush=True)
    print("FINAL SYNTHESIS", flush=True)
    print("=" * 60, flush=True)
    if result:
        print(result, flush=True)
    else:
        print("(No synthesis produced; check errors above.)", flush=True)
    print(flush=True)

    if summary.get("errors"):
        print("Errors:", summary["errors"], flush=True)
    if summary.get("fallback_gpt_only"):
        print("(Run used GPT-5.1-only fallback; Gemini was unavailable.)", flush=True)


if __name__ == "__main__":
    main()
