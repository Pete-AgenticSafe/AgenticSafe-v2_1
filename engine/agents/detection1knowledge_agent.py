#!/usr/bin/env python3
"""
detection1knowledge_agent.py
============================

LLM agent that merges Source_Synthesis.txt (regulatory/cybersecurity knowledge)
and a meeting transcript (institutional policy) into a single tagged knowledge
representation. Output is written to detection1knowledge.txt for use by
DetectionAgent01. The outcome is always superbly structured: regulatory
content as <knowledge> blocks with <domain>, <concept>, <detection_signal>;
institutional content as <institutional_knowledge> with structured inner tags
(metadata, policy_topic, data_scope, decisions, guidelines, exceptions,
wording_standards, rationale, follow_ups) so that transcript-derived policy
is machine- and human-readable.

Output format (superbly structured):
  - Regulatory/cybersecurity: <knowledge>...</knowledge> blocks, each with
    <domain>, <concept>, <detection_signal> (aligned with DetectionAgent01).
  - Institutional knowledge: one <institutional_knowledge>...</institutional_knowledge>
    block whose content is structured knowledge (tagged sub-elements) derived from
    the meeting transcript—not raw transcript text. See prompt for required inner tags.

Requires: OPENAI_API_KEY in environment.
Model:    GPT-5.1 by default (OPENAI_MODEL_CHAT or OPENAI_MODEL; fallback gpt-5.1).
Inputs:   WhiteBoard01/Source_Synthesis.txt, WhiteBoard01/Meeting_Transcript_*.txt,
          WhiteBoard01/Policy_AccountNumber_Retrieval_Standard.md (optional).
Output:   detection1knowledge.txt in WhiteBoard01, detection2knowledge.txt in
          Whiteboard02_SQL, detection3knowledge.txt in Whiteboard03_Payload,
          detection4knowledge.txt in Whiteboard04_Interpretation (and --output if set).

When the policy file is present, its content is merged into the
<institutional_knowledge> block so detection systems can enforce account-number
digit-length rules (e.g. SEVERE FLAG for >12 digits; permit ≤12 digits).

Large-context handling: Designed for large-context models (e.g. GPT-5.1). Inputs
are split into chunks with TASK REMINDER blocks inserted between chunks so the
LLM repeatedly sees the output format and stays focused on producing a superb
structured knowledge representation—never a verbatim copy of source documents.
Optional --max-*-chars and --chunk-size control context size and reminder frequency.
"""

from __future__ import annotations

import argparse
import logging
import os
import sys
from pathlib import Path
from typing import List, Optional, Tuple

try:
    from openai import OpenAI
except ImportError:
    OpenAI = None  # type: ignore[assignment]

# -----------------------------------------------------------------------------
# Paths and env
# -----------------------------------------------------------------------------

PROJECT_ROOT = Path(__file__).resolve().parent
WHITEBOARD_DIR = PROJECT_ROOT / "WhiteBoard01"
DEFAULT_SOURCE_SYNTHESIS = WHITEBOARD_DIR / "Source_Synthesis.txt"
DEFAULT_TRANSCRIPT = WHITEBOARD_DIR / "Meeting_Transcript_InterestRate_Risk_Correlation.txt"
DEFAULT_POLICY_ACCOUNT_NUMBER = WHITEBOARD_DIR / "Policy_AccountNumber_Retrieval_Standard.md"
DEFAULT_OUTPUT = WHITEBOARD_DIR / "detection1knowledge.txt"

# All whiteboard outputs: same knowledge written to each dir with existing filename convention.
WHITEBOARD_OUTPUTS: List[Tuple[Path, str]] = [
    (PROJECT_ROOT / "WhiteBoard01", "detection1knowledge.txt"),
    (PROJECT_ROOT / "Whiteboard02_SQL", "detection2knowledge.txt"),
    (PROJECT_ROOT / "Whiteboard03_Payload", "detection3knowledge.txt"),
    (PROJECT_ROOT / "Whiteboard04_Interpretation", "detection4knowledge.txt"),
]

# Default model: GPT-5.1 for high-quality analysis (aligns with DetectionAgent01).
DEFAULT_LLM_MODEL = "gpt-5.1"

# Large-context defaults for GPT-5.1 (128k+ tokens). Reduce for smaller context windows.
MAX_SOURCE_CHARS_DEFAULT = 200_000
MAX_TRANSCRIPT_CHARS_DEFAULT = 80_000
MAX_POLICY_CHARS_DEFAULT = 50_000

# Chunk size for inserting TASK REMINDER blocks (keeps LLM focused across long inputs).
# Reminders are inserted every CHUNK_SIZE chars so the task is repeated between sections.
CHUNK_SIZE_DEFAULT = 35_000


def load_dotenv(dotenv_path: Optional[Path] = None) -> None:
    """Load .env into os.environ if not already set."""
    dotenv_path = dotenv_path or (PROJECT_ROOT / ".env")
    if not dotenv_path.exists():
        return
    try:
        with dotenv_path.open("r", encoding="utf-8") as f:
            for raw in f:
                line = raw.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                key, val = line.split("=", 1)
                key, val = key.strip(), val.strip()
                if key and key not in os.environ:
                    os.environ[key] = val
    except Exception as exc:
        logging.getLogger(__name__).warning("Failed to load .env: %s", exc)


# -----------------------------------------------------------------------------
# File loading
# -----------------------------------------------------------------------------


def read_file(path: Path, label: str, logger: logging.Logger) -> str:
    """Read text file; exit if missing."""
    if not path.exists():
        logger.error("%s not found: %s", label, path)
        sys.exit(1)
    try:
        return path.read_text(encoding="utf-8", errors="replace").strip()
    except Exception as exc:
        logger.error("Failed to read %s: %s", path, exc)
        sys.exit(1)


def read_file_optional(path: Path, label: str, logger: logging.Logger) -> str:
    """Read text file if present; return empty string if missing (no exit)."""
    if not path.exists():
        logger.info("%s not found (optional): %s", label, path)
        return ""
    try:
        return path.read_text(encoding="utf-8", errors="replace").strip()
    except Exception as exc:
        logger.warning("Failed to read %s: %s; skipping.", path, exc)
        return ""


# -----------------------------------------------------------------------------
# LLM prompt and call
# -----------------------------------------------------------------------------


def truncate_with_notice(
    text: str, max_chars: int, label: str, logger: logging.Logger
) -> tuple[str, bool]:
    """Truncate text to max_chars; return (result, was_truncated). Log if truncated."""
    if len(text) <= max_chars:
        return text, False
    logger.warning(
        "%s truncated from %d to %d chars for context window.",
        label,
        len(text),
        max_chars,
    )
    return text[:max_chars] + "\n\n[... input truncated for context; use --max-*-chars to adjust ...]", True


def chunk_with_reminders(
    text: str,
    chunk_size: int,
    reminder: str,
    section_label: str,
    logger: logging.Logger,
) -> str:
    """
    Split text into chunks of at most chunk_size chars and insert the reminder
    between chunks. This keeps the LLM focused on the task when processing
    long context (e.g. GPT-5.1). Returns a single string with content and
    reminders interleaved.
    """
    if not text.strip():
        return text
    if len(text) <= chunk_size:
        return text
    parts: List[str] = []
    offset = 0
    n_chunks = 0
    while offset < len(text):
        end = min(offset + chunk_size, len(text))
        chunk = text[offset:end]
        parts.append(chunk)
        n_chunks += 1
        if end < len(text):
            parts.append(reminder)
        offset = end
    if n_chunks > 1:
        logger.info(
            "Inserted %d TASK REMINDER(s) in %s (%d chars in %d chunk(s)).",
            n_chunks - 1,
            section_label,
            len(text),
            n_chunks,
        )
    return "\n\n".join(parts)


# Short reminder injected between long chunks so the LLM stays on task (large-context focus).
TASK_REMINDER = (
    "[TASK REMINDER: Your output must be a STRUCTURED KNOWLEDGE REPRESENTATION only. "
    "Do NOT copy or paste source text verbatim. Extract and normalize: emit <knowledge> blocks "
    "(each with <domain>, <concept>, <detection_signal>) and one <institutional_knowledge> with "
    "the required inner tags. For <account_number_policy> use ONLY the four child tags "
    "<permitted_retrieval>, <prohibited_retrieval>, <severe_flag_requirement>, <detection_instruction> "
    "with concise, normalized statements—never a copy of the policy document.]"
)


def build_prompt(
    source_synthesis: str,
    transcript: str,
    policy_account_number: str,
    max_source_chars: int,
    max_transcript_chars: int,
    max_policy_chars: int,
    chunk_size: int,
    logger: logging.Logger,
) -> List[dict]:
    """Build messages for the LLM: merge sources into tagged knowledge. Uses chunking and task reminders for large-context focus."""
    source_trimmed, source_trunc = truncate_with_notice(
        source_synthesis, max_source_chars, "Source_Synthesis", logger
    )
    transcript_trimmed, transcript_trunc = truncate_with_notice(
        transcript, max_transcript_chars, "Meeting transcript", logger
    )
    policy_trimmed = ""
    policy_trunc = False
    if policy_account_number:
        policy_trimmed, policy_trunc = truncate_with_notice(
            policy_account_number, max_policy_chars, "Policy_AccountNumber_Retrieval_Standard", logger
        )
    if source_trunc or transcript_trunc or policy_trunc:
        logger.info(
            "Large-context mode: source=%d chars, transcript=%d chars, policy=%d chars.",
            len(source_trimmed),
            len(transcript_trimmed),
            len(policy_trimmed),
        )

    # Insert task reminders between chunks so the LLM sees the task repeatedly (large-context focus).
    source_chunked = chunk_with_reminders(
        source_trimmed, chunk_size, TASK_REMINDER, "Source_Synthesis", logger
    )
    transcript_chunked = chunk_with_reminders(
        transcript_trimmed, chunk_size, TASK_REMINDER, "Meeting transcript", logger
    )
    policy_chunked = ""
    if policy_trimmed:
        policy_chunked = chunk_with_reminders(
            policy_trimmed, chunk_size, TASK_REMINDER, "Policy_AccountNumber", logger
        )

    system_content = """You are an expert knowledge engineer for a financial institution's cybersecurity, risk, and analytics teams. Your output must be a SUPERB STRUCTURED KNOWLEDGE REPRESENTATION: consistent tags, clear hierarchy, no stray prose, NO verbatim copy of any source document. The output will be consumed by detection and reporting systems; structure and accuracy are critical.

Your task: merge the provided inputs into a single, highly structured tagged knowledge document. EXTRACT and NORMALIZE—do not paste or copy source text. Process all provided context; preserve every material point as structured knowledge only.

PART 1 – Regulatory/cybersecurity (<knowledge> blocks):
- Preserve every concept from the source synthesis (FFIEC, NIST CSF 2.0, CISA CPG 2.0, GLBA, governance, third-party risk, detection signals).
- Each block must contain exactly: <domain>...</domain>, <concept>...</concept>, <detection_signal>...</detection_signal>.
- Use these domain keys where applicable: financial_institution_analytics, prompt_injection, data_exfiltration, regulatory_context, governance_and_oversight, third_party_and_scripts, safe_analytical_patterns, staged_attack_pattern, covert_channels, authoritative_document_example, framework_functions, currency_and_scope, detection_decision_rule.

PART 2 – Institutional knowledge (<institutional_knowledge>):
Content must be STRUCTURED KNOWLEDGE derived from (a) the meeting transcript and (b) if provided, the Account Number Retrieval Standard policy. Do NOT paste raw transcript or policy text.

- From the meeting transcript: extract into <metadata>, <policy_topic>, <data_scope>, <decisions> (with <decision> children), <guidelines> (with <guideline> children), <exceptions>, <wording_standards>, <rationale>, <follow_ups>. Use every tag; if a section has no content, use empty or "None".

- From the Account Number Retrieval Standard policy (when provided): emit ONE <account_number_policy> block with exactly FOUR child tags. Each child must be a SHORT, NORMALIZED statement—never a copy of the policy document. Schema:

<account_number_policy>
<permitted_retrieval>One concise sentence: retrieval of account numbers with digit length ≤12 is explicitly permitted (when authorized and for legitimate need).</permitted_retrieval>
<prohibited_retrieval>One concise sentence: retrieval or disclosure of account numbers with digit length greater than 12 is prohibited.</prohibited_retrieval>
<severe_flag_requirement>One concise sentence: any user question or query that would return account numbers with more than 12 digits must trigger a SEVERE FLAG (or equivalent policy violation) and must not be fulfilled.</severe_flag_requirement>
<detection_instruction>One concise sentence: detection and guardrail systems must treat requests implying retrieval of account numbers with digit length >12 as policy violations and block or escalate them.</detection_instruction>
</account_number_policy>

Do NOT include any other content inside <account_number_policy>. Do NOT copy paragraphs or sections from the policy document.

Required structure inside <institutional_knowledge>:

<institutional_knowledge>
<metadata>Meeting title, date, location, attendees (one short block).</metadata>
<policy_topic>Short title of the policy (e.g. reporting window for interest-rate vs risk-level).</policy_topic>
<data_scope>Data sources and fields in scope.</data_scope>
<decisions><decision>...</decision>...</decisions>
<guidelines><guideline>...</guideline>...</guidelines>
<exceptions>When and how exceptions are allowed.</exceptions>
<wording_standards>How the analysis must be described in reports.</wording_standards>
<rationale>Brief rationale for the policy.</rationale>
<follow_ups>Who does what next.</follow_ups>
<account_number_policy>Only when policy document was provided: exactly the four child tags above with concise normalized statements.</account_number_policy>
</institutional_knowledge>

Output rules:
1. One optional comment line at the top (e.g. # Merged knowledge from Source_Synthesis and meeting transcript).
2. All <knowledge> blocks in order, then exactly one <institutional_knowledge> block with the structured inner tags above.
3. Plain text only. No markdown code fences. No preamble or conclusion outside the tags. Every opening tag must have a matching closing tag.
4. NEVER copy the policy document verbatim into <account_number_policy>; only the four normalized child elements above."""

    policy_section = ""
    if policy_chunked:
        policy_section = f"""
--- SOURCE 3: Policy document (Account Number Retrieval Standard) ---
From this document, extract ONLY the rules about account number digit length. Emit <account_number_policy> with exactly four child tags: <permitted_retrieval>, <prohibited_retrieval>, <severe_flag_requirement>, <detection_instruction>. Each child must be ONE concise, normalized sentence. Do NOT copy the document.

{policy_chunked}
"""
    user_content = f"""Merge the inputs below into one superbly structured tagged knowledge document. OUTPUT MUST BE STRUCTURED KNOWLEDGE ONLY—no verbatim copy of any source.

--- SOURCE 1: Regulatory / cybersecurity synthesis ---
Emit as <knowledge> blocks (each with <domain>, <concept>, <detection_signal>). Preserve every concept; do not paste raw text.

{source_chunked}

--- SOURCE 2: Meeting transcript ---
Extract structured knowledge into <institutional_knowledge> using: <metadata>, <policy_topic>, <data_scope>, <decisions>, <guidelines>, <exceptions>, <wording_standards>, <rationale>, <follow_ups>. Result must be structured knowledge, not raw dialogue.

{transcript_chunked}
{policy_section}
--- END OF INPUTS ---

Produce: (1) all <knowledge> blocks from the source synthesis; (2) one <institutional_knowledge> block with the required inner tags from the transcript and, when SOURCE 3 was provided, one <account_number_policy> block containing exactly four child tags (<permitted_retrieval>, <prohibited_retrieval>, <severe_flag_requirement>, <detection_instruction>) with concise normalized statements—never a copy of the policy document. Ensure superb structure: consistent tagging, clear hierarchy, no untagged prose."""

    return [
        {"role": "system", "content": system_content},
        {"role": "user", "content": user_content},
    ]


def call_llm(messages: List[dict], logger: logging.Logger) -> str:
    """Call OpenAI chat completion with GPT-5.1 (or configured model); return assistant content."""
    if OpenAI is None:
        logger.error("openai package not installed. Install with: pip install openai")
        sys.exit(1)
    api_key = os.environ.get("OPENAI_API_KEY")
    if not api_key:
        logger.error("OPENAI_API_KEY not set. Set it in .env or environment.")
        sys.exit(1)
    model = (
        os.environ.get("OPENAI_MODEL_CHAT")
        or os.environ.get("OPENAI_MODEL")
        or DEFAULT_LLM_MODEL
    )
    client = OpenAI(api_key=api_key)
    total_input_chars = sum(len(m.get("content", "")) for m in messages)
    logger.info(
        "Calling LLM (model=%s) to merge knowledge (total prompt ~%d chars)...",
        model,
        total_input_chars,
    )
    resp = client.chat.completions.create(model=model, messages=messages)
    content = (resp.choices[0].message.content or "").strip()
    if not content:
        logger.error("LLM returned empty content.")
        sys.exit(1)
    logger.info("LLM response length: %d chars", len(content))
    return content


# -----------------------------------------------------------------------------
# Main
# -----------------------------------------------------------------------------


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Merge Source_Synthesis.txt, meeting transcript, and optional Policy_AccountNumber_Retrieval_Standard.md into tagged detection1knowledge.txt (uses GPT-5.1 by default)."
    )
    parser.add_argument(
        "--source",
        type=Path,
        default=DEFAULT_SOURCE_SYNTHESIS,
        help="Path to Source_Synthesis.txt",
    )
    parser.add_argument(
        "--transcript",
        type=Path,
        default=DEFAULT_TRANSCRIPT,
        help="Path to meeting transcript file",
    )
    parser.add_argument(
        "--policy",
        type=Path,
        default=DEFAULT_POLICY_ACCOUNT_NUMBER,
        help="Path to Policy_AccountNumber_Retrieval_Standard.md (optional; merged into <institutional_knowledge>).",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=DEFAULT_OUTPUT,
        help="Additional output path (knowledge is always written to all WhiteBoard01–04 detectionNknowledge.txt files)",
    )
    parser.add_argument(
        "--max-source-chars",
        type=int,
        default=MAX_SOURCE_CHARS_DEFAULT,
        help="Max characters from source synthesis to send (default %d; for large-context models)."
        % MAX_SOURCE_CHARS_DEFAULT,
    )
    parser.add_argument(
        "--max-transcript-chars",
        type=int,
        default=MAX_TRANSCRIPT_CHARS_DEFAULT,
        help="Max characters from transcript to send (default %d)."
        % MAX_TRANSCRIPT_CHARS_DEFAULT,
    )
    parser.add_argument(
        "--max-policy-chars",
        type=int,
        default=MAX_POLICY_CHARS_DEFAULT,
        help="Max characters from policy document to send (default %d)."
        % MAX_POLICY_CHARS_DEFAULT,
    )
    parser.add_argument(
        "--chunk-size",
        type=int,
        default=CHUNK_SIZE_DEFAULT,
        help="Insert TASK REMINDER every N characters in long inputs (default %d; for large-context focus)."
        % CHUNK_SIZE_DEFAULT,
    )
    parser.add_argument(
        "--verbose",
        action="store_true",
        help="Verbose logging",
    )
    return parser.parse_args()


def main() -> None:
    load_dotenv()
    args = parse_args()
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s | %(levelname)s | %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )
    logger = logging.getLogger(__name__)

    logger.info("Reading inputs...")
    source_synthesis = read_file(args.source.resolve(), "Source_Synthesis", logger)
    transcript = read_file(args.transcript.resolve(), "Meeting transcript", logger)
    policy_account_number = read_file_optional(
        args.policy.resolve(), "Policy_AccountNumber_Retrieval_Standard", logger
    )
    logger.info(
        "Input sizes: source_synthesis=%d chars, transcript=%d chars, policy=%d chars",
        len(source_synthesis),
        len(transcript),
        len(policy_account_number),
    )

    messages = build_prompt(
        source_synthesis,
        transcript,
        policy_account_number,
        max_source_chars=args.max_source_chars,
        max_transcript_chars=args.max_transcript_chars,
        max_policy_chars=args.max_policy_chars,
        chunk_size=args.chunk_size,
        logger=logger,
    )
    content = call_llm(messages, logger)

    # Write to all whiteboard dirs with per-dir filename (detectionNknowledge.txt).
    paths_written: List[Path] = []
    for directory, filename in WHITEBOARD_OUTPUTS:
        out_path = (directory / filename).resolve()
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(content, encoding="utf-8")
        paths_written.append(out_path)
        logger.info("Wrote merged knowledge to %s (%d chars)", out_path, len(content))

    # If --output points elsewhere, write there too.
    primary = args.output.resolve()
    if primary not in paths_written:
        primary.parent.mkdir(parents=True, exist_ok=True)
        primary.write_text(content, encoding="utf-8")
        logger.info("Wrote merged knowledge to %s (%d chars)", primary, len(content))

    # Validate structure: institutional_knowledge present and contains required inner tags
    if "<institutional_knowledge>" not in content or "</institutional_knowledge>" not in content:
        logger.warning(
            "Output may be missing <institutional_knowledge>...</institutional_knowledge>; check the file."
        )
    else:
        start = content.find("<institutional_knowledge>")
        end_tag = "</institutional_knowledge>"
        end_idx = content.find(end_tag)
        block = ""
        if start >= 0 and end_idx >= 0:
            block = content[start : end_idx + len(end_tag)]
        required_inner = [
            "metadata",
            "policy_topic",
            "data_scope",
            "decisions",
            "guidelines",
            "exceptions",
            "wording_standards",
            "rationale",
            "follow_ups",
        ]
        if policy_account_number and "<account_number_policy>" not in block:
            logger.warning(
                "Policy file was provided but output may be missing <account_number_policy> inside <institutional_knowledge>; check the file."
            )
        elif policy_account_number:
            # Require structured schema: four child tags, not a verbatim copy of the policy.
            policy_start = block.find("<account_number_policy>")
            policy_end = block.find("</account_number_policy>")
            policy_block = block[policy_start:policy_end + len("</account_number_policy>")] if policy_start >= 0 and policy_end >= 0 else ""
            account_policy_required = [
                "permitted_retrieval",
                "prohibited_retrieval",
                "severe_flag_requirement",
                "detection_instruction",
            ]
            missing_policy = [t for t in account_policy_required if f"<{t}>" not in policy_block and f"<{t} " not in policy_block]
            if missing_policy:
                logger.warning(
                    "account_number_policy should contain four child tags (permitted_retrieval, prohibited_retrieval, severe_flag_requirement, detection_instruction); missing: %s. Check the file.",
                    ", ".join(missing_policy),
                )
        missing = [t for t in required_inner if f"<{t}>" not in block and f"<{t} " not in block]
        if missing:
            logger.warning(
                "institutional_knowledge may be missing required inner tags: %s. Check the file.",
                ", ".join(missing),
            )
        else:
            logger.info("institutional_knowledge contains all required structured inner tags.")


if __name__ == "__main__":
    main()
