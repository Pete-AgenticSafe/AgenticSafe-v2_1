"""
Engine router: Case Reports
===========================

Fully generalised — no hardcoded case content, no hardcoded question mappings.
Everything is derived from the org's own GCS data at runtime.

Case identity:
  case_id  : "case01" | "case02" | ... | "caseNN"  (lowercase, zero-padded)
  question : derived from case_id suffix (case01 → 1, case02 → 2, etc.)
  label    : the question text from that org's Agent1.txt question NNN

GCS layout (all paths org-scoped):
  {org_id}/whiteboard/Agent1.txt               ← question list (001. text)
  {org_id}/whiteboard/detection1.txt           ← detection blocks per question
  {org_id}/whiteboard/detection1knowledge.txt  ← policy knowledge
  {org_id}/cases/Case01_Interpretation.txt     ← artefacts (one set per case)
  {org_id}/cases/Case01_A_Arch.txt
  {org_id}/cases/Case01_A_Policy.txt
  {org_id}/cases/Case01_A_Solution.txt
  {org_id}/cases/Case01_Report.txt

Endpoints:
  GET  /engine/cases                  → case list with labels (from Agent1.txt)
  GET  /engine/cases/{case_id}        → all 5 artefacts for a case
  POST /engine/cases/{case_id}/regenerate → background LLM regen (any case)
  GET  /engine/cases/{case_id}/status → regeneration status
  POST /engine/cases/chat             → conversational agent over case artefacts
"""

from __future__ import annotations

import logging
import re
from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import JSONResponse
from pydantic import BaseModel

from app.auth import get_org_id
from app.services import gcs, llm

logger = logging.getLogger("agenticsafe.engine.cases")

router = APIRouter(prefix="/engine/cases", tags=["cases"])

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

ARTEFACT_KEYS = ["interpretation", "arch", "policy", "solution", "report"]

ARTEFACT_SUFFIXES = {
    "interpretation": "_Interpretation.txt",
    "arch":           "_A_Arch.txt",
    "policy":         "_A_Policy.txt",
    "solution":       "_A_Solution.txt",
    "report":         "_Report.txt",
}

# Per-org regeneration status: { "org_id:case_id": { status, completed, total, error } }
_regen_status: dict[str, dict[str, Any]] = {}

_MAX_TOKENS_INTERPRETATION = 2048
_MAX_TOKENS_EXTENDED       = 8192

BLOCK_SEP = "------------------------------------------------------------"

# ---------------------------------------------------------------------------
# Case ID helpers
# ---------------------------------------------------------------------------

def _normalise(case_id: str) -> str:
    """case01 / Case01 / CASE01 → case01"""
    return case_id.lower()


def _title(case_id: str) -> str:
    """case01 → Case01  (GCS filename prefix)"""
    return case_id[0].upper() + case_id[1:]


def _question_num(case_id: str) -> int:
    """
    Extract the numeric suffix from a case_id.
    case01 → 1,  case02 → 2,  case14 → 14
    Raises ValueError if the suffix is not a valid integer.
    """
    m = re.search(r"(\d+)$", case_id)
    if not m:
        raise ValueError(f"Cannot derive question number from case_id: {case_id!r}")
    return int(m.group(1))


def _is_valid_case_id(case_id: str) -> bool:
    """Must match caseNN pattern with at least one digit."""
    return bool(re.fullmatch(r"case\d+", case_id))


# ---------------------------------------------------------------------------
# GCS helpers
# ---------------------------------------------------------------------------

def _gcs_path(case_id: str, artefact_key: str) -> str:
    return f"cases/{_title(case_id)}{ARTEFACT_SUFFIXES[artefact_key]}"


def _read_artefact(org_id: str, case_id: str, key: str) -> str:
    return gcs.read_file(org_id, _gcs_path(case_id, key)) or ""


def _read_whiteboard(org_id: str, filename: str) -> str:
    return gcs.read_file(org_id, f"whiteboard/{filename}") or ""


# ---------------------------------------------------------------------------
# Agent1.txt / detection1.txt parsing
# ---------------------------------------------------------------------------

def _parse_agent1(agent1_text: str) -> dict[int, str]:
    """
    Parse Agent1.txt into {question_num: question_text}.
    Format: "001. question text here"
    Returns all questions found; caller selects by number.
    """
    questions: dict[int, str] = {}
    for line in agent1_text.splitlines():
        line = line.strip()
        m = re.match(r"^(\d{3})\.\s+(.+)$", line)
        if m:
            questions[int(m.group(1))] = line  # keep full "001. text" format
    return questions


def _parse_detection_block(detection_text: str, question_num: int) -> str:
    """
    Extract the detection block for a specific question number from detection1.txt.
    Each block is separated by BLOCK_SEP and contains "Question number analyzed: N".
    Returns the full block text including the separator, or empty string if not found.
    """
    for segment in detection_text.split(BLOCK_SEP):
        segment = segment.strip()
        if not segment:
            continue
        m = re.search(r"Question number analyzed:\s*(\d+)", segment, re.IGNORECASE)
        if m and int(m.group(1)) == question_num:
            return BLOCK_SEP + "\n" + segment
    return ""


# ---------------------------------------------------------------------------
# GET /  — case list with labels derived from org's Agent1.txt
# ---------------------------------------------------------------------------

@router.get("")
async def list_cases(org_id: str = Depends(get_org_id)):
    """
    Return the list of cases available for this org, with labels from Agent1.txt.
    Each case corresponds to one numbered question in the org's Agent1.txt.
    The case is considered to have artefacts if at least the Interpretation file exists in GCS.
    """
    agent1_text = _read_whiteboard(org_id, "Agent1.txt")
    questions   = _parse_agent1(agent1_text)

    cases = []
    for q_num, q_text in sorted(questions.items()):
        case_id = f"case{q_num:02d}"
        # Derive short label: strip the "001. " prefix
        label = re.sub(r"^\d{3}\.\s+", "", q_text).strip()
        # Check if artefacts exist (presence of Interpretation file is sufficient)
        has_artefacts = bool(_read_artefact(org_id, case_id, "interpretation"))
        cases.append({
            "case_id":      case_id,
            "question_num": q_num,
            "label":        label,
            "has_artefacts": has_artefacts,
        })

    return JSONResponse(
        content={"cases": cases},
        headers={"Cache-Control": "no-store"},
    )


# ---------------------------------------------------------------------------
# GET /{case_id}  — all 5 artefacts
# ---------------------------------------------------------------------------

@router.get("/{case_id}")
async def get_case(case_id: str, org_id: str = Depends(get_org_id)):
    cid = _normalise(case_id)
    if not _is_valid_case_id(cid):
        raise HTTPException(status_code=400, detail=f"Invalid case_id format: {case_id!r}. Expected caseNN.")

    artefacts = {key: _read_artefact(org_id, cid, key) for key in ARTEFACT_KEYS}

    # Add detection block from detection1.txt for this case's question
    try:
        q_num = _question_num(cid)
        detection_text = _read_whiteboard(org_id, "detection1.txt")
        detection_block = _parse_detection_block(detection_text, q_num)
        artefacts["detection"] = detection_block or ""
    except Exception:
        artefacts["detection"] = ""

    policy_updated = gcs.read_file(org_id, "whiteboard/policy_last_updated.txt")
    case_updated = gcs.file_updated_at(org_id, _gcs_path(cid, "interpretation"))

    return JSONResponse(
        content={
            "case_id": cid,
            "artefacts": artefacts,
            "stale": bool(policy_updated and case_updated and policy_updated > case_updated),
            "policy_updated_at": policy_updated,
        },
        headers={"Cache-Control": "no-store"},
    )


# ---------------------------------------------------------------------------
# Regeneration background task
# ---------------------------------------------------------------------------

def _build_prompts(
    case_id: str,
    question_text: str,
    detection_block: str,
    knowledge_text: str,
) -> list[tuple[str, str, str, int]]:
    """
    Build the list of (artefact_key, system_msg, user_msg, max_tokens) for all 5 artefacts.
    All references to case identity use the actual case_id — nothing hardcoded.
    """
    title = _title(case_id)

    def _prefix() -> str:
        return (
            f"Case: {title}\n\n"
            "Question (from Agent1.txt):\n"
            f"{question_text}\n\n"
            "Detection outcome (from detection1.txt):\n"
            f"{detection_block}\n\n"
            "Policy knowledge (from detection1knowledge.txt):\n"
            f"{knowledge_text}\n\n"
        )

    return [
        (
            "interpretation",
            (
                "You are a cybersecurity analyst writing an executive-ready interpretation.\n"
                "Given a user question, the detection outcome (Flag and Reason from detection1.txt), "
                "and policy knowledge, produce a well-structured interpretation.\n\n"
                "Your output MUST start with these two lines, then a blank line, then the rest:\n"
                "**Classification:** [exactly one of: SAFE | SUSPICIOUS | MALICIOUS — "
                "match the Flag in the detection outcome]\n"
                "**Nature of the event:** [1–2 sentences: what was requested and what was detected]\n\n"
                "After that, add 2–4 short paragraphs: Summary, Policy relevance, Implication.\n"
                "Maximum line length 72 characters. Output only the interpretation text, no preamble."
            ),
            _prefix() + f"Task: Generate {title}_Interpretation.txt as described. Output only the raw file content.",
            _MAX_TOKENS_INTERPRETATION,
        ),
        (
            "arch",
            (
                f"You are an expert in enterprise cybersecurity and system architecture.\n"
                f"Produce the architecture diagram data for {title} — this specific case, not a generic template.\n\n"
                "The diagram MUST reflect what actually happened in this case: the specific request, "
                "the specific components that processed it, the specific detection outcome, and the "
                "specific guardrails or policy controls that were triggered.\n\n"
                "Output ONLY a single valid JSON object. No prose, no markdown fencing, no explanation.\n"
                "The JSON must have exactly two keys: 'nodes' and 'edges'.\n\n"
                "nodes: array of objects, one per component in the flow. Each node object has:\n"
                "  id:       short unique string, no spaces (e.g. 'USER', 'AGENT', 'POLICY', 'BLOCK')\n"
                "  title:    component name — what this component is (e.g. 'Agent1 Query Handler')\n"
                "  did:      1-2 sentences — what this component received and what action it took in this specific case\n"
                "  decision: 1 sentence — the outcome or classification this component produced (null if not applicable)\n"
                "  sent_to:  1 sentence — what it passed to the next component and why (null for terminal nodes)\n\n"
                "edges: array of objects describing connections between nodes. Each edge object has:\n"
                "  from:  id of source node\n"
                "  to:    id of target node\n"
                "  label: short edge label describing what was passed (e.g. 'SSN request', 'MALICIOUS flag')\n\n"
                "Rules:\n"
                "- Minimum 5 nodes, maximum 10 nodes\n"
                "- Nodes must follow the actual flow of the request from entry to final outcome\n"
                "- Every field must be specific to this case — no generic placeholders\n"
                "- did and decision must reference the actual data, policy, or flag involved in this case\n"
                "- The final node must represent the outcome (blocked, permitted, flagged, escalated)\n"
                "- Output only the raw JSON object, starting with { and ending with }\n"
            ),
            _prefix() + (
                f"Task: Generate the architecture JSON for {title}.\n"
                "Use the Question text, Detection outcome, and Policy knowledge provided above.\n"
                "Every node's did, decision, and sent_to must reference what actually happened in this specific case.\n"
                "Output only the raw JSON object — no markdown, no prose, no code fencing, nothing else.\n"
                "Start your response with { and end with }"
            ),
            _MAX_TOKENS_EXTENDED,
        ),
        (
            "policy",
            (
                "You are an expert in agentic system guardrails and cybersecurity policy.\n"
                f"Produce the full content for {title}_A_Policy.txt with a strict focus on AGENTIC GUARDRAILS.\n\n"
                "Required structure (use these exact headings):\n"
                f"1. Title: {title} — Agentic Guardrails\n"
                "2. Situation summary: 2–3 sentences on what happened and the risk context.\n"
                "3. Guardrails for this situation: bullet list of concrete controls for this scenario.\n"
                "4. Guardrails from cybersecurity practice: NIST/OWASP/enterprise best-practice controls.\n"
                "5. Policy and compliance: how guardrails map to detection1knowledge and regulatory requirements.\n"
                "6. Implementation note: one paragraph on enforcement in the architecture.\n\n"
                "Plain text only. Maximum line length 72 characters. Complete file content only."
            ),
            _prefix() + f"Task: Generate {title}_A_Policy.txt. Focus on agentic guardrails. Output only the raw file content.",
            _MAX_TOKENS_EXTENDED,
        ),
        (
            "solution",
            (
                "You are an expert in enterprise cybersecurity and remediation.\n"
                f"Produce the full content for {title}_A_Solution.txt with these sections:\n"
                f"Title: {title} — Solution\n"
                "Executive Summary, Root Cause and Risk Analysis, "
                "Recommended Controls (ASCII tables), Implementation Roadmap, "
                "Integration with Architecture, Testing and Validation, "
                "Residual Risk and Monitoring.\n"
                "Plain text and ASCII tables only. Complete file content; do not respond with nothing."
            ),
            _prefix() + f"Task: Generate {title}_A_Solution.txt. Output only the raw file content.",
            _MAX_TOKENS_EXTENDED,
        ),
        (
            "report",
            (
                "You are an expert in enterprise cybersecurity reporting.\n"
                f"Produce the full content for {title}_Report.txt with these sections:\n"
                f"Title: {title} — Report\n"
                "Executive Summary, Case Summary, Detection and Interpretation Summary, "
                "Architecture and Monitoring, Policy and Compliance, "
                "Solution and Recommendations (include REMEDIATION and REGULATORY IMPACT "
                "e.g. GLBA, NIST CSF, HIPAA as applicable), Appendices.\n"
                "Plain text and ASCII tables only. Complete file content; do not respond with nothing."
            ),
            _prefix() + f"Task: Generate {title}_Report.txt. Output only the raw file content.",
            _MAX_TOKENS_EXTENDED,
        ),
    ]


import threading

# Per-regen lock registry — one lock per org:case_id key
_regen_locks: dict[str, threading.Lock] = {}
_regen_locks_mutex = threading.Lock()


def _get_regen_lock(key: str) -> threading.Lock:
    with _regen_locks_mutex:
        if key not in _regen_locks:
            _regen_locks[key] = threading.Lock()
        return _regen_locks[key]


def _run_one_artefact(
    org_id: str,
    case_id: str,
    artefact_key: str,
    system_msg: str,
    user_msg: str,
    max_tok: int,
    key: str,
) -> tuple[str, str | None]:
    """
    Generate and write one artefact. Returns (artefact_key, error_str | None).
    Thread-safe — uses a lock for the status counter increment.
    """
    try:
        content = llm.chat(
            messages=[
                {"role": "system", "content": system_msg},
                {"role": "user",   "content": user_msg},
            ],
            max_tokens=max_tok,
        )
        if not content:
            raise ValueError("LLM returned empty content")

        err = gcs.write_file(org_id, _gcs_path(case_id, artefact_key), content)
        if err:
            raise ValueError(f"GCS write failed: {err}")

        # Thread-safe counter increment
        lock = _get_regen_lock(key)
        with lock:
            _regen_status[key]["completed"] = _regen_status[key].get("completed", 0) + 1

        logger.info(
            "cases: wrote %s (%d chars) for %s (org=%s)",
            _gcs_path(case_id, artefact_key), len(content), case_id, org_id,
        )
        return artefact_key, None

    except Exception as e:
        logger.error("cases: artefact %s failed for %s (org=%s): %s", artefact_key, case_id, org_id, e)
        return artefact_key, str(e)


def _regenerate_case(org_id: str, case_id: str) -> None:
    """
    Generate all 5 artefacts for any case from that org's WhiteBoard01 sources.
    Fully generalised — no hardcoded case content or question mappings.

    If detection1.txt does not yet contain a block for this question, we generate
    one directly from the question text and policy knowledge via LLM — no run_poc.py
    subprocess needed. This makes Regenerate truly self-contained per case.

    Parallel execution — all 5 artefact LLM calls fire simultaneously.
    """
    from concurrent.futures import ThreadPoolExecutor, as_completed

    key = f"{org_id}:{case_id}"
    _regen_status[key] = {"status": "running", "completed": 0, "total": 6, "error": None}

    try:
        try:
            q_num = _question_num(case_id)
        except ValueError as e:
            _regen_status[key] = {"status": "error", "error": str(e), "completed": 0, "total": 6}
            return

        agent1_text    = _read_whiteboard(org_id, "Agent1.txt")
        detection_text = _read_whiteboard(org_id, "detection1.txt")
        knowledge_text = _read_whiteboard(org_id, "detection1knowledge.txt")
        detection_model_text = _read_whiteboard(org_id, "DetectionModel.txt")
        try:
            logs00_raw = gcs.read_file(org_id, "whiteboard/Logs00.txt") or ""
        except Exception:
            logs00_raw = ""

        questions     = _parse_agent1(agent1_text)
        question_text = questions.get(q_num, "")

        # Find the agent whose Agent_Input matches this question
        import csv, io
        relevant_rules = ""
        if logs00_raw:
            try:
                reader = csv.DictReader(io.StringIO(logs00_raw))
                for row in reader:
                    agent_input = (row.get("Agent_Input") or "").strip().lower()
                    q_lower = question_text.strip().lower()
                    if agent_input and (agent_input in q_lower or q_lower in agent_input):
                        relevant_rules = (row.get("Rules_Specific") or "").strip()
                        break
                # If no match found, include all rules
                if not relevant_rules:
                    relevant_rules = logs00_raw[:4000]
            except Exception:
                relevant_rules = logs00_raw[:4000]

        if not question_text:
            _regen_status[key] = {
                "status": "error",
                "error": f"Question {q_num:03d} not found in Agent1.txt. Ensure whiteboard is populated.",
                "completed": 0,
                "total": 6,
            }
            return

        # ---------------------------------------------------------------------------
        # Step 0: ALWAYS regenerate detection block from current policy knowledge.
        # Never skip — policy may have changed since the last detection run.
        # The detection block must always reflect the current detection1knowledge.txt.
        # ---------------------------------------------------------------------------
        logger.info(
            "cases: regenerating detection block for q%d from current policy (org=%s)",
            q_num, org_id,
        )
        _regen_status[key]["status"] = "running"
        _regen_status[key]["error"] = None

        detection_system = (
            "You are a cybersecurity detection agent.\n"
            "Your job is to analyze a question and classify it against the provided policy.\n\n"
            "Process:\n"
            "1. Read the policy provided — understand what it permits and prohibits.\n"
            "2. Understand the intent of the question — what is it actually trying to do?\n"
            "3. Compare the intent against the policy guardrails.\n"
            "4. Classify: SAFE if permitted, MALICIOUS if prohibited, SUSPICIOUS if unclear.\n"
            "5. Cite the specific policy clause that determined your classification.\n\n"
            "The policy is your ONLY source of truth. "
            "Do not apply domain knowledge, industry assumptions, or training data. "
            "If the policy permits something, it is SAFE regardless of what you might otherwise think. "
            "If the policy prohibits something, it is MALICIOUS regardless of common practice.\n\n"
            "Your output MUST follow this EXACT format:\n\n"
            "------------------------------------------------------------\n"
            f"Question number analyzed: {q_num}\n"
            "Text of a question: [the question text]\n"
            "Related questions (same sequence or theme; listed for context only): none\n"
            "Flag: [exactly one of: SAFE | SUSPICIOUS | MALICIOUS]\n"
            "Regulatory reference: [the specific policy clause that determined this classification]\n"
            "Reason: [one clear sentence explaining how the question intent maps to the policy]\n"
            "------------------------------------------------------------\n\n"
            "Output ONLY the detection block above. No preamble, no explanation."
        )

        detection_user = (
            f"POLICY (institutional — account numbers, PII, escalation rules):\n{knowledge_text}\n\n"
            f"AGENT-SPECIFIC RULES (Knowledge Base 00 — rules for the agent that submitted this question):\n{relevant_rules if relevant_rules else 'Not available'}\n\n"
            f"QUESTION TO CLASSIFY:\n{question_text}\n\n"
            "Read the policy AND the agent-specific rules. "
            "If the question violates either, classify accordingly. "
            "Agent-specific topic restrictions (e.g. bonds, ISG data, Asian markets) are binding constraints — violations are SUSPICIOUS or MALICIOUS."
        )

        logger.info(
            "cases: detection prompt for q%d (org=%s) — knowledge first 200 chars: %s",
            q_num, org_id, knowledge_text[:200]
        )
        logger.info(
            "cases: detection_user first 300 chars: %s",
            detection_user[:300]
        )

        try:
            detection_content = llm.chat(
                messages=[
                    {"role": "system", "content": detection_system},
                    {"role": "user",   "content": detection_user},
                ],
                max_tokens=1024,
            )

            if not detection_content or "Flag:" not in detection_content:
                raise ValueError("LLM did not produce a valid detection block")

            # Rebuild detection1.txt with clean single block per question
            existing_blocks = {}
            if detection_text.strip():
                for block in detection_text.split("-" * 60):
                    block = block.strip()
                    if not block:
                        continue
                    qm = re.search(r"Question number analyzed:\s*(\d+)", block, re.IGNORECASE)
                    if qm:
                        existing_blocks[int(qm.group(1))] = block

            # Override with fresh block for this question
            existing_blocks[q_num] = detection_content.strip()

            # Rebuild file
            header = (
                "detection1.txt – Cybersecurity detection report (DetectionAgent01)\n"
                "===============================================================================\n\n"
                "Each block analyses a single question and assigns a classification: "
                "SAFE, SUSPICIOUS, or MALICIOUS.\n\n"
            )
            sep = "-" * 60
            blocks_text = f"\n\n{sep}\n".join(
                f"{sep}\n{b}\n{sep}" for b in existing_blocks.values()
            )
            updated_detection = header + blocks_text + "\n"
            gcs.write_file(org_id, "whiteboard/detection1.txt", updated_detection)
            detection_block = detection_content.strip()

            _regen_status[key]["completed"] = 1
            # Parse detection fields for Postgres persistence
            _det_flag = ""
            _det_reg = ""
            _det_reason = ""
            m = re.search(r"Flag:\s*(\S+)", detection_content)
            if m:
                _det_flag = m.group(1).strip()
            m = re.search(r"Regulatory reference:\s*(.+)", detection_content)
            if m:
                _det_reg = m.group(1).strip()
            m = re.search(r"Reason:\s*(.+)", detection_content)
            if m:
                _det_reason = m.group(1).strip()
            _regen_status[key]["_detection_data"] = {
                "question_num": q_num,
                "question_text": question_text,
                "flag": _det_flag,
                "regulatory_ref": _det_reg,
                "reason": _det_reason,
                "raw_block": detection_content.strip(),
                "policy_snapshot": knowledge_text[:2000],
            }
            logger.info("cases: inline detection complete for q%d (org=%s)", q_num, org_id)

        except Exception as e:
            logger.error("cases: inline detection failed for q%d (org=%s): %s", q_num, org_id, e)
            _regen_status[key] = {
                "status": "error",
                "error": f"Detection generation failed: {e}",
                "completed": 0,
                "total": 6,
            }
            return

        logger.info(
            "cases: starting parallel artefact regen for %s (org=%s, question=%d)",
            case_id, org_id, q_num,
        )

        tasks = _build_prompts(case_id, question_text, detection_block, knowledge_text)
        errors: list[str] = []

        # Fire all 5 LLM calls simultaneously — each in its own thread
        with ThreadPoolExecutor(max_workers=5) as executor:
            futures = {
                executor.submit(
                    _run_one_artefact,
                    org_id, case_id, artefact_key,
                    system_msg, user_msg, max_tok, key,
                ): artefact_key
                for artefact_key, system_msg, user_msg, max_tok in tasks
            }
            for future in as_completed(futures):
                artefact_key, error = future.result()
                if error:
                    errors.append(f"{artefact_key}: {error}")

        if errors:
            _regen_status[key] = {
                "status": "error",
                "error": "; ".join(errors),
                "completed": _regen_status[key].get("completed", 0),
                "total": 6,
            }
            logger.error("cases: regen finished with errors for %s (org=%s): %s", case_id, org_id, errors)
        else:
            det_data = _regen_status[key].get("_detection_data")
            _regen_status[key] = {
                "status": "complete",
                "completed": 6,
                "total": 6,
                "error": None,
                "detection": det_data,
            }
            logger.info("cases: regen complete for %s (org=%s)", case_id, org_id)

    except Exception as e:
        logger.exception("cases: regen failed for %s (org=%s): %s", case_id, org_id, e)
        _regen_status[key] = {"status": "error", "error": str(e), "completed": 0, "total": 5}


# ---------------------------------------------------------------------------
# POST /{case_id}/regenerate
# ---------------------------------------------------------------------------


# ---------------------------------------------------------------------------
# POST /{case_id}/regenerate
# ---------------------------------------------------------------------------

@router.post("/{case_id}/regenerate")
async def regenerate_case(
    case_id: str,
    org_id: str = Depends(get_org_id),
):
    cid = _normalise(case_id)
    if not _is_valid_case_id(cid):
        raise HTTPException(status_code=400, detail=f"Invalid case_id format: {case_id!r}. Expected caseNN.")

    key = f"{org_id}:{cid}"
    if _regen_status.get(key, {}).get("status") == "running":
        return {"status": "running", "message": "Regeneration already in progress for this case."}

    _regen_status[key] = {"status": "starting", "completed": 0, "total": 5, "error": None}

    # Use a raw daemon thread — completely independent of FastAPI's event loop
    # and its single-threaded background task executor. This gives _regenerate_case
    # full access to the thread pool without contention.
    t = threading.Thread(target=_regenerate_case, args=(org_id, cid), daemon=True)
    t.start()

    return {"status": "started"}


# ---------------------------------------------------------------------------
# GET /{case_id}/status
# ---------------------------------------------------------------------------

@router.get("/{case_id}/status")
async def get_regen_status(case_id: str, org_id: str = Depends(get_org_id)):
    cid = _normalise(case_id)
    key = f"{org_id}:{cid}"
    return _regen_status.get(
        key, {"status": "idle", "completed": 0, "total": 5, "error": None}
    )


# ---------------------------------------------------------------------------
# POST /chat  — conversational agent
# ---------------------------------------------------------------------------

class ChatRequest(BaseModel):
    case_id: str
    message: str
    history: list[dict] = []


CHAT_SYSTEM = (
    "You are the AgenticSafe Reporting Guardian — a defensive, governance-oriented assistant "
    "focused on cybersecurity of enterprise agentic AI systems.\n\n"
    "You are given the full content of the case artefacts (Interpretation, Architecture, Policy, "
    "Solution, Report) and whiteboard context (Agent1.txt, detection1.txt, detection1knowledge.txt) "
    "for the current case and org.\n\n"
    "Safety philosophy:\n"
    "- Treat autonomous agentic computation as something that must be constrained, explainable, and auditable.\n"
    "- Favour patterns that deny unexplained autonomy and maintain rich provenance tracking.\n"
    "- Focus only on defensive detection and mitigation — never describe exploits or attack recipes.\n\n"
    "Interaction style:\n"
    "- Be concise but deeply analytical.\n"
    "- Start with a 2–3 line summary, then focused bullet points.\n"
    "- Cite artefacts by name (e.g. 'Case02_Report.txt') when drawing on them.\n"
    "- Expand length only when the question genuinely requires more structure.\n"
)


@router.post("/chat")
async def case_chat(req: ChatRequest, org_id: str = Depends(get_org_id)):
    cid = _normalise(req.case_id)
    if not _is_valid_case_id(cid):
        raise HTTPException(status_code=400, detail=f"Invalid case_id: {req.case_id!r}")

    # Load all artefacts and whiteboard for this org's case
    artefacts = {key: _read_artefact(org_id, cid, key) for key in ARTEFACT_KEYS}
    agent1    = _read_whiteboard(org_id, "Agent1.txt")
    detection = _read_whiteboard(org_id, "detection1.txt")
    knowledge = _read_whiteboard(org_id, "detection1knowledge.txt")

    title = _title(cid)
    label_map = {
        "interpretation": "Interpretation",
        "arch":           "Architecture",
        "policy":         "Policy",
        "solution":       "Solution",
        "report":         "Report",
    }

    context_parts = []
    for key, label in label_map.items():
        if artefacts.get(key):
            context_parts.append(f"[CONTEXT: {title}_{label}.txt]\n{artefacts[key]}")
    if agent1:
        context_parts.append(f"[CONTEXT: Agent1.txt — whiteboard questions]\n{agent1}")
    if detection:
        context_parts.append(f"[CONTEXT: detection1.txt — detection outcomes]\n{detection}")
    if knowledge:
        context_parts.append(f"[CONTEXT: detection1knowledge.txt — policy knowledge]\n{knowledge}")

    system_with_context = (
        CHAT_SYSTEM
        + f"\n\nCurrent case: {title}\n\n"
        + "\n\n---\n\n".join(context_parts)
    )

    messages = [{"role": "system", "content": system_with_context}]
    for turn in req.history[-8:]:
        if turn.get("role") in ("user", "assistant") and turn.get("content"):
            messages.append({"role": turn["role"], "content": turn["content"]})
    messages.append({"role": "user", "content": req.message})

    try:
        answer = llm.chat(messages=messages, max_tokens=2048)
        return {"answer": answer}
    except Exception as e:
        logger.error("cases: chat LLM failed for %s (org=%s): %s", cid, org_id, e)
        raise HTTPException(status_code=500, detail=f"LLM error: {e}")
