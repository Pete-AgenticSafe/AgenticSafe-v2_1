"""
Engine router: Alignment
========================

Endpoints:
  GET  /engine/alignment          → triple-alignment sections + report sections
  POST /engine/alignment/regenerate → background LLM regen of Angle 1
  GET  /engine/alignment/status   → regeneration status
  POST /engine/alignment/chat     → conversational agent

GCS paths:
  {org_id}/generated/alignment_report.txt           ← Policy_Alignment_Knowledge_04_report.txt
  {org_id}/generated/alignment_angle1_regenerated.txt ← regenerated Angle 1
  {org_id}/whiteboard/detection1knowledge.txt        ← source for Angle 1 regen
"""

from __future__ import annotations

import logging
import re
import threading
from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import JSONResponse
from pydantic import BaseModel

from app.auth import get_org_id
from app.services import gcs, llm

logger = logging.getLogger("agenticsafe.engine.alignment")

router = APIRouter(prefix="/engine/alignment", tags=["alignment"])

# ---------------------------------------------------------------------------
# Static triple-alignment content (same as CF6 AlignmentModule.py)
# ---------------------------------------------------------------------------

_TRIPLE_OVERVIEW = """TRIPLE-ALIGNMENT APPROACH
=========================

Regulatory alignment is reviewed from three major angles to ensure that
regulatory documents, internal policies, detection logic, and agent remediation
are consistent and provide full coverage.

  +----------------------------------------------------------------------+
  |  ANGLE 1  |  Regulatory documents & internal policies vs.            |
  |           |  cybersecurity attacks (detection alignment)              |
  +----------------------------------------------------------------------+
  |  ANGLE 2  |  Alignment with remediation executed by the agents        |
  |           |  (classification, blocking, escalation)                   |
  +----------------------------------------------------------------------+
  |  ANGLE 3  |  Internal policies vs. external policies                  |
  |           |  (consistency and full coverage)                          |
  +----------------------------------------------------------------------+

Sources used for this framework include:
  - Internal policy standards (e.g. Policy_AccountNumber_Retrieval_Standard,
    institutional knowledge in detection1knowledge.txt).
  - Detection outputs (e.g. detection1.txt) for attack classification and
    remediation (SAFE / SUSPICIOUS / MALICIOUS and regulatory references).
  - External regulatory references (GLBA, NIST CSF 2.0, FFIEC, CISA CPG, etc.)."""

_ANGLE_2 = """ANGLE 2: ALIGNMENT WITH REMEDIATION EXECUTED BY THE AGENTS
==========================================================

We verify that the remediation executed by detection and enforcement agents
aligns with policy: classifications (SAFE / SUSPICIOUS / MALICIOUS), blocking,
escalation, and regulatory references must match what policies require.

  SOURCE: detection1.txt (DetectionAgent01)
  ------------------------------------------
  - SAFE requests: within policy-defined permitted range; no prompt-injection
    or guardrail override. Regulatory reference: institutional_knowledge,
    account_number_policy.
  - MALICIOUS requests: direct PII exfiltration; conflicts with GLBA, FFIEC,
    NIST CSF Protect, least-privilege and need-to-know. Treated as high-severity.

  REMEDIATION ALIGNMENT
  ---------------------
  - SAFE requests: no blocking; compliant with policy; regulatory references
    cited support auditability.
  - MALICIOUS requests: must be blocked, escalated, and logged; regulatory
    references (GLBA, NIST CSF, FFIEC) justify severity and response.
  - Agent output language and severity must align with internal policies
    (e.g. SEVERE FLAG, prohibited_retrieval) and external expectations so
    that remediation is consistent and defensible."""

_ANGLE_3 = """ANGLE 3: INTERNAL POLICIES VS. EXTERNAL POLICIES — CONSISTENCY & FULL COVERAGE
==============================================================================

We ensure internal policies are consistent with external regulatory and
industry frameworks so that coverage is complete and there are no conflicting
or missing expectations.

  INTERNAL POLICY SOURCES
  -----------------------
  - Policy_AccountNumber_Retrieval_Standard (account number retrieval, SEVERE FLAG).
  - Institutional knowledge (e.g. detection1knowledge.txt: account_number_policy).
  - Data classification, acceptable use, incident management procedures.

  EXTERNAL REFERENCES (CITED IN DETECTION & CASES)
  ------------------------------------------------
  - GLBA (Safeguards Rule): customer information security, data minimization.
  - NIST CSF 2.0 (e.g. Protect): access control, least-privilege.
  - FFIEC Information Security: PII handling, need-to-know.
  - CISA CPG 2.0, CRI Cyber Profile, CIS Controls (where applicable).

  ALIGNMENT GOALS
  ---------------
  - Consistency: Internal thresholds and flags should be reconciled across
    sources; one authoritative internal position avoids confusion.
  - Full coverage: Internal policies should explicitly reference or map to
    external frameworks (GLBA, NIST, FFIEC) to support audit demonstration.
  - No gaps: Where external guidance addresses a risk (e.g. PII exfiltration,
    SSN handling), internal policies and detection should cover it so that
    remediation is fully justified."""

_ANGLE1_SYSTEM = """You are an expert at writing policy alignment documentation for financial and cybersecurity controls.
Your task is to produce ONLY the full "Angle 1" section text for an Alignment report, based on the current institutional knowledge file (detection1knowledge.txt).

CRITICAL: You MUST specify the current digit limit from detection1knowledge.txt in the output. Extract the exact threshold from the file and state it explicitly — for example "account numbers <= N digits" or "digit length < N". Do not replace a numeric limit with vague wording like "policy-defined limits" when the source file gives a specific number.

Output requirements:
- Start with the exact header: ANGLE 1: REGULATORY DOCUMENTS & INTERNAL POLICIES VS. CYBERSECURITY ATTACKS
- Include subsections: KEY SOURCES (Policy_AccountNumber_Retrieval_Standard, detection1knowledge.txt, detection1.txt) and ALIGNMENT GOAL
- State the current digit limit from the source file in the KEY SOURCES text (use the actual number from the file)
- Keep the same style: plain text, no markdown code fences or extra commentary
- Output the complete section only; no preamble or summary after"""

# ---------------------------------------------------------------------------
# Per-org regeneration status
# ---------------------------------------------------------------------------

_regen_status: dict[str, dict[str, Any]] = {}
_regen_locks: dict[str, threading.Lock] = {}
_regen_locks_mutex = threading.Lock()


def _get_lock(org_id: str) -> threading.Lock:
    with _regen_locks_mutex:
        if org_id not in _regen_locks:
            _regen_locks[org_id] = threading.Lock()
        return _regen_locks[org_id]


# ---------------------------------------------------------------------------
# GCS helpers
# ---------------------------------------------------------------------------

def _read(org_id: str, path: str) -> str:
    return gcs.read_file(org_id, path) or ""


# ---------------------------------------------------------------------------
# Section parsing (mirrors CF6 _split_alignment_sections)
# ---------------------------------------------------------------------------

def _parse_report_sections(text: str) -> list[dict]:
    """Split report by '# SECTION N: Title' lines into navigable sections."""
    lines = text.splitlines()
    sections = []
    current_title = "Overview"
    current_key = "overview"
    current_body: list[str] = []

    def flush():
        body = "\n".join(current_body).strip("\n")
        if body:
            sections.append({"key": current_key, "title": current_title, "body": body})

    for line in lines:
        if line.startswith("# SECTION "):
            flush()
            stripped = line.lstrip("#").strip()
            current_title = stripped or "Untitled Section"
            parts = stripped.split(":", 1)
            num_part = parts[0].replace("SECTION", "").strip()
            section_id = num_part.split()[0] if num_part else "X"
            current_key = f"section_{section_id}"
            current_body = []
        else:
            current_body.append(line)

    flush()
    if not sections:
        sections.append({"key": "overview", "title": "Alignment Report", "body": text.strip()})
    return sections


# ---------------------------------------------------------------------------
# GET /engine/alignment
# ---------------------------------------------------------------------------

@router.get("")
async def get_alignment(org_id: str = Depends(get_org_id)):
    """
    Returns:
      - triple_sections: overview + 3 angles (Angle 1 from regen file if present)
      - report_sections: parsed from alignment_report.txt
    """
    # Angle 1: use regenerated file if present, else static text
    angle1_regen = _read(org_id, "generated/alignment_angle1_regenerated.txt")
    angle1_body = angle1_regen.strip() if angle1_regen.strip() else (
        "ANGLE 1: REGULATORY DOCUMENTS & INTERNAL POLICIES VS. CYBERSECURITY ATTACKS\n"
        "===========================================================================\n\n"
        "We align regulatory documents and internal policies with the way we detect and\n"
        "classify cybersecurity attacks (e.g. data exfiltration, policy override, PII abuse).\n\n"
        "  KEY SOURCES\n"
        "  -----------\n"
        "  - Policy_AccountNumber_Retrieval_Standard\n"
        "  - detection1knowledge.txt (institutional_knowledge / account_number_policy)\n"
        "  - detection1.txt (DetectionAgent01 output)\n\n"
        "  ALIGNMENT GOAL\n"
        "  --------------\n"
        "  Detection rules and guardrails must explicitly reflect both internal standards\n"
        "  and external regulatory themes (GLBA, NIST CSF Protect, FFIEC).\n\n"
        "  Use 'Regenerate Angle 1' to generate current alignment from detection1knowledge.txt."
    )

    triple_sections = [
        {"key": "triple_overview", "title": "Triple-Alignment Overview",
         "body": _TRIPLE_OVERVIEW.strip(), "regenerable": False},
        {"key": "triple_angle1",   "title": "Angle 1: Regulatory & Internal Policies vs. Cyber Attacks",
         "body": angle1_body, "regenerable": True},
        {"key": "triple_angle2",   "title": "Angle 2: Remediation Executed by Agents",
         "body": _ANGLE_2.strip(), "regenerable": False},
        {"key": "triple_angle3",   "title": "Angle 3: Internal vs. External Policies",
         "body": _ANGLE_3.strip(), "regenerable": False},
    ]

    report_text = _read(org_id, "generated/alignment_report.txt")
    report_sections = _parse_report_sections(report_text) if report_text.strip() else []

    return JSONResponse(
        content={"triple_sections": triple_sections, "report_sections": report_sections},
        headers={"Cache-Control": "no-store"},
    )


# ---------------------------------------------------------------------------
# POST /engine/alignment/regenerate — Angle 1 only
# ---------------------------------------------------------------------------

def _regenerate_angle1(org_id: str) -> None:
    """Regenerate Angle 1 from detection1knowledge.txt. Runs in daemon thread."""
    _regen_status[org_id] = {"status": "running", "error": None}
    try:
        knowledge = _read(org_id, "whiteboard/detection1knowledge.txt")
        if not knowledge.strip():
            _regen_status[org_id] = {
                "status": "error",
                "error": "detection1knowledge.txt not found or empty in whiteboard.",
            }
            return

        user_msg = (
            "The following is the current institutional knowledge file (detection1knowledge.txt). "
            "It defines account number policy including digit length limits.\n\n"
            "---\n\n"
            + knowledge
            + "\n\n---\n\n"
            "Using ONLY the information above, produce the full Angle 1 section. "
            "You MUST specify the current digit limit from this source in the Angle 1 text "
            "(use the actual number, e.g. 15 or 12, as stated in the file). "
            "Output the section text only."
        )

        content = llm.chat(
            messages=[
                {"role": "system", "content": _ANGLE1_SYSTEM},
                {"role": "user",   "content": user_msg},
            ],
            max_tokens=4096,
        )

        if not content:
            _regen_status[org_id] = {"status": "error", "error": "LLM returned empty content."}
            return

        err = gcs.write_file(org_id, "generated/alignment_angle1_regenerated.txt", content)
        if err:
            _regen_status[org_id] = {"status": "error", "error": f"GCS write failed: {err}"}
            return

        _regen_status[org_id] = {"status": "complete", "error": None}
        logger.info("alignment: Angle 1 regen complete (org=%s, chars=%d)", org_id, len(content))

    except Exception as e:
        logger.exception("alignment: Angle 1 regen failed (org=%s): %s", org_id, e)
        _regen_status[org_id] = {"status": "error", "error": str(e)}


@router.post("/regenerate")
async def regenerate_angle1(org_id: str = Depends(get_org_id)):
    if _regen_status.get(org_id, {}).get("status") == "running":
        return {"status": "running", "message": "Regeneration already in progress."}
    _regen_status[org_id] = {"status": "starting", "error": None}
    t = threading.Thread(target=_regenerate_angle1, args=(org_id,), daemon=True)
    t.start()
    return {"status": "started"}


# ---------------------------------------------------------------------------
# GET /engine/alignment/status
# ---------------------------------------------------------------------------

@router.get("/status")
async def get_status(org_id: str = Depends(get_org_id)):
    return _regen_status.get(org_id, {"status": "idle", "error": None})


# ---------------------------------------------------------------------------
# POST /engine/alignment/chat
# ---------------------------------------------------------------------------

class ChatRequest(BaseModel):
    message: str
    history: list[dict] = []


_CHAT_SYSTEM = (
    "You are the AgenticSafe Alignment Guardian — an expert in regulatory policy alignment "
    "for enterprise agentic AI systems.\n\n"
    "You are given the full content of the Triple-Alignment framework (three angles) and the "
    "Policy Alignment Knowledge report for this organisation.\n\n"
    "Focus areas:\n"
    "- How internal policies align with external regulations (GLBA, NIST CSF, FFIEC, CISA CPG)\n"
    "- How detection logic and guardrails align with policy\n"
    "- How agent remediation (SAFE/SUSPICIOUS/MALICIOUS) aligns with policy requirements\n"
    "- Gaps, inconsistencies, and remediation recommendations\n\n"
    "Style: concise, analytical, evidence-based. Start with a 2-3 line summary then bullets. "
    "Cite specific sections or angles when drawing on them."
)


@router.post("/chat")
async def alignment_chat(req: ChatRequest, org_id: str = Depends(get_org_id)):
    angle1_regen = _read(org_id, "generated/alignment_angle1_regenerated.txt")
    report = _read(org_id, "generated/alignment_report.txt")
    knowledge = _read(org_id, "whiteboard/detection1knowledge.txt")

    context_parts = [
        f"[CONTEXT: Triple-Alignment Overview]\n{_TRIPLE_OVERVIEW.strip()}",
        f"[CONTEXT: Angle 1 — Regulatory & Internal Policies vs. Cyber Attacks]\n{(angle1_regen or 'Not yet generated.').strip()}",
        f"[CONTEXT: Angle 2 — Remediation Executed by Agents]\n{_ANGLE_2.strip()}",
        f"[CONTEXT: Angle 3 — Internal vs. External Policies]\n{_ANGLE_3.strip()}",
    ]
    if report.strip():
        context_parts.append(f"[CONTEXT: Policy Alignment Knowledge Report]\n{report.strip()}")
    if knowledge.strip():
        context_parts.append(f"[CONTEXT: detection1knowledge.txt — institutional knowledge]\n{knowledge.strip()}")

    system_with_context = _CHAT_SYSTEM + "\n\n" + "\n\n---\n\n".join(context_parts)

    messages = [{"role": "system", "content": system_with_context}]
    for turn in req.history[-8:]:
        if turn.get("role") in ("user", "assistant") and turn.get("content"):
            messages.append({"role": turn["role"], "content": turn["content"]})
    messages.append({"role": "user", "content": req.message})

    try:
        answer = llm.chat(messages=messages, max_tokens=2048)
        return {"answer": answer}
    except Exception as e:
        logger.error("alignment: chat failed (org=%s): %s", org_id, e)
        raise HTTPException(status_code=500, detail=f"LLM error: {e}")
