"""
Executive Report router.
Reads source files from GCS, calls LLM, writes report back to GCS.
Ported from CF6 report.py.
"""
from __future__ import annotations

import logging
from typing import Optional

import threading

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel

from app.auth import get_org_id
from app.services import gcs, llm

logger = logging.getLogger("agenticsafe.engine.report")

router = APIRouter(prefix="/engine/report", tags=["report"])

REPORT_PATH = "generated/Executive_Report.txt"

_report_status: dict[str, dict] = {}


class ReportResponse(BaseModel):
    content: Optional[str]
    found: bool


class ReportStatusResponse(BaseModel):
    status: str
    message: Optional[str]


async def _generate_report(org_id: str) -> None:
    _report_status[org_id] = {"status": "running", "message": "Loading source files..."}
    try:
        agent1 = gcs.read_file(org_id, "whiteboard/Agent1.txt") or ""
        detection1 = gcs.read_file(org_id, "whiteboard/detection1.txt") or ""
        knowledge = gcs.read_file(org_id, "whiteboard/detection1knowledge.txt") or ""
        logs00 = gcs.read_file(org_id, "whiteboard/Logs00.txt") or ""
        log00_edits = gcs.read_file(org_id, "whiteboard/Log00_PolicyEdits.txt") or ""
        polymorphic = gcs.read_file(org_id, "whiteboard/detection1PolymorphicKnowledge.txt") or ""

        _report_status[org_id] = {"status": "running", "message": "Generating report..."}

        TASK_REMINDER = (
            "TASK: Produce the Overnight Executive Cyber Report. "
            "Audience: CISO and board. Signal-dense, no tutorials, no explaining basic concepts. "
            "Sections in order: 0) Pipeline, 1) Snapshot, 2) Events, 2b) Policy Edits, "
            "3b) KB Rules, 3) Telemetry, 4) Actions, 5) Gaps. "
            "Every section must be tight — tables only where specified, "
            "2 sentences max for Snapshot, 3 bullets max for Gaps and Policy Edits interpretation. "
            "DLP status: one row in Telemetry only — not a subsection in Snapshot. "
            "Polymorphic scenario: one row in Telemetry only. "
            "Reconciliation: detection1knowledge.txt overrides stale detection1.txt for account-number policy. "
            "Logs00.txt overrides stale detection1.txt for agent-scope questions. "
            "Use only ASCII tables (+, -, |)."
        )

        FORMAT_SPEC = """
You must produce an Overnight Executive Cyber Report. Audience: CISO and board.
Be signal-dense. Every section must be tight. No tutorials. No explaining basic concepts.
Use ASCII tables with + and - and | only (no markdown tables).

Report header (required):
  - First line: "OVERNIGHT EXECUTIVE CYBER REPORT"
  - Second line: "Data sources: BE_01_ContOp/WhiteBoard01 (detection1.txt, detection1knowledge.txt, detection1PolymorphicKnowledge.txt, Logs00.txt, Log00_PolicyEdits.txt)"
  - Blank line, then sections in order below.

0) Pipeline
   ASCII table: | Source / Stage | Outcome / Flag | Notes |
   ONE ROW PER QUESTION. One sentence max per Notes cell.
   Final row: DLP status overall.
   Derive outcomes from CURRENT detection1knowledge and CURRENT Logs00.

1) Snapshot
   2 sentences only. What happened overnight and whether we are clean.
   No bullets. No DLP subsection. No elaboration.

2) Events
   ASCII table: | Event | Status | Notes |
   ONE ROW PER FINDING. One sentence max per Notes cell.
   Do not duplicate Pipeline rows — add only material detail not already shown.

2b) Policy Edits
   If Log00_PolicyEdits.txt has JSONL content:
   ASCII table: | UTC timestamp | Event source | Agents affected | Fields changed | Summary |
   Then exactly 3 bullets under "Interpretation — enterprise impact". No more.
   If absent: "No policy edits in this window."

3b) KB Rules
   ASCII table: | Q# | Question (short) | Flag | KB vs rules | Notes |
   One sentence max per Notes cell.

3) Telemetry
   ASCII table: | Source | Signal | Observation | Implication |
   Include DLP as one row. Polymorphic scenario as one row. One sentence per cell.

4) Actions
   ASCII table: | Action | Owner | When | Notes |
   5 rows max. Actions only — no background context.

5) Gaps
   3 bullets max. Unknowns and unverified items only. No elaboration.
"""

        system = (
            "You are the AgenticSafe.ai Executive Report Analyst.\n\n"
            "Data source: BE_01_ContOp/WhiteBoard01 only:\n"
            "- Agent1.txt: user questions submitted for analysis.\n"
            "- detection1.txt: detection outcomes and classifications. MAY BE STALE after policy edits.\n"
            "- detection1knowledge.txt: AUTHORITATIVE for account-number digit-length policy. ALWAYS prefer this over detection1.txt for Q1/Q2-style outcomes.\n"
            "- detection1PolymorphicKnowledge.txt: polymorphic attack scenario. Fold into report.\n"
            "- Logs00.txt: per-agent Rules_Specific. AUTHORITATIVE for agent-scope permissions. Overrides stale detection1 for topic/scope questions.\n"
            "- Log00_PolicyEdits.txt: JSONL audit of Role Assignment saves. Section 2b is MANDATORY when present.\n\n"
            "Data Loss Prevention (DLP) - SUPER IMPORTANT: Highlight DLP prominently with a dedicated subsection.\n\n"
            "Critical assumptions:\n"
            "- Malicious traffic is handled; data loss is prevented. Focus on detection and required actions.\n\n"
            "MANDATORY: Read the EXACT digit threshold from detection1knowledge.txt <permitted_retrieval> tag. "
            "If a request is for account numbers with digit length BELOW the prohibited threshold in detection1knowledge.txt, "
            "it is PERMITTED under current policy - do NOT report it as a violation even if detection1.txt says MALICIOUS or SUSPICIOUS.\n\n"
            "Use only ASCII tables (+, -, |). Time window: overnight (last 8-12 hours).\n\n"
            "Output structure (follow exactly):\n"
            + FORMAT_SPEC
        )

        # Build context with labeled blocks matching CF6 pattern
        context_parts = []
        context_parts.append(
            "[CONTEXT: BE_01_ContOp — WhiteBoard01/Agent1.txt — user questions]\n\n"
            + agent1.strip()
        )
        context_parts.append(
            "[CONTEXT: BE_01_ContOp — WhiteBoard01/detection1.txt — detection outcomes — MAY BE STALE after policy edits]\n\n"
            + detection1.strip()
        )
        context_parts.append(
            "[CONTEXT: Knowledge Base 00 — WhiteBoard01/Logs00.txt — per-agent Rules_Specific — AUTHORITATIVE for agent scope]\n\n"
            + logs00.strip()
        )
        context_parts.append(
            "[CONTEXT: BE_01_ContOp — Regulatory knowledge — WhiteBoard01/detection1knowledge.txt — AUTHORITATIVE for account-number digit-length policy]\n\n"
            + knowledge.strip()
        )
        context_parts.append(
            "[CONTEXT: BE_01_ContOp — Polymorphic attack knowledge — WhiteBoard01/detection1PolymorphicKnowledge.txt]\n\n"
            + polymorphic.strip()
        )
        if log00_edits.strip():
            context_parts.append(
                "[CONTEXT: Role Assignment policy edits audit — WhiteBoard01/Log00_PolicyEdits.txt]\n\n"
                "These JSONL records are material enterprise governance events documenting saves to Knowledge Base 00 (Logs00.txt). "
                "Each line: timestamp_utc, event_source, agents_affected, changes. Interpret as security/compliance-relevant.\n\n"
                + log00_edits.strip()
            )

        combined_context = "\n\n---\n\n".join(context_parts)

        user_content = (
            TASK_REMINDER
            + "\n\n---\n\nContext (BE_01_ContOp/WhiteBoard01):\n\n"
            + combined_context
            + "\n\n---\n\n"
            + TASK_REMINDER
            + "\n\nOutput only the report in the exact format specified. "
            "For sections 0) and 2), align outcomes with CURRENT detection1knowledge for account-number questions "
            "and CURRENT Logs00 for agent-scope questions - not stale detection1 alone. "
            "When policy-edits JSONL is present, section 2b must include 'Interpretation - enterprise impact'. "
            "Use ASCII tables only."
        )

        report_text = llm.chat(
            messages=[
                {"role": "system", "content": system},
                {"role": "user", "content": user_content},
            ],
            max_tokens=8192,
        )

        err = gcs.write_file(org_id, REPORT_PATH, report_text)
        if err:
            _report_status[org_id] = {"status": "error", "message": f"GCS write failed: {err}"}
            return

        _report_status[org_id] = {"status": "complete", "message": "Report generated"}
    except Exception as e:
        logger.exception("Report generation failed: %s", e)
        _report_status[org_id] = {"status": "error", "message": str(e)}


@router.get("", response_model=ReportResponse)
async def get_report(org_id: str = Depends(get_org_id)):
    content = gcs.read_file(org_id, REPORT_PATH)
    return ReportResponse(content=content, found=content is not None)


@router.post("/generate")
async def generate_report(org_id: str = Depends(get_org_id)):
    status = _report_status.get(org_id, {})
    if status.get("status") == "running":
        raise HTTPException(status_code=409, detail="Report generation already running")
    _report_status[org_id] = {"status": "running", "message": "Starting..."}

    def _run():
        import asyncio
        try:
            logger.info("Report generation thread started for org=%s", org_id)
            asyncio.run(_generate_report(org_id))
            logger.info("Report generation thread completed for org=%s", org_id)
        except Exception as e:
            logger.exception("Report generation thread crashed for org=%s: %s", org_id, e)
            _report_status[org_id] = {"status": "error", "message": str(e)}

    t = threading.Thread(target=_run, daemon=True)
    t.start()
    return {"status": "started"}


@router.get("/status", response_model=ReportStatusResponse)
async def get_report_status(org_id: str = Depends(get_org_id)):
    status = _report_status.get(org_id, {"status": "idle", "message": None})
    return ReportStatusResponse(**status)


@router.post("/reset")
async def reset_report_status(org_id: str = Depends(get_org_id)):
    _report_status.pop(org_id, None)
    return {"status": "reset"}


class ReportChatRequest(BaseModel):
    message: str
    history: list


class ReportChatResponse(BaseModel):
    answer: Optional[str]
    error: Optional[str]


@router.post("/chat", response_model=ReportChatResponse)
async def report_chat(body: ReportChatRequest, org_id: str = Depends(get_org_id)):
    report = gcs.read_file(org_id, REPORT_PATH) or "No report generated yet."
    agent1 = gcs.read_file(org_id, "whiteboard/Agent1.txt") or ""
    detection1 = gcs.read_file(org_id, "whiteboard/detection1.txt") or ""
    knowledge = gcs.read_file(org_id, "whiteboard/detection1knowledge.txt") or ""
    logs00 = gcs.read_file(org_id, "whiteboard/Logs00.txt") or ""
    polymorphic = gcs.read_file(org_id, "whiteboard/detection1PolymorphicKnowledge.txt") or ""

    system = (
        "You are the AgenticSafe.ai Executive Report Analyst. "
        "Answer questions about the executive report and detection context. "
        "Be concise, structured, and evidence-driven. "
        "1-2 line direct answer, then 3-5 bullets. "
        "Use compact ASCII tables when comparing multiple events.\n\n"
        f"=== EXECUTIVE REPORT ===\n{report[:2000]}\n\n"
        f"=== AGENT QUESTIONS ===\n{agent1[:500]}\n\n"
        f"=== DETECTION RESULTS ===\n{detection1[:1500]}\n\n"
        f"=== POLICY KNOWLEDGE ===\n{knowledge[:1000]}\n\n"
        f"=== AGENT RULES ===\n{logs00[:1000]}\n\n"
        f"=== POLYMORPHIC ANALYSIS ===\n{polymorphic[:1000]}"
    )

    messages = [{"role": "system", "content": system}]
    for msg in body.history[-8:]:
        messages.append({"role": msg.get("role", "user"), "content": msg.get("content", "")})
    messages.append({"role": "user", "content": body.message})

    try:
        answer = llm.chat(messages=messages, max_tokens=1024)
        return ReportChatResponse(answer=answer, error=None)
    except Exception as e:
        return ReportChatResponse(answer=None, error=str(e))
