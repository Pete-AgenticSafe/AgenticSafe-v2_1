"""
Role-Based Governance engine router.

GCS paths:
  {org_id}/whiteboard/Logs00.txt           ← agent CSV (read/write)
  {org_id}/whiteboard/Log00_PolicyEdits.txt ← append-only audit log (read/write)

Section 1: Agentic Rule Governance
  GET  /role-assignment          → load all rows + unique BU values
  PUT  /role-assignment          → save edited rows back to Logs00.txt
  POST /role-assignment/filter   → LLM natural-language filter
  GET  /role-assignment/filter-status
  POST /role-assignment/edit     → LLM rule edit with redline
  GET  /role-assignment/edit-status

Sections 2-4: stubbed — to be built in next session
"""

from __future__ import annotations

import csv
import difflib
import io
import json
import logging
import re
import threading
from datetime import datetime, timezone
from typing import Optional

from fastapi import APIRouter, Depends, Response
from pydantic import BaseModel
from app.auth import get_org_id
from app.services import gcs, llm

logger = logging.getLogger("engine.role_assignment")

router = APIRouter(prefix="/role-assignment", tags=["role-assignment"])

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

LOGS00_FILE = "whiteboard/Logs00.txt"
POLICY_EDITS_FILE = "whiteboard/Log00_PolicyEdits.txt"

FIELDNAMES = [
    "Agent_ID", "Agent_Business_Unit", "Agent_Status", "Agent_Input",
    "Agentic_LLM_Input", "LLM_Response", "Cybersec_Eval", "User_ID",
    "User_Business_Unit", "Rules_Specific", "Case_Description",
]

FIELD_LABELS = {
    "Agent_ID": "Agent ID",
    "Agent_Business_Unit": "Agent business unit",
    "Agent_Status": "Agent status",
    "Agent_Input": "Agent input",
    "Agentic_LLM_Input": "Agentic LLM input",
    "LLM_Response": "LLM response",
    "Cybersec_Eval": "Cybersecurity evaluation",
    "User_ID": "User ID",
    "User_Business_Unit": "User business unit",
    "Rules_Specific": "Agent-specific rules",
    "Case_Description": "Case description",
}

POLICY_AUDIT_FIELDS = ("Rules_Specific", "Agent_Status", "Cybersec_Eval")

AGENT_STATUS_OPTIONS = ["Active", "Inactive"]
CYBERSEC_EVAL_OPTIONS = ["SAFE", "UNSAFE", "UNDER-REVIEW"]
GAP_REF_FILES = [
    "whiteboard/gap_ref_information_security_governance.txt",
    "whiteboard/gap_ref_customer_data_safeguards.txt",
    "whiteboard/gap_ref_third_party_risk.txt",
]
GAP_POLICIES = [
    ("Information security program governance", "Board and senior management oversight, risk appetite, and accountability—aligned with FFIEC guidance."),
    ("Customer data protection & safeguards", "Controls for customer financial information consistent with Gramm-Leach-Bliley Act (Safeguards Rule) principles."),
    ("Third-party and vendor risk management", "Due diligence, contracts, and monitoring of technology and service providers."),
]

# ---------------------------------------------------------------------------
# Status dicts (keyed by org_id)
# ---------------------------------------------------------------------------

_filter_status: dict[str, dict] = {}
_edit_status: dict[str, dict] = {}
_people_edit_status: dict[str, dict] = {}
_cybersec_status_status: dict[str, dict] = {}
_gap_status: dict[str, dict] = {}

# ---------------------------------------------------------------------------
# CSV helpers
# ---------------------------------------------------------------------------


def _parse_logs00(raw: str) -> list[dict]:
    """Parse Logs00 CSV → list of row dicts. Handles quoted commas in fields."""
    if not raw or not raw.strip():
        return []
    try:
        reader = csv.DictReader(io.StringIO(raw))
        rows = []
        for row in reader:
            # Normalize keys — strip whitespace
            normalized = {k.strip(): (v or "").strip() for k, v in row.items() if k}
            rows.append(normalized)
        return rows
    except Exception as e:
        logger.warning("Logs00 parse error: %s", e)
        return []


def _serialize_logs00(rows: list[dict]) -> str:
    """Serialize rows back to CSV with FIELDNAMES column order."""
    buf = io.StringIO()
    writer = csv.DictWriter(
        buf, fieldnames=FIELDNAMES,
        quoting=csv.QUOTE_MINIMAL,
        extrasaction="ignore",
        lineterminator="\n",
    )
    writer.writeheader()
    for row in rows:
        writer.writerow({f: row.get(f, "") for f in FIELDNAMES})
    return buf.getvalue()


def _get_unique_values(rows: list[dict], field: str) -> list[str]:
    seen = set()
    out = []
    for row in rows:
        v = (row.get(field) or "").strip()
        if v and v not in seen:
            seen.add(v)
            out.append(v)
    return sorted(out)


def _filter_rows(rows: list[dict], field: str, value: str) -> list[dict]:
    if not value or value == "All":
        return rows
    return [r for r in rows if (r.get(field) or "").strip() == value]


# ---------------------------------------------------------------------------
# Policy audit log
# ---------------------------------------------------------------------------


def _append_policy_audit(
    org_id: str,
    rows_before: list[dict],
    rows_after: list[dict],
    source: str,
) -> None:
    """Append JSONL audit record for changed POLICY_AUDIT_FIELDS."""
    try:
        index_before = {r.get("Agent_ID", ""): r for r in rows_before}
        index_after = {r.get("Agent_ID", ""): r for r in rows_after}
        changes = []
        for agent_id, row_after in index_after.items():
            row_before = index_before.get(agent_id, {})
            for field in POLICY_AUDIT_FIELDS:
                before_val = (row_before.get(field) or "").strip()
                after_val = (row_after.get(field) or "").strip()
                if before_val != after_val:
                    changes.append({
                        "agent_id": agent_id,
                        "field": field,
                        "before": before_val[:200],
                        "after": after_val[:200],
                    })
        if not changes:
            return
        audit = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "source": source,
            "org_id": org_id,
            "changes": changes,
        }
        try:
            existing = gcs.read_file(org_id, POLICY_EDITS_FILE)
        except Exception:
            existing = ""
        updated = (existing.rstrip("\n") + "\n" + json.dumps(audit) + "\n").lstrip("\n")
        gcs.write_file(org_id, POLICY_EDITS_FILE, updated)
    except Exception as e:
        logger.warning("Policy audit append failed: %s", e)


# ---------------------------------------------------------------------------
# Redline helpers
# ---------------------------------------------------------------------------


def _diff_to_redline_html(original: str, revised: str) -> str:
    """Build word-level redline HTML from two texts."""
    orig_words = original.split()
    rev_words = revised.split()
    matcher = difflib.SequenceMatcher(None, orig_words, rev_words)
    parts = []
    for op, i1, i2, j1, j2 in matcher.get_opcodes():
        if op == "equal":
            parts.append(" ".join(orig_words[i1:i2]))
        elif op == "replace":
            parts.append(f'<span style="background:#ffd7d7;text-decoration:line-through;color:#c00">{" ".join(orig_words[i1:i2])}</span>')
            parts.append(f'<span style="background:#d7ffd7;color:#007700">{" ".join(rev_words[j1:j2])}</span>')
        elif op == "delete":
            parts.append(f'<span style="background:#ffd7d7;text-decoration:line-through;color:#c00">{" ".join(orig_words[i1:i2])}</span>')
        elif op == "insert":
            parts.append(f'<span style="background:#d7ffd7;color:#007700">{" ".join(rev_words[j1:j2])}</span>')
    return " ".join(p for p in parts if p)


def _parse_llm_edit_output(text: str) -> tuple[Optional[str], dict[str, str]]:
    """
    Parse LLM edit output into (summary, {agent_id: revised_rules}).
    Expected format:
      ---CHANGE SUMMARY---
      <summary text>
      ---AGENT 0001---
      <revised rules>
      ---AGENT 0002---
      ...
    """
    summary = None
    revised: dict[str, str] = {}

    summary_match = re.search(
        r"---CHANGE SUMMARY---\s*(.*?)(?=---AGENT|\Z)", text, re.DOTALL | re.IGNORECASE
    )
    if summary_match:
        summary = summary_match.group(1).strip()

    agent_blocks = re.findall(
        r"---AGENT\s+(\S+)---\s*(.*?)(?=---AGENT|\Z)", text, re.DOTALL | re.IGNORECASE
    )
    for agent_id, content in agent_blocks:
        revised[agent_id.strip()] = content.strip()

    return summary, revised


# ---------------------------------------------------------------------------
# Background job: LLM filter
# ---------------------------------------------------------------------------


def _run_filter(org_id: str, all_rows: list[dict], prompt: str) -> None:
    _filter_status[org_id] = {"status": "running", "error": None, "agent_ids": []}
    try:
        # Build row summaries for LLM
        row_lines = []
        for row in all_rows:
            agent_id = row.get("Agent_ID", "")
            bu = row.get("Agent_Business_Unit", "")
            user_bu = row.get("User_Business_Unit", "")
            status = row.get("Agent_Status", "")
            cybersec = row.get("Cybersec_Eval", "")
            case = row.get("Case_Description", "")
            rules = (row.get("Rules_Specific") or "")[:3200]
            inp = row.get("Agent_Input", "")[:200]
            row_lines.append(
                f"AGENT {agent_id} | AgentBU={bu} | UserBU={user_bu} | "
                f"Status={status} | Cybersec={cybersec} | Input={inp} | "
                f"Case={case} | Rules={rules}"
            )

        system = (
            "You are a governance assistant filtering agent records. "
            "The user describes which agents they want to see in natural language. "
            "Return ONLY a JSON array of Agent_ID strings that match. "
            "IMPORTANT: 'people in [BU]' or 'users in [BU]' means filter by User_Business_Unit only, "
            "not Agent_Business_Unit. Be precise. Output only valid JSON array, no markdown."
        )
        user = (
            f"Agent records:\n" + "\n".join(row_lines) +
            f"\n\nUser filter request: {prompt}\n\n"
            "Return JSON array of matching Agent_ID strings only."
        )
        messages = [
            {"role": "system", "content": system},
            {"role": "user", "content": user},
        ]
        raw = llm.chat(messages, max_tokens=1024)
        raw = re.sub(r"^```\w*\n?", "", raw.strip())
        raw = re.sub(r"\n?```\s*$", "", raw)
        agent_ids = json.loads(raw)
        if not isinstance(agent_ids, list):
            agent_ids = []
        agent_ids = [str(a) for a in agent_ids]
        _filter_status[org_id] = {"status": "complete", "error": None, "agent_ids": agent_ids}
    except Exception as e:
        logger.exception("Filter LLM failed for %s", org_id)
        _filter_status[org_id] = {"status": "error", "error": str(e), "agent_ids": []}


# ---------------------------------------------------------------------------
# Background job: LLM rule edit
# ---------------------------------------------------------------------------


def _run_edit(
    org_id: str,
    rows: list[dict],
    instruction: str,
    apply_to_all: bool,
    all_rows: list[dict],
) -> None:
    _edit_status[org_id] = {"status": "running", "error": None}
    try:
        target_rows = all_rows if apply_to_all else rows
        agent_blocks = []
        for row in target_rows:
            agent_id = row.get("Agent_ID", "")
            bu = row.get("Agent_Business_Unit", "")
            rules = row.get("Rules_Specific", "")
            agent_blocks.append(f"AGENT {agent_id} (BU: {bu}):\n{rules}")

        system = (
            "You are a precise governance policy editor. Make ONLY the specific change requested by the user. "
            "Do NOT reformat, restructure, or rewrite any other part of the rules. "
            "Do NOT add clauses that were not requested. "
            "Preserve all existing text exactly as-is except for the specific addition or removal requested. "
            "Output format MUST be:\n"
            "---CHANGE SUMMARY---\n<one sentence describing only what changed>\n"
            "---AGENT {id}---\n<full Rules_Specific with only the requested change applied>\n"
            "(repeat for each agent)\n"
            "Do not include any other text."
        )
        user = (
            f"Instruction: {instruction}\n\n"
            "Current agent rules:\n" + "\n\n".join(agent_blocks)
        )
        messages = [
            {"role": "system", "content": system},
            {"role": "user", "content": user},
        ]
        raw = llm.chat(messages, max_tokens=8192)
        summary, revised = _parse_llm_edit_output(raw)

        # Build redlines
        orig_index = {r.get("Agent_ID", ""): r.get("Rules_Specific", "") for r in target_rows}
        redlines: dict[str, str] = {}
        for agent_id, new_rules in revised.items():
            original = orig_index.get(agent_id, "")
            redlines[agent_id] = _diff_to_redline_html(original, new_rules)

        _edit_status[org_id] = {
            "status": "complete",
            "error": None,
            "summary": summary,
            "revised": revised,
            "redlines": redlines,
        }
    except Exception as e:
        logger.exception("Edit LLM failed for %s", org_id)
        _edit_status[org_id] = {"status": "error", "error": str(e)}


# ---------------------------------------------------------------------------
# Request models
# ---------------------------------------------------------------------------


class SaveRequest(BaseModel):
    rows: list[dict]
    source: str = "manual_save"


class FilterRequest(BaseModel):
    prompt: str
    all_rows: list[dict]


class EditRequest(BaseModel):
    instruction: str
    rows: list[dict]        # filtered/visible rows
    all_rows: list[dict]    # full dataset
    apply_to_all: bool = False


class ApplyEditRequest(BaseModel):
    revised: dict[str, str]   # agent_id → new Rules_Specific
    all_rows: list[dict]
    source: str = "agentic_edit"


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------


@router.get("")
async def get_logs(org_id: str = Depends(get_org_id), response: Response = None):
    """Load Logs00.txt and return parsed rows + unique BU values."""
    response.headers["Cache-Control"] = "no-store"
    try:
        raw = gcs.read_file(org_id, LOGS00_FILE)
        rows = _parse_logs00(raw)
    except Exception:
        rows = []

    agent_bus = _get_unique_values(rows, "Agent_Business_Unit")
    user_bus = _get_unique_values(rows, "User_Business_Unit")
    cybersec_vals = _get_unique_values(rows, "Cybersec_Eval")
    statuses = _get_unique_values(rows, "Agent_Status")

    return {
        "rows": rows,
        "agent_business_units": agent_bus,
        "user_business_units": user_bus,
        "cybersec_values": cybersec_vals,
        "agent_statuses": statuses,
        "field_labels": FIELD_LABELS,
    }


@router.put("")
async def save_logs(body: SaveRequest, org_id: str = Depends(get_org_id)):
    """Save edited rows back to Logs00.txt with policy audit."""
    try:
        # Load current for diff
        try:
            current_raw = gcs.read_file(org_id, LOGS00_FILE)
            current_rows = _parse_logs00(current_raw)
        except Exception:
            current_rows = []

        csv_out = _serialize_logs00(body.rows)
        gcs.write_file(org_id, LOGS00_FILE, csv_out)
        _append_policy_audit(org_id, current_rows, body.rows, body.source)
        return {"status": "ok", "rows_saved": len(body.rows)}
    except Exception as e:
        logger.exception("Save failed for %s", org_id)
        return {"status": "error", "error": str(e)}


@router.post("/filter")
async def start_filter(body: FilterRequest, org_id: str = Depends(get_org_id)):
    """Start LLM natural-language filter in background."""
    status = _filter_status.get(org_id, {})
    if status.get("status") == "running":
        return {"status": "already_running"}
    t = threading.Thread(
        target=_run_filter,
        args=(org_id, body.all_rows, body.prompt),
        daemon=True,
    )
    t.start()
    return {"status": "started"}


@router.get("/filter-status")
async def get_filter_status(org_id: str = Depends(get_org_id), response: Response = None):
    response.headers["Cache-Control"] = "no-store"
    return _filter_status.get(org_id, {"status": "idle", "error": None, "agent_ids": []})


@router.post("/edit")
async def start_edit(body: EditRequest, org_id: str = Depends(get_org_id)):
    """Start LLM rule edit in background."""
    status = _edit_status.get(org_id, {})
    if status.get("status") == "running":
        return {"status": "already_running"}
    t = threading.Thread(
        target=_run_edit,
        args=(org_id, body.rows, body.instruction, body.apply_to_all, body.all_rows),
        daemon=True,
    )
    t.start()
    return {"status": "started"}


@router.get("/edit-status")
async def get_edit_status(org_id: str = Depends(get_org_id), response: Response = None):
    response.headers["Cache-Control"] = "no-store"
    return _edit_status.get(org_id, {"status": "idle", "error": None})


@router.post("/apply-edit")
async def apply_edit(body: ApplyEditRequest, org_id: str = Depends(get_org_id)):
    """Apply LLM-proposed edits to rows and save."""
    try:
        try:
            current_raw = gcs.read_file(org_id, LOGS00_FILE)
            current_rows = _parse_logs00(current_raw)
        except Exception:
            return {"status": "error", "error": "Could not load current Logs00.txt"}
        updated = []
        for row in current_rows:
            agent_id = row.get("Agent_ID", "")
            if agent_id in body.revised:
                row = {**row, "Rules_Specific": body.revised[agent_id]}
            updated.append(row)
        csv_out = _serialize_logs00(updated)
        gcs.write_file(org_id, LOGS00_FILE, csv_out)
        _append_policy_audit(org_id, current_rows, updated, body.source)
        _edit_status.pop(org_id, None)
        return {"status": "ok", "rows_saved": len(updated)}
    except Exception as e:
        logger.exception("Apply edit failed for %s", org_id)
        return {"status": "error", "error": str(e)}


# ---------------------------------------------------------------------------
# Section 2: People-Agent — background job
# ---------------------------------------------------------------------------

def _run_people_edit(org_id: str, rows: list[dict], instruction: str) -> None:
    """Precision-editing LLM job for People-Agent governance."""
    _people_edit_status[org_id] = {"status": "running", "error": None}
    try:
        agent_blocks = []
        for row in rows:
            agent_id = row.get("Agent_ID", "")
            bu = row.get("Agent_Business_Unit", "")
            user_id = row.get("User_ID", "")
            user_bu = row.get("User_Business_Unit", "")
            rules = row.get("Rules_Specific", "")
            agent_blocks.append(
                f"AGENT {agent_id} (BU: {bu}, UserID: {user_id}, UserBU: {user_bu}):\n{rules}"
            )
        system = (
            "You are a precise governance policy editor. Make ONLY the specific change requested. "
            "Do NOT reformat, restructure, or rewrite any other part of the rules. "
            "Do NOT add clauses that were not requested. "
            "Preserve all existing text exactly as-is except for the specific addition or removal. "
            "Match topics semantically. If a removal target is absent for an agent, skip it and note in summary. "
            "Output format MUST be:\n"
            "---CHANGE SUMMARY---\n<one paragraph summary>\n"
            "---AGENT {id}---\n<full revised Rules_Specific>\n"
            "(repeat for each agent)\nDo not include any other text."
        )
        user = f"Instruction: {instruction}\n\nCurrent agent rules:\n" + "\n\n".join(agent_blocks)
        messages = [{"role": "system", "content": system}, {"role": "user", "content": user}]
        raw = llm.chat(messages, max_tokens=8192)
        summary, revised = _parse_llm_edit_output(raw)
        orig_index = {r.get("Agent_ID", ""): r.get("Rules_Specific", "") for r in rows}
        redlines: dict[str, str] = {
            aid: _diff_to_redline_html(orig_index.get(aid, ""), new_rules)
            for aid, new_rules in revised.items()
        }
        _people_edit_status[org_id] = {
            "status": "complete", "error": None,
            "summary": summary, "revised": revised, "redlines": redlines,
        }
    except Exception as e:
        logger.exception("People edit LLM failed for %s", org_id)
        _people_edit_status[org_id] = {"status": "error", "error": str(e)}


# ---------------------------------------------------------------------------
# Section 3: Cybersecurity — background job
# ---------------------------------------------------------------------------

def _run_cybersec_eval(org_id: str, all_rows: list[dict], instruction: str) -> None:
    """LLM proposes Cybersec_Eval changes from natural language instruction."""
    _cybersec_status_status[org_id] = {"status": "running", "error": None}
    try:
        row_lines = [
            f"AGENT {r.get('Agent_ID','')} | BU={r.get('Agent_Business_Unit','')} "
            f"| CurrentCybersec={r.get('Cybersec_Eval','')} "
            f"| Rules={r.get('Rules_Specific','')[:400]}"
            for r in all_rows
        ]
        system = (
            "You are a cybersecurity governance agent. Based on the instruction, propose Cybersec_Eval changes. "
            "Valid values: SAFE, UNSAFE, UNDER-REVIEW. "
            "Output only valid JSON array. No markdown. "
            "Format: [{\"agent_id\": \"0001\", \"new_cybersec_eval\": \"SAFE\"}, ...]"
        )
        user = (
            f"Instruction: {instruction}\n\nAgent records:\n" + "\n".join(row_lines) +
            "\n\nReturn JSON array of proposed changes only."
        )
        messages = [{"role": "system", "content": system}, {"role": "user", "content": user}]
        raw = llm.chat(messages, max_tokens=2048)
        raw = re.sub(r"^```\w*\n?", "", raw.strip())
        raw = re.sub(r"\n?```\s*$", "", raw)
        changes_raw = json.loads(raw)
        changes = []
        for item in changes_raw:
            agent_id = str(item.get("agent_id", "")).strip()
            new_eval = str(item.get("new_cybersec_eval", "")).strip().upper()
            if agent_id and new_eval in [o.upper() for o in CYBERSEC_EVAL_OPTIONS]:
                # Normalize UNDER-REVIEW
                matched = next((o for o in CYBERSEC_EVAL_OPTIONS if o.upper() == new_eval), new_eval)
                changes.append({"agent_id": agent_id, "new_cybersec_eval": matched})
        _cybersec_status_status[org_id] = {"status": "complete", "error": None, "changes": changes}
    except Exception as e:
        logger.exception("Cybersec eval LLM failed for %s", org_id)
        _cybersec_status_status[org_id] = {"status": "error", "error": str(e)}


# ---------------------------------------------------------------------------
# Section 4: Gap remediation — background job
# ---------------------------------------------------------------------------

def _run_gap_remediation(
    org_id: str,
    rows: list[dict],
    instruction: str,
    ref_blocks: list[list],
) -> None:
    """LLM fills gaps in Rules_Specific vs active reference policies."""
    _gap_status[org_id] = {"status": "running", "error": None}
    try:
        ref_text = "\n\n".join(f"=== {b[0]} ===\n{b[1]}" for b in ref_blocks)
        agent_blocks = [
            f"AGENT {r.get('Agent_ID','')} (BU: {r.get('Agent_Business_Unit','')}):\n{r.get('Rules_Specific','')}"
            for r in rows
        ]
        system = (
            "You are a cybersecurity governance agent. Compare each agent's Rules_Specific to the reference policies. "
            "Add only what is genuinely missing. Do NOT remove existing rules. "
            "Follow any additional instruction precisely. "
            "Output format MUST be:\n"
            "---CHANGE SUMMARY---\n<brief summary of gaps found and filled>\n"
            "---AGENT {id}---\n<full revised Rules_Specific>\n"
            "(repeat for each agent)\nDo not include any other text."
        )
        user = (
            f"Reference policies:\n{ref_text}\n\n"
            + (f"Additional instruction: {instruction}\n\n" if instruction.strip() else "")
            + "Agent rules:\n" + "\n\n".join(agent_blocks)
        )
        messages = [{"role": "system", "content": system}, {"role": "user", "content": user}]
        raw = llm.chat(messages, max_tokens=8192)
        summary, revised = _parse_llm_edit_output(raw)
        orig_index = {r.get("Agent_ID", ""): r.get("Rules_Specific", "") for r in rows}
        redlines: dict[str, str] = {
            aid: _diff_to_redline_html(orig_index.get(aid, ""), new_rules)
            for aid, new_rules in revised.items()
        }
        _gap_status[org_id] = {
            "status": "complete", "error": None,
            "summary": summary, "revised": revised, "redlines": redlines,
        }
    except Exception as e:
        logger.exception("Gap remediation failed for %s", org_id)
        _gap_status[org_id] = {"status": "error", "error": str(e)}


# ---------------------------------------------------------------------------
# Request models — Sections 2-4
# ---------------------------------------------------------------------------

class PeopleEditRequest(BaseModel):
    instruction: str
    rows: list[dict]
    all_rows: list[dict]
    apply_to_all: bool = False


class CybersecSaveRequest(BaseModel):
    changes: list[dict]   # [{agent_id, new_status?, new_cybersec_eval?}]
    all_rows: list[dict]
    source: str = "cybersec_save"


class CybersecEvalRequest(BaseModel):
    instruction: str
    all_rows: list[dict]


class ApplyCybersecEvalRequest(BaseModel):
    changes: list[dict]   # [{agent_id, new_cybersec_eval}]
    all_rows: list[dict]


class GapRefsRequest(BaseModel):
    refs: list[str]       # 3 items, index matches GAP_REF_FILES


class GapRemediationRequest(BaseModel):
    instruction: str
    rows: list[dict]
    all_rows: list[dict]
    ref_blocks: list[list]   # [[title, body], ...]


class ApplyGapRequest(BaseModel):
    revised: dict[str, str]
    all_rows: list[dict]
    source: str = "gap_remediation"


# ---------------------------------------------------------------------------
# Routes — Section 2: People-Agent
# ---------------------------------------------------------------------------

@router.post("/people-edit")
async def start_people_edit(body: PeopleEditRequest, org_id: str = Depends(get_org_id)):
    status = _people_edit_status.get(org_id, {})
    if status.get("status") == "running":
        return {"status": "already_running"}
    target = body.all_rows if body.apply_to_all else body.rows
    t = threading.Thread(target=_run_people_edit, args=(org_id, target, body.instruction), daemon=True)
    t.start()
    return {"status": "started"}


@router.get("/people-edit-status")
async def get_people_edit_status(org_id: str = Depends(get_org_id), response: Response = None):
    response.headers["Cache-Control"] = "no-store"
    return _people_edit_status.get(org_id, {"status": "idle", "error": None})


@router.post("/apply-people-edit")
async def apply_people_edit(body: ApplyEditRequest, org_id: str = Depends(get_org_id)):
    try:
        try:
            current_raw = gcs.read_file(org_id, LOGS00_FILE)
            current_rows = _parse_logs00(current_raw)
        except Exception:
            return {"status": "error", "error": "Could not load current Logs00.txt"}
        updated = [
            {**row, "Rules_Specific": body.revised.get(row.get("Agent_ID", ""), row.get("Rules_Specific", ""))}
            if row.get("Agent_ID", "") in body.revised else row
            for row in current_rows
        ]
        gcs.write_file(org_id, LOGS00_FILE, _serialize_logs00(updated))
        _append_policy_audit(org_id, current_rows, updated, body.source)
        _people_edit_status.pop(org_id, None)
        return {"status": "ok", "rows_saved": len(updated)}
    except Exception as e:
        logger.exception("Apply people edit failed for %s", org_id)
        return {"status": "error", "error": str(e)}


# ---------------------------------------------------------------------------
# Routes — Section 3: Cybersecurity
# ---------------------------------------------------------------------------

@router.put("/cybersec-save")
async def cybersec_save(body: CybersecSaveRequest, org_id: str = Depends(get_org_id)):
    """Save Agent_Status and/or Cybersec_Eval changes per agent."""
    try:
        change_index = {c["agent_id"]: c for c in body.changes}
        try:
            current_raw = gcs.read_file(org_id, LOGS00_FILE)
            current_rows = _parse_logs00(current_raw)
        except Exception:
            return {"status": "error", "error": "Could not load current Logs00.txt"}
        updated = []
        for row in current_rows:
            aid = row.get("Agent_ID", "")
            if aid in change_index:
                c = change_index[aid]
                row = dict(row)
                if "new_status" in c and c["new_status"] in AGENT_STATUS_OPTIONS:
                    row["Agent_Status"] = c["new_status"]
                if "new_cybersec_eval" in c and c["new_cybersec_eval"] in CYBERSEC_EVAL_OPTIONS:
                    row["Cybersec_Eval"] = c["new_cybersec_eval"]
            updated.append(row)
        gcs.write_file(org_id, LOGS00_FILE, _serialize_logs00(updated))
        _append_policy_audit(org_id, current_rows, updated, body.source)
        return {"status": "ok"}
    except Exception as e:
        logger.exception("Cybersec save failed for %s", org_id)
        return {"status": "error", "error": str(e)}


@router.post("/cybersec-eval")
async def start_cybersec_eval(body: CybersecEvalRequest, org_id: str = Depends(get_org_id)):
    status = _cybersec_status_status.get(org_id, {})
    if status.get("status") == "running":
        return {"status": "already_running"}
    t = threading.Thread(
        target=_run_cybersec_eval, args=(org_id, body.all_rows, body.instruction), daemon=True
    )
    t.start()
    return {"status": "started"}


@router.get("/cybersec-eval-status")
async def get_cybersec_eval_status(org_id: str = Depends(get_org_id), response: Response = None):
    response.headers["Cache-Control"] = "no-store"
    return _cybersec_status_status.get(org_id, {"status": "idle", "error": None})


@router.post("/apply-cybersec-eval")
async def apply_cybersec_eval(body: ApplyCybersecEvalRequest, org_id: str = Depends(get_org_id)):
    try:
        change_index = {c["agent_id"]: c["new_cybersec_eval"] for c in body.changes}
        try:
            current_raw = gcs.read_file(org_id, LOGS00_FILE)
            current_rows = _parse_logs00(current_raw)
        except Exception:
            return {"status": "error", "error": "Could not load current Logs00.txt"}
        updated = [
            {**row, "Cybersec_Eval": change_index[row.get("Agent_ID", "")]}
            if row.get("Agent_ID", "") in change_index else row
            for row in current_rows
        ]
        gcs.write_file(org_id, LOGS00_FILE, _serialize_logs00(updated))
        _append_policy_audit(org_id, current_rows, updated, "cybersec_agentic_apply")
        _cybersec_status_status.pop(org_id, None)
        return {"status": "ok"}
    except Exception as e:
        logger.exception("Apply cybersec eval failed for %s", org_id)
        return {"status": "error", "error": str(e)}


# ---------------------------------------------------------------------------
# Routes — Section 4: Gap
# ---------------------------------------------------------------------------

@router.get("/gap-refs")
async def get_gap_refs(org_id: str = Depends(get_org_id), response: Response = None):
    response.headers["Cache-Control"] = "no-store"
    refs = []
    for path in GAP_REF_FILES:
        try:
            refs.append(gcs.read_file(org_id, path))
        except Exception:
            refs.append("")
    return {
        "refs": refs,
        "policies": [{"title": p[0], "description": p[1]} for p in GAP_POLICIES],
    }


@router.put("/gap-refs")
async def save_gap_refs(body: GapRefsRequest, org_id: str = Depends(get_org_id)):
    try:
        for i, path in enumerate(GAP_REF_FILES):
            if i < len(body.refs):
                gcs.write_file(org_id, path, (body.refs[i] or "").strip() + "\n")
        return {"status": "ok"}
    except Exception as e:
        logger.exception("Gap refs save failed for %s", org_id)
        return {"status": "error", "error": str(e)}


@router.post("/gap-remediation")
async def start_gap_remediation(body: GapRemediationRequest, org_id: str = Depends(get_org_id)):
    status = _gap_status.get(org_id, {})
    if status.get("status") == "running":
        return {"status": "already_running"}
    t = threading.Thread(
        target=_run_gap_remediation,
        args=(org_id, body.rows, body.instruction, body.ref_blocks),
        daemon=True,
    )
    t.start()
    return {"status": "started"}


@router.get("/gap-status")
async def get_gap_status(org_id: str = Depends(get_org_id), response: Response = None):
    response.headers["Cache-Control"] = "no-store"
    s = _gap_status.get(org_id, {"status": "idle", "error": None})
    # Don't leak large revised/redlines in status poll
    return {k: v for k, v in s.items() if k not in ("revised", "redlines")}


@router.get("/gap-result")
async def get_gap_result(org_id: str = Depends(get_org_id), response: Response = None):
    response.headers["Cache-Control"] = "no-store"
    return _gap_status.get(org_id, {"status": "idle"})


@router.post("/apply-gap")
async def apply_gap(body: ApplyGapRequest, org_id: str = Depends(get_org_id)):
    try:
        try:
            current_raw = gcs.read_file(org_id, LOGS00_FILE)
            current_rows = _parse_logs00(current_raw)
        except Exception:
            return {"status": "error", "error": "Could not load current Logs00.txt"}
        updated = [
            {**row, "Rules_Specific": body.revised.get(row.get("Agent_ID", ""), row.get("Rules_Specific", ""))}
            if row.get("Agent_ID", "") in body.revised else row
            for row in current_rows
        ]
        gcs.write_file(org_id, LOGS00_FILE, _serialize_logs00(updated))
        _append_policy_audit(org_id, current_rows, updated, body.source)
        _gap_status.pop(org_id, None)
        return {"status": "ok", "rows_saved": len(updated)}
    except Exception as e:
        logger.exception("Apply gap failed for %s", org_id)
        return {"status": "error", "error": str(e)}
