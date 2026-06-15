"""
Policy router — read/write detection1knowledge.txt + LLM edit + regulatory review.
Ported from CF6 PolicyManagementTab.py.
"""
from __future__ import annotations

import datetime
import logging
import re
import socket
from typing import List, Optional, Tuple

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from pydantic import BaseModel

from app.auth import get_org_id
from app.services import gcs, llm

logger = logging.getLogger("agenticsafe.engine.policy")

router = APIRouter(prefix="/engine/policy", tags=["policy"])

POLICY_PATHS = {
    "detection1knowledge": "whiteboard/detection1knowledge.txt",
    "logs00": "whiteboard/Logs00.txt",
}
DEFAULT_POLICY = "detection1knowledge"

EXTERNAL_POLICIES = [
    ("GLBA (Gramm-Leach-Bliley Act) & Regulation P",
     "Restricts the disclosure of account numbers and NPI to nonaffiliated third parties."),
    ("12 CFR Part 748 (Security Guidelines)",
     "Mandates safeguards to protect the confidentiality and security of member information."),
    ("Right to Financial Privacy Act (RFPA)",
     "Controls how financial institutions release customer records to government agencies."),
    ("Customer Identification Program (CIP) Rule",
     "Requires banks to verify the identity of any person opening an account."),
    ("CFPB Rules on Personal Financial Data Rights (2024)",
     "Governs how third parties can access, use, and store customer data."),
]

_RE_INLINE_COMMENT = re.compile(r"^\s*<<<COMMENT:\s*(.*?)\s*>>>\s*$", re.DOTALL)
_RE_DEL_ADD = re.compile(r"<<<DEL:\s*(.*?)\s*>>>\s*<<<ADD:\s*(.*?)\s*>>>", re.DOTALL)


class PolicyResponse(BaseModel):
    content: str
    path: str


class PolicySaveRequest(BaseModel):
    content: str
    policy: str = "detection1knowledge"


class AgenticEditRequest(BaseModel):
    current_content: str
    user_prompt: str
    policy: str = "detection1knowledge"


class AgenticEditResponse(BaseModel):
    revised: str
    redline_html: Optional[str]
    inline_comments: List[Tuple[int, str]]
    error: Optional[str]


class RegulatoryReviewRequest(BaseModel):
    revised_content: str
    regulation_label: str
    user_instruction: Optional[str] = ""


class RegulatoryReviewResponse(BaseModel):
    result: Optional[str]
    error: Optional[str]


def _esc(s: str) -> str:
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _parse_inline_comments(content: str) -> Tuple[str, List[Tuple[int, str]]]:
    lines = content.splitlines()
    saved, comments = [], []
    for line in lines:
        m = _RE_INLINE_COMMENT.match(line.strip())
        if m:
            comments.append((max(0, len(saved) - 1), m.group(1).strip()))
        else:
            saved.append(line)
    return "\n".join(saved), comments


def _parse_redline(content: str) -> Tuple[str, Optional[str]]:
    parts_save, parts_display, last_end = [], [], 0
    for m in _RE_DEL_ADD.finditer(content):
        parts_save.extend([content[last_end:m.start()], m.group(2)])
        plain = _esc(content[last_end:m.start()]).replace("\n", "<br/>")
        d = _esc(m.group(1).strip()).replace("\n", " ")
        a = _esc(m.group(2).strip()).replace("\n", " ")
        parts_display.append(plain)
        parts_display.append(
            f'<span class="policy-diff-deleted">{d}</span>'
            f'<span class="policy-diff-inline-add">{a}</span>'
        )
        last_end = m.end()
    if last_end == 0:
        return content, None
    parts_save.append(content[last_end:])
    parts_display.append(_esc(content[last_end:]).replace("\n", "<br/>"))
    return "".join(parts_save), "".join(parts_display)


@router.get("", response_model=PolicyResponse)
async def get_policy(
    response: Response,
    org_id: str = Depends(get_org_id),
    policy: str = Query(default=DEFAULT_POLICY),
):
    path = POLICY_PATHS.get(policy, POLICY_PATHS[DEFAULT_POLICY])
    logger.info("get_policy: instance=%s org=%s path=%s", socket.gethostname(), org_id, path)
    content = gcs.read_file(org_id, path) or ""
    response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate"
    response.headers["Pragma"] = "no-cache"
    response.headers["X-Instance-ID"] = socket.gethostname()
    return PolicyResponse(content=content, path=path)


@router.put("", response_model=PolicyResponse)
async def save_policy(body: PolicySaveRequest, org_id: str = Depends(get_org_id)):
    path = POLICY_PATHS.get(body.policy, POLICY_PATHS[DEFAULT_POLICY])
    err = gcs.write_file(org_id, path, body.content)
    if err:
        raise HTTPException(status_code=500, detail=f"GCS write failed: {err}")
    gcs.write_file(
        org_id,
        "whiteboard/policy_last_updated.txt",
        datetime.datetime.utcnow().isoformat()
    )
    return PolicyResponse(content=body.content, path=path)


@router.post("/agentic-edit", response_model=AgenticEditResponse)
async def agentic_edit(body: AgenticEditRequest, org_id: str = Depends(get_org_id)):
    system = (
        "You are a policy editor for a cybersecurity detection knowledge file. "
        "Edit like a legal redline: minimal, focused changes only.\n\n"
        "CRITICAL RULES:\n"
        "- Make ONLY the exact change the user requested. Nothing else.\n"
        "- If the user says 'change X to Y', replace X with Y exactly as stated.\n"
        "- Do NOT change any other values, numbers, or text not mentioned by the user.\n"
        "- Do NOT infer related changes — only change what is explicitly requested.\n"
        "- Preserve the exact XML structure and all existing tags exactly as-is.\n"
        "- Do NOT add duplicate XML blocks that already exist in the file.\n"
        "- Do NOT add or remove <institutional_knowledge>, <pii_policy>, <account_number_policy>, "
        "or any other XML wrapper tags — they must appear exactly as in the input.\n"
        "- The output must have exactly the same XML structure as the input — same tags, same nesting.\n\n"
        "For each change use: <<<DEL: old phrase>>> <<<ADD: new phrase>>>\n"
        "Output ---REVISED POLICY--- then the full policy with inline markers.\n"
        "You may add <<<COMMENT: note>>> lines (display only, not saved)."
    )
    user = (
        f"Current policy:\n\n---BEGIN POLICY---\n{body.current_content}\n---END POLICY---\n\n"
        f"Instructions: {body.user_prompt}"
    )
    try:
        text = llm.chat(
            messages=[{"role": "system", "content": system}, {"role": "user", "content": user}],
            max_tokens=4096,
        )
    except Exception as e:
        return AgenticEditResponse(revised="", redline_html=None, inline_comments=[], error=str(e))

    revised_raw = text
    if "---REVISED POLICY---" in text:
        revised_raw = text[text.find("---REVISED POLICY---") + len("---REVISED POLICY---"):].strip()

    revised_for_save, inline_comments = _parse_inline_comments(revised_raw)
    revised_final, redline_html = _parse_redline(revised_for_save)

    return AgenticEditResponse(
        revised=revised_final,
        redline_html=redline_html,
        inline_comments=inline_comments,
        error=None,
    )


@router.post("/regulatory-review", response_model=RegulatoryReviewResponse)
async def regulatory_review(body: RegulatoryReviewRequest, org_id: str = Depends(get_org_id)):
    reg_desc = next((d for l, d in EXTERNAL_POLICIES if l == body.regulation_label), "")
    system = (
        "You are a compliance analyst. Assess the policy change against the selected regulation. "
        "Output: HEADLINE (RECOMMENDED / NOT RECOMMENDED / UNSAFE), "
        "then ## Reasons, then ## Action items. "
        "Cite the regulation specifically in every point. Max 450 words."
    )
    user = (
        f"Regulation: {body.regulation_label}\nDescription: {reg_desc}\n\n"
        f"User instruction: {body.user_instruction}\n\n"
        f"Revised policy:\n{body.revised_content}"
    )
    try:
        result = llm.chat(
            messages=[{"role": "system", "content": system}, {"role": "user", "content": user}],
            max_tokens=1536,
        )
        return RegulatoryReviewResponse(result=result, error=None)
    except Exception as e:
        return RegulatoryReviewResponse(result=None, error=str(e))
