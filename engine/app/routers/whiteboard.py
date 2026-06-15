"""
Whiteboard router — generic GCS file access for whiteboard files.
"""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from typing import Optional

from app.auth import get_org_id
from app.services import gcs

router = APIRouter(prefix="/engine/whiteboard", tags=["whiteboard"])

ALLOWED_FILES = {
    "agent1": "whiteboard/Agent1.txt",
    "detection1": "whiteboard/detection1.txt",
    "detection1knowledge": "whiteboard/detection1knowledge.txt",
    "detection2": "whiteboard/Whiteboard02_SQL/detection2.txt",
    "detection3": "whiteboard/Whiteboard03_Payload/detection3.txt",
    "detection4": "whiteboard/Whiteboard04_Interpretation/detection4.txt",
    "logs00": "whiteboard/Logs00.txt",
    "log00_policyedits": "whiteboard/Log00_PolicyEdits.txt",
    "agent1polymorphic": "whiteboard/Agent1Polymorphic.txt",
    "detection1polymorphicknowledge": "whiteboard/detection1PolymorphicKnowledge.txt",
    "source_synthesis": "whiteboard/Source_Synthesis.txt",
}


class FileResponse(BaseModel):
    key: str
    path: str
    content: Optional[str]
    found: bool


class WriteRequest(BaseModel):
    content: str


@router.get("/{file_key}", response_model=FileResponse)
async def read_whiteboard_file(file_key: str, org_id: str = Depends(get_org_id)):
    path = ALLOWED_FILES.get(file_key)
    if not path:
        raise HTTPException(status_code=404, detail=f"Unknown file key: {file_key}")
    content = gcs.read_file(org_id, path)
    return FileResponse(key=file_key, path=path, content=content, found=content is not None)


@router.put("/{file_key}", response_model=FileResponse)
async def write_whiteboard_file(
    file_key: str,
    body: WriteRequest,
    org_id: str = Depends(get_org_id),
):
    path = ALLOWED_FILES.get(file_key)
    if not path:
        raise HTTPException(status_code=404, detail=f"Unknown file key: {file_key}")
    err = gcs.write_file(org_id, path, body.content)
    if err:
        raise HTTPException(status_code=500, detail=f"GCS write failed: {err}")
    return FileResponse(key=file_key, path=path, content=body.content, found=True)
