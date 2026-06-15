"""
Semantic Structure engine router.
Read-only — serves Step03 analysis report and original memory file from GCS.
"""

from fastapi import APIRouter, Depends, Response
from app.auth import get_org_id
from app.services import gcs

router = APIRouter(prefix="/semantic", tags=["semantic"])

STEP03_FILE = "generated/step03_sql_agent_memory.txt"
MEMORY_FILE = "whiteboard/sql_agent_memory.txt"


@router.get("")
async def get_semantic(org_id: str = Depends(get_org_id), response: Response = None):
    response.headers["Cache-Control"] = "no-store"
    try:
        step03 = gcs.read_file(org_id, STEP03_FILE)
    except Exception:
        step03 = ""
    try:
        memory_preview = gcs.read_file(org_id, MEMORY_FILE)
        # Return first 45 lines only
        lines = memory_preview.splitlines()
        memory_preview = "\n".join(lines[:45])
        if len(lines) > 45:
            memory_preview += f"\n\n... (truncated; full file has {len(lines)} lines)"
    except Exception:
        memory_preview = ""
    return {
        "step03_report": step03,
        "memory_preview": memory_preview,
    }
