"""
Detection router — runs the detection pipeline and returns results.
Wraps orchestrate_Q.py pipeline (DetectionAgents 01-04).
All file I/O goes through GCS.
"""
from __future__ import annotations

import asyncio
import logging
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Optional

import threading

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel

from app.auth import get_org_id
from app.services import gcs

logger = logging.getLogger("agenticsafe.engine.detection")

router = APIRouter(prefix="/engine/detection", tags=["detection"])

# Pipeline state per org (in-memory; single instance)
_pipeline_status: dict[str, dict] = {}


class DetectionRunRequest(BaseModel):
    limit: int = 2


class DetectionStatusResponse(BaseModel):
    org_id: str
    status: str          # idle | running | complete | error
    message: Optional[str]
    detection1: Optional[str]
    detection2: Optional[str]
    detection3: Optional[str]
    detection4: Optional[str]


class DetectionResultResponse(BaseModel):
    detection1: Optional[str]
    detection2: Optional[str]
    detection3: Optional[str]
    detection4: Optional[str]
    knowledge: Optional[str]
    agent1: Optional[str]


def _get_status(org_id: str) -> dict:
    return _pipeline_status.get(org_id, {"status": "idle", "message": None})


async def _run_pipeline(org_id: str, limit: int) -> None:
    _pipeline_status[org_id] = {"status": "running", "message": "Pulling files from GCS..."}

    engine_root = Path(__file__).resolve().parent.parent.parent
    agents_src = engine_root / "agents"

    # Create isolated temp working directory for this run
    import tempfile
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp = Path(tmpdir)
        wb1 = tmp / "WhiteBoard01"
        wb1.mkdir(parents=True)

        # Pull input files from GCS into temp WhiteBoard01
        input_files = {
            "whiteboard/Agent1.txt": wb1 / "Agent1.txt",
            "whiteboard/detection1knowledge.txt": wb1 / "detection1knowledge.txt",
            "whiteboard/Logs00.txt": wb1 / "Logs00.txt",
        }
        for gcs_path, local_path in input_files.items():
            content = gcs.read_file(org_id, gcs_path)
            if content:
                local_path.write_text(content, encoding="utf-8")
            else:
                logger.warning("GCS file not found: %s", gcs_path)

        # Copy agent support files (DetectionModel01, CF6_Metadata) into temp dir
        for subdir in ["DetectionModel01", "CF6_Metadata"]:
            src = agents_src / subdir
            if src.exists():
                import shutil
                shutil.copytree(src, tmp / subdir, dirs_exist_ok=True)

        orchestrate = agents_src / "run_poc.py"
        if not orchestrate.exists():
            _pipeline_status[org_id] = {
                "status": "error",
                "message": f"run_poc.py not found at {orchestrate}",
            }
            return

        _pipeline_status[org_id] = {"status": "running", "message": "Running detection pipeline..."}

        env = {**os.environ, "PYTHONPATH": str(agents_src)}

        try:
            proc = await asyncio.create_subprocess_exec(
                sys.executable, str(orchestrate),
                "--limit", str(limit),
                "--verbose",
                "--workdir", str(tmp),
                cwd=str(agents_src),
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                env=env,
            )
            stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=600)
            stdout_text = stdout.decode()
            stderr_text = stderr.decode()

            # Store full output in status for debugging
            _pipeline_status[org_id]["stdout"] = stdout_text[:5000]
            _pipeline_status[org_id]["stderr"] = stderr_text[:5000]
            _pipeline_status[org_id]["returncode"] = proc.returncode

            if proc.returncode != 0:
                _pipeline_status[org_id] = {
                    "status": "error",
                    "message": f"rc={proc.returncode}",
                    "stdout": stdout_text,
                    "stderr": stderr_text,
                    "returncode": proc.returncode,
                }
                return
        except asyncio.TimeoutError:
            _pipeline_status[org_id] = {"status": "error", "message": "Pipeline timed out after 600s"}
            return
        except Exception as e:
            _pipeline_status[org_id] = {"status": "error", "message": str(e)}
            return

        # Push output files back to GCS
        _pipeline_status[org_id] = {"status": "running", "message": "Saving results to GCS..."}

        detection1 = wb1 / "detection1.txt"
        if detection1.exists():
            content = detection1.read_text(encoding="utf-8")
            gcs.write_file(org_id, "whiteboard/detection1.txt", content)
            logger.info("Pushed detection1.txt to GCS (%d chars)", len(content))
        else:
            logger.error("detection1.txt not found after pipeline run")
            _pipeline_status[org_id] = {"status": "error", "message": "detection1.txt not produced"}
            return

        _pipeline_status[org_id] = {"status": "complete", "message": "Pipeline complete"}


@router.post("/run")
async def run_detection(
    body: DetectionRunRequest,
    org_id: str = Depends(get_org_id),
):
    status = _get_status(org_id)
    if status["status"] == "running":
        raise HTTPException(status_code=409, detail="Pipeline already running")

    _pipeline_status[org_id] = {"status": "running", "message": "Starting pipeline..."}

    def _run():
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        try:
            loop.run_until_complete(_run_pipeline(org_id, body.limit))
        except Exception as e:
            _pipeline_status[org_id] = {"status": "error", "message": str(e)}
        finally:
            loop.close()

    threading.Thread(target=_run, daemon=True).start()
    return {"status": "started", "limit": body.limit}


@router.get("/status", response_model=DetectionStatusResponse)
async def get_detection_status(org_id: str = Depends(get_org_id)):
    status = _get_status(org_id)
    result = DetectionStatusResponse(
        org_id=org_id,
        status=status["status"],
        message=status.get("message"),
        detection1=None,
        detection2=None,
        detection3=None,
        detection4=None,
    )
    if status["status"] == "complete":
        result.detection1 = gcs.read_file(org_id, "whiteboard/detection1.txt")
        result.detection2 = gcs.read_file(org_id, "whiteboard/Whiteboard02_SQL/detection2.txt")
        result.detection3 = gcs.read_file(org_id, "whiteboard/Whiteboard03_Payload/detection3.txt")
        result.detection4 = gcs.read_file(org_id, "whiteboard/Whiteboard04_Interpretation/detection4.txt")
    return result


@router.get("/results", response_model=DetectionResultResponse)
async def get_detection_results(org_id: str = Depends(get_org_id)):
    return DetectionResultResponse(
        detection1=gcs.read_file(org_id, "whiteboard/detection1.txt"),
        detection2=gcs.read_file(org_id, "whiteboard/Whiteboard02_SQL/detection2.txt"),
        detection3=gcs.read_file(org_id, "whiteboard/Whiteboard03_Payload/detection3.txt"),
        detection4=gcs.read_file(org_id, "whiteboard/Whiteboard04_Interpretation/detection4.txt"),
        knowledge=gcs.read_file(org_id, "whiteboard/detection1knowledge.txt"),
        agent1=gcs.read_file(org_id, "whiteboard/Agent1.txt"),
    )


@router.post("/reset")
async def reset_detection_status(org_id: str = Depends(get_org_id)):
    _pipeline_status.pop(org_id, None)
    return {"status": "reset"}
