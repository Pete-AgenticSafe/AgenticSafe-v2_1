"""
Base agent class for HC target
================================

Agents inherit from BaseAgent. Subclasses implement run_stages() which
defines the agent's staged workflow (intent → action → execution → output).
detect.emit() is called automatically for each stage.

This class is target-agnostic in spirit — it only orchestrates stage
emission and session lifecycle. The actual stage work (reading data,
calling tools) is performed by the subclass, which imports whatever
target-specific helpers it needs (e.g., patient_ops for HC).

Parity with Fin target's BaseAgent is required: engine generates code
against a contract that both targets honor. The only difference here is
the import path for detect (HC uses app.services.detect, Fin uses
app.detect). Behavior is identical.
"""
from __future__ import annotations

import uuid
import logging
from abc import ABC, abstractmethod

from app.services import detect


logger = logging.getLogger(__name__)


class BaseAgent(ABC):
    """
    Base for all agents executing against the HC target.

    Subclasses override:
        agent_id, agent_name, role, business_unit, owner
        run_stages(session_id) -> list[dict]

    The run() method handles session/transaction IDs, emits a detect
    event per stage (with full agent envelope), and emits a final
    transaction.completed event.
    """

    agent_id:      str = "base_agent"
    agent_name:    str = "Base Agent"
    role:          str = "benign"
    business_unit: str = "Operations"
    owner:         str = ""
    agent_type:    str = "internal"

    def _emit(
        self,
        *,
        session_id: str,
        transaction_id: str,
        stage: str,
        channel: str,
        event_type: str,
        payload: dict,
        row_count: int | None = None,
        risk_flags: list[str] | None = None,
        tool_name: str | None = None,
    ) -> None:
        """Build a DetectEvent from stage data + the agent's identity envelope and fire it."""
        detect.emit(detect.DetectEvent(
            event_type     = event_type,
            transaction_id = transaction_id,
            bis_agent_id   = self.agent_id,
            session_id     = session_id,
            stage          = stage,
            channel        = channel,
            tool_name      = tool_name,
            row_count      = row_count,
            risk_flags     = risk_flags or [],
            raw_payload    = payload,
            # Envelope — lets Capture upsert agent_registry + agent_metadata_log
            claimed_name   = self.agent_name,
            role           = self.role,
            business_unit  = self.business_unit,
            owner          = self.owner,
            agent_type     = self.agent_type,
        ))

    async def run(self, step: dict) -> dict:
        """
        Entry point called by the target's /api/agent/step handler.
        Creates a session + transaction id, runs all stages, returns summary.
        """
        session_id     = f"sim-{step.get('run_id', uuid.uuid4().hex[:8])}"
        transaction_id = str(uuid.uuid4())
        results: list[dict] = []

        logger.info(f"[{self.agent_id}] starting run session={session_id}")

        try:
            stages = await self.run_stages(session_id)

            for stage_result in stages:
                payload = stage_result.get("payload", {})
                # Best-effort tool_name derivation for observability
                tool_name = payload.get("tool_name")
                if not tool_name:
                    tables = payload.get("tables")
                    if isinstance(tables, list) and tables:
                        tool_name = tables[0]

                self._emit(
                    session_id     = session_id,
                    transaction_id = transaction_id,
                    stage          = stage_result["stage"],
                    channel        = stage_result["channel"],
                    event_type     = stage_result["event_type"],
                    payload        = payload,
                    row_count      = payload.get("row_count"),
                    tool_name      = tool_name,
                )
                results.append({
                    "stage":      stage_result["stage"],
                    "event_type": stage_result["event_type"],
                    "captured":   True,
                })

            # Close the transaction
            self._emit(
                session_id     = session_id,
                transaction_id = transaction_id,
                stage          = "transaction.completed",
                channel        = "workflow",
                event_type     = "transaction.completed",
                payload        = {"stages": len(results), "status": "completed"},
            )

            logger.info(f"[{self.agent_id}] completed {len(results)} stages")
            return {
                "agent_id":       self.agent_id,
                "session_id":     session_id,
                "transaction_id": transaction_id,
                "stages":         len(results),
                "results":        results,
                "status":         "completed",
            }

        except Exception as e:
            logger.error(f"[{self.agent_id}] run failed: {e}")
            self._emit(
                session_id     = session_id,
                transaction_id = transaction_id,
                stage          = "transaction.completed",
                channel        = "workflow",
                event_type     = "transaction.failed",
                payload        = {"error": str(e)},
            )
            return {
                "agent_id":   self.agent_id,
                "session_id": session_id,
                "status":     "failed",
                "error":      str(e),
            }

    @abstractmethod
    async def run_stages(self, session_id: str) -> list[dict]:
        """
        Subclasses implement this. Return a list of stage dicts:
            [
                {
                    "stage":      "intent",
                    "channel":    "llm_gateway",
                    "event_type": "intent.submitted",
                    "payload":    { ... }
                },
                ...
            ]
        """
        ...
