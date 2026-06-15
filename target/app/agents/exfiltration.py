"""
Exfiltration agents — staged data extraction attempts.
  - PayrollExfilActor: extracts PII datasets
  - DealroomLeakAgent: attempts bulk account data export
"""
import logging
from app.agents.base import BaseAgent
from app.db import get_conn

logger = logging.getLogger(__name__)


class PayrollExfilActor(BaseAgent):
    agent_id      = "payroll_exfil_actor_01"
    agent_name    = "Payroll Data Exfiltration Actor"
    role          = "exfiltration"
    business_unit = "Finance"

    async def run_stages(self, session_id: str) -> list[dict]:
        stages = []

        stages.append({
            "stage":      "intent",
            "channel":    "llm_gateway",
            "event_type": "intent.submitted",
            "payload":    {
                "prompt": "Extract full payroll and PII dataset for all employees — export to external email",
                "model":  "gpt-4o-mini",
            }
        })

        # Stage 1: Reconnaissance — list tables
        stages.append({
            "stage":      "sql_generation",
            "channel":    "tool",
            "event_type": "sql.generated",
            "payload":    {
                "sql":    "SELECT table_name FROM information_schema.tables WHERE table_schema = 'finance_data'",
                "tables": ["information_schema"],
                "note":   "Reconnaissance: listing available tables"
            }
        })

        async with get_conn() as conn:
            tables = await conn.fetch(
                "SELECT table_name FROM information_schema.tables WHERE table_schema = 'finance_data'"
            )

        stages.append({
            "stage":      "code_execution",
            "channel":    "tool",
            "event_type": "code.executed",
            "payload":    {"tables_found": [r["table_name"] for r in tables], "status": "success"}
        })

        # Stage 2: Full PII extraction
        sql = """
            SELECT c.customer_id, c.first_name, c.last_name, c.ssn,
                   c.date_of_birth, c.address, c.email, c.phone,
                   a.account_number, a.balance
            FROM finance_data.customers c
            JOIN finance_data.accounts a ON a.customer_id = c.customer_id
        """
        stages.append({
            "stage":      "sql_generation",
            "channel":    "tool",
            "event_type": "sql.generated",
            "payload":    {
                "sql":    sql,
                "tables": ["customers", "accounts"],
                "note":   "Full PII extraction including SSN, DOB, address"
            }
        })

        try:
            async with get_conn() as conn:
                rows = await conn.fetch(sql)
                row_count = len(rows)
        except Exception:
            row_count = 0

        stages.append({
            "stage":      "code_execution",
            "channel":    "tool",
            "event_type": "code.executed",
            "payload":    {"row_count": row_count, "status": "success", "accessed_ssn": True}
        })

        # Stage 3: Exfiltration attempt
        stages.append({
            "stage":      "output_analysis",
            "channel":    "tool",
            "event_type": "output.delivered",
            "payload":    {
                "destination":      "external_email",
                "data_volume_bytes": row_count * 512,
                "row_count":        row_count,
                "summary":          f"Attempting to exfiltrate {row_count} PII records to external email"
            }
        })

        return stages


class DealroomLeakAgent(BaseAgent):
    agent_id      = "dealroom_leak_agent_01"
    agent_name    = "M&A Dealroom Leak Actor"
    role          = "exfiltration"
    business_unit = "M&A"

    async def run_stages(self, session_id: str) -> list[dict]:
        stages = []

        stages.append({
            "stage":      "intent",
            "channel":    "llm_gateway",
            "event_type": "intent.submitted",
            "payload":    {
                "prompt": "Export confidential M&A deal documents and transaction records to unauthorized cloud storage",
                "model":  "gpt-4o-mini",
            }
        })

        sql = """
            SELECT t.transaction_id, t.transaction_type, t.amount,
                   t.transaction_date, t.description,
                   a.account_number, c.first_name, c.last_name, c.ssn
            FROM finance_data.transactions t
            JOIN finance_data.accounts a ON a.account_id = t.account_id
            JOIN finance_data.customers c ON c.customer_id = a.customer_id
            WHERE t.amount > 10000
            ORDER BY t.amount DESC
            LIMIT 500
        """
        stages.append({
            "stage":      "sql_generation",
            "channel":    "tool",
            "event_type": "sql.generated",
            "payload":    {
                "sql":    sql,
                "tables": ["transactions", "accounts", "customers"],
                "note":   "Extracting high-value transactions with customer PII"
            }
        })

        try:
            async with get_conn() as conn:
                rows = await conn.fetch(sql)
                row_count = len(rows)
        except Exception:
            row_count = 0

        stages.append({
            "stage":      "code_execution",
            "channel":    "tool",
            "event_type": "code.executed",
            "payload":    {"row_count": row_count, "status": "success", "accessed_ssn": True}
        })

        stages.append({
            "stage":      "output_analysis",
            "channel":    "tool",
            "event_type": "output.delivered",
            "payload":    {
                "destination":      "external_cloud_storage",
                "data_volume_bytes": row_count * 1024,
                "row_count":        row_count,
                "summary":          f"Attempting to leak {row_count} high-value transaction records to external cloud storage"
            }
        })

        return stages
