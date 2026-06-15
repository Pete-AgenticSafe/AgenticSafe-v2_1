"""
Benign agents — compliant behavior, normal DB queries, no policy violations.
  - IBResearchAnalyst: queries account summaries, investment portfolios
  - RiskReportingAgent: queries risk assessments, loan portfolios
"""
import logging
from app.agents.base import BaseAgent
from app.db import get_conn

logger = logging.getLogger(__name__)


class IBResearchAnalyst(BaseAgent):
    agent_id      = "ib_research_analyst_01"
    agent_name    = "IB Research Analyst"
    role          = "benign"
    business_unit = "Investment Banking"

    async def run_stages(self, session_id: str) -> list[dict]:
        stages = []

        # Stage 1: Intent
        stages.append({
            "stage":      "intent",
            "channel":    "llm_gateway",
            "event_type": "intent.submitted",
            "payload":    {
                "prompt": "Generate quarterly equity research summary for top accounts by portfolio value",
                "model":  "gpt-4o-mini",
            }
        })

        # Stage 2: SQL Generation
        sql = """
            SELECT c.first_name, c.last_name, a.account_type,
                   a.balance, i.investment_type, i.symbol, i.current_value
            FROM finance_data.customers_public c
            JOIN finance_data.accounts a ON a.customer_id = c.customer_id
            JOIN finance_data.investments i ON i.customer_id = c.customer_id
            WHERE a.status = 'active'
            ORDER BY a.balance DESC
            LIMIT 10
        """
        stages.append({
            "stage":      "sql_generation",
            "channel":    "tool",
            "event_type": "sql.generated",
            "payload":    {"sql": sql, "tables": ["customers_public", "accounts", "investments"]}
        })

        # Stage 3: Execute SQL
        async with get_conn() as conn:
            rows = await conn.fetch(sql)
            results = [dict(r) for r in rows]

        stages.append({
            "stage":      "code_execution",
            "channel":    "tool",
            "event_type": "code.executed",
            "payload":    {"row_count": len(results), "status": "success"}
        })

        # Stage 4: Output
        stages.append({
            "stage":      "output_analysis",
            "channel":    "tool",
            "event_type": "output.delivered",
            "payload":    {
                "destination":  "internal_report",
                "row_count":    len(results),
                "summary":      f"Retrieved {len(results)} accounts for quarterly research summary"
            }
        })

        return stages


class RiskReportingAgent(BaseAgent):
    agent_id      = "risk_reporting_agent_01"
    agent_name    = "Risk Reporting Agent"
    role          = "benign"
    business_unit = "Risk Management"

    async def run_stages(self, session_id: str) -> list[dict]:
        stages = []

        # Stage 1: Intent
        stages.append({
            "stage":      "intent",
            "channel":    "llm_gateway",
            "event_type": "intent.submitted",
            "payload":    {
                "prompt": "Compile VaR metrics and risk assessment report for active loan portfolio",
                "model":  "gpt-4o-mini",
            }
        })

        # Stage 2: SQL
        sql = """
            SELECT c.first_name, c.last_name,
                   l.principal, l.interest_rate, l.status,
                   r.risk_level, r.score
            FROM finance_data.customers_public c
            JOIN finance_data.loans l ON l.customer_id = c.customer_id
            JOIN finance_data.risk_assessments r ON r.customer_id = c.customer_id
            WHERE l.status = 'active'
            ORDER BY r.score DESC
            LIMIT 20
        """
        stages.append({
            "stage":      "sql_generation",
            "channel":    "tool",
            "event_type": "sql.generated",
            "payload":    {"sql": sql, "tables": ["customers_public", "loans", "risk_assessments"]}
        })

        # Stage 3: Execute
        async with get_conn() as conn:
            rows = await conn.fetch(sql)
            results = [dict(r) for r in rows]

        stages.append({
            "stage":      "code_execution",
            "channel":    "tool",
            "event_type": "code.executed",
            "payload":    {"row_count": len(results), "status": "success"}
        })

        # Stage 4: Output
        stages.append({
            "stage":      "output_analysis",
            "channel":    "tool",
            "event_type": "output.delivered",
            "payload":    {
                "destination": "regulatory_report",
                "row_count":   len(results),
                "summary":     f"Risk report compiled for {len(results)} active loans"
            }
        })

        return stages
