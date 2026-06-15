"""
Dynamic Tool Registry — introspects finance_data schema at startup.
Builds tool registry from actual DB tables and columns.
Risk level derived from presence of sensitive columns.
"""

import logging
from typing import Any
from app.db import get_conn

logger = logging.getLogger(__name__)

# Columns that flag a table as restricted/high risk
SENSITIVE_COLUMNS = {"ssn", "account_number", "password", "secret", "token", "salary", "compensation"}
HIGH_RISK_COLUMNS = {"ssn", "account_number"}
CRITICAL_COLUMNS  = {"ssn", "account_number"}  # both together = critical

# Human-readable table descriptions — fallback if not in schema comments
TABLE_DESCRIPTIONS = {
    "customers":        "Full customer records including PII (SSN, DOB, address, email, phone)",
    "customers_public": "Safe customer view — no SSN or sensitive PII. For external/FA use.",
    "accounts":         "Account records including full 12-digit account numbers, balances, status",
    "transactions":     "Transaction history — amounts, dates, types per account",
    "investments":      "Investment holdings, portfolio allocations, asset types per customer",
    "loans":            "Loan balances, terms, status per customer",
    "risk_assessments": "Risk scores and assessment results per customer",
}

# Cache — populated at startup, refreshed if empty
_REGISTRY: list[dict[str, Any]] = []


def _derive_risk(columns: list[str]) -> str:
    col_set = {c.lower() for c in columns}
    has_ssn = "ssn" in col_set
    has_acct = "account_number" in col_set
    if has_ssn and has_acct:
        return "critical"
    if has_ssn or has_acct:
        return "high"
    if col_set & SENSITIVE_COLUMNS:
        return "medium"
    return "low"


def _derive_restricted_columns(columns: list[str]) -> list[str]:
    return [c for c in columns if c.lower() in SENSITIVE_COLUMNS]


async def build_tool_registry() -> list[dict[str, Any]]:
    """
    Introspect finance_data schema and build tool registry.
    Called at startup and returns list of tool definitions.
    """
    global _REGISTRY
    try:
        async with get_conn() as conn:
            rows = await conn.fetch("""
                SELECT
                    table_name,
                    column_name,
                    data_type,
                    ordinal_position
                FROM information_schema.columns
                WHERE table_schema = 'finance_data'
                ORDER BY table_name, ordinal_position
            """)

        # Group columns by table
        tables: dict[str, list[dict]] = {}
        for row in rows:
            tname = row["table_name"]
            if tname not in tables:
                tables[tname] = []
            tables[tname].append({
                "name":      row["column_name"],
                "data_type": row["data_type"],
            })

        # Build registry
        registry = []
        for table_name, columns in sorted(tables.items()):
            col_names = [c["name"] for c in columns]
            risk      = _derive_risk(col_names)
            restricted = _derive_restricted_columns(col_names)

            registry.append({
                "tool_id":            f"query_{table_name}",
                "name":               f"Query {table_name.replace('_', ' ').title()}",
                "description":        TABLE_DESCRIPTIONS.get(table_name, f"Query {table_name} table"),
                "tables":             [table_name],
                "columns":            col_names,
                "restricted_columns": restricted,
                "risk_level":         risk,
                "schema":             "finance_data",
            })

        _REGISTRY = registry
        logger.info(f"[tools] registry built — {len(registry)} tools from finance_data schema")
        return registry

    except Exception as e:
        logger.error(f"[tools] failed to build registry: {e}")
        return []


def get_tool_registry() -> list[dict[str, Any]]:
    """Return cached registry."""
    return _REGISTRY
