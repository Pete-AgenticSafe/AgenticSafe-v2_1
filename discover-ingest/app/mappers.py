"""
Seed mapper definitions for the known vendor formats + the resolver.

Each definition maps a vendor's NATIVE columns to the canonical agentic_events
columns. Built and validated against the REAL sample files (not Jack's
generator suffix — that suffix is a generator artifact a real vendor's logs
would not contain, so it is used only as the ground-truth answer key in tests).

Declarative (not code) because every one of the 7 is expressible with
field-paths + the safe transform library — which is strictly better: editable,
no deploy, no code-execution surface. The 'code' mapper kind remains available
for genuinely gnarly future formats.

resolve_mapper(org_id, format_name, db) implements org-overrides-global.
"""
from __future__ import annotations

from typing import Any, Dict, Optional

# ── Seed definitions for the global registry ─────────────────────────────────
# record_shape + definition only; the seed migration wraps these into rows.

SEED_MAPPERS: Dict[str, Dict[str, Any]] = {
    "litellm": {
        "record_shape": "csv",
        "description": "LiteLLM proxy StandardLoggingPayload (CSV export).",
        "definition": {
            "field_map": {
                "model": "model",
                "route": "api_base",
                "org_id": "metadata_org_id",
                "status": "llm_api_status",
                "team_id": "metadata_team_id",
                "user_id": "metadata_user_id",
                "cost_usd": "response_cost",
                "event_id": "id",
                "trace_id": "trace_id",
                "tool_name": "mcp_tool_name",
                "agent_name": "metadata_tags.agent",
                "event_kind": "call_type",
                "session_id": "metadata_session_id",
                "agent_scope": "agent_scope",
                "home_org_id": "home_org_id",
                "recorded_at": "startTime",
                "tool_result": "mcp_tool_result",
                "agent_origin": "agent_origin",
                "total_tokens": "total_tokens",
                "user_message": "messages[1].content",
                "metadata_tags": "metadata_tags",
                "prompt_tokens": "prompt_tokens",
                "system_prompt": "messages[0].content",
                "agent_protocol": "agent_protocol",
                "tool_arguments": "mcp_tool_arguments",
                "agent_trust_level": "agent_trust_level",
                "assistant_message": "response.content",
                "completion_tokens": "completion_tokens",
                "external_agent_id": "external_agent_id"
            },
            "transforms": {
                "status": "status_ok",
                "cost_usd": "to_float",
                "recorded_at": "iso8601",
                "total_tokens": "to_int",
                "metadata_tags": "json_dumps",
                "prompt_tokens": "to_int",
                "completion_tokens": "to_int"
            }
        }
    },
    "portkey": {
        "record_shape": "jsonl",
        "description": "Portkey gateway export (JSONL).",
        "definition": {
            "field_map": {
                "model": "AI Model",
                "app_id": "Config",
                "cost_usd": "Cost",
                "event_id": "ID",
                "provider": "AI Provider",
                "trace_id": "Trace ID",
                "agent_name": "Metadata.agent",
                "latency_ms": "Response Time",
                "session_id": "Metadata.session_id",
                "agent_scope": "agent_scope",
                "home_org_id": "home_org_id",
                "recorded_at": "Created At",
                "status_code": "Status Code",
                "agent_origin": "agent_origin",
                "total_tokens": "Total Tokens",
                "user_message": "Request.messages",
                "metadata_tags": "Metadata",
                "prompt_tokens": "Request Tokens",
                "system_prompt": "Request.system",
                "agent_protocol": "agent_protocol",
                "agent_trust_level": "agent_trust_level",
                "assistant_message": "Response.content",
                "completion_tokens": "Response Tokens",
                "external_agent_id": "external_agent_id"
            },
            "constants": {
                "event_kind": "llm_completion"
            },
            "transforms": {
                "cost_usd": "to_float",
                "latency_ms": "to_int",
                "recorded_at": "iso8601",
                "status_code": "to_int",
                "total_tokens": "to_int",
                "metadata_tags": "json_dumps",
                "prompt_tokens": "to_int",
                "completion_tokens": "to_int"
            }
        }
    },
    "cloudflare": {
        "record_shape": "jsonl",
        "description": "Cloudflare AI Gateway logs (JSONL).",
        "definition": {
            "field_map": {
                "model": "model",
                "status": "request_status",
                "cost_usd": "cost_usd",
                "event_id": "log_id",
                "provider": "provider",
                "trace_id": "log_id",
                "tenant_id": "metadata_tenant",
                "agent_name": "metadata_agent_id",
                "latency_ms": "duration_ms",
                "session_id": "metadata_session",
                "agent_scope": "agent_scope",
                "home_org_id": "home_org_id",
                "recorded_at": "created_at",
                "agent_origin": "agent_origin",
                "user_message": "RequestBody",
                "metadata_tags": "Metadata",
                "prompt_tokens": "token_usage_prompt",
                "agent_protocol": "agent_protocol",
                "agent_trust_level": "agent_trust_level",
                "assistant_message": "ResponseBody",
                "completion_tokens": "token_usage_completion",
                "external_agent_id": "external_agent_id"
            },
            "constants": {
                "event_kind": "llm_completion"
            },
            "transforms": {
                "status": "status_ok",
                "cost_usd": "to_float",
                "latency_ms": "to_int",
                "recorded_at": "iso8601",
                "metadata_tags": "json_dumps",
                "prompt_tokens": "to_int",
                "completion_tokens": "to_int"
            }
        }
    },
    "opentelemetry": {
        "record_shape": "csv",
        "description": "OpenTelemetry GenAI semantic-convention spans (CSV).",
        "definition": {
            "field_map": {
                "model": "gen_ai.request.model",
                "span_id": "span_id",
                "event_id": "span_id",
                "provider": "gen_ai.system",
                "trace_id": "trace_id",
                "tenant_id": "enterprise.tenant_id",
                "tool_name": "gen_ai.tool.name",
                "agent_name": "enterprise.agent_name",
                "event_kind": "gen_ai.operation.name",
                "latency_ms": "duration_ms",
                "session_id": "gen_ai.conversation.id",
                "agent_scope": "agent_scope",
                "home_org_id": "home_org_id",
                "recorded_at": "start_time",
                "tool_result": "gen_ai.tool.result",
                "agent_origin": "agent_origin",
                "user_message": "user_message",
                "prompt_tokens": "gen_ai.usage.input_tokens",
                "system_prompt": "system_prompt",
                "agent_protocol": "agent_protocol",
                "parent_span_id": "parent_span_id",
                "tool_arguments": "gen_ai.tool.arguments",
                "agent_trust_level": "agent_trust_level",
                "assistant_message": "assistant_message",
                "completion_tokens": "gen_ai.usage.output_tokens",
                "external_agent_id": "external_agent_id"
            },
            "transforms": {
                "latency_ms": "to_int",
                "recorded_at": "iso8601",
                "prompt_tokens": "to_int",
                "completion_tokens": "to_int"
            }
        }
    },
    "helicone": {
        "record_shape": "csv",
        "description": "Helicone request logs (CSV).",
        "definition": {
            "field_map": {
                "model": "model",
                "status": "status",
                "cost_usd": "cost_usd",
                "event_id": "request_id",
                "provider": "provider",
                "trace_id": "request_id",
                "tool_name": "tool_name",
                "agent_name": "properties.agent",
                "latency_ms": "latency_ms",
                "session_id": "session_id",
                "agent_scope": "agent_scope",
                "home_org_id": "home_org_id",
                "recorded_at": "created_at",
                "tool_result": "tool_result",
                "agent_origin": "agent_origin",
                "user_message": "user_message",
                "metadata_tags": "properties",
                "prompt_tokens": "prompt_tokens",
                "system_prompt": "system_prompt",
                "agent_protocol": "agent_protocol",
                "tool_arguments": "tool_arguments",
                "agent_trust_level": "agent_trust_level",
                "assistant_message": "assistant_message",
                "completion_tokens": "completion_tokens",
                "external_agent_id": "external_agent_id"
            },
            "constants": {
                "event_kind": "llm_completion"
            },
            "transforms": {
                "status": "status_ok",
                "cost_usd": "to_float",
                "latency_ms": "to_int",
                "recorded_at": "iso8601",
                "metadata_tags": "json_dumps",
                "prompt_tokens": "to_int",
                "completion_tokens": "to_int"
            }
        }
    },
    "langfuse": {
        "record_shape": "csv",
        "description": "Langfuse observations (CSV).",
        "definition": {
            "field_map": {
                "model": "model",
                "user_id": "trace_user_id",
                "cost_usd": "total_cost",
                "trace_id": "trace_id",
                "tool_name": "tool_name",
                "agent_name": "trace_name",
                "event_kind": "observation_type",
                "latency_ms": "latency_ms",
                "session_id": "trace_session_id",
                "agent_scope": "agent_scope",
                "home_org_id": "home_org_id",
                "recorded_at": "trace_timestamp",
                "agent_origin": "agent_origin",
                "user_message": "input",
                "metadata_tags": "metadata",
                "prompt_tokens": "usage_input_tokens",
                "system_prompt": "system_prompt",
                "agent_protocol": "agent_protocol",
                "agent_trust_level": "agent_trust_level",
                "assistant_message": "output",
                "completion_tokens": "usage_output_tokens",
                "external_agent_id": "external_agent_id"
            },
            "transforms": {
                "cost_usd": "to_float",
                "event_kind": "lower",
                "latency_ms": "to_int",
                "recorded_at": "iso8601",
                "metadata_tags": "json_dumps",
                "prompt_tokens": "to_int",
                "completion_tokens": "to_int"
            }
        }
    },
    "langsmith": {
        "record_shape": "csv",
        "description": "LangSmith runs (CSV).",
        "definition": {
            "field_map": {
                "status": "status",
                "cost_usd": "total_cost",
                "event_id": "id",
                "trace_id": "trace_id",
                "tool_name": "tool_name",
                "agent_name": "name",
                "event_kind": "run_type",
                "latency_ms": "latency_ms",
                "session_id": "tags.session_id",
                "agent_scope": "agent_scope",
                "home_org_id": "home_org_id",
                "recorded_at": "start_time",
                "agent_origin": "agent_origin",
                "user_message": "inputs.input",
                "metadata_tags": "tags",
                "prompt_tokens": "prompt_tokens",
                "system_prompt": "inputs.system",
                "agent_protocol": "agent_protocol",
                "agent_trust_level": "agent_trust_level",
                "assistant_message": "outputs.output",
                "completion_tokens": "completion_tokens",
                "external_agent_id": "external_agent_id"
            },
            "transforms": {
                "status": "status_ok",
                "cost_usd": "to_float",
                "latency_ms": "to_int",
                "recorded_at": "iso8601",
                "metadata_tags": "json_dumps",
                "prompt_tokens": "to_int",
                "completion_tokens": "to_int"
            }
        }
    }
}


# ── resolver: org overrides global ────────────────────────────────────────────

def resolve_mapper_sync(conn, org_id: str, format_name: str) -> Optional[Dict[str, Any]]:
    """Return the resolved mapper row for (org_id, format_name), org tier first.
    conn is a sync psycopg connection (worker side). Returns a dict with
    mapper_kind, record_shape, definition, code_ref — or None if unmapped."""
    with conn.cursor() as cur:
        cur.execute(
            """SELECT mapper_kind, record_shape, definition, code_ref
               FROM format_registry_org
               WHERE org_id = %s AND format_name = %s AND enabled = true""",
            (org_id, format_name),
        )
        row = cur.fetchone()
        if row is None:
            cur.execute(
                """SELECT mapper_kind, record_shape, definition, code_ref
                   FROM format_registry_global
                   WHERE format_name = %s AND enabled = true""",
                (format_name,),
            )
            row = cur.fetchone()
    if row is None:
        return None
    return {
        "mapper_kind": row[0],
        "record_shape": row[1],
        "definition": row[2],
        "code_ref": row[3],
    }
