"""
BIS v2 — Agent registry resolver

Bridges BigQuery's text claimed_agent_id (e.g., "customer_data_validator_01")
to agent_registry.bis_agent_id (UUID) — the FK target on bis_signatures.

Auto-registers agents on first sight with bis_verified=false. Operators can
later edit the registry row to fill in claimed_name, role, business_unit,
class_id, etc. Auto-registered rows are tagged in attributes JSONB as
{"auto_registered": true, "first_seen_event_id": <event_id>} so operators
can filter them in the inventory view.

Why a dedicated module
----------------------
This logic is BIS-internal — only the tick handler, drift module, and
baseline module ever resolve agents. Keeping it out of store.py (which
will already be busy with signatures/baselines/evidence) keeps each
file's responsibility narrow.

Concurrency model
-----------------
Concurrent ticks for the same env may see the same brand-new
claimed_agent_id at the same moment. We rely on Postgres atomicity:
    INSERT ... ON CONFLICT (existing unique index) DO NOTHING RETURNING bis_agent_id
The unique partial index `idx_agent_registry_org_claimed` enforces:
    one row per (org_id, claimed_agent_id) WHERE claimed_agent_id IS NOT NULL
On conflict, the INSERT returns no rows; we follow up with a SELECT to
read whichever UUID won the race.

No advisory lock is needed here. Unlike vocabulary index assignment
(which spans SELECT MAX → INSERT and requires explicit locking), agent
registration is a single atomic DB operation by design.

API surface
-----------
resolve_agent_uuid(pool, org_id, claimed_agent_id, env_id, first_seen_event_id)
    -> tuple[uuid.UUID, bool]
    Single-agent resolver. Returns (uuid, was_newly_registered).

resolve_agent_uuids(pool, org_id, claimed_agent_ids, env_id_by_claimed_id,
                    first_seen_event_id_by_claimed_id)
    -> tuple[dict[str, uuid.UUID], list[str]]
    Batch resolver. Returns (mapping, list_of_newly_registered_ids).
    Each agent gets its own env_id and first_seen_event_id from the maps;
    the caller (tick handler) populates these from the latest event seen
    per agent in the BQ batch.

get_agent_class_id(pool, org_id, bis_agent_id)
    -> str | None
    Read class_id for an already-resolved agent. None means no class
    assigned (operator hasn't categorized this agent yet).
"""

import uuid
from typing import Iterable

import asyncpg


# ---------------------------------------------------------------------------
# Internal SQL fragments
# ---------------------------------------------------------------------------

# Insert a new agent row. ON CONFLICT relies on the existing partial unique
# index `idx_agent_registry_org_claimed` which covers
#   (org_id, claimed_agent_id) WHERE claimed_agent_id IS NOT NULL.
#
# Note: we use the unique index's column list (not its name) because asyncpg's
# server-side parsing requires the column list form for ON CONFLICT.
#
# attributes JSONB carries the provenance trail. Operators can filter
#   WHERE attributes->>'auto_registered' = 'true'
# to find unconfirmed agents in their inventory view.
#
# bis_verified, bis_confidence, bis_match_decision, bis_baseline_id are
# explicitly left at their column defaults (false, NULL, NULL, NULL) — auto-
# registration must NEVER imply behavioral verification.
_INSERT_AGENT_SQL = """
INSERT INTO agent_registry
    (org_id, claimed_agent_id, env_id, attributes, is_active)
VALUES
    ($1, $2, $3, $4::jsonb, TRUE)
ON CONFLICT (org_id, claimed_agent_id)
    WHERE claimed_agent_id IS NOT NULL
    DO NOTHING
RETURNING bis_agent_id
"""

_LOOKUP_AGENT_SQL = """
SELECT bis_agent_id
FROM agent_registry
WHERE org_id = $1 AND claimed_agent_id = $2
"""

_READ_CLASS_ID_SQL = """
SELECT class_id
FROM agent_registry
WHERE org_id = $1 AND bis_agent_id = $2
"""


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


async def resolve_agent_uuid(
    pool: asyncpg.Pool,
    org_id: str,
    claimed_agent_id: str,
    env_id: str | None = None,
    first_seen_event_id: str | None = None,
) -> tuple[uuid.UUID, bool]:
    """Resolve a BigQuery claimed_agent_id to its agent_registry UUID,
    auto-registering on first sight.

    Args:
        pool:                 asyncpg pool
        org_id:               from the BQ event row
        claimed_agent_id:     the agent's text identifier from BigQuery
        env_id:               env where the agent was first seen (optional;
                              stored on the row if provided)
        first_seen_event_id:  BQ event_id for provenance trail (optional;
                              stored in attributes JSONB if provided)

    Returns:
        (bis_agent_id, was_newly_registered)
        was_newly_registered is True only on first sight — used by the tick
        handler to count auto-registrations in bis_runs.
    """
    if not claimed_agent_id:
        raise ValueError("claimed_agent_id must be a non-empty string")

    attributes_json = _build_attributes_json(first_seen_event_id)

    # Try insert; on conflict, fall through to select.
    inserted_uuid = await pool.fetchval(
        _INSERT_AGENT_SQL,
        org_id,
        claimed_agent_id,
        env_id,
        attributes_json,
    )
    if inserted_uuid is not None:
        return inserted_uuid, True

    # Conflict — agent already exists. Read its UUID.
    existing_uuid = await pool.fetchval(
        _LOOKUP_AGENT_SQL,
        org_id,
        claimed_agent_id,
    )
    if existing_uuid is None:
        # This should be unreachable: ON CONFLICT means the row exists, the
        # subsequent SELECT must find it. If we land here, the row was
        # deleted between the insert attempt and the lookup, or the unique
        # index isn't actually enforcing what we think. Fail loud.
        raise RuntimeError(
            f"agent registry resolution failed for "
            f"org_id={org_id} claimed_agent_id={claimed_agent_id}: "
            f"insert reported conflict but lookup found no row"
        )
    return existing_uuid, False


async def resolve_agent_uuids(
    pool: asyncpg.Pool,
    org_id: str,
    claimed_agent_ids: Iterable[str],
    env_id_by_claimed_id: dict[str, str | None] | None = None,
    first_seen_event_id_by_claimed_id: dict[str, str | None] | None = None,
) -> tuple[dict[str, uuid.UUID], list[str]]:
    """Batch resolve a set of claimed_agent_ids.

    Each agent is resolved one at a time (intentional — auto-registration
    is rare in steady state, and per-agent resolution gives clear error
    messages when something goes wrong). For the tick path, the typical
    case is "all agents already exist" — N quick SELECT-equivalent calls.

    Args:
        pool:        asyncpg pool
        org_id:      org for all agents in this batch
        claimed_agent_ids: iterable of text identifiers; duplicates collapse
        env_id_by_claimed_id:
                     optional map of claimed_agent_id -> env_id. If a
                     given id is not in the map, env_id is recorded as NULL.
        first_seen_event_id_by_claimed_id:
                     optional map of claimed_agent_id -> BQ event_id.

    Returns:
        (uuid_by_claimed_id, newly_registered_claimed_ids)
        - uuid_by_claimed_id maps every input id to its UUID
        - newly_registered_claimed_ids is the subset that was auto-created
          this call. Used by the tick handler to surface the count in
          bis_runs.
    """
    env_id_by_claimed_id = env_id_by_claimed_id or {}
    first_seen_event_id_by_claimed_id = first_seen_event_id_by_claimed_id or {}

    # De-duplicate while preserving order
    unique_ids: list[str] = []
    seen: set[str] = set()
    for cid in claimed_agent_ids:
        if cid and cid not in seen:
            seen.add(cid)
            unique_ids.append(cid)

    if not unique_ids:
        return {}, []

    uuid_by_id: dict[str, uuid.UUID] = {}
    newly_registered: list[str] = []

    for cid in unique_ids:
        agent_uuid, was_new = await resolve_agent_uuid(
            pool=pool,
            org_id=org_id,
            claimed_agent_id=cid,
            env_id=env_id_by_claimed_id.get(cid),
            first_seen_event_id=first_seen_event_id_by_claimed_id.get(cid),
        )
        uuid_by_id[cid] = agent_uuid
        if was_new:
            newly_registered.append(cid)

    return uuid_by_id, newly_registered


async def get_agent_class_id(
    pool: asyncpg.Pool,
    org_id: str,
    bis_agent_id: uuid.UUID,
) -> str | None:
    """Read the class_id for an already-resolved agent.

    Returns None if:
      - agent has no class assigned (operator hasn't filled it in), or
      - agent doesn't exist (caller should have resolved first)

    Used by drift.py to decide whether to compute the per-class drift
    component of a verify result.
    """
    return await pool.fetchval(_READ_CLASS_ID_SQL, org_id, bis_agent_id)


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------


def _build_attributes_json(first_seen_event_id: str | None) -> str:
    """Build the attributes JSONB body for an auto-registered row.

    Always includes auto_registered: true. Includes first_seen_event_id
    if available — gives operators the BQ row to inspect when reviewing
    a newly auto-registered agent.

    Returns a JSON string (asyncpg will accept this and cast to JSONB).
    """
    import json

    attrs: dict[str, object] = {"auto_registered": True}
    if first_seen_event_id:
        attrs["first_seen_event_id"] = first_seen_event_id
    return json.dumps(attrs, sort_keys=True)
