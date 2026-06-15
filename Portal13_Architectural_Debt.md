# Portal13 — Architectural Debt Notes

Discovered during Simulation Module build (Portal13 session). These items work
correctly today but introduce confusion or fragility for future development.

---

## 1. policy_evaluations.transaction_id misnamed

**Status:** Working, misleadingly named.

`policy_evaluations.transaction_id` is the primary key of a verdict — it is NOT a
foreign key to `transactions`. Two distinct lifecycles write to the same column:

- **Completed actions:** capture writes a transactions row, characterize/engine
  evaluates it, both INSERT into policy_evaluations with the same UUID. The
  transaction_id IS findable in transactions.
- **Blocked intents:** characterize evaluates the intent at submission time. The
  agent's action never runs; capture is never invoked. policy_evaluations gets
  a row, but no transactions row exists. The transaction_id is unique to that
  evaluation.

This is the correct architectural separation between gate (characterize) and
recorder (capture). The naming creates the illusion of a foreign key relationship
that doesn't exist by design.

Two complete modules (Learning, Simulation) hit this confusion before we
diagnosed it. Future modules will hit it too if not addressed.

**Recommended fix (Portal14 candidate):**
- Rename column to `evaluation_id` or `intent_id`
- Update all consumers (engine command.py, characterize evaluator.py, learning,
  simulation, command_router, hawkeye, intel — at least 8 locations)
- Migration script: `ALTER TABLE policy_evaluations RENAME COLUMN transaction_id TO evaluation_id`
- This is non-trivial because of the cross-service consumers; coordinate with
  characterize service deploy

---

## 2. Pattern expansion source: rules, not SQL

**Status:** Working as of this session. Documented for clarity.

The Simulation Module's `pattern_expansion` loop uses **guardrail rule space**
as its mutation domain — not transaction event payloads in BigQuery.

**Why:** Blocked intents have no BQ presence. The events that do reach BQ are
only those of completed (i.e. allowed) actions, which are by definition NOT
attacks. So pattern_expansion cannot meaningfully mutate "real attack SQL"
because we have no real attack SQL to mutate.

**What we mutate instead:** For each blocked intent, we look at which
guardrails fired (`policy_evaluations.guardrails_hit`) and look up those
rules in `policy_guardrails`. The LLM proposes near-variant rules + matching
synthetic payloads. The harness evaluates each variant through the real
production guardrail engine.

This is faithful to slide 17-18 of the technical presentation:
> "expand the threat space — generate near-variants that test the boundaries
> of current detection"

The boundary being tested is the **rule definition**, not the SQL specifically.

If/when characterize starts persisting blocked-intent payloads (e.g. to BQ
or to a new `blocked_intents` table), pattern_expansion can additionally
incorporate the actual attack SQL as another seed source.

---

## 3. policy_evaluations has no FK constraint

**Status:** Latent.

`policy_evaluations.transaction_id` has no NOT NULL constraint and no FK
constraint to `transactions`. This is correct given (1) above, but it means
nothing prevents bad writes from inserting null/garbage values. Add either:

- A CHECK constraint requiring it be a valid UUID
- Document explicitly that it's a primary key, not a foreign key

---

## 4. agenticsafe-evaluate scheduler is paused but not archived

**Status:** Paused, declared legacy. File is still in the repo with 3 .bak
versions of command.py.

Should either be:
- Deleted entirely (scheduler job + code)
- Or archived clearly (rename router, add a deprecation comment, separate
  the file into engine/legacy/)

Right now it's confusing to grep through the codebase and find duplicate
definitions in `.bak` files that match production names.
