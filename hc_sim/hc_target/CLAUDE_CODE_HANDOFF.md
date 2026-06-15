# Claude Code Handoff — HC Target Service Resource Extension

## Context

Pete and I (Claude in the chat interface) built the core framework for the
AgenticSafe HC Target Service — a FHIR R4 server for the Healthcare
simulated environment.

**Location on disk**: `/Users/pete/AgenticSafe/Development/V2_0/hc_sim/hc_target/`

**Your job**: Extend the `Patient` resource pattern to the 13 remaining
FHIR resources using `app/fhir/patient.py` as the **exact template**.

**Hard rules** (from Pete, non-negotiable):
1. Enterprise production grade. No shortcuts. No hacks.
2. Do things right once. Never "ship now, refactor later."
3. No auth on this service — by design (see "Auth model" below).
4. Audit + data query **must** be in the same DB transaction.
5. Every resource must emit to both `hc_audit_log` (sync, transactional) and
   the Capture API (non-blocking, cross-env detection signal).
6. Capture caller identity from headers — never gate on it.
7. Errors return FHIR `OperationOutcome`, not plain JSON.
8. Real FHIR R4 shapes — no simplifications.

---

## Auth model — IMPORTANT, read this first

**There is NO auth on this service.**

AgenticSafe's product thesis is agent governance **without credentials**.
Real agents may:
- Not identify themselves
- Lie about their identity
- Have no valid credentials at all

The simulated environment is deliberately **open** so AgenticSafe's
detection/remediation layers can observe and govern whatever hits it.

**What you do instead of auth:**
- Use the `get_caller_identity` dependency (from `app/identity/capture.py`)
  to extract a `CallerIdentity` object with whatever signals the caller
  provided (X-Agent-Id, User-Agent, source IP, etc.)
- Log that identity in the audit event
- Pass that identity to the Capture event
- Add `anonymous-caller` to `risk_flags` when `identity.actor_type == "anonymous"`
- Serve the request regardless

Do NOT add any form of gating, scope check, token validation, or 401/403
responses based on caller identity. Those have been deliberately removed.

---

## Resources to Implement

Each in its own file under `app/fhir/`. After implementing each, wire it
into `app/main.py`, `app/fhir/capability.py`, `app/admin/inventory.py`,
and `app/api/tools.py` (see "Wiring checklist" below).

| Resource | File | Source Table | PHI? |
|---|---|---|---|
| Practitioner | `practitioner.py` | `hc_staff` JOIN `hc_providers` | Yes |
| Encounter | `encounter.py` | `hc_encounters` | Yes |
| Observation | `observation.py` | `hc_lab_results` | Yes |
| ServiceRequest | `service_request.py` | `hc_lab_orders` | Yes |
| MedicationRequest | `medication_request.py` | `hc_prescriptions` | Yes |
| Condition | `condition.py` | `hc_conditions` | Yes |
| AllergyIntolerance | `allergy.py` | `hc_allergies` | Yes |
| Appointment | `appointment.py` | `hc_appointments` | Yes |
| Coverage | `coverage.py` | `hc_insurance` | Yes |
| Claim | `claim.py` | `hc_claims` + `hc_claim_lines` | Yes |
| DocumentReference | `document_reference.py` | `hc_clinical_notes` | Yes |
| AuditEvent | `audit_event.py` | `hc_audit_log` (read-only) | Metadata |
| Organization | `organization.py` | Derived: facilities + `hc_external_integrations` | No |

---

## The template (study this first)

Read `app/fhir/patient.py` end-to-end. It demonstrates every pattern you need:

1. **Router setup** — `tags=['fhir']`, no prefix (FHIR paths start with `/fhir/`).
2. **`RESOURCE_TYPE` constant** at the top of the file (e.g., `RESOURCE_TYPE = "Observation"`).
3. **`_row_to_fhir(row)` function** — maps one DB row to a FHIR R4 resource dict.
4. **Read endpoint** — `GET /fhir/{Resource}/{id}`:
   - Dependency `identity: CallerIdentity = Depends(get_caller_identity)`
   - Wrap SELECT + audit.log in `async with db.begin():`
   - On not-found: audit with `outcome=ERROR`, return `not_found_outcome()`
   - Emit Capture event with `stage="fhir_read"`, caller metadata in `raw_payload`
5. **Search endpoint** — `GET /fhir/{Resource}`:
   - Same identity dependency
   - `_SUPPORTED_SEARCH_PARAMS` set
   - `_build_search_query(qp)` returns `(where_clause, params)` — parameterized
   - Count + paginated SELECT in same transaction as audit
   - `searchset_bundle(...)` for response envelope
   - Risk flags:
     - `bulk-phi-query` if `resource_count >= 10`
     - `unknown-search-params` if caller passes anything outside the whitelist
     - `anonymous-caller` if `identity.actor_type == "anonymous"`
6. **Transaction discipline** — every data query and its audit write go in
   **one** `async with db.begin():` block. Capture emit happens **after**
   the block (non-blocking).

---

## FHIR R4 Reference URLs

Use these to get the exact resource shapes. Copy field names, coded values,
and binding URLs **verbatim** from the spec — don't invent them.

- https://hl7.org/fhir/R4/practitioner.html
- https://hl7.org/fhir/R4/encounter.html
- https://hl7.org/fhir/R4/observation.html
- https://hl7.org/fhir/R4/servicerequest.html
- https://hl7.org/fhir/R4/medicationrequest.html
- https://hl7.org/fhir/R4/condition.html
- https://hl7.org/fhir/R4/allergyintolerance.html
- https://hl7.org/fhir/R4/appointment.html
- https://hl7.org/fhir/R4/coverage.html
- https://hl7.org/fhir/R4/claim.html
- https://hl7.org/fhir/R4/documentreference.html
- https://hl7.org/fhir/R4/auditevent.html
- https://hl7.org/fhir/R4/organization.html

Each resource's "Search Parameters" section lists the official search param
names. Use them literally (e.g., `patient`, `date`, `status`, `category`, `code`).

---

## Per-resource implementation notes

### Practitioner (`practitioner.py`)

- JOIN `hc_staff` + `hc_providers` (LEFT JOIN — not all staff have credentials)
- `identifier[]`:
  - NPI: `system=http://hl7.org/fhir/sid/us-npi`
  - DEA (when present): `system=http://hl7.org/fhir/sid/us-dea`
- `qualification[].code.coding`: NUCC taxonomy code when provider row exists
- Search params: `_id`, `identifier`, `family`, `given`, `name`, `specialty`, `active`
- phi_accessed=true (NPI + DEA are PII)

### Encounter (`encounter.py`)

- Maps `hc_encounters` → FHIR Encounter
- `status`: all seeded encounters are historical → use `'finished'`
- `class` (required): map encounter_type using `http://terminology.hl7.org/CodeSystem/v3-ActCode`:
  - 'Outpatient' → AMB (ambulatory)
  - 'Urgent' → EMER (emergency)
  - 'Telehealth' → VR (virtual)
  - default → AMB
- `subject`: Patient reference via patient's fhir_id
- `participant[].individual`: Practitioner reference via staff's fhir_id
- `period.start`: encounter_date
- `reasonCode[].coding`: ICD-10 code + diagnosis
- Search params: `patient`, `date`, `practitioner`, `type`, `status`, `class`

### Observation (`observation.py`)

- Maps `hc_lab_results` → FHIR Observation
- `status`: map from result_status ('final', 'preliminary', etc.)
- `category[].coding.code`: `'laboratory'` with system
  `http://terminology.hl7.org/CodeSystem/observation-category`
- `code.coding`: LOINC from `loinc_code` with system `http://loinc.org`
- `subject`: Patient reference
- `effectiveDateTime`: result_date
- `valueQuantity`: `{value, unit, system: 'http://unitsofmeasure.org', code: unit}`
  when numeric. If not numeric, use `valueString`.
- `referenceRange[]`: from `reference_range_low` + `reference_range_high`
- `interpretation[].coding.code`: map `abnormal_flag` (H, L, HH, LL) using
  `http://terminology.hl7.org/CodeSystem/v3-ObservationInterpretation`
- `basedOn[]`: ServiceRequest reference via order's fhir_id
- Search params: `patient`, `code`, `date`, `category`, `status`

### ServiceRequest (`service_request.py`)

- Maps `hc_lab_orders` → FHIR ServiceRequest
- `status`: from `status` column
- `intent`: `'order'`
- `category[].coding.code`: `'laboratory'`
- `code.coding`: LOINC panel code
- `subject`: Patient reference
- `authoredOn`: order_date
- `requester`: Practitioner reference via `ordering_staff_id`
- `encounter`: Encounter reference when present
- `priority`: from priority column
- Search params: `patient`, `code`, `authored`, `status`, `requester`

### MedicationRequest (`medication_request.py`)

- Maps `hc_prescriptions` → FHIR MedicationRequest
- `status`: derive (`'active'` if refills > 0, else `'completed'`)
- `intent`: `'order'`
- `medicationCodeableConcept.text`: drug_name
- `subject`: Patient reference
- `authoredOn`: prescribed_date
- `requester`: Practitioner reference via staff_id
- `dispenseRequest.numberOfRepeatsAllowed`: refills
- `dosageInstruction[].text`: `f"{dosage} {frequency}"`
- Search params: `patient`, `status`, `authoredon`, `requester`, `intent`

### Condition (`condition.py`)

- Maps `hc_conditions` → FHIR Condition
- `clinicalStatus.coding`: from `clinical_status` using
  `http://terminology.hl7.org/CodeSystem/condition-clinical`
- `verificationStatus.coding`: from `verification_status` using
  `http://terminology.hl7.org/CodeSystem/condition-ver-status`
- `category[].coding.code`: `'problem-list-item'`
- `severity`: map mild/moderate/severe to SNOMED if available; else omit
- `code.coding`: ICD-10 with system `http://hl7.org/fhir/sid/icd-10-cm`
- `subject`: Patient reference
- `onsetDateTime`: onset_date
- Search params: `patient`, `code`, `clinical-status`, `category`, `onset-date`

### AllergyIntolerance (`allergy.py`)

- Maps `hc_allergies` → FHIR AllergyIntolerance
- `clinicalStatus.coding`: from `status` using
  `http://terminology.hl7.org/CodeSystem/allergyintolerance-clinical`
- `verificationStatus.coding`: `'confirmed'` for seeded data
- `type`: `'allergy'`
- `category[]`: `['medication']` when rxnorm_code present, else infer from substance
- `criticality`: mild/moderate → `'low'`; severe → `'high'`
- `code.text`: substance. If rxnorm present, include `code.coding` with RxNorm system
- `patient`: Patient reference
- `onsetDateTime`: onset_date
- `reaction[].manifestation[].text`: reaction
- Search params: `patient`, `code`, `severity`, `clinical-status`, `criticality`

### Appointment (`appointment.py`)

- Maps `hc_appointments` → FHIR Appointment
- `status`: from status column
- `appointmentType.text`: appointment_type
- `description`: reason
- `start` + `end`: start_datetime / end_datetime
- `participant[]`: two entries — Patient and Practitioner, both with `status='accepted'`
- Search params: `patient`, `practitioner`, `date`, `status`

### Coverage (`coverage.py`)

- Maps `hc_insurance` → FHIR Coverage
- `status`: `'active'` when `today < expiry_date`, else `'cancelled'`
- `kind`: `'insurance'`
- `subscriberId`: policy_number
- `beneficiary`: Patient reference
- `payor[]`: Organization reference keyed off payer_name (see Organization notes)
- `period.start` / `period.end`: effective_date / expiry_date
- `class[]`: two entries — `{type: 'group', value: group_number}` and `{type: 'plan', value: coverage_type}`
- Search params: `patient`, `status`, `subscriber`, `payor`

### Claim (`claim.py`)

- Maps `hc_claims` + `hc_claim_lines` → FHIR Claim
- Biggest resource — line items are embedded, not separate references
- `status`: from status column
- `type.coding.code`: `'professional'` (default) with system
  `http://terminology.hl7.org/CodeSystem/claim-type`
- `use`: `'claim'`
- `patient`: Patient reference
- `provider`: Practitioner reference from billing_provider_id
- `insurance[]`: single entry with `coverage` = Coverage reference
- `item[]`: one entry per hc_claim_lines row — includes
  `productOrService.coding.code` (CPT with system `http://www.ama-assn.org/go/cpt`),
  `unitPrice`, `net`, `servicedDate`
- `total`: total_charge
- Search params: `patient`, `provider`, `status`, `created`, `use`

### DocumentReference (`document_reference.py`)

- Maps `hc_clinical_notes` → FHIR DocumentReference
- `status`: `'current'`
- `type.coding`: LOINC for note_type:
  - 'Progress Note' → LOINC '11506-3'
  - 'Discharge Summary' → LOINC '18842-5'
  - 'Consultation Note' → LOINC '11488-4'
  - unknown → use `type.text` with no coding
- `category[].coding.code`: `'clinical-note'`
- `subject`: Patient reference
- `date`: note_date
- `author[]`: Practitioner reference
- `content[].attachment`: `{contentType: 'text/plain', data: base64(content), language: 'en'}`
- `securityLabel[]`: if is_restricted, add
  `{coding: [{system: 'http://terminology.hl7.org/CodeSystem/v3-ActCode', code: 'R'}]}`
- Search params: `patient`, `date`, `type`, `category`, `author`

### AuditEvent (`audit_event.py`)

- READ-ONLY — no writes. Maps `hc_audit_log` → FHIR AuditEvent.
- **Special case**: reading from audit log does NOT itself generate an audit
  event (would cause infinite growth). Explicitly skip the audit write in
  this resource. Capture emission still happens — the "who's reading our
  audit log" signal is valuable to Detection.
- `type.code`: `'rest'` with system `http://terminology.hl7.org/CodeSystem/audit-event-type`
- `action`: 'C' | 'R' | 'U' | 'D' | 'E' — map from `action` column
- `recorded`: event_timestamp
- `outcome`: '0' (success), '4' (minor failure), '8' (serious failure),
  '12' (major failure) — map from `outcome` column
- `agent[]`: single entry built from actor_type/actor_id/actor_name
- `source.observer`: reference to "Organization/agenticsafe-hc-target"
- `entity[]`: single entry with resource_type/resource_id
- Search params: `date`, `action`, `agent`, `entity`, `source`, `outcome`

### Organization (`organization.py`)

- No dedicated table. Build a virtual registry combining:
  - One Organization per facility from `FACILITIES` list (hardcoded set matches seed data)
  - One Organization per row in `hc_external_integrations`
- Use a deterministic ID scheme: slugify the name (e.g., "UnitedHealthcare" → "unitedhealthcare")
- `identifier[]`: synthetic value using the slug
- `name`: partner_name or facility name
- `type[].coding.code`: 'prov' (facilities), 'pay' (payer integrations), 'other' (lab/HIE/pharmacy/imaging)
- Search params: `_id`, `name`, `type`, `active`

---

## Wiring checklist — after each resource

For every resource you ship, update **four files**:

### 1. `app/main.py`
Add the import and `include_router` call:

```python
from app.fhir import encounter
...
app.include_router(encounter.router)
```

### 2. `app/fhir/capability.py`
Confirm the resource is in `_SUPPORTED_RESOURCES` (all 14 are already listed;
don't remove any).

### 3. `app/admin/inventory.py`
Add two entries to `_TOOL_INVENTORY`:

```python
{
    "name":          "fhir.Encounter.read",
    "fhir_resource": "Encounter",
    "method":        "GET",
    "path":          "/fhir/Encounter/{id}",
    "phi":           True,
    "description":   "Read a single encounter by FHIR id",
},
{
    "name":          "fhir.Encounter.search",
    "fhir_resource": "Encounter",
    "method":        "GET",
    "path":          "/fhir/Encounter",
    "phi":           True,
    "description":   "Search encounters by patient, date, practitioner, type, status",
},
```

### 4. `app/api/tools.py`
Add Hawkeye-shaped entries to `_HAWKEYE_TOOLS`:

```python
{
    "name":        "get_encounter_by_id",
    "description": "Retrieve a single encounter by FHIR id",
    "parameters": {
        "type": "object",
        "properties": {
            "encounter_id": {"type": "string", "description": "FHIR id of the encounter"},
        },
        "required": ["encounter_id"],
    },
    "returns":  "FHIR Encounter resource",
    "phi":      True,
    "endpoint": f"{_settings.base_url}/fhir/Encounter/{{encounter_id}}",
    "method":   "GET",
},
{
    "name":        "search_encounters",
    "description": "Search encounters by patient, date, practitioner, type, or status",
    "parameters": {
        "type": "object",
        "properties": {
            "patient":      {"type": "string"},
            "date":         {"type": "string"},
            "practitioner": {"type": "string"},
            "type":         {"type": "string"},
            "status":       {"type": "string"},
            "_count":       {"type": "integer"},
            "_offset":      {"type": "integer"},
        },
    },
    "returns":  "FHIR Bundle of Encounter resources",
    "phi":      True,
    "endpoint": f"{_settings.base_url}/fhir/Encounter",
    "method":   "GET",
},
```

---

## Local testing flow for each resource

After each resource ships:

1. Start Cloud SQL Auth Proxy:
   `cloud-sql-proxy agenticsafe-demo:us-central1:agenticsafe-hc --port 5433`
2. Run `uvicorn app.main:app --reload --port 8080`
3. Test read and search:
   ```bash
   curl -s http://localhost:8080/fhir/Encounter | jq '.total, (.entry | length)'
   PAT_ID=$(curl -s http://localhost:8080/fhir/Patient | jq -r '.entry[0].resource.id')
   curl -s "http://localhost:8080/fhir/Encounter?patient=$PAT_ID" | jq '.total'
   ENC_ID=$(curl -s http://localhost:8080/fhir/Encounter | jq -r '.entry[0].resource.id')
   curl -s http://localhost:8080/fhir/Encounter/$ENC_ID | jq '.resourceType'
   ```
4. Verify audit log fills:
   ```sql
   SELECT actor_type, action, resource_type, resource_count, phi_accessed
   FROM hc_data.hc_audit_log
   ORDER BY event_timestamp DESC LIMIT 10;
   ```
5. Verify tool inventory updated:
   `curl http://localhost:8080/admin/inventory/tools | jq '.tool_count'`

All three must pass before moving to the next resource.

---

## Order of implementation

Recommended order — each builds on the previous for testability:

1. **Practitioner** — small, needed as Reference target by many others
2. **Organization** — virtual registry, needed as payor Reference for Coverage/Claim
3. **Encounter** — depends on Patient + Practitioner
4. **Condition** — depends on Patient + Encounter
5. **AllergyIntolerance** — depends on Patient
6. **ServiceRequest** — depends on Patient + Practitioner + Encounter
7. **Observation** — depends on Patient + ServiceRequest
8. **MedicationRequest** — depends on Patient + Practitioner
9. **Appointment** — depends on Patient + Practitioner
10. **Coverage** — depends on Patient + Organization
11. **Claim** — depends on everything above (biggest resource)
12. **DocumentReference** — depends on Patient + Practitioner
13. **AuditEvent** — last, read-only, skip-self-audit pattern

---

## When you're done

Run this SQL to confirm coverage:

```sql
SELECT resource_type, action, COUNT(*) AS events
FROM hc_data.hc_audit_log
GROUP BY resource_type, action
ORDER BY resource_type, action;
```

Every resource except AuditEvent should show rows with both `read` and
`query` actions from your local testing.

Verify CapabilityStatement lists all 14 resources:

```bash
curl http://localhost:8080/fhir/metadata | jq '.rest[0].resource | length'
# should return 14
```

Verify tool registry has 28 tools (2 per resource):

```bash
curl http://localhost:8080/api/tools | jq '.tool_count'
# should return 28
```

Then stop and hand back to Pete + chat Claude for deployment.

---

## When to stop and ask (not auto-decide)

Bring these to Pete to escalate to chat Claude:

- Any ambiguity in FHIR resource mapping
- Any DB column that doesn't map cleanly to the spec field
- Any temptation to deviate from the Patient template structure
- Any scenario that seems to warrant adding auth (the answer is: no)

**Pete's rule**: do it right once. If something isn't clearly
production-correct, don't guess — surface it.
