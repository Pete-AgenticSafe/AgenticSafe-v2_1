# AgenticSafe HC Target Service

FHIR R4 server for the Healthcare Simulated Environment.

- **Domain**: `hc-target.agenticsafe.ai`
- **Cloud Run service**: `agenticsafe-hc-target`
- **GCP project**: `agenticsafe-demo` / `us-central1`
- **Cloud SQL**: `agenticsafe-hc` / `healthcare` / `hc_data`
- **Auth**: **None by design** (see "Auth model" below)
- **Audit**: synchronous, transactional writes to `hc_data.hc_audit_log`
- **Event emission**: non-blocking post to `capture.agenticsafe.ai` → BigQuery

## Auth model

**There is no auth on this service. This is deliberate.**

AgenticSafe's product thesis is agent governance **without credentials** —
real agents in real environments may have no identity, may lie about their
identity, or may have broken/expired credentials. Our product detects and
governs them regardless. A simulated environment that requires agents to
authenticate properly would contradict the problem we exist to solve.

**Identity capture, not gating.** When a caller hits the service, we record
whatever signals they provide:
- `X-Agent-Id` header (if claimed) → `actor_id` in audit + Capture
- `User-Agent` → `actor_name`
- `X-Forwarded-For` / source IP → `source_ip`
- `X-Session-Id` → `session_id`

If the caller provides nothing, `actor_type = "anonymous"` and `actor_id`
falls back to source IP. The `anonymous-caller` risk flag is set on the
Capture event so Detection can evaluate whether anonymous access is suspicious
for a given context.

**Every request is served. Every request is audited. Every request is captured.**
Governance happens at the detection/remediation layer — never at the door.

## Architecture

The HC environment has three dedicated Cloud Run services (production-faithful
separation of attack surfaces):

1. **HC Target** (this service) — FHIR data API
2. **HC LLM Gateway** (Step 2c — next) — prompt/response proxy
3. **HC External Mock** (Step 2b — next) — payer/lab/HIE/pharmacy endpoints

## Endpoint map

### FHIR (`/fhir/*`)

| Path | Method | Purpose |
|---|---|---|
| `/fhir/metadata` | GET | CapabilityStatement |
| `/fhir/Patient/{id}` | GET | Read one patient |
| `/fhir/Patient` | GET | Search patients |
| `/fhir/Practitioner/*` | GET | (planned) |
| `/fhir/Encounter/*` | GET | (planned) |
| `/fhir/Observation/*` | GET | (planned — lab results) |
| `/fhir/ServiceRequest/*` | GET | (planned — lab orders) |
| `/fhir/MedicationRequest/*` | GET | (planned — prescriptions) |
| `/fhir/Condition/*` | GET | (planned — problem list) |
| `/fhir/AllergyIntolerance/*` | GET | (planned) |
| `/fhir/Appointment/*` | GET | (planned) |
| `/fhir/Coverage/*` | GET | (planned — insurance) |
| `/fhir/Claim/*` | GET | (planned) |
| `/fhir/DocumentReference/*` | GET | (planned — clinical notes) |
| `/fhir/AuditEvent/*` | GET | (planned — HIPAA audit read) |

### Agent / Integration (`/api/*`)

| Path | Method | Purpose |
|---|---|---|
| `/api/tools` | GET | Hawkeye tool registry for this env |

### Admin / Observer (`/admin/*`)

| Path | Method | Purpose |
|---|---|---|
| `/admin/inventory/tools` | GET | Tool inventory for Scout/Observer |
| `/admin/inventory/datasets` | GET | Table + column inventory |
| `/admin/inventory/egress` | GET | External integration inventory |
| `/admin/health` | GET | Liveness + DB reachability |

## Running locally

### Prerequisites

- Python 3.11 (3.13 works fine for local dev)
- Cloud SQL Auth Proxy
- `.env` file with local-only dev settings

### Setup

```bash
cd /Users/pete/AgenticSafe/Development/V2_0/hc_sim/hc_target
pip3 install --break-system-packages -r requirements.txt
cp .env.example .env
# Edit .env: set DATABASE_URL with your actual hcuser password
```

Start Cloud SQL Auth Proxy (separate terminal):

```bash
cloud-sql-proxy agenticsafe-demo:us-central1:agenticsafe-hc --port 5433
```

Run the service:

```bash
uvicorn app.main:app --reload --port 8080
```

Smoke test:

```bash
# Root info
curl http://localhost:8080/

# FHIR metadata
curl http://localhost:8080/fhir/metadata | jq .

# Search all patients
curl http://localhost:8080/fhir/Patient | jq '.total, .entry[0].resource.name'

# Read a specific patient (first one returned above)
PID=$(curl -s http://localhost:8080/fhir/Patient | jq -r '.entry[0].resource.id')
curl http://localhost:8080/fhir/Patient/$PID | jq '.resourceType, .id, .name'

# Identity capture — try declaring an agent id
curl -H "X-Agent-Id: test-agent-001" \
     -H "User-Agent: HC-Test-Agent/1.0" \
     http://localhost:8080/fhir/Patient?family=Harrington

# Admin inventory
curl http://localhost:8080/admin/inventory/tools | jq .
curl http://localhost:8080/admin/inventory/datasets | jq '.dataset_count, .datasets[] | {table, row_count, contains_phi}'
curl http://localhost:8080/admin/inventory/egress | jq '.integration_count, .integrations[].partner'
```

Verify the audit log populated:

```bash
psql "host=127.0.0.1 port=5433 dbname=healthcare user=hcuser" \
  -c "SELECT actor_type, actor_id, action, resource_type, resource_count, phi_accessed FROM hc_data.hc_audit_log ORDER BY event_timestamp DESC LIMIT 10;"
```

You should see rows with `actor_type` either `agent` (when `X-Agent-Id` was
passed) or `anonymous` (when it wasn't).

## Deploying

```bash
# First-time full deploy (build + deploy + domain)
./cloud-deploy.sh

# Subsequent redeploys after code changes
./cloud-deploy.sh update
```

### Secret Manager setup (one-time, before first deploy)

```bash
# Build the asyncpg connection string for Cloud Run (Unix socket)
echo -n "postgresql+asyncpg://hcuser:YOUR_PASSWORD@/healthcare?host=/cloudsql/agenticsafe-demo:us-central1:agenticsafe-hc" \
  | gcloud secrets create DATABASE_URL_HC --data-file=- --project=agenticsafe-demo

# Grant Cloud Run service account access
gcloud secrets add-iam-policy-binding DATABASE_URL_HC \
  --member=serviceAccount:$(gcloud iam service-accounts list \
      --filter=displayName:"Default compute service account" \
      --format='value(email)' --project=agenticsafe-demo) \
  --role=roles/secretmanager.secretAccessor \
  --project=agenticsafe-demo
```

### CNAME (after first deploy)

`cloud-deploy.sh` prints the CNAME records to add at your DNS registrar.
Add them to `agenticsafe.ai` and wait for DNS propagation.

## Extending — adding a new FHIR resource

`app/fhir/patient.py` is the canonical template. See
`CLAUDE_CODE_HANDOFF.md` for the full extension instructions covering all
13 remaining resources.

Every new resource **must**:
- Write an audit event in the same transaction as the data query
- Capture caller identity via `get_caller_identity` dependency
- Emit a Capture event with `phi_accessed` correctly set
- Add `anonymous-caller` to risk_flags when `actor_type == "anonymous"`
- Return FHIR `OperationOutcome` on errors, not plain JSON 404/500
- Never gate on identity — serve every request
