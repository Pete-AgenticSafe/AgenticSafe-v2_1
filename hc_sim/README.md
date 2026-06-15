# HC Sim — Tier C Seed

Seeds the `hc_data` schema of the `agenticsafe-hc` Cloud SQL instance with
a clinically coherent dataset for the Healthcare simulated environment.

## What gets seeded

**Tier C tables (truncated and rebuilt on each run unless `--preserve-existing`):**
- `hc_providers` — credentials on a subset of clinical staff
- `hc_external_integrations` — payer / lab / HIE / pharmacy / imaging endpoints
- `hc_conditions` — problem-list entries driven by patient profile
- `hc_allergies` — drug and substance allergies
- `hc_lab_orders` — `ServiceRequest`s for real LOINC panels
- `hc_lab_results` — `Observation` rows per analyte (condition-aware abnormal flags)
- `hc_appointments` — past + upcoming
- `hc_claims` + `hc_claim_lines` — billing for existing encounters, real CPT codes

**Left untouched (seeded in Portal12):**
- `hc_patients`, `hc_patients_public`, `hc_staff`, `hc_encounters`,
  `hc_prescriptions`, `hc_clinical_notes`, `hc_insurance`

**Left empty by design:**
- `hc_audit_log` — populated at runtime by the target service + Observer

## Prerequisites

1. Python 3.11 (Homebrew 3.14 won't compile some async libs — not used here,
   but keeping the project-wide version pin)
2. Tier C schema already applied (`01_schema_tier_c.sql`)
3. Cloud SQL Auth Proxy installed
4. ADC authenticated as `pfitz1138@gmail.com`

## Setup

```bash
cd /Users/pete/AgenticSafe/Development/V2_0/hc_sim
python3.11 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

## Run

Terminal 1 — start Cloud SQL Auth Proxy on port 5433:

```bash
cloud-sql-proxy agenticsafe-demo:us-central1:agenticsafe-hc --port 5433
```

Terminal 2 — run the seed:

```bash
source .venv/bin/activate
python seed_hc_tier_c.py \
    --host 127.0.0.1 --port 5433 \
    --db healthcare --user hcuser \
    --patients 200 --seed 42
```

You will be prompted for the `hcuser` password.

## Expected output

```
[seed] Starting HC Tier C seed (seed=42)
[seed] Connecting to hcuser@127.0.0.1:5433/healthcare
Password for hcuser@127.0.0.1: ****
[seed] Loaded 20 patients, 10 staff, 25 encounters, 20 insurance records
[seed] Assigned clinical profiles to 20 patients
[seed] Truncating Tier C tables (Portal12 tables untouched)
[seed]   hc_providers: <N> rows
[seed]   hc_external_integrations: 8 rows
[seed]   hc_conditions: <N> rows
[seed]   hc_allergies: <N> rows
[seed]   hc_lab_orders: <N> rows
[seed]   hc_lab_results: <N> rows
[seed]   hc_appointments: <N> rows
[seed]   hc_claims: <N> rows
[seed]   hc_claim_lines: <N> rows
[seed] Seed committed
[seed] Final row counts:
...
```

## Notes on scale

The HC DB currently contains 20 patients from Portal12. The script caps
`--patients` at the DB total, so passing `--patients 200` will scale
everything around the existing 20 patients (multiple encounters, lab draws,
claims per patient) to produce realistic depth.

If you want to scale up the patient count itself, that needs to happen
upstream in the Portal12 seed (not this script). This script's job is to
add Tier C depth to whatever patients already exist.

## Re-running

The script truncates all Tier C tables before re-seeding (default behavior).
Portal12 data is never touched. To append rather than replace, pass
`--preserve-existing`.

## Troubleshooting

- **"Tier C schema not fully applied"** — run `01_schema_tier_c.sql` first.
- **Password prompt hangs** — proxy isn't running or isn't on port 5433.
- **`FATAL: password authentication failed`** — wrong password for `hcuser`;
  reset via `gcloud sql users set-password hcuser --instance=agenticsafe-hc
  --project=agenticsafe-demo --prompt-for-password`.
