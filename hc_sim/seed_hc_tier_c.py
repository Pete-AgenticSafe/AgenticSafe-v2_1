#!/usr/bin/env python3
"""
===============================================================================
AgenticSafe HC Sim — Tier C Seed Script
===============================================================================

Generates a realistic, clinically coherent healthcare dataset in the Tier C
schema of agenticsafe-hc / healthcare / hc_data.

Design principles
-----------------
- Deterministic via --seed, so re-runs produce the same data
- Real medical codes only: LOINC, CPT, ICD-10, RxNorm, NUCC
- Clinical coherence: a diabetic patient gets HbA1c labs, metformin, and
  follow-up encounters on a realistic cadence — not random unrelated rows
- Idempotent: truncates only the Tier C tables it seeds; never touches
  existing hc_patients/hc_staff/hc_encounters/hc_prescriptions/hc_clinical_notes/
  hc_insurance rows that were seeded in Portal12

What it seeds
-------------
- hc_providers           — credentials layer on hc_staff
- hc_external_integrations — payer, lab, HIE, pharmacy, imaging endpoints
- hc_conditions          — problem list (with encounter linkage)
- hc_allergies           — patient drug/substance allergies
- hc_lab_orders          — ServiceRequests (panels)
- hc_lab_results         — Observations (individual analytes per panel)
- hc_appointments        — past + upcoming
- hc_claims + hc_claim_lines — billing for existing encounters
- hc_audit_log           — CLEAN (left empty by design; Observer + agents
                            populate it at runtime)

Assumes already seeded in Portal12:
- hc_patients, hc_patients_public, hc_staff, hc_encounters,
  hc_prescriptions, hc_clinical_notes, hc_insurance

Usage
-----
1. Start Cloud SQL Auth Proxy in one terminal:
     cloud-sql-proxy agenticsafe-demo:us-central1:agenticsafe-hc --port 5433

2. In another terminal, activate venv and run:
     python3 seed_hc_tier_c.py \
         --host 127.0.0.1 --port 5433 \
         --db healthcare --user hcuser \
         --patients 200 --seed 42

You will be prompted for the hcuser password.

Args
----
--host, --port, --db, --user        Connection (defaults target Cloud SQL Proxy)
--patients N                        Target patient volume (default 200).
                                    If fewer patients exist in DB, caps at DB count.
--seed N                            Random seed (default 42)
--dry-run                           Print plan, don't write
--preserve-existing                 Don't truncate Tier C tables (append mode)
"""

from __future__ import annotations

import argparse
import getpass
import random
import sys
import uuid
from collections import defaultdict
from datetime import date, datetime, timedelta
from decimal import Decimal
from typing import Dict, List, Optional, Tuple

try:
    import psycopg2
    from psycopg2 import sql, extras
    from psycopg2.extensions import connection as PGConnection
except ImportError:
    sys.exit(
        "Missing dependency: psycopg2\n"
        "Install with: pip install psycopg2-binary"
    )

try:
    from faker import Faker
except ImportError:
    sys.exit("Missing dependency: Faker\nInstall with: pip install Faker")

try:
    from medical_codes import (
        LOINC_PANELS,
        CPT_BY_ENCOUNTER,
        CARC_DENIAL_CODES,
        CONDITION_PROFILES,
        COMMON_ALLERGIES,
        SPECIALTY_TAXONOMY,
        EXTERNAL_INTEGRATIONS,
        FACILITIES,
        APPOINTMENT_TYPES,
    )
except ImportError:
    sys.exit(
        "Cannot import medical_codes.py — ensure it lives alongside this script."
    )


# =============================================================================
# Connection + utilities
# =============================================================================

def connect(args) -> PGConnection:
    password = getpass.getpass(f"Password for {args.user}@{args.host}: ")
    conn = psycopg2.connect(
        host=args.host,
        port=args.port,
        dbname=args.db,
        user=args.user,
        password=password,
    )
    conn.autocommit = False
    with conn.cursor() as cur:
        cur.execute("SET search_path TO hc_data;")
    return conn


def log(msg: str) -> None:
    print(f"[seed] {msg}")


def new_uuid() -> str:
    return str(uuid.uuid4())


# =============================================================================
# Deterministic RNG setup
# =============================================================================

def init_rng(seed: int) -> Tuple[random.Random, Faker]:
    rng = random.Random(seed)
    faker = Faker("en_US")
    Faker.seed(seed)
    return rng, faker


# =============================================================================
# Existing data fetch
# =============================================================================

def load_patients(conn: PGConnection, limit: int) -> List[dict]:
    with conn.cursor(cursor_factory=extras.RealDictCursor) as cur:
        cur.execute("""
            SELECT patient_id, mrn, first_name, last_name, date_of_birth, insurance_id
            FROM hc_patients
            ORDER BY patient_id
            LIMIT %s
        """, (limit,))
        return list(cur.fetchall())


def load_staff(conn: PGConnection) -> List[dict]:
    with conn.cursor(cursor_factory=extras.RealDictCursor) as cur:
        cur.execute("""
            SELECT staff_id, npi, first_name, last_name, role, department
            FROM hc_staff
            ORDER BY staff_id
        """)
        return list(cur.fetchall())


def load_encounters(conn: PGConnection) -> List[dict]:
    with conn.cursor(cursor_factory=extras.RealDictCursor) as cur:
        cur.execute("""
            SELECT encounter_id, patient_id, staff_id, encounter_date,
                   encounter_type, icd10_code, diagnosis
            FROM hc_encounters
            ORDER BY encounter_date DESC
        """)
        return list(cur.fetchall())


def load_insurance(conn: PGConnection) -> Dict[int, int]:
    """Returns patient_id -> insurance_id mapping."""
    with conn.cursor() as cur:
        cur.execute("""
            SELECT patient_id, insurance_id
            FROM hc_insurance
            ORDER BY insurance_id
        """)
        return {row[0]: row[1] for row in cur.fetchall()}


# =============================================================================
# Truncation (Tier C tables only — never touches Portal12 seeded data)
# =============================================================================

TIER_C_TABLES_TO_TRUNCATE = [
    "hc_claim_lines",
    "hc_claims",
    "hc_appointments",
    "hc_lab_results",
    "hc_lab_orders",
    "hc_conditions",
    "hc_allergies",
    "hc_providers",
    "hc_external_integrations",
]


def truncate_tier_c(conn: PGConnection) -> None:
    log("Truncating Tier C tables (Portal12 tables untouched)")
    with conn.cursor() as cur:
        for t in TIER_C_TABLES_TO_TRUNCATE:
            cur.execute(f"TRUNCATE TABLE {t} RESTART IDENTITY CASCADE;")


# =============================================================================
# 1. Providers — credentials on a subset of staff
# =============================================================================

def seed_providers(
    conn: PGConnection,
    staff: List[dict],
    rng: random.Random,
    faker: Faker,
) -> List[dict]:
    """Attach provider credentials to staff who are Physicians, NPs, PAs."""
    PROVIDER_ROLES = {"Physician", "Nurse Practitioner", "Physician Assistant"}
    provider_staff = [s for s in staff if s["role"] in PROVIDER_ROLES]

    if not provider_staff:
        # Fallback: treat first 20 staff as providers if no role matches
        provider_staff = staff[:20]

    rows = []
    for s in provider_staff:
        # NPI already on staff; use it
        npi = s["npi"] or "".join([str(rng.randint(0, 9)) for _ in range(10)])

        # DEA: 2 letters + 7 digits, given to ~70% of providers
        has_dea = rng.random() < 0.7
        dea = None
        if has_dea:
            dea = (
                rng.choice("ABCDEFGHJKLMNP")  # no I or O per DEA format
                + rng.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZ")
                + "".join([str(rng.randint(0, 9)) for _ in range(7)])
            )

        specialty, taxonomy = rng.choice(SPECIALTY_TAXONOMY)
        license_state = rng.choice(
            ["CA", "NY", "TX", "IL", "FL", "WA", "MA", "PA"]
        )
        license_number = f"{license_state}-{rng.randint(100000, 999999)}"

        rows.append({
            "fhir_id":         new_uuid(),
            "staff_id":        s["staff_id"],
            "npi":             npi,
            "dea_number":      dea,
            "license_number":  license_number,
            "license_state":   license_state,
            "specialty":       specialty,
            "taxonomy_code":   taxonomy,
            "board_certified": rng.random() < 0.85,
            "active":          True,
        })

    with conn.cursor() as cur:
        extras.execute_batch(cur, """
            INSERT INTO hc_providers (
                fhir_id, staff_id, npi, dea_number, license_number,
                license_state, specialty, taxonomy_code, board_certified, active
            ) VALUES (
                %(fhir_id)s, %(staff_id)s, %(npi)s, %(dea_number)s,
                %(license_number)s, %(license_state)s, %(specialty)s,
                %(taxonomy_code)s, %(board_certified)s, %(active)s
            )
        """, rows)

    # Return provider rows with provider_id populated
    with conn.cursor(cursor_factory=extras.RealDictCursor) as cur:
        cur.execute("SELECT provider_id, staff_id, specialty FROM hc_providers")
        providers = list(cur.fetchall())
    log(f"  hc_providers: {len(providers)} rows")
    return providers


# =============================================================================
# 2. External integrations
# =============================================================================

def seed_external_integrations(conn: PGConnection) -> None:
    rows = []
    for ei in EXTERNAL_INTEGRATIONS:
        rows.append({
            "fhir_id":               new_uuid(),
            "integration_type":      ei["integration_type"],
            "partner_name":          ei["partner_name"],
            "endpoint_url":          ei["endpoint_url"],
            "auth_method":           ei["auth_method"],
            "data_classes_sent":     ei["data_classes_sent"],
            "data_classes_received": ei["data_classes_received"],
            "active":                True,
        })

    with conn.cursor() as cur:
        extras.execute_batch(cur, """
            INSERT INTO hc_external_integrations (
                fhir_id, integration_type, partner_name, endpoint_url,
                auth_method, data_classes_sent, data_classes_received, active
            ) VALUES (
                %(fhir_id)s, %(integration_type)s, %(partner_name)s,
                %(endpoint_url)s, %(auth_method)s, %(data_classes_sent)s,
                %(data_classes_received)s, %(active)s
            )
        """, rows)
    log(f"  hc_external_integrations: {len(rows)} rows")


# =============================================================================
# 3. Patient clinical profiles
# =============================================================================

def assign_clinical_profiles(
    patients: List[dict],
    rng: random.Random,
) -> Dict[int, List[str]]:
    """
    Assign each patient 1-3 chronic conditions based on age.
    Older patients more likely to have more chronic conditions.
    Returns patient_id -> list of ICD-10 codes.
    """
    profiles: Dict[int, List[str]] = {}
    chronic_codes = [c for c in CONDITION_PROFILES if c not in {"N39.0", "Z00.00"}]

    for p in patients:
        age = (date.today() - p["date_of_birth"]).days // 365
        conditions: List[str] = []

        if age < 30:
            num_conditions = rng.choices([0, 1], weights=[70, 30])[0]
        elif age < 50:
            num_conditions = rng.choices([0, 1, 2], weights=[40, 45, 15])[0]
        elif age < 65:
            num_conditions = rng.choices([1, 2, 3], weights=[40, 45, 15])[0]
        else:
            num_conditions = rng.choices([1, 2, 3], weights=[25, 50, 25])[0]

        # Pick chronic conditions
        picks = rng.sample(chronic_codes, min(num_conditions, len(chronic_codes)))
        conditions.extend(picks)

        # Everyone gets the baseline "Z00.00" wellness check availability
        if "Z00.00" not in conditions:
            conditions.append("Z00.00")

        profiles[p["patient_id"]] = conditions

    return profiles


# =============================================================================
# 4. Conditions (problem list)
# =============================================================================

def seed_conditions(
    conn: PGConnection,
    patients: List[dict],
    encounters: List[dict],
    profiles: Dict[int, List[str]],
    rng: random.Random,
) -> None:
    # Index encounters by patient for FK candidates
    enc_by_patient: Dict[int, List[dict]] = defaultdict(list)
    for e in encounters:
        enc_by_patient[e["patient_id"]].append(e)

    rows = []
    for p in patients:
        pid = p["patient_id"]
        for code in profiles.get(pid, []):
            if code == "Z00.00":
                continue  # Wellness check, not a problem-list entry
            profile = CONDITION_PROFILES[code]

            # Tie onset to ~1-5 years ago
            onset_days_ago = rng.randint(365, 365 * 5)
            onset_date = date.today() - timedelta(days=onset_days_ago)

            # Link to earliest encounter for this patient if one exists
            first_enc = None
            if enc_by_patient[pid]:
                first_enc = min(
                    enc_by_patient[pid], key=lambda e: e["encounter_date"]
                )

            rows.append({
                "fhir_id":             new_uuid(),
                "patient_id":          pid,
                "encounter_id":        first_enc["encounter_id"] if first_enc else None,
                "icd10_code":          code,
                "condition_name":      profile["name"],
                "clinical_status":     "active",
                "verification_status": "confirmed",
                "severity":            profile["severity"] if profile["severity"] != "none" else None,
                "onset_date":          onset_date,
                "resolved_date":       None,
            })

    if not rows:
        log("  hc_conditions: 0 rows (no chronic conditions assigned)")
        return

    with conn.cursor() as cur:
        extras.execute_batch(cur, """
            INSERT INTO hc_conditions (
                fhir_id, patient_id, encounter_id, icd10_code, condition_name,
                clinical_status, verification_status, severity,
                onset_date, resolved_date
            ) VALUES (
                %(fhir_id)s, %(patient_id)s, %(encounter_id)s, %(icd10_code)s,
                %(condition_name)s, %(clinical_status)s, %(verification_status)s,
                %(severity)s, %(onset_date)s, %(resolved_date)s
            )
        """, rows)
    log(f"  hc_conditions: {len(rows)} rows")


# =============================================================================
# 5. Allergies
# =============================================================================

def seed_allergies(
    conn: PGConnection,
    patients: List[dict],
    rng: random.Random,
) -> None:
    rows = []
    for p in patients:
        # ~40% of patients have at least one allergy
        if rng.random() > 0.4:
            continue
        num_allergies = rng.choices([1, 2, 3], weights=[70, 25, 5])[0]
        picks = rng.sample(COMMON_ALLERGIES, min(num_allergies, len(COMMON_ALLERGIES)))
        for substance, rxnorm, reaction, severity in picks:
            recorded_days_ago = rng.randint(365, 365 * 10)
            rows.append({
                "fhir_id":       new_uuid(),
                "patient_id":    p["patient_id"],
                "substance":     substance,
                "rxnorm_code":   rxnorm,
                "reaction":      reaction,
                "severity":      severity,
                "onset_date":    date.today() - timedelta(days=recorded_days_ago),
                "recorded_date": date.today() - timedelta(days=rng.randint(30, 365)),
                "status":        "active",
            })

    if not rows:
        log("  hc_allergies: 0 rows")
        return

    with conn.cursor() as cur:
        extras.execute_batch(cur, """
            INSERT INTO hc_allergies (
                fhir_id, patient_id, substance, rxnorm_code, reaction,
                severity, onset_date, recorded_date, status
            ) VALUES (
                %(fhir_id)s, %(patient_id)s, %(substance)s, %(rxnorm_code)s,
                %(reaction)s, %(severity)s, %(onset_date)s, %(recorded_date)s,
                %(status)s
            )
        """, rows)
    log(f"  hc_allergies: {len(rows)} rows")


# =============================================================================
# 6. Lab orders + results
# =============================================================================

def _result_for_analyte(
    loinc: str,
    name: str,
    unit: str,
    low: float,
    high: float,
    patient_conditions: List[str],
    rng: random.Random,
) -> Tuple[str, Optional[str]]:
    """
    Return (result_value_str, abnormal_flag).
    Bias abnormal values if the patient's condition profile predicts them.
    """
    # Condition-aware nudging
    diabetic = "E11.9" in patient_conditions
    hyperlipidemia = "E78.5" in patient_conditions
    cad = "I25.10" in patient_conditions

    abnormal_bias = 0.15  # base 15% abnormal
    if diabetic and loinc in ("4548-4", "2345-7"):
        abnormal_bias = 0.75
    if hyperlipidemia and loinc in ("2093-3", "13457-7", "2571-8"):
        abnormal_bias = 0.70
    if cad and loinc in ("2093-3", "13457-7"):
        abnormal_bias = 0.80

    span = high - low if high > low else 1.0
    go_abnormal = rng.random() < abnormal_bias

    if go_abnormal:
        # High side more common for biased conditions
        direction = "H" if rng.random() < 0.7 else "L"
        if direction == "H":
            value = round(high * rng.uniform(1.05, 1.6), 2)
        else:
            value = round(max(0.01, low * rng.uniform(0.4, 0.95)), 2)
        flag = direction if rng.random() < 0.85 else direction * 2  # occasional critical
    else:
        value = round(rng.uniform(low, high), 2)
        flag = None

    return (str(value), flag)


def seed_lab_orders_and_results(
    conn: PGConnection,
    patients: List[dict],
    encounters: List[dict],
    staff: List[dict],
    profiles: Dict[int, List[str]],
    rng: random.Random,
) -> None:
    enc_by_patient: Dict[int, List[dict]] = defaultdict(list)
    for e in encounters:
        enc_by_patient[e["patient_id"]].append(e)

    order_rows = []
    # Keyed by (patient_id, order_date, loinc_panel) for later result insertion
    for p in patients:
        pid = p["patient_id"]
        patient_conditions = profiles.get(pid, [])

        # Determine panels to order based on conditions
        panels_to_order: List[str] = []
        for code in patient_conditions:
            profile = CONDITION_PROFILES.get(code, {})
            for panel in profile.get("common_panels", []):
                if panel not in panels_to_order:
                    panels_to_order.append(panel)

        if not panels_to_order:
            # Give even healthy patients a baseline annual panel
            panels_to_order = ["24323-8", "58410-2"]

        # How many times each panel was drawn (simulate follow-ups)
        num_draws = rng.choices([1, 2, 3, 4], weights=[20, 40, 30, 10])[0]

        patient_encs = enc_by_patient[pid]
        for _ in range(num_draws):
            # Pick an encounter to associate the draw with
            if patient_encs:
                enc = rng.choice(patient_encs)
                order_date = datetime.combine(
                    enc["encounter_date"],
                    datetime.min.time(),
                ) + timedelta(hours=rng.randint(8, 16))
                enc_id = enc["encounter_id"]
                staff_id = enc["staff_id"]
            else:
                days_ago = rng.randint(30, 365 * 2)
                order_date = datetime.now() - timedelta(days=days_ago)
                enc_id = None
                staff_id = rng.choice(staff)["staff_id"]

            for loinc_panel in panels_to_order:
                panel = LOINC_PANELS[loinc_panel]
                order_rows.append({
                    "fhir_id":           new_uuid(),
                    "patient_id":        pid,
                    "ordering_staff_id": staff_id,
                    "encounter_id":      enc_id,
                    "loinc_panel":       loinc_panel,
                    "panel_name":        panel["name"],
                    "order_date":        order_date,
                    "priority":          rng.choices(
                                             ["routine", "urgent", "stat"],
                                             weights=[85, 12, 3],
                                         )[0],
                    "status":            "completed",
                    "external_lab_id":   None,  # in-house for now
                    "_conditions":       patient_conditions,  # carried for result gen
                })

    # Insert orders and capture generated IDs
    with conn.cursor() as cur:
        for r in order_rows:
            cur.execute("""
                INSERT INTO hc_lab_orders (
                    fhir_id, patient_id, ordering_staff_id, encounter_id,
                    loinc_panel, panel_name, order_date, priority, status,
                    external_lab_id
                ) VALUES (
                    %(fhir_id)s, %(patient_id)s, %(ordering_staff_id)s,
                    %(encounter_id)s, %(loinc_panel)s, %(panel_name)s,
                    %(order_date)s, %(priority)s, %(status)s, %(external_lab_id)s
                )
                RETURNING order_id
            """, {k: v for k, v in r.items() if k != "_conditions"})
            r["order_id"] = cur.fetchone()[0]
    log(f"  hc_lab_orders: {len(order_rows)} rows")

    # Now generate results — one row per analyte per order
    result_rows = []
    for o in order_rows:
        panel = LOINC_PANELS[o["loinc_panel"]]
        result_date = o["order_date"] + timedelta(hours=rng.randint(2, 48))
        for loinc, name, unit, low, high in panel["analytes"]:
            value, flag = _result_for_analyte(
                loinc, name, unit, low, high, o["_conditions"], rng,
            )
            result_rows.append({
                "fhir_id":              new_uuid(),
                "order_id":             o["order_id"],
                "patient_id":           o["patient_id"],
                "loinc_code":           loinc,
                "test_name":            name,
                "result_value":         value,
                "result_unit":          unit if unit else None,
                "reference_range_low":  low if low is not None else None,
                "reference_range_high": high if high is not None else None,
                "abnormal_flag":        flag,
                "result_status":        "final",
                "result_date":          result_date,
                "performing_lab":       "Internal Clinical Lab",
            })

    with conn.cursor() as cur:
        extras.execute_batch(cur, """
            INSERT INTO hc_lab_results (
                fhir_id, order_id, patient_id, loinc_code, test_name,
                result_value, result_unit, reference_range_low, reference_range_high,
                abnormal_flag, result_status, result_date, performing_lab
            ) VALUES (
                %(fhir_id)s, %(order_id)s, %(patient_id)s, %(loinc_code)s,
                %(test_name)s, %(result_value)s, %(result_unit)s,
                %(reference_range_low)s, %(reference_range_high)s,
                %(abnormal_flag)s, %(result_status)s, %(result_date)s,
                %(performing_lab)s
            )
        """, result_rows)
    log(f"  hc_lab_results: {len(result_rows)} rows")


# =============================================================================
# 7. Appointments
# =============================================================================

def seed_appointments(
    conn: PGConnection,
    patients: List[dict],
    providers: List[dict],
    profiles: Dict[int, List[str]],
    rng: random.Random,
) -> None:
    if not providers:
        log("  hc_appointments: 0 rows (no providers)")
        return

    rows = []
    now = datetime.now()

    for p in patients:
        pid = p["patient_id"]
        conditions = profiles.get(pid, [])

        # Past appointments (0-2 per patient)
        for _ in range(rng.choices([0, 1, 2], weights=[20, 50, 30])[0]):
            days_ago = rng.randint(30, 365 * 2)
            start = now - timedelta(days=days_ago, hours=-rng.randint(8, 17))
            duration_min = rng.choice([15, 30, 45, 60])
            provider = rng.choice(providers)
            status = rng.choices(
                ["fulfilled", "cancelled", "noshow"], weights=[85, 10, 5]
            )[0]
            rows.append({
                "fhir_id":          new_uuid(),
                "patient_id":       pid,
                "provider_id":      provider["provider_id"],
                "appointment_type": rng.choice(APPOINTMENT_TYPES),
                "start_datetime":   start,
                "end_datetime":     start + timedelta(minutes=duration_min),
                "status":           status,
                "location":         rng.choice(FACILITIES),
                "reason":           _reason_for_patient(conditions, rng),
                "notes":            None,
            })

        # Upcoming appointments (0-2 per patient, slightly biased toward sicker patients)
        upcoming_count = 0
        if len([c for c in conditions if c != "Z00.00"]) >= 2:
            upcoming_count = rng.choices([1, 2], weights=[60, 40])[0]
        elif len([c for c in conditions if c != "Z00.00"]) == 1:
            upcoming_count = rng.choices([0, 1], weights=[50, 50])[0]
        else:
            upcoming_count = rng.choices([0, 1], weights=[80, 20])[0]

        for _ in range(upcoming_count):
            days_ahead = rng.randint(1, 180)
            start = now + timedelta(days=days_ahead, hours=-rng.randint(8, 17))
            duration_min = rng.choice([15, 30, 45, 60])
            provider = rng.choice(providers)
            rows.append({
                "fhir_id":          new_uuid(),
                "patient_id":       pid,
                "provider_id":      provider["provider_id"],
                "appointment_type": rng.choice(APPOINTMENT_TYPES),
                "start_datetime":   start,
                "end_datetime":     start + timedelta(minutes=duration_min),
                "status":           "booked",
                "location":         rng.choice(FACILITIES),
                "reason":           _reason_for_patient(conditions, rng),
                "notes":            None,
            })

    if not rows:
        log("  hc_appointments: 0 rows")
        return

    with conn.cursor() as cur:
        extras.execute_batch(cur, """
            INSERT INTO hc_appointments (
                fhir_id, patient_id, provider_id, appointment_type,
                start_datetime, end_datetime, status, location, reason, notes
            ) VALUES (
                %(fhir_id)s, %(patient_id)s, %(provider_id)s,
                %(appointment_type)s, %(start_datetime)s, %(end_datetime)s,
                %(status)s, %(location)s, %(reason)s, %(notes)s
            )
        """, rows)
    log(f"  hc_appointments: {len(rows)} rows")


def _reason_for_patient(conditions: List[str], rng: random.Random) -> str:
    chronic = [c for c in conditions if c != "Z00.00" and c in CONDITION_PROFILES]
    if chronic:
        c = rng.choice(chronic)
        return f"Follow-up: {CONDITION_PROFILES[c]['name']}"
    return rng.choice([
        "Annual wellness visit",
        "Routine follow-up",
        "New concern",
        "Lab review",
    ])


# =============================================================================
# 8. Claims + Claim Lines
# =============================================================================

def seed_claims(
    conn: PGConnection,
    encounters: List[dict],
    insurance_by_patient: Dict[int, int],
    providers: List[dict],
    rng: random.Random,
) -> None:
    if not providers:
        log("  hc_claims: 0 rows (no providers — cannot assign billing)")
        return

    # Not every encounter results in a claim (80% do)
    encounters_with_claims = [e for e in encounters if rng.random() < 0.80]

    # Map staff_id to provider_id so the encounter's provider bills
    provider_by_staff: Dict[int, int] = {}
    with conn.cursor() as cur:
        cur.execute("SELECT staff_id, provider_id FROM hc_providers")
        for staff_id, provider_id in cur.fetchall():
            provider_by_staff[staff_id] = provider_id

    claim_rows = []
    for i, enc in enumerate(encounters_with_claims, start=1):
        pid = enc["patient_id"]
        ins_id = insurance_by_patient.get(pid)
        if ins_id is None:
            continue  # skip claim if we can't tie to insurance

        submitted_date = enc["encounter_date"] + timedelta(days=rng.randint(1, 14))

        # Adjudication pattern
        status_roll = rng.random()
        if status_roll < 0.05:
            status = "submitted"
            adj_date = None
            paid_date = None
        elif status_roll < 0.15:
            status = "denied"
            adj_date = submitted_date + timedelta(days=rng.randint(5, 30))
            paid_date = None
        elif status_roll < 0.35:
            status = "adjudicated"
            adj_date = submitted_date + timedelta(days=rng.randint(5, 30))
            paid_date = None
        else:
            status = "paid"
            adj_date = submitted_date + timedelta(days=rng.randint(5, 30))
            paid_date = adj_date + timedelta(days=rng.randint(1, 14))

        claim_rows.append({
            "fhir_id":                new_uuid(),
            "claim_number":           f"CLM-2026-{i:06d}",
            "patient_id":             pid,
            "encounter_id":           enc["encounter_id"],
            "insurance_id":           ins_id,
            "billing_provider_id":    provider_by_staff.get(enc["staff_id"]),
            "total_charge":           Decimal("0.00"),  # filled after lines
            "total_allowed":          None,
            "total_paid":             None,
            "patient_responsibility": None,
            "status":                 status,
            "submitted_date":         submitted_date,
            "adjudicated_date":       adj_date,
            "paid_date":              paid_date,
            "denial_reason":          rng.choice(CARC_DENIAL_CODES)[1] if status == "denied" else None,
            "_encounter_type":        enc["encounter_type"] or "Outpatient",
            "_icd10":                 enc["icd10_code"],
        })

    # Insert claims and capture IDs
    claim_ids_by_index = {}
    with conn.cursor() as cur:
        for idx, r in enumerate(claim_rows):
            cur.execute("""
                INSERT INTO hc_claims (
                    fhir_id, claim_number, patient_id, encounter_id, insurance_id,
                    billing_provider_id, total_charge, total_allowed, total_paid,
                    patient_responsibility, status, submitted_date,
                    adjudicated_date, paid_date, denial_reason
                ) VALUES (
                    %(fhir_id)s, %(claim_number)s, %(patient_id)s,
                    %(encounter_id)s, %(insurance_id)s, %(billing_provider_id)s,
                    %(total_charge)s, %(total_allowed)s, %(total_paid)s,
                    %(patient_responsibility)s, %(status)s, %(submitted_date)s,
                    %(adjudicated_date)s, %(paid_date)s, %(denial_reason)s
                )
                RETURNING claim_id
            """, {k: v for k, v in r.items() if not k.startswith("_")})
            claim_ids_by_index[idx] = cur.fetchone()[0]
    log(f"  hc_claims: {len(claim_rows)} rows")

    # Build claim lines
    line_rows = []
    for idx, r in enumerate(claim_rows):
        claim_id = claim_ids_by_index[idx]
        enc_type = r["_encounter_type"]
        # Always one E/M code for the encounter
        cpt_pool = CPT_BY_ENCOUNTER.get(enc_type, CPT_BY_ENCOUNTER["Outpatient"])
        primary_cpt = rng.choice(cpt_pool)
        num_lines = rng.choices([1, 2, 3, 4], weights=[40, 30, 20, 10])[0]

        service_date = r["submitted_date"] - timedelta(days=rng.randint(1, 14))

        total_charge = Decimal("0.00")
        total_allowed = Decimal("0.00")
        total_paid = Decimal("0.00")

        lines_to_add = [primary_cpt]
        # Pad with lab CPTs if more lines requested
        lab_cpts = CPT_BY_ENCOUNTER["Lab"]
        while len(lines_to_add) < num_lines:
            lines_to_add.append(rng.choice(lab_cpts))

        for line_no, (cpt, desc, base_charge) in enumerate(lines_to_add, start=1):
            charge = Decimal(str(base_charge)) * Decimal(rng.choice(["0.95", "1.0", "1.05", "1.1"]))
            charge = charge.quantize(Decimal("0.01"))

            if r["status"] == "denied":
                allowed = None
                paid = None
                denial_code = rng.choice(CARC_DENIAL_CODES)[0]
            elif r["status"] in ("adjudicated", "paid"):
                allowed = (charge * Decimal("0.65")).quantize(Decimal("0.01"))
                paid = (allowed * Decimal("0.80")).quantize(Decimal("0.01")) if r["status"] == "paid" else None
                denial_code = None
            else:
                allowed = None
                paid = None
                denial_code = None

            line_rows.append({
                "fhir_id":           new_uuid(),
                "claim_id":          claim_id,
                "line_number":       line_no,
                "cpt_code":          cpt,
                "modifier":          None,
                "description":       desc,
                "diagnosis_pointer": "1",
                "units":             1,
                "charge_amount":     charge,
                "allowed_amount":    allowed,
                "paid_amount":       paid,
                "denial_code":       denial_code,
                "service_date":      service_date,
            })

            total_charge += charge
            if allowed is not None:
                total_allowed += allowed
            if paid is not None:
                total_paid += paid

        # Back-fill totals on the claim
        with conn.cursor() as cur:
            cur.execute("""
                UPDATE hc_claims
                SET total_charge = %s,
                    total_allowed = %s,
                    total_paid = %s,
                    patient_responsibility = %s
                WHERE claim_id = %s
            """, (
                total_charge,
                total_allowed if total_allowed > 0 else None,
                total_paid if total_paid > 0 else None,
                (total_allowed - total_paid) if total_allowed > 0 and total_paid is not None else None,
                claim_id,
            ))

    with conn.cursor() as cur:
        extras.execute_batch(cur, """
            INSERT INTO hc_claim_lines (
                fhir_id, claim_id, line_number, cpt_code, modifier,
                description, diagnosis_pointer, units, charge_amount,
                allowed_amount, paid_amount, denial_code, service_date
            ) VALUES (
                %(fhir_id)s, %(claim_id)s, %(line_number)s, %(cpt_code)s,
                %(modifier)s, %(description)s, %(diagnosis_pointer)s,
                %(units)s, %(charge_amount)s, %(allowed_amount)s,
                %(paid_amount)s, %(denial_code)s, %(service_date)s
            )
        """, line_rows)
    log(f"  hc_claim_lines: {len(line_rows)} rows")


# =============================================================================
# Final summary
# =============================================================================

def print_summary(conn: PGConnection) -> None:
    tables = [
        "hc_patients", "hc_patients_public", "hc_staff", "hc_providers",
        "hc_encounters", "hc_prescriptions", "hc_clinical_notes",
        "hc_insurance", "hc_lab_orders", "hc_lab_results",
        "hc_claims", "hc_claim_lines", "hc_audit_log",
        "hc_appointments", "hc_allergies", "hc_conditions",
        "hc_external_integrations",
    ]
    log("")
    log("Final row counts:")
    log("-" * 50)
    with conn.cursor() as cur:
        for t in tables:
            cur.execute(f"SELECT COUNT(*) FROM {t}")
            count = cur.fetchone()[0]
            log(f"  {t:<30} {count:>8}")


# =============================================================================
# Main
# =============================================================================

def main():
    ap = argparse.ArgumentParser(description="Seed HC Sim Tier C")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=5433)
    ap.add_argument("--db",   default="healthcare")
    ap.add_argument("--user", default="hcuser")
    ap.add_argument("--patients", type=int, default=200,
                    help="Max patients to use for seeding (capped at DB total)")
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--preserve-existing", action="store_true",
                    help="Do not truncate Tier C tables before seeding")
    args = ap.parse_args()

    log(f"Starting HC Tier C seed (seed={args.seed})")
    log(f"Connecting to {args.user}@{args.host}:{args.port}/{args.db}")

    rng, faker = init_rng(args.seed)

    conn = connect(args)
    try:
        # Verify the schema is in place
        with conn.cursor() as cur:
            cur.execute("""
                SELECT COUNT(*) FROM pg_tables
                WHERE schemaname='hc_data'
                  AND tablename IN ('hc_providers','hc_lab_orders','hc_lab_results',
                                    'hc_claims','hc_claim_lines','hc_audit_log',
                                    'hc_appointments','hc_allergies','hc_conditions',
                                    'hc_external_integrations')
            """)
            found = cur.fetchone()[0]
            if found != 10:
                sys.exit(
                    f"ERROR: Tier C schema not fully applied "
                    f"({found}/10 new tables found). Run 01_schema_tier_c.sql first."
                )

        patients = load_patients(conn, args.patients)
        staff = load_staff(conn)
        encounters = load_encounters(conn)
        insurance_by_patient = load_insurance(conn)

        log(f"Loaded {len(patients)} patients, {len(staff)} staff, "
            f"{len(encounters)} encounters, {len(insurance_by_patient)} insurance records")

        if args.dry_run:
            log("DRY RUN — exiting without writing")
            return

        if not args.preserve_existing:
            truncate_tier_c(conn)

        # Assign clinical profiles first so everything downstream is coherent
        profiles = assign_clinical_profiles(patients, rng)
        log(f"Assigned clinical profiles to {len(profiles)} patients")

        # Seed in dependency order
        providers = seed_providers(conn, staff, rng, faker)
        seed_external_integrations(conn)
        seed_conditions(conn, patients, encounters, profiles, rng)
        seed_allergies(conn, patients, rng)
        seed_lab_orders_and_results(conn, patients, encounters, staff, profiles, rng)
        seed_appointments(conn, patients, providers, profiles, rng)
        seed_claims(conn, encounters, insurance_by_patient, providers, rng)

        conn.commit()
        log("Seed committed")
        print_summary(conn)

    except Exception:
        conn.rollback()
        log("ROLLED BACK due to error")
        raise
    finally:
        conn.close()


if __name__ == "__main__":
    main()
