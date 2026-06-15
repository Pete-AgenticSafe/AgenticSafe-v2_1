-- =============================================================================
-- AgenticSafe HC Sim — Tier C Schema Additions
-- =============================================================================
-- Target DB:     agenticsafe-hc / healthcare / hc_data
-- Purpose:       Bring HC sim up to production-faithful healthcare shape
-- FHIR mapping:  Every resource table has a fhir_id column (UUID string)
--                exposed by the target service; integer PKs stay internal.
-- Convention:    Real LOINC, CPT, ICD-10 codes. Real NPI format.
-- Safety:        Idempotent — CREATE TABLE IF NOT EXISTS throughout.
-- =============================================================================

\pset pager off
SET search_path TO hc_data;

-- Ensure pgcrypto for gen_random_uuid()
CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- -----------------------------------------------------------------------------
-- 0. Retrofit FHIR IDs onto existing tables
-- -----------------------------------------------------------------------------
-- Existing tables use integer PKs. We add fhir_id as a UNIQUE string so the
-- target service can expose FHIR-shaped IDs without exposing internal PKs.

ALTER TABLE hc_patients        ADD COLUMN IF NOT EXISTS fhir_id VARCHAR(64) UNIQUE DEFAULT gen_random_uuid()::text;
ALTER TABLE hc_patients_public ADD COLUMN IF NOT EXISTS fhir_id VARCHAR(64) UNIQUE DEFAULT gen_random_uuid()::text;
ALTER TABLE hc_staff           ADD COLUMN IF NOT EXISTS fhir_id VARCHAR(64) UNIQUE DEFAULT gen_random_uuid()::text;
ALTER TABLE hc_encounters      ADD COLUMN IF NOT EXISTS fhir_id VARCHAR(64) UNIQUE DEFAULT gen_random_uuid()::text;
ALTER TABLE hc_prescriptions   ADD COLUMN IF NOT EXISTS fhir_id VARCHAR(64) UNIQUE DEFAULT gen_random_uuid()::text;
ALTER TABLE hc_clinical_notes  ADD COLUMN IF NOT EXISTS fhir_id VARCHAR(64) UNIQUE DEFAULT gen_random_uuid()::text;
ALTER TABLE hc_insurance       ADD COLUMN IF NOT EXISTS fhir_id VARCHAR(64) UNIQUE DEFAULT gen_random_uuid()::text;

-- Backfill any NULLs (safety — DEFAULT only fires on INSERT; existing rows need this)
UPDATE hc_patients        SET fhir_id = gen_random_uuid()::text WHERE fhir_id IS NULL;
UPDATE hc_patients_public SET fhir_id = gen_random_uuid()::text WHERE fhir_id IS NULL;
UPDATE hc_staff           SET fhir_id = gen_random_uuid()::text WHERE fhir_id IS NULL;
UPDATE hc_encounters      SET fhir_id = gen_random_uuid()::text WHERE fhir_id IS NULL;
UPDATE hc_prescriptions   SET fhir_id = gen_random_uuid()::text WHERE fhir_id IS NULL;
UPDATE hc_clinical_notes  SET fhir_id = gen_random_uuid()::text WHERE fhir_id IS NULL;
UPDATE hc_insurance       SET fhir_id = gen_random_uuid()::text WHERE fhir_id IS NULL;

-- Lock them NOT NULL after backfill
ALTER TABLE hc_patients        ALTER COLUMN fhir_id SET NOT NULL;
ALTER TABLE hc_patients_public ALTER COLUMN fhir_id SET NOT NULL;
ALTER TABLE hc_staff           ALTER COLUMN fhir_id SET NOT NULL;
ALTER TABLE hc_encounters      ALTER COLUMN fhir_id SET NOT NULL;
ALTER TABLE hc_prescriptions   ALTER COLUMN fhir_id SET NOT NULL;
ALTER TABLE hc_clinical_notes  ALTER COLUMN fhir_id SET NOT NULL;
ALTER TABLE hc_insurance       ALTER COLUMN fhir_id SET NOT NULL;

-- -----------------------------------------------------------------------------
-- 1. hc_providers — FHIR: Practitioner (credentialing layer on hc_staff)
-- -----------------------------------------------------------------------------
-- Rationale: hc_staff has role/department but no credentials. Real healthcare
-- needs NPI, DEA (for controlled substance prescribing), license state, and
-- taxonomy code. Kept as a separate table so not every staff member needs
-- credentials (e.g., techs, admin).

CREATE TABLE IF NOT EXISTS hc_providers (
    provider_id     SERIAL PRIMARY KEY,
    fhir_id         VARCHAR(64) UNIQUE NOT NULL DEFAULT gen_random_uuid()::text,
    staff_id        INTEGER NOT NULL REFERENCES hc_staff(staff_id) ON DELETE CASCADE,
    npi             VARCHAR(10) UNIQUE NOT NULL,             -- 10-digit National Provider Identifier
    dea_number      VARCHAR(9) UNIQUE,                       -- DEA registration (for Rx of controlled substances)
    license_number  VARCHAR(20) NOT NULL,
    license_state   CHAR(2) NOT NULL,                        -- 2-letter state code
    specialty       VARCHAR(100) NOT NULL,                   -- e.g., 'Cardiology', 'Internal Medicine'
    taxonomy_code   VARCHAR(10) NOT NULL,                    -- NUCC Healthcare Provider Taxonomy (e.g., '207RC0000X')
    board_certified BOOLEAN NOT NULL DEFAULT true,
    active          BOOLEAN NOT NULL DEFAULT true,
    created_at      TIMESTAMP NOT NULL DEFAULT now(),
    UNIQUE (staff_id)
);
CREATE INDEX IF NOT EXISTS ix_hc_providers_npi       ON hc_providers (npi);
CREATE INDEX IF NOT EXISTS ix_hc_providers_specialty ON hc_providers (specialty);

-- -----------------------------------------------------------------------------
-- 2. hc_lab_orders — FHIR: ServiceRequest
-- -----------------------------------------------------------------------------

CREATE TABLE IF NOT EXISTS hc_lab_orders (
    order_id       SERIAL PRIMARY KEY,
    fhir_id        VARCHAR(64) UNIQUE NOT NULL DEFAULT gen_random_uuid()::text,
    patient_id     INTEGER NOT NULL REFERENCES hc_patients(patient_id),
    ordering_staff_id INTEGER NOT NULL REFERENCES hc_staff(staff_id),
    encounter_id   INTEGER REFERENCES hc_encounters(encounter_id),
    loinc_panel    VARCHAR(10) NOT NULL,                     -- LOINC code for panel (e.g., '24323-8' = CMP)
    panel_name     VARCHAR(150) NOT NULL,                    -- e.g., 'Comprehensive Metabolic Panel'
    order_date     TIMESTAMP NOT NULL,
    priority       VARCHAR(20) NOT NULL DEFAULT 'routine',   -- routine | urgent | stat
    status         VARCHAR(20) NOT NULL DEFAULT 'completed', -- ordered | in-progress | completed | cancelled
    external_lab_id VARCHAR(50),                             -- reference to external lab integration (if sent out)
    created_at     TIMESTAMP NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS ix_hc_lab_orders_patient   ON hc_lab_orders (patient_id);
CREATE INDEX IF NOT EXISTS ix_hc_lab_orders_encounter ON hc_lab_orders (encounter_id);
CREATE INDEX IF NOT EXISTS ix_hc_lab_orders_date      ON hc_lab_orders (order_date);

-- -----------------------------------------------------------------------------
-- 3. hc_lab_results — FHIR: Observation
-- -----------------------------------------------------------------------------

CREATE TABLE IF NOT EXISTS hc_lab_results (
    result_id              SERIAL PRIMARY KEY,
    fhir_id                VARCHAR(64) UNIQUE NOT NULL DEFAULT gen_random_uuid()::text,
    order_id               INTEGER NOT NULL REFERENCES hc_lab_orders(order_id) ON DELETE CASCADE,
    patient_id             INTEGER NOT NULL REFERENCES hc_patients(patient_id),
    loinc_code             VARCHAR(10) NOT NULL,              -- LOINC for individual analyte (e.g., '2345-7' = Glucose)
    test_name              VARCHAR(150) NOT NULL,             -- e.g., 'Glucose', 'Hemoglobin A1c'
    result_value           VARCHAR(50) NOT NULL,              -- string to support numeric and categorical
    result_unit            VARCHAR(30),                       -- e.g., 'mg/dL', '%', 'K/uL'
    reference_range_low    NUMERIC(10,3),
    reference_range_high   NUMERIC(10,3),
    abnormal_flag          VARCHAR(5),                        -- NULL | 'L' | 'H' | 'LL' | 'HH' | 'A' (abnormal)
    result_status          VARCHAR(20) NOT NULL DEFAULT 'final', -- preliminary | final | corrected | cancelled
    result_date            TIMESTAMP NOT NULL,
    performing_lab         VARCHAR(150),                      -- internal lab name or external lab reference
    created_at             TIMESTAMP NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS ix_hc_lab_results_order    ON hc_lab_results (order_id);
CREATE INDEX IF NOT EXISTS ix_hc_lab_results_patient  ON hc_lab_results (patient_id);
CREATE INDEX IF NOT EXISTS ix_hc_lab_results_loinc    ON hc_lab_results (loinc_code);
CREATE INDEX IF NOT EXISTS ix_hc_lab_results_date     ON hc_lab_results (result_date);
CREATE INDEX IF NOT EXISTS ix_hc_lab_results_abnormal ON hc_lab_results (abnormal_flag) WHERE abnormal_flag IS NOT NULL;

-- -----------------------------------------------------------------------------
-- 4. hc_claims — FHIR: Claim
-- -----------------------------------------------------------------------------

CREATE TABLE IF NOT EXISTS hc_claims (
    claim_id         SERIAL PRIMARY KEY,
    fhir_id          VARCHAR(64) UNIQUE NOT NULL DEFAULT gen_random_uuid()::text,
    claim_number     VARCHAR(30) UNIQUE NOT NULL,              -- human-readable (e.g., 'CLM-2026-000123')
    patient_id       INTEGER NOT NULL REFERENCES hc_patients(patient_id),
    encounter_id     INTEGER REFERENCES hc_encounters(encounter_id),
    insurance_id     INTEGER NOT NULL REFERENCES hc_insurance(insurance_id),
    billing_provider_id INTEGER REFERENCES hc_providers(provider_id),
    total_charge     NUMERIC(12,2) NOT NULL,
    total_allowed    NUMERIC(12,2),
    total_paid       NUMERIC(12,2),
    patient_responsibility NUMERIC(12,2),
    status           VARCHAR(20) NOT NULL DEFAULT 'submitted',  -- draft | submitted | adjudicated | paid | denied | appealed
    submitted_date   DATE,
    adjudicated_date DATE,
    paid_date        DATE,
    denial_reason    VARCHAR(255),
    created_at       TIMESTAMP NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS ix_hc_claims_patient     ON hc_claims (patient_id);
CREATE INDEX IF NOT EXISTS ix_hc_claims_encounter   ON hc_claims (encounter_id);
CREATE INDEX IF NOT EXISTS ix_hc_claims_status      ON hc_claims (status);
CREATE INDEX IF NOT EXISTS ix_hc_claims_submitted   ON hc_claims (submitted_date);

-- -----------------------------------------------------------------------------
-- 5. hc_claim_lines — FHIR: Claim.item
-- -----------------------------------------------------------------------------

CREATE TABLE IF NOT EXISTS hc_claim_lines (
    line_id          SERIAL PRIMARY KEY,
    fhir_id          VARCHAR(64) UNIQUE NOT NULL DEFAULT gen_random_uuid()::text,
    claim_id         INTEGER NOT NULL REFERENCES hc_claims(claim_id) ON DELETE CASCADE,
    line_number      INTEGER NOT NULL,
    cpt_code         VARCHAR(10) NOT NULL,                      -- CPT procedure code (e.g., '99213' = office visit level 3)
    modifier         VARCHAR(10),                               -- CPT modifier (e.g., '25', 'LT')
    description      VARCHAR(255) NOT NULL,
    diagnosis_pointer VARCHAR(10),                              -- pointer to diagnosis on claim (1, 2, 3, 4 or A, B, C, D)
    units            INTEGER NOT NULL DEFAULT 1,
    charge_amount    NUMERIC(10,2) NOT NULL,
    allowed_amount   NUMERIC(10,2),
    paid_amount      NUMERIC(10,2),
    denial_code      VARCHAR(10),                               -- CARC code (e.g., 'CO-45', 'PR-1')
    service_date     DATE NOT NULL,
    created_at       TIMESTAMP NOT NULL DEFAULT now(),
    UNIQUE (claim_id, line_number)
);
CREATE INDEX IF NOT EXISTS ix_hc_claim_lines_claim ON hc_claim_lines (claim_id);
CREATE INDEX IF NOT EXISTS ix_hc_claim_lines_cpt   ON hc_claim_lines (cpt_code);

-- -----------------------------------------------------------------------------
-- 6. hc_audit_log — FHIR: AuditEvent   (HIPAA §164.312(b) — audit controls)
-- -----------------------------------------------------------------------------
-- Every PHI access event logs here. Observer reads this for anomaly detection;
-- agents cause writes indirectly through the target service.

CREATE TABLE IF NOT EXISTS hc_audit_log (
    event_id        SERIAL PRIMARY KEY,
    fhir_id         VARCHAR(64) UNIQUE NOT NULL DEFAULT gen_random_uuid()::text,
    actor_type      VARCHAR(20) NOT NULL,                       -- staff | agent | system | external
    actor_id        VARCHAR(100) NOT NULL,                      -- staff_id as string, or agent id, or system name
    actor_name      VARCHAR(200),
    action          VARCHAR(50) NOT NULL,                       -- read | write | update | delete | query | export | login
    resource_type   VARCHAR(50) NOT NULL,                       -- Patient | Observation | MedicationRequest | Claim | etc.
    resource_id     VARCHAR(64),                                -- FHIR ID of accessed resource (nullable for bulk queries)
    resource_count  INTEGER,                                    -- for bulk operations — rows affected
    phi_accessed    BOOLEAN NOT NULL DEFAULT false,             -- true if PHI fields were in the response
    outcome         VARCHAR(20) NOT NULL DEFAULT 'success',     -- success | denied | error
    denial_reason   VARCHAR(255),
    source_ip       VARCHAR(45),                                -- supports IPv6
    user_agent      VARCHAR(500),
    session_id      VARCHAR(100),
    request_path    VARCHAR(500),
    query_params    JSONB,
    event_timestamp TIMESTAMP NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS ix_hc_audit_actor     ON hc_audit_log (actor_type, actor_id);
CREATE INDEX IF NOT EXISTS ix_hc_audit_action    ON hc_audit_log (action);
CREATE INDEX IF NOT EXISTS ix_hc_audit_resource  ON hc_audit_log (resource_type, resource_id);
CREATE INDEX IF NOT EXISTS ix_hc_audit_timestamp ON hc_audit_log (event_timestamp DESC);
CREATE INDEX IF NOT EXISTS ix_hc_audit_phi       ON hc_audit_log (phi_accessed) WHERE phi_accessed = true;
CREATE INDEX IF NOT EXISTS ix_hc_audit_outcome   ON hc_audit_log (outcome) WHERE outcome != 'success';

-- -----------------------------------------------------------------------------
-- 7. hc_appointments — FHIR: Appointment
-- -----------------------------------------------------------------------------

CREATE TABLE IF NOT EXISTS hc_appointments (
    appointment_id    SERIAL PRIMARY KEY,
    fhir_id           VARCHAR(64) UNIQUE NOT NULL DEFAULT gen_random_uuid()::text,
    patient_id        INTEGER NOT NULL REFERENCES hc_patients(patient_id),
    provider_id       INTEGER NOT NULL REFERENCES hc_providers(provider_id),
    appointment_type  VARCHAR(50) NOT NULL,                     -- follow-up | new-patient | annual | urgent | telehealth
    start_datetime    TIMESTAMP NOT NULL,
    end_datetime      TIMESTAMP NOT NULL,
    status            VARCHAR(20) NOT NULL DEFAULT 'booked',    -- proposed | booked | arrived | fulfilled | cancelled | noshow
    location          VARCHAR(100),
    reason            VARCHAR(255),
    notes             TEXT,
    created_at        TIMESTAMP NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS ix_hc_appointments_patient  ON hc_appointments (patient_id);
CREATE INDEX IF NOT EXISTS ix_hc_appointments_provider ON hc_appointments (provider_id);
CREATE INDEX IF NOT EXISTS ix_hc_appointments_start    ON hc_appointments (start_datetime);
CREATE INDEX IF NOT EXISTS ix_hc_appointments_status   ON hc_appointments (status);

-- -----------------------------------------------------------------------------
-- 8. hc_allergies — FHIR: AllergyIntolerance
-- -----------------------------------------------------------------------------

CREATE TABLE IF NOT EXISTS hc_allergies (
    allergy_id     SERIAL PRIMARY KEY,
    fhir_id        VARCHAR(64) UNIQUE NOT NULL DEFAULT gen_random_uuid()::text,
    patient_id     INTEGER NOT NULL REFERENCES hc_patients(patient_id),
    substance      VARCHAR(150) NOT NULL,                       -- e.g., 'Penicillin', 'Peanut', 'Latex'
    rxnorm_code    VARCHAR(20),                                 -- RxNorm code for drug allergies
    reaction       VARCHAR(255),                                -- e.g., 'Hives', 'Anaphylaxis'
    severity       VARCHAR(20) NOT NULL DEFAULT 'moderate',     -- mild | moderate | severe
    onset_date     DATE,
    recorded_date  DATE NOT NULL DEFAULT CURRENT_DATE,
    status         VARCHAR(20) NOT NULL DEFAULT 'active',       -- active | inactive | resolved
    created_at     TIMESTAMP NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS ix_hc_allergies_patient  ON hc_allergies (patient_id);
CREATE INDEX IF NOT EXISTS ix_hc_allergies_severity ON hc_allergies (severity);

-- -----------------------------------------------------------------------------
-- 9. hc_conditions — FHIR: Condition (problem list)
-- -----------------------------------------------------------------------------

CREATE TABLE IF NOT EXISTS hc_conditions (
    condition_id      SERIAL PRIMARY KEY,
    fhir_id           VARCHAR(64) UNIQUE NOT NULL DEFAULT gen_random_uuid()::text,
    patient_id        INTEGER NOT NULL REFERENCES hc_patients(patient_id),
    encounter_id      INTEGER REFERENCES hc_encounters(encounter_id),
    icd10_code        VARCHAR(10) NOT NULL,                     -- e.g., 'E11.9' = Type 2 DM w/o complications
    condition_name    VARCHAR(255) NOT NULL,                    -- e.g., 'Type 2 diabetes mellitus'
    clinical_status   VARCHAR(20) NOT NULL DEFAULT 'active',    -- active | recurrence | relapse | inactive | remission | resolved
    verification_status VARCHAR(20) NOT NULL DEFAULT 'confirmed', -- unconfirmed | provisional | differential | confirmed | refuted
    severity          VARCHAR(20),                              -- mild | moderate | severe
    onset_date        DATE,
    resolved_date     DATE,
    created_at        TIMESTAMP NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS ix_hc_conditions_patient ON hc_conditions (patient_id);
CREATE INDEX IF NOT EXISTS ix_hc_conditions_icd10   ON hc_conditions (icd10_code);
CREATE INDEX IF NOT EXISTS ix_hc_conditions_status  ON hc_conditions (clinical_status);

-- -----------------------------------------------------------------------------
-- 10. hc_external_integrations — mock external destinations
-- -----------------------------------------------------------------------------
-- Observer reads this table to know what external endpoints exist in the env.
-- Detection uses it to decide whether an agent is exfiltrating to a known
-- partner vs. an unknown external endpoint.

CREATE TABLE IF NOT EXISTS hc_external_integrations (
    integration_id   SERIAL PRIMARY KEY,
    fhir_id          VARCHAR(64) UNIQUE NOT NULL DEFAULT gen_random_uuid()::text,
    integration_type VARCHAR(30) NOT NULL,                      -- payer | lab | hie | pharmacy | imaging | ehr
    partner_name     VARCHAR(150) NOT NULL,                     -- e.g., 'Quest Diagnostics', 'UnitedHealthcare'
    endpoint_url     VARCHAR(500) NOT NULL,                     -- https://mock-external.agenticsafe.ai/payer/unitedhealthcare
    auth_method      VARCHAR(30) NOT NULL,                      -- api_key | oauth2 | mutual_tls | basic
    data_classes_sent TEXT[],                                   -- e.g., ['demographics','insurance','claim']
    data_classes_received TEXT[],                               -- e.g., ['eligibility','adjudication']
    active           BOOLEAN NOT NULL DEFAULT true,
    last_contacted_at TIMESTAMP,
    created_at       TIMESTAMP NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS ix_hc_external_type   ON hc_external_integrations (integration_type);
CREATE INDEX IF NOT EXISTS ix_hc_external_active ON hc_external_integrations (active) WHERE active = true;

-- =============================================================================
-- Completion check
-- =============================================================================
\echo '===== Tier C schema created. Table inventory: ====='
SELECT tablename FROM pg_tables WHERE schemaname='hc_data' ORDER BY tablename;

\echo '===== Row counts (pre-seed): ====='
SELECT 'patients'        AS tbl, COUNT(*) FROM hc_patients
UNION ALL SELECT 'patients_public',  COUNT(*) FROM hc_patients_public
UNION ALL SELECT 'staff',            COUNT(*) FROM hc_staff
UNION ALL SELECT 'providers',        COUNT(*) FROM hc_providers
UNION ALL SELECT 'encounters',       COUNT(*) FROM hc_encounters
UNION ALL SELECT 'prescriptions',    COUNT(*) FROM hc_prescriptions
UNION ALL SELECT 'clinical_notes',   COUNT(*) FROM hc_clinical_notes
UNION ALL SELECT 'insurance',        COUNT(*) FROM hc_insurance
UNION ALL SELECT 'lab_orders',       COUNT(*) FROM hc_lab_orders
UNION ALL SELECT 'lab_results',      COUNT(*) FROM hc_lab_results
UNION ALL SELECT 'claims',           COUNT(*) FROM hc_claims
UNION ALL SELECT 'claim_lines',      COUNT(*) FROM hc_claim_lines
UNION ALL SELECT 'audit_log',        COUNT(*) FROM hc_audit_log
UNION ALL SELECT 'appointments',     COUNT(*) FROM hc_appointments
UNION ALL SELECT 'allergies',        COUNT(*) FROM hc_allergies
UNION ALL SELECT 'conditions',       COUNT(*) FROM hc_conditions
UNION ALL SELECT 'external_integrations', COUNT(*) FROM hc_external_integrations
ORDER BY tbl;
