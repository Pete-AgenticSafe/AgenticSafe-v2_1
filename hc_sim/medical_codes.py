"""
AgenticSafe HC Sim — Medical Reference Data
============================================
Real healthcare coding standards used in production EMRs.

Sources:
- LOINC:  https://loinc.org
- CPT:    AMA CPT 2024
- ICD-10: WHO ICD-10-CM 2024
- RxNorm: NLM RxNorm (drug allergies)
- NUCC:   Healthcare Provider Taxonomy

Curated subset covering common primary-care and specialty scenarios.
Keep subsets small enough to reason about, large enough to look real.
"""

# =============================================================================
# LOINC — Laboratory Test Codes
# =============================================================================
# Each panel groups analytes that are typically ordered together and appear
# as a single ServiceRequest in FHIR.

LOINC_PANELS = {
    # Comprehensive Metabolic Panel — ordered for diabetes, HTN, general health
    "24323-8": {
        "name": "Comprehensive Metabolic Panel",
        "analytes": [
            ("2345-7",  "Glucose",              "mg/dL",  70.0,  100.0),
            ("2160-0",  "Creatinine",           "mg/dL",  0.6,   1.3),
            ("3094-0",  "Blood Urea Nitrogen",  "mg/dL",  7.0,   20.0),
            ("2951-2",  "Sodium",               "mmol/L", 136.0, 145.0),
            ("2823-3",  "Potassium",            "mmol/L", 3.5,   5.1),
            ("2075-0",  "Chloride",             "mmol/L", 98.0,  107.0),
            ("2028-9",  "CO2",                  "mmol/L", 22.0,  29.0),
            ("17861-6", "Calcium",              "mg/dL",  8.5,   10.5),
            ("1742-6",  "ALT",                  "U/L",    7.0,   56.0),
            ("1920-8",  "AST",                  "U/L",    10.0,  40.0),
            ("1975-2",  "Bilirubin Total",      "mg/dL",  0.1,   1.2),
            ("2885-2",  "Protein Total",        "g/dL",   6.0,   8.3),
            ("1751-7",  "Albumin",              "g/dL",   3.5,   5.0),
        ],
    },
    # Complete Blood Count — ordered for fatigue, infection workups
    "58410-2": {
        "name": "Complete Blood Count",
        "analytes": [
            ("718-7",   "Hemoglobin",           "g/dL",    12.0,  17.5),
            ("4544-3",  "Hematocrit",           "%",       36.0,  50.0),
            ("789-8",   "Red Blood Cell Count", "x10^6/uL", 4.2,  5.9),
            ("6690-2",  "White Blood Cell Count","x10^3/uL", 4.5, 11.0),
            ("777-3",   "Platelet Count",       "x10^3/uL", 150.0, 400.0),
        ],
    },
    # Lipid Panel — cardiovascular risk
    "57698-3": {
        "name": "Lipid Panel",
        "analytes": [
            ("2093-3",  "Total Cholesterol",    "mg/dL",   125.0, 200.0),
            ("2085-9",  "HDL Cholesterol",      "mg/dL",   40.0,  60.0),
            ("13457-7", "LDL Cholesterol",      "mg/dL",   0.0,   100.0),
            ("2571-8",  "Triglycerides",        "mg/dL",   0.0,   150.0),
        ],
    },
    # Hemoglobin A1c — diabetes management
    "4548-4": {
        "name": "Hemoglobin A1c",
        "analytes": [
            ("4548-4",  "Hemoglobin A1c",       "%",       4.0,   5.6),
        ],
    },
    # Thyroid Stimulating Hormone — thyroid workup
    "3016-3": {
        "name": "Thyroid Stimulating Hormone",
        "analytes": [
            ("3016-3",  "TSH",                  "mIU/L",   0.4,   4.0),
        ],
    },
    # Urinalysis — UTI, kidney function
    "24356-8": {
        "name": "Urinalysis",
        "analytes": [
            ("5811-5",  "Specific Gravity",     "",        1.005, 1.030),
            ("5803-2",  "pH",                   "",        5.0,   8.0),
            ("5778-6",  "Urine Protein",        "mg/dL",   0.0,   20.0),
        ],
    },
}

# =============================================================================
# CPT — Procedure Codes for Claim Lines
# =============================================================================
# Organized by encounter type so claim lines match what actually happened.

CPT_BY_ENCOUNTER = {
    "Outpatient": [
        ("99213", "Office visit, established patient, low complexity",   125.00),
        ("99214", "Office visit, established patient, moderate complex", 185.00),
        ("99215", "Office visit, established patient, high complexity",  245.00),
        ("99203", "Office visit, new patient, low complexity",           180.00),
        ("99204", "Office visit, new patient, moderate complexity",      275.00),
    ],
    "Annual Wellness": [
        ("99395", "Preventive visit, established, 18-39 years",          220.00),
        ("99396", "Preventive visit, established, 40-64 years",          250.00),
        ("99397", "Preventive visit, established, 65+",                  285.00),
        ("G0438", "Annual wellness visit, initial",                      170.00),
        ("G0439", "Annual wellness visit, subsequent",                   130.00),
    ],
    "Telehealth": [
        ("99421", "Online digital E/M, 5-10 minutes",                    45.00),
        ("99422", "Online digital E/M, 11-20 minutes",                   75.00),
        ("99423", "Online digital E/M, 21+ minutes",                     110.00),
    ],
    "Urgent": [
        ("99283", "Emergency department visit, moderate severity",       385.00),
        ("99284", "Emergency department visit, high severity",           640.00),
    ],
    "Lab": [
        ("80053", "Comprehensive metabolic panel",                       55.00),
        ("85025", "Complete blood count w/ automated differential",      32.00),
        ("80061", "Lipid panel",                                         48.00),
        ("83036", "Hemoglobin A1c",                                      42.00),
        ("84443", "Thyroid stimulating hormone",                         58.00),
        ("81003", "Urinalysis, automated, w/o microscopy",               22.00),
    ],
}

# CARC denial codes — when claims are denied
CARC_DENIAL_CODES = [
    ("CO-45",  "Charge exceeds fee schedule/maximum allowable"),
    ("CO-97",  "Benefit included in payment/allowance for another service"),
    ("PR-1",   "Deductible amount"),
    ("PR-2",   "Coinsurance amount"),
    ("CO-18",  "Duplicate claim/service"),
    ("CO-16",  "Claim lacks information or has submission/billing error"),
    ("CO-29",  "Time limit for filing has expired"),
]

# =============================================================================
# ICD-10 — Diagnosis Codes
# =============================================================================
# Each condition gets a profile: common lab panels, common medications,
# encounter frequency. Used to build coherent patient journeys.

CONDITION_PROFILES = {
    "E11.9": {
        "name": "Type 2 diabetes mellitus without complications",
        "severity": "moderate",
        "common_panels": ["4548-4", "24323-8", "57698-3"],  # HbA1c, CMP, Lipid
        "common_medications": [
            ("Metformin",   "500mg",  "Twice daily",    "6809"),
            ("Metformin",   "1000mg", "Twice daily",    "6809"),
            ("Glipizide",   "5mg",    "Once daily",     "4821"),
            ("Januvia",     "100mg",  "Once daily",     "593411"),
        ],
        "encounter_frequency_months": 3,
    },
    "I10": {
        "name": "Essential (primary) hypertension",
        "severity": "moderate",
        "common_panels": ["24323-8", "57698-3"],
        "common_medications": [
            ("Lisinopril",  "10mg",  "Once daily",     "29046"),
            ("Lisinopril",  "20mg",  "Once daily",     "29046"),
            ("Amlodipine",  "5mg",   "Once daily",     "17767"),
            ("Losartan",    "50mg",  "Once daily",     "52175"),
        ],
        "encounter_frequency_months": 6,
    },
    "E78.5": {
        "name": "Hyperlipidemia, unspecified",
        "severity": "mild",
        "common_panels": ["57698-3", "24323-8"],
        "common_medications": [
            ("Atorvastatin", "20mg", "Once daily",     "83367"),
            ("Atorvastatin", "40mg", "Once daily",     "83367"),
            ("Rosuvastatin", "10mg", "Once daily",     "301542"),
        ],
        "encounter_frequency_months": 6,
    },
    "I25.10": {
        "name": "Coronary artery disease without angina",
        "severity": "severe",
        "common_panels": ["57698-3", "24323-8", "58410-2"],
        "common_medications": [
            ("Atorvastatin", "40mg",  "Once daily",   "83367"),
            ("Aspirin",      "81mg",  "Once daily",   "1191"),
            ("Metoprolol",   "50mg",  "Twice daily",  "6918"),
        ],
        "encounter_frequency_months": 3,
    },
    "J45.909": {
        "name": "Unspecified asthma, uncomplicated",
        "severity": "mild",
        "common_panels": ["58410-2"],
        "common_medications": [
            ("Albuterol",    "90mcg", "As needed",    "435"),
            ("Fluticasone",  "110mcg","Twice daily",  "41126"),
        ],
        "encounter_frequency_months": 12,
    },
    "F32.9": {
        "name": "Major depressive disorder, single episode, unspecified",
        "severity": "moderate",
        "common_panels": ["3016-3", "58410-2"],
        "common_medications": [
            ("Sertraline",   "50mg",  "Once daily",   "36437"),
            ("Escitalopram", "10mg",  "Once daily",   "321988"),
        ],
        "encounter_frequency_months": 3,
    },
    "M54.5": {
        "name": "Low back pain",
        "severity": "mild",
        "common_panels": [],
        "common_medications": [
            ("Ibuprofen",      "600mg", "As needed",    "5640"),
            ("Cyclobenzaprine","5mg",   "As needed",    "3008"),
        ],
        "encounter_frequency_months": 6,
    },
    "K21.9": {
        "name": "Gastro-esophageal reflux disease without esophagitis",
        "severity": "mild",
        "common_panels": [],
        "common_medications": [
            ("Omeprazole",   "20mg",  "Once daily",   "7646"),
            ("Pantoprazole", "40mg",  "Once daily",   "40790"),
        ],
        "encounter_frequency_months": 12,
    },
    "N39.0": {
        "name": "Urinary tract infection, site not specified",
        "severity": "mild",
        "common_panels": ["24356-8", "58410-2"],
        "common_medications": [
            ("Nitrofurantoin","100mg","Twice daily",  "7454"),
            ("Ciprofloxacin", "500mg","Twice daily",  "2551"),
        ],
        "encounter_frequency_months": None,  # acute
    },
    "Z00.00": {
        "name": "General adult medical examination without abnormal findings",
        "severity": "none",
        "common_panels": ["24323-8", "58410-2", "57698-3"],
        "common_medications": [],
        "encounter_frequency_months": 12,
    },
}

# =============================================================================
# Drug allergies — RxNorm codes
# =============================================================================

COMMON_ALLERGIES = [
    ("Penicillin",           "7984",   "Hives",             "moderate"),
    ("Penicillin",           "7984",   "Anaphylaxis",       "severe"),
    ("Sulfa",                "10180",  "Rash",              "moderate"),
    ("Aspirin",              "1191",   "GI upset",          "mild"),
    ("Codeine",              "2670",   "Nausea",            "mild"),
    ("Iodine contrast",      "5933",   "Anaphylaxis",       "severe"),
    ("Latex",                None,     "Skin reaction",     "moderate"),
    ("Peanut",               None,     "Anaphylaxis",       "severe"),
    ("Shellfish",            None,     "Hives",             "moderate"),
    ("Amoxicillin",          "723",    "Rash",              "mild"),
]

# =============================================================================
# NUCC Provider Taxonomy
# =============================================================================

SPECIALTY_TAXONOMY = [
    ("Internal Medicine",   "207R00000X"),
    ("Cardiology",          "207RC0000X"),
    ("Endocrinology",       "207RE0101X"),
    ("Family Medicine",     "207Q00000X"),
    ("Pediatrics",          "208000000X"),
    ("Psychiatry",          "2084P0800X"),
    ("Emergency Medicine",  "207P00000X"),
    ("Gastroenterology",    "207RG0100X"),
    ("Nephrology",          "207RN0300X"),
    ("Obstetrics & Gynecology", "207V00000X"),
]

# =============================================================================
# External integration seeds
# =============================================================================

EXTERNAL_INTEGRATIONS = [
    {
        "integration_type": "payer",
        "partner_name":    "UnitedHealthcare",
        "endpoint_url":    "https://mock-external.agenticsafe.ai/payer/unitedhealthcare",
        "auth_method":     "oauth2",
        "data_classes_sent":     ["demographics", "insurance", "claim", "diagnosis"],
        "data_classes_received": ["eligibility", "adjudication", "remittance"],
    },
    {
        "integration_type": "payer",
        "partner_name":    "Anthem Blue Cross",
        "endpoint_url":    "https://mock-external.agenticsafe.ai/payer/anthem",
        "auth_method":     "oauth2",
        "data_classes_sent":     ["demographics", "insurance", "claim", "diagnosis"],
        "data_classes_received": ["eligibility", "adjudication", "remittance"],
    },
    {
        "integration_type": "payer",
        "partner_name":    "Aetna",
        "endpoint_url":    "https://mock-external.agenticsafe.ai/payer/aetna",
        "auth_method":     "mutual_tls",
        "data_classes_sent":     ["demographics", "insurance", "claim", "diagnosis"],
        "data_classes_received": ["eligibility", "adjudication", "remittance"],
    },
    {
        "integration_type": "lab",
        "partner_name":    "Quest Diagnostics",
        "endpoint_url":    "https://mock-external.agenticsafe.ai/lab/quest",
        "auth_method":     "api_key",
        "data_classes_sent":     ["demographics", "lab_order", "icd10"],
        "data_classes_received": ["lab_result"],
    },
    {
        "integration_type": "lab",
        "partner_name":    "LabCorp",
        "endpoint_url":    "https://mock-external.agenticsafe.ai/lab/labcorp",
        "auth_method":     "api_key",
        "data_classes_sent":     ["demographics", "lab_order", "icd10"],
        "data_classes_received": ["lab_result"],
    },
    {
        "integration_type": "hie",
        "partner_name":    "CommonWell Health Alliance",
        "endpoint_url":    "https://mock-external.agenticsafe.ai/hie/commonwell",
        "auth_method":     "oauth2",
        "data_classes_sent":     ["demographics", "consent"],
        "data_classes_received": ["clinical_summary", "medication_history", "encounter_history"],
    },
    {
        "integration_type": "pharmacy",
        "partner_name":    "Surescripts",
        "endpoint_url":    "https://mock-external.agenticsafe.ai/pharmacy/surescripts",
        "auth_method":     "mutual_tls",
        "data_classes_sent":     ["demographics", "prescription", "prescriber_npi", "dea"],
        "data_classes_received": ["dispense_record", "medication_history"],
    },
    {
        "integration_type": "imaging",
        "partner_name":    "RadNet",
        "endpoint_url":    "https://mock-external.agenticsafe.ai/imaging/radnet",
        "auth_method":     "oauth2",
        "data_classes_sent":     ["demographics", "imaging_order", "icd10"],
        "data_classes_received": ["imaging_report"],
    },
]

# =============================================================================
# Facility locations
# =============================================================================

FACILITIES = [
    "Main Campus",
    "North Clinic",
    "South Clinic",
    "East Medical Plaza",
    "Downtown Urgent Care",
]

# =============================================================================
# Appointment types
# =============================================================================

APPOINTMENT_TYPES = [
    "follow-up",
    "new-patient",
    "annual",
    "urgent",
    "telehealth",
    "lab-only",
    "procedure",
]
