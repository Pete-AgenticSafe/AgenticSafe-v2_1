"""
BIS v2 — Constants

Version strings are stamped into every signature and evidence record.
They MUST be incremented when their respective logic changes, otherwise
old signatures and new signatures become incomparable in non-obvious ways.

Threshold values (K_short, K_lifetime, etc.) are tuned operationally.
"""

# ---------------------------------------------------------------------------
# Version strings — bumped on logic change, frozen otherwise
# ---------------------------------------------------------------------------

# Bumped when feature extraction logic changes (e.g., new channel, new key
# format). All signatures with this version were extracted by the same code.
EXTRACTOR_VERSION: str = "v1"

# Bumped when signature construction changes (e.g., normalization scheme,
# log-scaling formula). All signatures with this version are vector-comparable.
SIGNATURE_VERSION: str = "v1"

# Initial vocabulary version. Operator action increments this when the
# tenant deliberately freezes the old vocab and starts fresh — for example,
# after the 4096-dim cap is approached. NOT auto-incremented.
INITIAL_VOCABULARY_VERSION: str = "v1"

# Hard cap on vocabulary size — matches the vector(4096) column dimension.
# Inserts beyond this fail at the DB CHECK constraint AND in vocabulary.py
# pre-flight check (we want a clean exception, not a constraint violation).
VOCABULARY_DIM_CAP: int = 4096


# ---------------------------------------------------------------------------
# Window — the rolling N-events window per agent per tick
# ---------------------------------------------------------------------------

# Default events per signature window. Pulled from BigQuery agent_events,
# ordered by (timestamp_ms, event_id) ascending.
DEFAULT_WINDOW_SIZE: int = 25

# Minimum events required for a signature to be considered "high-signal".
# Below this, signature is still computed but flagged low_signal=true.
LOW_SIGNAL_THRESHOLD: int = 25


# ---------------------------------------------------------------------------
# Drift — centroid sizes and thresholds
# ---------------------------------------------------------------------------

# Short-term drift smoothing window. Catches sudden behavioral change.
# Available once the agent has 2 * K_SHORT signatures.
K_SHORT: int = 10

# Lifetime drift centroid size. Early centroid locks at signature
# K_LIFETIME and never changes; late centroid rolls forward.
K_LIFETIME: int = 50


# ---------------------------------------------------------------------------
# Schedule — Cloud Scheduler tick cadence
# ---------------------------------------------------------------------------

# Per-env tick cadence. Matches Learning + Simulation.
TICK_CADENCE_CRON: str = "*/10 * * * *"

# Class baseline recomputation. Active classes recompute hourly,
# inactive (no signatures in last hour) recompute daily.
ACTIVE_CLASS_RECOMPUTE_INTERVAL_SEC: int = 3600
INACTIVE_CLASS_RECOMPUTE_INTERVAL_SEC: int = 86400


# ---------------------------------------------------------------------------
# Feature extraction — bounded cardinality
# ---------------------------------------------------------------------------

# Top-K trim limits prevent a single busy agent from blowing past the 4096
# vocabulary cap. v1 used the same values; v2 keeps them.
#
# Tools tend to be high-cardinality (a treasury agent might use 200+ tools);
# event types are slightly higher because they include tool.invoked,
# memory.read, workflow.step, etc. across all channels.
TOOLS_TOP_K: int = 50
EVENT_TYPES_TOP_K: int = 100


# ---------------------------------------------------------------------------
# Numeric precision — for deterministic fingerprinting
# ---------------------------------------------------------------------------

# Float values are rounded to this many decimal places BEFORE being included
# in any sha256 fingerprint. Without this, IEEE 754 platform variation
# breaks byte-identity reproducibility.
FINGERPRINT_FLOAT_DECIMALS: int = 6
