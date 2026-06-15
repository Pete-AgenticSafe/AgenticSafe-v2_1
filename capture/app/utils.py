"""
AgenticSafe Capture API — Utilities
Deterministic fingerprinting and timing.
"""

import hashlib
import json
import time


def fingerprint(data: dict) -> str:
    """Deterministic sha256 fingerprint. Same input → same output always."""
    canonical = json.dumps(data, sort_keys=True, separators=(',', ':'))
    return hashlib.sha256(canonical.encode()).hexdigest()


def now_ms() -> int:
    """Current epoch milliseconds."""
    return int(time.time() * 1000)
