"""
Log source adapters — the seam between "where the customer's logs live" and
the ingestion engine.

A customer points AgenticSafe at a locator (their S3 bucket, their GCS bucket,
an Azure container, ...). Each source TYPE has an adapter that knows how to:
    - list objects under the locator (discovery)
    - open one object as a binary stream (read)

The ingestion engine (loader.py) consumes ONLY this interface. It never knows
or cares whether the bytes came from S3, GCS, or anywhere else. To support a new
source type, add one adapter here and register it in get_adapter() — nothing in
the engine changes.

Credentials are resolved from Secret Manager by reference (secret_ref), never
passed or stored in plaintext. The env's log_source config carries the locator
+ the secret_ref; the adapter fetches the actual key at read time.
"""
from __future__ import annotations

import contextlib
import logging
from abc import ABC, abstractmethod
from typing import IO, Dict, Iterator, List, Optional

logger = logging.getLogger("agenticsafe.discover.sources")


class LogSourceError(Exception):
    """Raised when a source can't be reached, authenticated, or listed."""


class LogSourceAdapter(ABC):
    """One configured log source for one environment.

    config shape (from environments.log_source JSONB):
        {
          "type":       "s3" | "gcs" | "azure_blob",
          "locator":    "<bucket>/<optional/prefix>",   # where the logs are
          "secret_ref": "<secret-manager-secret-name>", # read credential ref
          "region":     "<optional, source-specific>",
          "status":     "connected" | "pending" | "error"
        }
    """

    def __init__(self, config: Dict[str, str]):
        self.config = config
        self.locator = (config.get("locator") or "").strip()
        self.secret_ref = (config.get("secret_ref") or "").strip()
        self.region = (config.get("region") or "").strip() or None

    @abstractmethod
    def list_objects(self, sub_prefix: str = "") -> List[str]:
        """List object paths under the locator (optionally a sub-prefix).

        Returns locator-relative paths suitable for passing back to
        open_stream. Must NOT raise on empty — return []. Raises
        LogSourceError on auth/connection failure.
        """

    @abstractmethod
    @contextlib.contextmanager
    def open_stream(self, object_path: str) -> Iterator[IO[bytes]]:
        """Open one object as a binary read-only stream (context manager).

        Streams in chunks — bounded memory regardless of object size.
        Raises FileNotFoundError if the object is gone, LogSourceError on
        auth/connection failure.
        """

    @abstractmethod
    def test_connection(self) -> Dict[str, object]:
        """Verify the locator is reachable and readable with the credential.

        Returns {"ok": bool, "detail": str, "sample_count": int} — sample_count
        is how many objects were visible (capped). Never raises — failures come
        back as {"ok": False, "detail": "..."}.
        """


# ── registry ──────────────────────────────────────────────────────────────────

def get_adapter(config: Dict[str, str]) -> LogSourceAdapter:
    """Construct the right adapter for a log_source config. Raises
    LogSourceError if the type is unknown/unsupported."""
    source_type = (config.get("type") or "").strip().lower()
    if source_type == "s3":
        from app.sources.s3_adapter import S3Adapter
        return S3Adapter(config)
    if source_type == "gcs":
        from app.sources.gcs_adapter import GcsAdapter
        return GcsAdapter(config)
    # azure_blob, http, datadog, ... add here as adapters are built.
    raise LogSourceError(f"unsupported log source type: {source_type!r}")


SUPPORTED_SOURCE_TYPES = ["s3", "gcs"]
