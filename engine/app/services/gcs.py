"""
GCS artefact service.
All portal file I/O goes through here. Paths are scoped to {org_id}/ so
each org has isolated data within the agenticsafe-assets bucket.
"""
from __future__ import annotations

import logging
import os
from typing import Optional

from google.cloud import storage

logger = logging.getLogger("agenticsafe.services.gcs")

BUCKET_NAME = os.environ.get("GCS_BUCKET", "agenticsafe-assets")

_client: Optional[storage.Client] = None


def _get_client() -> storage.Client:
    global _client
    if _client is None:
        _client = storage.Client()
    return _client


def _blob_path(org_id: str, relative_path: str) -> str:
    return f"{org_id}/{relative_path}"


def read_file(org_id: str, relative_path: str) -> Optional[str]:
    """Read a text file from GCS. Returns None if not found."""
    try:
        # Fresh client per read to avoid stale blob metadata caching
        client = storage.Client()
        bucket = client.bucket(BUCKET_NAME)
        blob = bucket.blob(_blob_path(org_id, relative_path))
        if not blob.exists():
            logger.warning("GCS file not found: %s", _blob_path(org_id, relative_path))
            return None
        return blob.download_as_text(encoding="utf-8")
    except Exception as e:
        logger.error("GCS read error %s: %s", relative_path, e)
        return None


def write_file(org_id: str, relative_path: str, content: str) -> Optional[str]:
    """Write a text file to GCS. Returns None on success, error string on failure."""
    try:
        client = storage.Client()
        bucket = client.bucket(BUCKET_NAME)
        blob = bucket.blob(_blob_path(org_id, relative_path))
        blob.upload_from_string(content, content_type="text/plain; charset=utf-8")
        logger.info("GCS write OK: %s", _blob_path(org_id, relative_path))
        return None
    except Exception as e:
        logger.error("GCS write error %s: %s", relative_path, e)
        return str(e)


def file_exists(org_id: str, relative_path: str) -> bool:
    try:
        bucket = _get_client().bucket(BUCKET_NAME)
        return bucket.blob(_blob_path(org_id, relative_path)).exists()
    except Exception:
        return False


def file_updated_at(org_id: str, relative_path: str) -> Optional[str]:
    """Return the ISO timestamp of when a GCS blob was last updated, or None."""
    try:
        client = storage.Client()
        bucket = client.bucket(BUCKET_NAME)
        blob = bucket.get_blob(_blob_path(org_id, relative_path))
        if blob and blob.updated:
            return blob.updated.isoformat()
        return None
    except Exception:
        return None
