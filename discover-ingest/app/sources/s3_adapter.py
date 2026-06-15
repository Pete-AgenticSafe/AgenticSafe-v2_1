"""
S3 log source adapter.

Reads a customer's observability logs from THEIR AWS S3 bucket. The customer
provides:
    locator    = "<bucket>" or "<bucket>/<prefix>"
    secret_ref = Secret Manager secret holding the read credential as JSON:
                 {"aws_access_key_id": "...", "aws_secret_access_key": "..."}
    region     = AWS region of the bucket (e.g. "us-east-1")

The credential is fetched from Secret Manager at read time — never stored in
the portal DB, never logged. A read-only IAM key (s3:GetObject + s3:ListBucket
scoped to the bucket/prefix) is all that is required; AgenticSafe never writes.
"""
from __future__ import annotations

import contextlib
import json
import logging
from typing import IO, Dict, Iterator, List, Optional, Tuple

from app.sources.base import LogSourceAdapter, LogSourceError

logger = logging.getLogger("agenticsafe.discover.sources.s3")

_TEST_LIST_CAP = 20


def _split_locator(locator: str) -> Tuple[str, str]:
    """'bucket/some/prefix' -> ('bucket', 'some/prefix'); 'bucket' -> ('bucket','')."""
    locator = locator.strip().lstrip("/")
    if "/" in locator:
        bucket, prefix = locator.split("/", 1)
        return bucket, prefix.strip("/")
    return locator, ""


class S3Adapter(LogSourceAdapter):
    def __init__(self, config: Dict[str, str]):
        super().__init__(config)
        self.bucket, self.prefix = _split_locator(self.locator)
        self._client = None

    # ── credential + client ────────────────────────────────────────────────

    def _load_credential(self) -> Dict[str, str]:
        """Fetch the AWS key JSON from Secret Manager by reference."""
        if not self.secret_ref:
            raise LogSourceError("no secret_ref configured for S3 source")
        try:
            from google.cloud import secretmanager
            import os
            project = os.environ.get("GCP_PROJECT", "agenticsafe-demo")
            client = secretmanager.SecretManagerServiceClient()
            name = f"projects/{project}/secrets/{self.secret_ref}/versions/latest"
            payload = client.access_secret_version(request={"name": name}).payload.data
            cred = json.loads(payload.decode("utf-8"))
            if "aws_access_key_id" not in cred or "aws_secret_access_key" not in cred:
                raise LogSourceError("S3 secret missing aws_access_key_id / aws_secret_access_key")
            return cred
        except LogSourceError:
            raise
        except Exception as e:
            raise LogSourceError(f"could not load S3 credential from Secret Manager: {e}")

    def _get_client(self):
        if self._client is None:
            try:
                import boto3
            except ImportError:
                raise LogSourceError("boto3 not installed in the worker image")
            cred = self._load_credential()
            self._client = boto3.client(
                "s3",
                aws_access_key_id=cred["aws_access_key_id"],
                aws_secret_access_key=cred["aws_secret_access_key"],
                region_name=self.region,
            )
        return self._client

    def _full_key(self, sub_prefix: str) -> str:
        parts = [p for p in (self.prefix, sub_prefix.strip("/")) if p]
        return "/".join(parts)

    # ── interface ───────────────────────────────────────────────────────────

    def list_objects(self, sub_prefix: str = "") -> List[str]:
        client = self._get_client()
        key_prefix = self._full_key(sub_prefix)
        out: List[str] = []
        try:
            paginator = client.get_paginator("list_objects_v2")
            for page in paginator.paginate(Bucket=self.bucket, Prefix=key_prefix):
                for obj in page.get("Contents", []) or []:
                    key = obj["Key"]
                    if key.endswith("/"):
                        continue  # folder placeholder
                    # Return path relative to the configured prefix so the
                    # classifier sees the same shape regardless of source.
                    rel = key[len(self.prefix):].lstrip("/") if self.prefix else key
                    out.append(rel)
            return out
        except Exception as e:
            raise LogSourceError(f"S3 list failed for s3://{self.bucket}/{key_prefix}: {e}")

    @contextlib.contextmanager
    def open_stream(self, object_path: str) -> Iterator[IO[bytes]]:
        client = self._get_client()
        key = self._full_key(object_path)
        try:
            resp = client.get_object(Bucket=self.bucket, Key=key)
        except client.exceptions.NoSuchKey:
            raise FileNotFoundError(f"s3://{self.bucket}/{key}")
        except Exception as e:
            raise LogSourceError(f"S3 get failed for s3://{self.bucket}/{key}: {e}")
        body = resp["Body"]  # StreamingBody — file-like, chunked
        try:
            yield body
        finally:
            body.close()

    def test_connection(self) -> Dict[str, object]:
        try:
            objs = self.list_objects()
            sample = objs[:_TEST_LIST_CAP]
            return {
                "ok": True,
                "detail": f"Reached s3://{self.bucket}/{self.prefix} — {len(objs)} object(s) visible.",
                "sample_count": len(sample),
            }
        except Exception as e:
            return {"ok": False, "detail": str(e), "sample_count": 0}
