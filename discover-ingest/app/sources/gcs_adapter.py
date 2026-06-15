"""
GCS log source adapter.

Reads observability logs from a Google Cloud Storage bucket. Two uses:
    1. A customer whose logs live in their own GCS bucket — secret_ref points to
       a Secret Manager secret holding a service-account JSON key with read
       access to their bucket.
    2. The demo / first-party case — logs in AgenticSafe's own bucket
       (agenticsafe-assets), readable via the worker's default service account
       (Application Default Credentials). In that case secret_ref is empty and
       the adapter uses ADC.

Same interface as every other source: list + stream. The engine doesn't care.
"""
from __future__ import annotations

import contextlib
import json
import logging
from typing import IO, Dict, Iterator, List, Tuple

from app.sources.base import LogSourceAdapter, LogSourceError

logger = logging.getLogger("agenticsafe.discover.sources.gcs")

_TEST_LIST_CAP = 20


def _split_locator(locator: str) -> Tuple[str, str]:
    locator = locator.strip().lstrip("/")
    if locator.startswith("gs://"):
        locator = locator[len("gs://"):]
    if "/" in locator:
        bucket, prefix = locator.split("/", 1)
        return bucket, prefix.strip("/")
    return locator, ""


class GcsAdapter(LogSourceAdapter):
    def __init__(self, config: Dict[str, str]):
        super().__init__(config)
        self.bucket_name, self.prefix = _split_locator(self.locator)
        self._client = None

    def _get_client(self):
        if self._client is None:
            try:
                from google.cloud import storage
            except ImportError:
                raise LogSourceError("google-cloud-storage not installed in the worker image")
            if self.secret_ref:
                # Customer bucket: load SA key JSON from Secret Manager.
                try:
                    from google.cloud import secretmanager
                    from google.oauth2 import service_account
                    import os
                    project = os.environ.get("GCP_PROJECT", "agenticsafe-demo")
                    sm = secretmanager.SecretManagerServiceClient()
                    name = f"projects/{project}/secrets/{self.secret_ref}/versions/latest"
                    payload = sm.access_secret_version(request={"name": name}).payload.data
                    info = json.loads(payload.decode("utf-8"))
                    creds = service_account.Credentials.from_service_account_info(info)
                    self._client = storage.Client(credentials=creds, project=info.get("project_id"))
                except Exception as e:
                    raise LogSourceError(f"could not load GCS credential from Secret Manager: {e}")
            else:
                # First-party / demo bucket: default credentials.
                self._client = storage.Client()
        return self._client

    def _full_prefix(self, sub_prefix: str) -> str:
        parts = [p for p in (self.prefix, sub_prefix.strip("/")) if p]
        return "/".join(parts)

    def list_objects(self, sub_prefix: str = "") -> List[str]:
        client = self._get_client()
        full_prefix = self._full_prefix(sub_prefix)
        try:
            blobs = client.list_blobs(self.bucket_name, prefix=full_prefix)
            out: List[str] = []
            for blob in blobs:
                if blob.name.endswith("/"):
                    continue
                rel = blob.name[len(self.prefix):].lstrip("/") if self.prefix else blob.name
                out.append(rel)
            return out
        except Exception as e:
            raise LogSourceError(f"GCS list failed for gs://{self.bucket_name}/{full_prefix}: {e}")

    @contextlib.contextmanager
    def open_stream(self, object_path: str) -> Iterator[IO[bytes]]:
        client = self._get_client()
        key = self._full_prefix(object_path)
        bucket = client.bucket(self.bucket_name)
        blob = bucket.blob(key)
        try:
            exists = blob.exists()
        except Exception as e:
            raise LogSourceError(f"GCS access failed for gs://{self.bucket_name}/{key}: {e}")
        if not exists:
            raise FileNotFoundError(f"gs://{self.bucket_name}/{key}")
        fh = blob.open("rb")
        try:
            yield fh
        finally:
            fh.close()

    def test_connection(self) -> Dict[str, object]:
        try:
            objs = self.list_objects()
            return {
                "ok": True,
                "detail": f"Reached gs://{self.bucket_name}/{self.prefix} — {len(objs)} object(s) visible.",
                "sample_count": min(len(objs), _TEST_LIST_CAP),
            }
        except Exception as e:
            return {"ok": False, "detail": str(e), "sample_count": 0}
