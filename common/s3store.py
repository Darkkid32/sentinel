"""S3-compatible upload path for scan artifacts (staging/production).

Env-gated: when SENTINEL_EVIDENCE_S3_BUCKET is empty (the default), this
module is a no-op and evidence stays local-only (common.evidence).

When configured, the worker uploads the rendered report.html (and any
other artifacts the pipeline hands over) to the bucket under the key
``<scan_id>/<filename>``. Uploads NEVER fail the scan: any error is
logged and swallowed — the local EvidenceStore copy remains the system
of record.

Tenant isolation is enforced by the object store itself (per-key bucket
policies), not by this module.
"""
from __future__ import annotations

import logging

log = logging.getLogger("sentinel.s3store")


def _s3_settings(s) -> dict | None:
    bucket = (getattr(s, "evidence_s3_bucket", "") or "").strip()
    endpoint = (getattr(s, "evidence_s3_endpoint", "") or "").strip()
    if not bucket or not endpoint:
        return None
    return {
        "bucket": bucket,
        "endpoint": endpoint,
        "access_key": getattr(s, "evidence_s3_access_key", "") or "",
        "secret_key": getattr(s, "evidence_s3_secret_key", "") or "",
        "region": getattr(s, "evidence_s3_region", "") or "garage",
    }


def upload_scan_artifact(settings, scan_id: str, filename: str,
                         data: bytes | str) -> str | None:
    """Upload one artifact; return the S3 key, or None when disabled/failed."""
    cfg = _s3_settings(settings)
    if cfg is None:
        return None
    try:
        import boto3  # lazy: keeps worker import graph light when unused

        key = f"{scan_id}/{filename}"
        body = data.encode("utf-8", errors="replace") if isinstance(data, str) else data
        boto3.client(
            "s3",
            endpoint_url=cfg["endpoint"],
            aws_access_key_id=cfg["access_key"],
            aws_secret_access_key=cfg["secret_key"],
            region_name=cfg["region"],
        ).put_object(Bucket=cfg["bucket"], Key=key, Body=body)
        log.info("scan %s: uploaded artifact %s to s3://%s/%s",
                 scan_id, filename, cfg["bucket"], key)
        return key
    except Exception as exc:  # noqa: BLE001 - S3 must never fail a scan
        log.warning("scan %s: S3 artifact upload failed (%s); local copy retained",
                    scan_id, type(exc).__name__)
        return None
