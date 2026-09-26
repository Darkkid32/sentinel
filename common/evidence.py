"""EvidenceStore: content-addressed-ish file storage for full evidence blobs.

The DB keeps truncated previews; the store keeps the full request/response
bodies, notes and (later) screenshots. Layout:

    <evidence_dir>/<scan_id>/<finding_uid>/<kind>__<filename>
    <evidence_dir>/<scan_id>/report.html
"""
from __future__ import annotations

import re
from pathlib import Path

_SAFE = re.compile(r"[^A-Za-z0-9._-]+")


def _safe(name: str) -> str:
    return _SAFE.sub("_", name)[:120] or "file"


class EvidenceStore:
    def __init__(self, base_dir: str | Path, scan_id: str):
        self.scan_dir = Path(base_dir) / _safe(scan_id)
        self.scan_dir.mkdir(parents=True, exist_ok=True)

    def save(self, finding_uid: str, kind: str, filename: str, data: bytes | str) -> str:
        name = f"{_safe(kind)}__{_safe(filename)}"
        path = self.scan_dir / _safe(finding_uid) / name
        path.parent.mkdir(parents=True, exist_ok=True)
        raw = data.encode("utf-8", errors="replace") if isinstance(data, str) else data
        path.write_bytes(raw)
        return str(path.relative_to(self.scan_dir.parent))

    def save_report(self, filename: str, data: bytes | str) -> str:
        path = self.scan_dir / _safe(filename)
        raw = data.encode("utf-8", errors="replace") if isinstance(data, str) else data
        path.write_bytes(raw)
        return str(path.relative_to(self.scan_dir.parent))

    def read(self, storage_path: str) -> bytes:
        return (self.scan_dir.parent / storage_path).read_bytes()
