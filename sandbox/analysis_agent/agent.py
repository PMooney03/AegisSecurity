"""Offline analysis agent. It reads an evidence file and writes findings JSON.

The host copies this into the VM. It does not receive database credentials,
and it does not enable a network connection.
"""

from __future__ import annotations

import hashlib
import json
import sys
import time
from pathlib import Path

CANDIDATES = [Path("/mnt/evidence/evidence.bin"), Path("/opt/sentinel/inbox/evidence.bin")]
OUTPUT = Path("/opt/sentinel/outbox/findings.json")
TEMP_OUTPUT = Path("/opt/sentinel/outbox/findings.json.tmp")


def _scanner_record(execution) -> dict:
    status = execution.status if execution.status in {"completed", "unavailable", "skipped", "timed_out", "failed"} else "failed"
    available = status != "unavailable"
    executed = status in {"completed", "timed_out", "failed", "skipped"}
    findings = list(execution.findings or [])
    return {
        "name": execution.name,
        "version": execution.version,
        "available": available,
        "executed": executed,
        "status": status,
        "detection": bool(findings),
        "finding_count": len(findings),
        "duration_ms": int(execution.duration_ms or 0),
        "error": getattr(execution, "error", None),
    }


def _choose_source() -> Path | None:
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        for path in CANDIDATES:
            if path.is_file() and path.stat().st_size > 0:
                return path
        time.sleep(1)
    return next((path for path in CANDIDATES if path.is_file() and path.stat().st_size > 0), None)


def _write(document: dict) -> None:
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    TEMP_OUTPUT.write_text(json.dumps(document), encoding="utf-8")
    TEMP_OUTPUT.replace(OUTPUT)


def main() -> int:
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    if OUTPUT.exists():
        OUTPUT.unlink()
    source = _choose_source()
    if source is None:
        _write({"evidence_sha256": "0" * 64, "findings": [], "errors": ["No evidence file was mounted"], "scanners": []})
        return 0
    content = source.read_bytes()
    digest = hashlib.sha256(content).hexdigest()
    findings = []
    scanners = []
    try:
        sys.path.insert(0, "/opt/sentinel")
        from app.scanners.registry import scan_file

        executions = scan_file(source, b"guest-fingerprint", include_external=True)
        for execution in executions:
            scanners.append(_scanner_record(execution))
            for finding in execution.findings:
                findings.append(
                    {
                        "scanner_name": finding.scanner_name,
                        "scanner_version": finding.scanner_version,
                        "rule_id": finding.rule_id,
                        "category": finding.category,
                        "title": finding.title,
                        "description": finding.description,
                        "severity": finding.severity,
                        "confidence": finding.confidence,
                        "affected_file": finding.affected_file,
                        "line_number": finding.line_number,
                        "evidence": finding.evidence,
                        "impact": finding.impact,
                        "remediation": finding.remediation,
                    }
                )
    except Exception as exc:
        _write({"evidence_sha256": digest, "findings": [], "errors": [exc.__class__.__name__], "scanners": scanners})
        return 1
    _write({"evidence_sha256": digest, "findings": findings, "errors": [], "scanners": scanners})
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
