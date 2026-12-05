"""Offline analysis agent. It reads an evidence file and writes findings JSON.

The host copies this into the VM. It does not receive database credentials,
and it does not enable a network connection.
"""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

CANDIDATES = [Path("/mnt/evidence/evidence.bin"), Path("/opt/sentinel/inbox/evidence.bin")]
OUTPUT = Path("/opt/sentinel/outbox/findings.json")


def main() -> int:
    source = next((path for path in CANDIDATES if path.is_file()), None)
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    if source is None:
        OUTPUT.write_text(json.dumps({"evidence_sha256": "0" * 64, "findings": [], "errors": ["No evidence file was mounted"]}), encoding="utf-8")
        return 0
    content = source.read_bytes()
    digest = hashlib.sha256(content).hexdigest()
    findings = []
    try:
        sys.path.insert(0, "/opt/sentinel")
        from app.scanners.registry import scan_file

        executions = scan_file(source, b"guest-fingerprint", include_external=True)
        for execution in executions:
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
        OUTPUT.write_text(
            json.dumps({"evidence_sha256": digest, "findings": [], "errors": [exc.__class__.__name__]}),
            encoding="utf-8",
        )
        return 1
    OUTPUT.write_text(json.dumps({"evidence_sha256": digest, "findings": findings, "errors": []}), encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
