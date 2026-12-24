from __future__ import annotations

import hashlib
import json
from pathlib import Path

from fastapi.testclient import TestClient

from app.core.config import get_settings
from app.core.database import session_factory
from app.core.synthetic_mode import LABELLED_FIXTURE_NAME, labelled_fixture_bytes
from app.models.entities import Investigation, Job
from app.sandbox.manager import ControlResult, PreflightReport
from app.sandbox.recovery import write_recovery_state
from app.scanners.registry import scan_file
from app.services.platform import keyring, process_sandbox_job


class PracticeWorker:
    name = "fake-local"
    kind = "local"

    def describe(self) -> dict:
        return {"name": self.name, "kind": self.kind, "remote_configured": False, "detail": "fake practice worker"}

    def preflight(self, ignore_transfer: str | None = None) -> PreflightReport:
        _ = ignore_transfer
        return PreflightReport(True, True, [ControlResult("Network isolation", "pass", "nic none")])

    def recover(self) -> dict:
        return {"blocked": False, "infrastructure_status": "healthy", "reason": "fake recover"}

    def build_iso(self, filename: str, content: bytes) -> bytes:
        _ = filename
        return content

    def analyse(self, iso_path: Path, expected_sha256: str | None = None) -> tuple[bool, str, bytes | None]:
        content = iso_path.read_bytes()
        digest = hashlib.sha256(content).hexdigest()
        if expected_sha256 and digest != expected_sha256:
            return False, "hash mismatch", None
        named = iso_path.parent / LABELLED_FIXTURE_NAME
        named.write_bytes(content)
        try:
            executions = scan_file(named, b"guest-fingerprint", include_external=True)
        finally:
            if named.exists():
                named.unlink()
        findings = []
        scanners = []
        for execution in executions:
            status = execution.status if execution.status in {"completed", "unavailable", "skipped", "timed_out", "failed"} else "failed"
            scanners.append(
                {
                    "name": execution.name,
                    "version": execution.version,
                    "available": status != "unavailable",
                    "executed": status in {"completed", "timed_out", "failed"},
                    "status": status,
                    "detection": bool(execution.findings),
                    "finding_count": len(execution.findings),
                    "duration_ms": int(execution.duration_ms or 0),
                    "error": execution.error,
                }
            )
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
                        "intel_refs": list(finding.intel_refs or []),
                    }
                )
        payload = {
            "evidence_sha256": digest,
            "findings": findings,
            "errors": [],
            "scanners": scanners,
            "behaviour": {
                "executed": True,
                "skipped": False,
                "reason": "Approved fixture executed in the analysis VM.",
                "interpreter": "/usr/bin/python3",
                "exit_code": 0,
                "timed_out": False,
                "duration_ms": 1,
                "stdout": "",
                "stderr": "",
                "files_created": [],
                "child_processes": [],
                "network_sockets": 0,
                "workdir_removed": True,
                "host_execution": False,
                "approved_hash": True,
                "reliability": ["The Windows host did not execute the sample."],
                "sha256": digest,
                "filename": LABELLED_FIXTURE_NAME,
            },
        }
        return True, "fake practice analyse", json.dumps(payload).encode()

    def restore(self) -> tuple[bool, str]:
        return True, "restored"

    def signature_status(self) -> dict:
        return {"updated": False}

    def maintain_signatures(self) -> dict:
        return self.signature_status()


def complete_practice_scan(client: TestClient, monkeypatch) -> dict:
    data_dir = getattr(client, "data_dir", None) or get_settings().data_dir
    write_recovery_state(data_dir, {"blocked": False, "infrastructure_status": "healthy", "reason": "verified"})
    worker = PracticeWorker()
    monkeypatch.setattr("app.api.routes._worker", lambda: worker)
    created = client.post("/api/investigations/synthetic", headers=client.csrf)
    assert created.status_code == 200, created.text
    body = created.json()
    assert body["origin"] == "synthetic"
    assert body["sandbox_required"] is True
    if body["state"] == "queued":
        with session_factory()() as session:
            investigation = session.query(Investigation).filter(Investigation.public_id == body["public_id"]).one()
            jobs = session.query(Job).filter(Job.kind == "sandbox_analysis").order_by(Job.id.desc()).all()
            job = next((row for row in jobs if (row.payload or {}).get("investigation_id") == investigation.id), None)
            assert job is not None
            job.status = "running"
            session.flush()
            process_sandbox_job(session, job, keyring(), get_settings(), worker)
            session.commit()
        body = client.get(f"/api/investigations/{body['public_id']}").json()
    assert labelled_fixture_bytes()
    return body
