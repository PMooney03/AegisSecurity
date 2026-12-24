from __future__ import annotations

import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.core.config import get_settings, reset_settings
from app.core.database import reset_engine, session_factory
from app.main import create_app
from app.core.synthetic_mode import demo_fixture_bytes
from app.models.entities import Investigation, Job
from app.sandbox.manager import ControlResult, PreflightReport
from app.sandbox.recovery import write_recovery_state
from app.services.platform import keyring, process_sandbox_job
from app.verdict.engine import assess_malware_verdict, coverage_ready, infrastructure_status_for
from app.worker.registry import get_worker
from app.worker.remote import RemoteAnalysisWorker, RemoteWorkerNotConfigured
from app.worker.signatures import LIMITATION, maintain_offline_signatures


COMPLETE_SCANNERS = [
    {"name": "sentinel-secrets", "status": "completed", "available": True, "detection": False, "finding_count": 0},
    {"name": "sentinel-static", "status": "completed", "available": True, "detection": False, "finding_count": 0},
    {"name": "sentinel-inspect", "status": "completed", "available": True, "detection": False, "finding_count": 0},
    {"name": "sentinel-network", "status": "completed", "available": True, "detection": False, "finding_count": 0},
    {"name": "yara", "status": "completed", "available": True, "detection": False, "finding_count": 0},
    {"name": "clamscan", "status": "completed", "available": True, "detection": False, "finding_count": 0},
    {"name": "sentinel-dynamic", "status": "completed", "available": True, "executed": True, "detection": False, "finding_count": 0},
]


class FakeWorker:
    name = "fake-local"
    kind = "local"

    def __init__(self, payload: bytes, restore_ok: bool = True, preflight_ok: bool = True):
        self.payload = payload
        self.restore_ok = restore_ok
        self.preflight_ok = preflight_ok
        self.recovered = False

    def describe(self) -> dict:
        return {"name": self.name, "kind": self.kind, "remote_configured": False, "detail": "fake"}

    def preflight(self, ignore_transfer: str | None = None) -> PreflightReport:
        _ = ignore_transfer
        status = "pass" if self.preflight_ok else "fail"
        return PreflightReport(self.preflight_ok, self.preflight_ok, [ControlResult("Network isolation", status, "fake")])

    def recover(self) -> dict:
        self.recovered = True
        return {"blocked": not self.restore_ok, "infrastructure_status": "critical" if not self.restore_ok else "healthy", "reason": "fake recover"}

    def build_iso(self, filename: str, content: bytes) -> bytes:
        _ = filename
        return content

    def analyse(self, iso_path: Path, expected_sha256: str | None = None) -> tuple[bool, str, bytes | None]:
        _ = (iso_path, expected_sha256)
        return True, "fake analyse", self.payload

    def restore(self) -> tuple[bool, str]:
        if self.restore_ok:
            return True, "restored"
        return False, "restore failed"

    def signature_status(self) -> dict:
        return {"updated": False, "download_attempted": False, "limitation": LIMITATION}

    def maintain_signatures(self) -> dict:
        return self.signature_status()


def _export(sha256: str, findings: list[dict] | None = None, scanners: list[dict] | None = None) -> bytes:
    rows = scanners or [
        {**row, "version": "1", "executed": True, "duration_ms": 1, "error": None}
        for row in COMPLETE_SCANNERS
    ]
    return json.dumps({"evidence_sha256": sha256, "findings": findings or [], "errors": [], "scanners": rows}).encode()


def test_incomplete_coverage_is_inconclusive():
    scanners = COMPLETE_SCANNERS[:-1] + [{"name": "clamscan", "status": "failed", "available": True, "detection": False, "finding_count": 0}]
    verdict, detail = assess_malware_verdict([], scanners, "incomplete", True)
    assert verdict == "inconclusive"
    assert "not treated as no threats detected" in detail


def test_reduced_quiet_result_is_not_no_threats_detected():
    verdict, _ = assess_malware_verdict([], COMPLETE_SCANNERS, "reduced", True)
    assert verdict == "inconclusive"


def test_complete_quiet_result_is_no_threats_detected():
    verdict, detail = assess_malware_verdict([], COMPLETE_SCANNERS, "complete", True)
    assert verdict == "no_threats_detected"
    assert "not proof" in detail


def test_yara_canary_is_suspicious_not_malicious():
    findings = [{"scanner_name": "yara", "severity": "low", "confidence": "confirmed", "title": "YARA rule Sentinel_Canary_Suspicious matched"}]
    scanners = [{**row, "detection": row["name"] == "yara", "finding_count": 1 if row["name"] == "yara" else 0} for row in COMPLETE_SCANNERS]
    verdict, _ = assess_malware_verdict(findings, scanners, "reduced", True)
    assert verdict == "suspicious"


def test_high_confidence_signature_is_malicious():
    findings = [{"scanner_name": "yara", "severity": "high", "confidence": "confirmed", "title": "YARA rule Example matched"}]
    verdict, _ = assess_malware_verdict(findings, COMPLETE_SCANNERS, "complete", True)
    assert verdict == "malicious"


def test_restore_failure_keeps_verdict_and_sets_infrastructure_critical():
    status, detail = infrastructure_status_for(sandbox_required=True, restored=False, recovery_blocked=True)
    assert status == "critical"
    assert "malware verdict was kept" in detail.lower()


def test_coverage_ready_requires_recorded_scanner_rows():
    assert coverage_ready({"scanners": []}, "not_started") is False
    assert coverage_ready({"scanners": COMPLETE_SCANNERS}, "reduced") is True


def test_remote_worker_slot_is_not_configured():
    worker = RemoteAnalysisWorker()
    assert worker.describe()["remote_configured"] is False
    assert worker.preflight().passed is False
    try:
        worker.analyse(Path("missing.iso"))
        assert False, "remote analyse should fail closed"
    except RemoteWorkerNotConfigured:
        pass


@pytest.fixture()
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("ENVIRONMENT", "test")
    monkeypatch.setenv("DATABASE_URL", "sqlite+pysqlite:///" + (tmp_path / "sentinel.db").as_posix())
    monkeypatch.setenv("DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("SENTINEL_ADMIN_USERNAME", "admin")
    monkeypatch.setenv("SENTINEL_ADMIN_PASSWORD", "correct-horse-battery")
    reset_settings()
    reset_engine()
    app = create_app()
    with TestClient(app) as test:
        response = test.post("/api/auth/login", json={"username": "admin", "password": "correct-horse-battery"})
        assert response.status_code == 200, response.text
        test.csrf = {"X-CSRF-Token": response.json()["csrf_token"]}
        test.data_dir = tmp_path / "data"
        yield test


def test_local_worker_is_the_default_contract():
    worker = get_worker()
    assert worker.kind == "local"
    routes = Path(__file__).resolve().parents[1] / "app" / "api" / "routes.py"
    source = routes.read_text(encoding="utf-8")
    assert "VBoxManage" not in source
    assert "SandboxManager" not in source


def test_signature_maintenance_does_not_download(tmp_path: Path):
    class Isolated:
        def preflight(self):
            return PreflightReport(True, True, [ControlResult("Network isolation", "pass", "nic none")])

    result = maintain_offline_signatures(Isolated(), tmp_path)
    assert result["download_attempted"] is False
    assert result["updated"] is False
    assert result["network_adapter_attached"] is False
    assert "does not download" in result["limitation"]


def test_synthetic_investigation_exposes_three_result_fields(client: TestClient, monkeypatch: pytest.MonkeyPatch):
    from practice_support import complete_practice_scan

    body = complete_practice_scan(client, monkeypatch)
    assert body["coverage_ready"] is True
    assert body["result_ready"] is True
    assert body["malware_verdict"] in {"suspicious", "inconclusive", "malicious", "no_threats_detected"}
    assert body["coverage_status"]
    assert body["sandbox_required"] is True
    assert body["sandbox_restored"] is True
    assert body["infrastructure_status"] in {"healthy", "degraded", "critical"}
    assert body["scanner_summaries"]
    assert all(" · " not in line and "detection" not in line for line in body["scanner_summaries"])
    report = next(item for item in body["reports"] if item["format"] == "txt")
    downloaded = client.get(f"/api/reports/{report['public_id']}/download")
    assert "Malware verdict" in downloaded.text
    assert "Analysis coverage" in downloaded.text
    assert "Infrastructure security status" in downloaded.text


def test_restore_failure_keeps_malware_verdict(client: TestClient, monkeypatch: pytest.MonkeyPatch):
    write_recovery_state(client.data_dir, {"blocked": False, "infrastructure_status": "healthy", "reason": "verified"})
    payload = demo_fixture_bytes()
    digest = __import__("hashlib").sha256(payload).hexdigest()
    findings = [
        {
            "scanner_name": "yara",
            "scanner_version": "4.5.0",
            "rule_id": "Sentinel_Canary_Suspicious",
            "category": "signature",
            "title": "YARA rule Sentinel_Canary_Suspicious matched",
            "description": "A local YARA rule matched file content.",
            "severity": "low",
            "confidence": "confirmed",
            "affected_file": "demo-fixture.py",
            "evidence": "SENTINEL_CANARY_SUSPICIOUS",
            "impact": "The matched pattern is present in the file.",
            "remediation": "Review the rule.",
        }
    ]
    scanners = [{**row, "version": "1", "executed": True, "duration_ms": 1, "error": None, "detection": row["name"] == "yara", "finding_count": 1 if row["name"] == "yara" else 0} for row in COMPLETE_SCANNERS]
    worker = FakeWorker(_export(digest, findings, scanners), restore_ok=False)
    monkeypatch.setattr("app.api.routes._worker", lambda: worker)
    created = client.post("/api/investigations/upload", files={"file": ("demo-fixture.py", payload, "text/plain")}, headers=client.csrf)
    assert created.status_code == 200, created.text
    public_id = created.json()["public_id"]
    assert created.json()["state"] == "queued"
    with session_factory()() as session:
        investigation = session.query(Investigation).filter(Investigation.public_id == public_id).one()
        job = Job(kind="sandbox_analysis", payload={"investigation_id": investigation.id}, status="running")
        session.add(job)
        session.flush()
        process_sandbox_job(session, job, keyring(), get_settings(), worker)
        session.commit()
        investigation = session.query(Investigation).filter(Investigation.public_id == public_id).one()
        assert investigation.malware_verdict == "suspicious"
        assert investigation.infrastructure_status == "critical"
        assert investigation.sandbox_restored is False
        assert investigation.state == "completed"
    detail = client.get(f"/api/investigations/{public_id}")
    assert detail.json()["malware_verdict"] == "suspicious"
    assert detail.json()["infrastructure_status"] == "critical"
