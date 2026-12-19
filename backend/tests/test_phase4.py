from __future__ import annotations

import threading
from http.server import ThreadingHTTPServer
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.acquisition.fetch import fetch_approved_fixture
from app.acquisition.fixture_server import FixtureHandler
from app.acquisition.reputation import approved_fixture_url, assess_url
from app.acquisition.status import acquisition_status
from app.core.config import get_settings, reset_settings
from app.core.database import reset_engine, session_factory
from app.core.synthetic_mode import SampleRejected, demo_fixture_bytes
from app.main import create_app
from app.models.entities import EvidenceItem, Investigation, Job
from app.sandbox.manager import ControlResult, PreflightReport
from app.sandbox.recovery import write_recovery_state
from app.services.platform import keyring, process_url_job


COMPLETE_SCANNERS = [
    {"name": "sentinel-secrets", "version": "1", "available": True, "executed": True, "status": "completed", "detection": False, "finding_count": 0, "duration_ms": 1, "error": None},
    {"name": "sentinel-static", "version": "1", "available": True, "executed": True, "status": "completed", "detection": False, "finding_count": 0, "duration_ms": 1, "error": None},
    {"name": "sentinel-inspect", "version": "1", "available": True, "executed": True, "status": "completed", "detection": False, "finding_count": 0, "duration_ms": 1, "error": None},
    {"name": "sentinel-network", "version": "1", "available": True, "executed": True, "status": "completed", "detection": False, "finding_count": 0, "duration_ms": 1, "error": None},
    {"name": "yara", "version": "1", "available": True, "executed": True, "status": "completed", "detection": True, "finding_count": 1, "duration_ms": 1, "error": None},
    {"name": "clamscan", "version": "1", "available": True, "executed": True, "status": "completed", "detection": False, "finding_count": 0, "duration_ms": 1, "error": None},
    {"name": "sentinel-dynamic", "version": "1", "available": True, "executed": True, "status": "completed", "detection": False, "finding_count": 0, "duration_ms": 1, "error": None},
]


class FakeWorker:
    name = "fake-local"
    kind = "local"

    def __init__(self, payload: bytes):
        self.payload = payload

    def describe(self) -> dict:
        return {"name": self.name, "kind": self.kind, "remote_configured": False, "detail": "fake"}

    def preflight(self, ignore_transfer: str | None = None) -> PreflightReport:
        _ = ignore_transfer
        return PreflightReport(True, True, [ControlResult("Network isolation", "pass", "nic none")])

    def recover(self) -> dict:
        return {"blocked": False, "infrastructure_status": "healthy", "reason": "fake recover"}

    def build_iso(self, filename: str, content: bytes) -> bytes:
        _ = filename
        return content

    def analyse(self, iso_path: Path, expected_sha256: str | None = None) -> tuple[bool, str, bytes | None]:
        _ = iso_path
        return True, "fake analyse", self.payload

    def restore(self) -> tuple[bool, str]:
        return True, "restored"

    def signature_status(self) -> dict:
        return {"updated": False}

    def maintain_signatures(self) -> dict:
        return self.signature_status()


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


@pytest.fixture()
def fixture_server():
    server = ThreadingHTTPServer(("127.0.0.1", 8765), FixtureHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield server
    server.shutdown()
    server.server_close()


def test_public_url_is_rejected_without_download():
    result = assess_url("https://example.test/sample.bin")
    assert result.allowed is False
    assert result.third_party_lookup is False
    assert result.downloaded is False
    assert result.destination_class == "public"


def test_confidential_url_is_not_sent_to_a_third_party():
    result = assess_url("https://example.test/sample.bin?token=secret-value")
    assert result.allowed is False
    assert result.confidential is True
    assert result.third_party_lookup is False


def test_localhost_fixture_url_is_accepted():
    result = assess_url(approved_fixture_url())
    assert result.allowed is True
    assert result.destination_class == "localhost-fixture"


def test_other_localhost_paths_are_rejected():
    result = assess_url("http://127.0.0.1:8765/secret.env")
    assert result.allowed is False


def test_lan_and_metadata_urls_are_rejected():
    assert assess_url("http://192.168.1.10/demo-fixture.py").allowed is False
    assert assess_url("http://169.254.169.254/latest/meta-data").allowed is False


def test_acquisition_vm_is_not_built_on_this_pc():
    status = acquisition_status()
    assert status["present"] is False
    assert status["public_download"] is False
    assert "not built" in status["limitation"]


def test_api_rejects_public_url(client: TestClient):
    response = client.post("/api/investigations/url", json={"url": "https://example.test/sample.bin"}, headers=client.csrf)
    assert response.status_code == 403, response.text
    assert "Public internet" in response.json()["detail"] or "URL" in response.json()["detail"]


def test_api_accepts_localhost_fixture_url(client: TestClient, monkeypatch: pytest.MonkeyPatch):
    write_recovery_state(client.data_dir, {"blocked": False, "infrastructure_status": "healthy", "reason": "verified"})
    worker = FakeWorker(b"unused")
    monkeypatch.setattr("app.api.routes._worker", lambda: worker)
    response = client.post("/api/investigations/url", json={"url": approved_fixture_url()}, headers=client.csrf)
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["origin"] == "url"
    assert body["state"] == "queued"
    sandbox = client.get("/api/sandbox")
    assert sandbox.json()["acquisition"]["present"] is False


def test_worker_fetches_localhost_fixture_and_cleans_staging(client: TestClient, fixture_server, monkeypatch: pytest.MonkeyPatch):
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
    export = __import__("json").dumps({"evidence_sha256": digest, "findings": findings, "errors": [], "scanners": COMPLETE_SCANNERS}).encode()
    worker = FakeWorker(export)
    monkeypatch.setattr("app.api.routes._worker", lambda: worker)
    created = client.post("/api/investigations/url?fresh=true", json={"url": approved_fixture_url()}, headers=client.csrf)
    assert created.status_code == 200, created.text
    public_id = created.json()["public_id"]
    fetched, filename, _content_type = fetch_approved_fixture(approved_fixture_url(), get_settings())
    assert fetched == payload
    assert filename == "demo-fixture.py"
    with session_factory()() as session:
        investigation = session.query(Investigation).filter(Investigation.public_id == public_id).one()
        job = session.query(Job).filter(Job.kind == "url_acquisition").order_by(Job.id.desc()).first()
        process_url_job(session, job, keyring(), get_settings(), worker)
        session.commit()
        investigation = session.query(Investigation).filter(Investigation.public_id == public_id).one()
        evidence = session.query(EvidenceItem).filter(EvidenceItem.investigation_id == investigation.id).one()
        assert evidence.sha256 == digest
        assert evidence.source == "url"
        assert investigation.state == "completed"
        assert investigation.malware_verdict == "suspicious"
    staging = client.data_dir / "sandbox" / "acquisition" / public_id / "sample.bin"
    assert staging.exists() is False
    iso = client.data_dir / "sandbox" / "inbox" / f"{public_id}.iso"
    assert iso.exists() is False
    _ = fixture_server


def test_fetch_refuses_public_url_without_connecting():
    with pytest.raises(SampleRejected):
        fetch_approved_fixture("https://example.test/sample.bin", get_settings())
