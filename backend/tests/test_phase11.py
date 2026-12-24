from __future__ import annotations

import ipaddress
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.core.config import reset_settings
from app.core.database import reset_engine
from app.core.synthetic_mode import demo_fixture_bytes, labelled_fixture_bytes
from app.main import create_app
from app.sandbox.manager import validate_export
from app.scanners.network import classify_ip, scan_path
from app.scanners.registry import coverage_status, scan_file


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


def test_documentation_and_special_purpose_addresses():
    cases = {
        "203.0.113.50": "documentation",
        "192.0.2.1": "documentation",
        "198.51.100.10": "documentation",
        "2001:db8::1": "documentation",
        "10.0.0.1": "private",
        "192.168.1.8": "private",
        "fd00::1": "private",
        "127.0.0.1": "loopback",
        "::1": "loopback",
        "169.254.1.1": "link_local",
        "fe80::1": "link_local",
        "100.64.0.1": "shared",
        "198.18.0.1": "benchmark",
        "240.0.0.1": "reserved",
        "255.255.255.255": "broadcast",
        "0.0.0.0": "unspecified",
        "::": "unspecified",
        "8.8.8.8": "public",
        "2001:4860:4860::8888": "public",
        "224.0.0.1": "multicast",
        "ff02::1": "multicast",
    }
    for value, expected in cases.items():
        assert classify_ip(ipaddress.ip_address(value)) == expected, value


def test_network_scanner_classifies_demo_documentation_address(tmp_path: Path):
    target = tmp_path / "demo-fixture.py"
    target.write_bytes(demo_fixture_bytes())
    findings = scan_path(target)
    addresses = [item for item in findings if item.evidence == "ipv4=203.0.113.50"]
    assert addresses
    assert addresses[0].rule_id == "ioc.ipv4.documentation"
    assert "documentation" in addresses[0].description.lower()
    ipv6 = tmp_path / "ipv6.txt"
    ipv6.write_text("ADDR = \"2001:db8::50\"\nLOOP = \"::1\"\n", encoding="utf-8")
    ipv6_findings = scan_path(ipv6)
    rules = {item.rule_id for item in ipv6_findings}
    assert "ioc.ipv6.documentation" in rules
    assert "ioc.ipv6.loopback" in rules


def test_export_records_scanner_status_and_rejects_unknown_fields():
    payload = (
        b'{"evidence_sha256":"%s","findings":[],"errors":[],'
        b'"scanners":[{"name":"clamscan","version":"1.5.4","available":true,'
        b'"executed":true,"status":"completed","detection":false,"finding_count":0,'
        b'"duration_ms":12,"error":null}]}'
    ) % (b"a" * 64)
    document = validate_export(payload)
    assert document.scanners[0].name == "clamscan"
    assert document.scanners[0].status == "completed"
    assert document.scanners[0].available is True
    assert document.scanners[0].executed is True
    assert document.scanners[0].detection is False
    legacy = b'{"evidence_sha256":"%s","findings":[],"errors":[]}' % (b"b" * 64)
    with pytest.raises(ValueError):
        validate_export(legacy)
    extra = (
        b'{"evidence_sha256":"%s","findings":[],"errors":[],'
        b'"scanners":[{"name":"clamscan","version":"1.5.4","available":true,'
        b'"executed":true,"status":"completed","detection":false,"finding_count":0,'
        b'"duration_ms":12,"error":null,"extra":true}]}'
    ) % (b"c" * 64)
    with pytest.raises(ValueError):
        validate_export(extra)


def test_host_coverage_records_availability_and_execution(tmp_path: Path):
    target = tmp_path / "labelled.py"
    target.write_bytes(labelled_fixture_bytes())
    executions = scan_file(target, b"test-fingerprint", include_external=True)
    status, detail = coverage_status(executions)
    assert status in {"complete", "reduced"}
    by_name = {item["name"]: item for item in detail["scanners"]}
    assert by_name["sentinel-network"]["available"] is True
    assert by_name["sentinel-network"]["executed"] is True
    assert by_name["sentinel-network"]["status"] == "completed"
    if "clamscan" in by_name:
        clam = by_name["clamscan"]
        assert "available" in clam
        assert "executed" in clam
        assert clam["status"] in {"completed", "unavailable", "skipped", "timed_out", "failed"}


def test_demo_hash_reuse_is_kept_until_fresh_analysis_is_requested(client: TestClient):
    from app.core.database import session_factory
    from app.models.entities import Investigation

    payload = demo_fixture_bytes()
    first = client.post("/api/investigations/upload", files={"file": ("demo-fixture.py", payload, "text/plain")}, headers=client.csrf)
    assert first.status_code == 200, first.text
    assert first.json()["state"] == "blocked_by_security_control"
    retry = client.post("/api/investigations/upload", files={"file": ("demo-fixture.py", payload, "text/plain")}, headers=client.csrf)
    assert retry.status_code == 200, retry.text
    assert retry.json()["public_id"] != first.json()["public_id"]
    assert retry.json()["reused"] is False
    with session_factory()() as session:
        row = session.query(Investigation).filter(Investigation.public_id == retry.json()["public_id"]).one()
        row.state = "completed"
        session.commit()
    again = client.post("/api/investigations/upload", files={"file": ("demo-fixture.py", payload, "text/plain")}, headers=client.csrf)
    assert again.status_code == 200, again.text
    assert again.json()["public_id"] == retry.json()["public_id"]
    assert again.json()["reused"] is True
    fresh = client.post(
        "/api/investigations/upload?fresh=true",
        files={"file": ("demo-fixture.py", payload, "text/plain")},
        headers=client.csrf,
    )
    assert fresh.status_code == 200, fresh.text
    assert fresh.json()["public_id"] != retry.json()["public_id"]
    assert fresh.json()["reused"] is False
    demo = client.post("/api/investigations/demo?fresh=true", headers=client.csrf)
    assert demo.status_code == 200, demo.text
    assert demo.json()["public_id"] not in {first.json()["public_id"], retry.json()["public_id"], fresh.json()["public_id"]}
    assert demo.json()["reused"] is False


def test_unauthenticated_and_rejected_uploads_do_not_leak_secrets(client: TestClient):
    outsider = TestClient(client.app)
    denied = outsider.post("/api/investigations/upload", files={"file": ("note.txt", b"hello", "text/plain")})
    assert denied.status_code in {401, 403}
    rejected = client.post("/api/investigations/upload", files={"file": ("note.txt", b"hello sentinel", "text/plain")}, headers=client.csrf)
    assert rejected.status_code == 403
    assert "password" not in rejected.text.lower()
    assert "guest.pass" not in rejected.text.lower()


def test_health_reports_operator_status_without_claiming_ready(client: TestClient):
    health = client.get("/api/health")
    assert health.status_code == 200, health.text
    body = health.json()
    assert body["status"] in {"ok", "degraded", "blocked", "error"}
    assert body["synthetic_only"] is True
    assert body["database_ok"] is True
    assert "ready_for_analysis" in body
    assert body["scanners"]["host"]
    assert all(item["verified"] is False for item in body["scanners"]["host"])
    assert all(item["verified"] is False for item in body["scanners"]["guest"])
    assert "not detection verification" in body["verification_note"]
    assert "inconclusive" in body["coverage_note"]
    scanners = client.get("/api/scanners")
    assert scanners.status_code == 200
    assert scanners.json()["verified"] is False
    dashboard = client.get("/api/dashboard")
    assert dashboard.status_code == 200
    assert dashboard.json()["readiness"]["synthetic_only"] is True


def test_blocked_recovery_makes_health_fail_closed(client: TestClient):
    from app.sandbox.recovery import write_recovery_state

    write_recovery_state(
        client.data_dir,
        {
            "blocked": True,
            "infrastructure_status": "critical",
            "reason": "Crash recovery has not verified isolation yet",
            "preflight_passed": False,
        },
    )
    health = client.get("/api/health").json()
    assert health["status"] == "blocked"
    assert health["recovery_blocked"] is True
    assert health["ready_for_analysis"] is False
    sandbox = client.get("/api/sandbox").json()
    assert sandbox["preflight"]["passed"] is False
    uploaded = client.post(
        "/api/investigations/upload",
        files={"file": ("demo-fixture.py", demo_fixture_bytes(), "text/plain")},
        headers=client.csrf,
    )
    assert uploaded.status_code == 200, uploaded.text
    assert uploaded.json()["state"] == "blocked_by_security_control"
    assert uploaded.json()["malware_verdict"] == "inconclusive"
    assert uploaded.json()["infrastructure_status"] == "critical"


def test_development_defaults_stay_synthetic_only_and_localhost(monkeypatch):
    from app.core.config import reset_settings
    from app.core.readiness import assert_safe_startup
    from app.core.synthetic_mode import is_approved_sample, synthetic_only_enabled

    monkeypatch.setenv("ENVIRONMENT", "development")
    monkeypatch.setenv("SENTINEL_SYNTHETIC_ONLY", "false")
    monkeypatch.setenv("SENTINEL_BIND_HOST", "127.0.0.1")
    monkeypatch.setenv("SENTINEL_WORKER", "local")
    reset_settings()
    assert synthetic_only_enabled() is True
    assert is_approved_sample(b"unknown-bytes") is False
    assert_safe_startup()

    monkeypatch.setenv("SENTINEL_BIND_HOST", "0.0.0.0")
    reset_settings()
    with pytest.raises(RuntimeError, match="localhost"):
        assert_safe_startup()

    monkeypatch.setenv("SENTINEL_BIND_HOST", "127.0.0.1")
    monkeypatch.setenv("SENTINEL_WORKER", "remote")
    reset_settings()
    with pytest.raises(RuntimeError, match="Remote analysis"):
        assert_safe_startup()
    monkeypatch.setenv("ENVIRONMENT", "test")
    monkeypatch.setenv("SENTINEL_WORKER", "local")
    reset_settings()


def test_quiet_reduced_coverage_stays_inconclusive():
    from app.verdict.engine import assess_malware_verdict

    scanners = [
        {"name": name, "status": "completed", "available": True, "executed": True}
        for name in (
            "sentinel-secrets",
            "sentinel-static",
            "sentinel-inspect",
            "sentinel-network",
            "yara",
            "clamscan",
            "sentinel-dynamic",
        )
    ]
    verdict, detail = assess_malware_verdict([], scanners, "reduced", True)
    assert verdict == "inconclusive"
    assert "reduced" in detail
    assert verdict != "no_threats_detected"
