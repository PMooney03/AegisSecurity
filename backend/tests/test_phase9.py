from __future__ import annotations

import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.core.config import reset_settings
from app.core.database import reset_engine
from app.core.synthetic_mode import fixture_bytes, labelled_fixture_bytes
from app.intelligence.attack import load_attack, map_findings, technique_for_finding, unmapped_notes
from app.main import create_app
from app.scanners.base import FindingDraft
from app.scanners.registry import scan_file


@pytest.fixture()
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("ENVIRONMENT", "test")
    monkeypatch.setenv("DATABASE_URL", "sqlite+pysqlite:///" + (tmp_path / "sentinel.db").as_posix())
    monkeypatch.setenv("DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("SENTINEL_ADMIN_USERNAME", "admin")
    monkeypatch.setenv("SENTINEL_ADMIN_PASSWORD", "correct-horse-battery")
    reset_settings()
    reset_engine()
    load_attack.cache_clear()
    app = create_app()
    with TestClient(app) as test:
        response = test.post("/api/auth/login", json={"username": "admin", "password": "correct-horse-battery"})
        assert response.status_code == 200, response.text
        test.csrf = {"X-CSRF-Token": response.json()["csrf_token"]}
        yield test


def _finding(**kwargs) -> FindingDraft:
    values = {
        "scanner_name": "test",
        "scanner_version": "1",
        "rule_id": "rule",
        "category": "secret",
        "title": "title",
        "description": "description",
        "severity": "high",
        "confidence": "potential",
        "affected_file": "sample.py",
    }
    values.update(kwargs)
    return FindingDraft(**values)


def test_local_dataset_includes_credentials_in_files():
    dataset = load_attack()
    assert "T1552.001" in dataset
    assert "T1059.001" in dataset
    assert dataset["T1552.001"]["dataset_version"] == "2026.2"


def test_secret_finding_maps_to_credentials_in_files():
    finding = _finding(rule_id="aws_access_key", title="Cloud access key pattern")
    assert technique_for_finding(finding) == "T1552.001"
    mapped = map_findings([finding])
    assert mapped[0]["technique_id"] == "T1552.001"
    assert "not confirmation of adversary behaviour" in mapped[0]["statement"]


def test_powershell_and_python_strings_map_to_specific_interpreters():
    powershell = _finding(
        rule_id="text.command_execution",
        category="suspicious_indicator",
        title="PowerShell evaluation string",
        severity="medium",
    )
    python_call = _finding(
        rule_id="python.call.os.system",
        category="suspicious_indicator",
        title="Command execution reference",
        severity="medium",
    )
    ids = {item["technique_id"] for item in map_findings([powershell, python_call])}
    assert ids == {"T1059.001", "T1059.006"}


def test_canary_and_signature_are_not_mapped():
    canary = _finding(rule_id="canary", category="test_indicator", title="Aegis Security synthetic canary", severity="informational")
    signature = _finding(rule_id="Sentinel_Canary_Suspicious", category="signature", title="YARA rule Sentinel_Canary_Suspicious matched", severity="low")
    assert map_findings([canary, signature]) == []
    notes = unmapped_notes([canary, signature])
    assert any("canary" in note.lower() for note in notes)
    assert any("signature" in note.lower() for note in notes)


def test_quiet_behaviour_does_not_invent_execution_or_network_techniques():
    quiet = _finding(
        rule_id="DYN-QUIET",
        category="behaviour",
        title="Dynamic run finished without observed side effects",
        severity="informational",
        confidence="confirmed",
    )
    behaviour = {
        "executed": True,
        "skipped": False,
        "child_processes": [],
        "files_created": [],
        "network_sockets": 0,
    }
    assert map_findings([quiet], behaviour) == []
    notes = unmapped_notes([quiet], behaviour)
    assert any("without a child process" in note for note in notes)


def test_observed_guest_socket_maps_to_application_layer_protocol():
    observed = _finding(
        rule_id="DYN-OBSERVED",
        category="behaviour",
        title="Dynamic run produced an observed side effect",
        severity="medium",
        confidence="confirmed",
    )
    behaviour = {
        "executed": True,
        "skipped": False,
        "child_processes": [],
        "files_created": [],
        "network_sockets": 1,
    }
    mapped = map_findings([observed], behaviour)
    assert mapped[0]["technique_id"] == "T1071"
    assert "behaviour" in mapped[0]["sources"]


def test_labelled_fixture_maps_local_techniques(tmp_path: Path):
    sample = tmp_path / "synthetic-credential-indicator.py"
    sample.write_bytes(labelled_fixture_bytes())
    findings = [finding for execution in scan_file(sample, b"k", include_external=False) for finding in execution.findings]
    ids = {item["technique_id"] for item in map_findings(findings)}
    assert {"T1552.001", "T1059", "T1059.001", "T1071"} <= ids


def test_quiet_fixture_has_no_attack_mapping(tmp_path: Path):
    sample = tmp_path / "quiet-negative.py"
    sample.write_bytes(fixture_bytes("quiet-negative.py"))
    findings = [finding for execution in scan_file(sample, b"k", include_external=False) for finding in execution.findings]
    assert map_findings(findings) == []


def test_labelled_investigation_records_local_mapping_and_no_external_lookup(client: TestClient, monkeypatch: pytest.MonkeyPatch):
    from practice_support import complete_practice_scan

    body = complete_practice_scan(client, monkeypatch)
    ids = {row["technique_id"] for row in body.get("attack") or []}
    assert {"T1552.001", "T1059.001", "T1071"} <= ids
    assert body["local_intel"]["external_lookup"] is False
    assert "local IOC library only" in body["local_intel"]["note"]
    techniques = client.get("/api/intelligence/techniques")
    assert techniques.status_code == 200
    assert any(item["id"] == "T1552.001" for item in techniques.json())


def test_local_ioc_match_uses_library_without_external_lookup(client: TestClient, monkeypatch: pytest.MonkeyPatch):
    imported = client.post(
        "/api/intelligence/iocs/import",
        json={
            "version": "local-test",
            "indicators": [
                {
                    "type": "ipv4",
                    "value": "203.0.113.50",
                    "source": "local-fixture-library",
                    "confidence": "low",
                    "synthetic": True,
                }
            ],
        },
        headers=client.csrf,
    )
    assert imported.status_code == 200, imported.text
    from practice_support import complete_practice_scan

    body = complete_practice_scan(client, monkeypatch)
    assert body["local_intel"]["external_lookup"] is False
    assert body["local_intel"]["match_count"] >= 1
    assert any(item["value"] == "203.0.113.50" for item in body["local_intel"]["matches"])


def test_gitleaks_version_timeout_is_retried(monkeypatch):
    from app.scanners.base import ScannerHealth
    from app.scanners.external import _gitleaks_health

    calls = {"count": 0}

    def fake_health(*_args, **_kwargs):
        calls["count"] += 1
        if calls["count"] == 1:
            return ScannerHealth("gitleaks", "unknown", False, "Version check failed: TimeoutExpired")
        return ScannerHealth("gitleaks", "8.30.1", True, "Version check succeeded")

    monkeypatch.setattr("app.scanners.external.tool_health", fake_health)
    health = _gitleaks_health()
    assert health.available is True
    assert calls["count"] == 2


def test_guest_export_keeps_local_intel_refs():
    from app.sandbox.manager import validate_export

    payload = json.dumps(
        {
            "evidence_sha256": "a" * 64,
            "errors": [],
            "scanners": [
                {
                    "name": "sentinel-network",
                    "version": "1.1.0",
                    "available": True,
                    "executed": True,
                    "status": "completed",
                    "detection": True,
                    "finding_count": 1,
                    "duration_ms": 1,
                    "error": None,
                }
            ],
            "findings": [
                {
                    "scanner_name": "sentinel-network",
                    "scanner_version": "1.1.0",
                    "rule_id": "ioc.ipv4.documentation",
                    "category": "network_indicator",
                    "title": "IPV4 indicator (documentation)",
                    "description": "The value was extracted and classified locally.",
                    "severity": "low",
                    "confidence": "confirmed",
                    "affected_file": "demo-fixture.py",
                    "evidence": "ipv4=203.0.113.50",
                    "intel_refs": ["ipv4:203.0.113.50"],
                }
            ],
        }
    ).encode()
    document = validate_export(payload)
    assert document.findings[0].intel_refs == ["ipv4:203.0.113.50"]


def test_mapping_module_does_not_open_network_clients():
    import ast

    blocked = {"urllib", "requests", "httpx", "socket"}
    root = Path(__file__).resolve().parents[1] / "app" / "intelligence"
    for name in ("attack.py", "local.py"):
        tree = ast.parse((root / name).read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported = {alias.name.split(".")[0] for alias in node.names}
            elif isinstance(node, ast.ImportFrom):
                imported = {(node.module or "").split(".")[0]}
            else:
                continue
            assert imported.isdisjoint(blocked), name
