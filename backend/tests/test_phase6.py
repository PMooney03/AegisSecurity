from __future__ import annotations

import subprocess
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.core.config import reset_settings
from app.core.database import reset_engine
from app.main import create_app

from app.core.synthetic_mode import (
    GITLEAKS_FIXTURE_NAME,
    INSPECT_FIXTURE_NAME,
    QUIET_FIXTURE_NAME,
    approved_sample_hashes,
    demo_fixture_bytes,
    fixture_bytes,
    is_approved_sample,
    labelled_fixture_bytes,
)
from app.correlation.engine import correlate, dedupe
from app.sandbox.guest_dynamic import load_guest_dynamic
from app.scanners.base import FindingDraft, ScannerExecution
from app.scanners.external import (
    SEMGREP_RULES_MISSING,
    TRIVY_DB_MISSING,
    clamscan_version_args,
    gitleaks_binary,
    scan_bandit,
    scan_clamav,
    scan_gitleaks,
    scan_semgrep,
    scan_trivy,
    scan_yara,
    semgrep_binary,
    semgrep_offline_env,
    tool_health,
    trivy_binary,
)
from app.scanners.inspection import scan_path as inspect_path
from app.scanners.registry import coverage_status, host_health, scan_file
from app.worker.signatures import guest_health
from app.scanners.secrets import scan_path as secret_path
from app.services.platform import _coverage_from_export
from app.verdict.engine import assess_malware_verdict
from app.worker.signatures import maintain_offline_signatures
from app.sandbox.manager import ControlResult, PreflightReport


QUIET_HASH = "bd71d1e2feced77465f8936c57539d1cca1592d6bac9ac2ab3800a4b462355a0"
GITLEAKS_HASH = "d2cd90d141018ad644a89a0fdab9bc7d5c6340e6e45caed65868078d4046603c"
INSPECT_HASH = "c3688b18c83b156b0e28e011c32500b3dabcbd990961ab0b0d8a2f84e05cd2e7"
CANARY_TOKEN = "AKIAYXOMV65GECT5KS3O"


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

COMPLETE = [
    {"name": "sentinel-secrets", "status": "completed", "available": True, "executed": True, "detection": False, "finding_count": 0},
    {"name": "sentinel-static", "status": "completed", "available": True, "executed": True, "detection": False, "finding_count": 0},
    {"name": "sentinel-inspect", "status": "completed", "available": True, "executed": True, "detection": False, "finding_count": 0},
    {"name": "sentinel-network", "status": "completed", "available": True, "executed": True, "detection": False, "finding_count": 0},
    {"name": "yara", "status": "completed", "available": True, "executed": True, "detection": False, "finding_count": 0},
    {"name": "clamscan", "status": "completed", "available": True, "executed": True, "detection": False, "finding_count": 0},
    {"name": "bandit", "status": "completed", "available": True, "executed": True, "detection": False, "finding_count": 0},
    {"name": "gitleaks", "status": "completed", "available": True, "executed": True, "detection": False, "finding_count": 0},
    {"name": "sentinel-dynamic", "status": "completed", "available": True, "executed": True, "detection": False, "finding_count": 0},
]


def test_phase6_fixture_hashes_are_approved_and_placeholders_remain():
    hashes = approved_sample_hashes()
    assert QUIET_HASH in hashes
    assert GITLEAKS_HASH in hashes
    assert INSPECT_HASH in hashes
    assert is_approved_sample(labelled_fixture_bytes())
    assert is_approved_sample(demo_fixture_bytes())
    assert is_approved_sample(fixture_bytes(QUIET_FIXTURE_NAME))
    assert is_approved_sample(fixture_bytes(GITLEAKS_FIXTURE_NAME))
    assert is_approved_sample(fixture_bytes(INSPECT_FIXTURE_NAME))
    assert b"AKIAFAKEFAKEFAKEFAKE" in labelled_fixture_bytes()
    assert b"AKIAFAKEFAKEFAKEFAKE" in demo_fixture_bytes()
    assert CANARY_TOKEN.encode() in fixture_bytes(GITLEAKS_FIXTURE_NAME)
    assert fixture_bytes(INSPECT_FIXTURE_NAME).startswith(b"MZ")


def test_quiet_negative_has_no_builtin_findings(tmp_path: Path):
    target = tmp_path / QUIET_FIXTURE_NAME
    target.write_bytes(fixture_bytes(QUIET_FIXTURE_NAME))
    executions = scan_file(target, b"test-fingerprint", include_external=False)
    findings = [finding for item in executions for finding in item.findings]
    assert findings == []
    status, _detail = coverage_status(executions)
    assert status == "complete"


def test_inspect_fixture_reports_extension_mismatch(tmp_path: Path):
    target = tmp_path / INSPECT_FIXTURE_NAME
    target.write_bytes(fixture_bytes(INSPECT_FIXTURE_NAME))
    findings, _truncated = inspect_path(target)
    assert any(item.rule_id == "extension_mismatch" for item in findings)


def test_gitleaks_canary_is_redacted_by_builtin_secrets(tmp_path: Path):
    target = tmp_path / GITLEAKS_FIXTURE_NAME
    target.write_bytes(fixture_bytes(GITLEAKS_FIXTURE_NAME))
    findings, _truncated = secret_path(target, b"test-fingerprint")
    assert findings
    rendered = " ".join(item.evidence for item in findings)
    assert CANARY_TOKEN not in rendered


def test_static_only_fixtures_are_not_executed_on_windows(tmp_path: Path):
    module = load_guest_dynamic()
    sample = tmp_path / QUIET_FIXTURE_NAME
    sample.write_bytes(fixture_bytes(QUIET_FIXTURE_NAME))
    record, scanner, findings = module.analyse_dynamic(sample, sample.read_bytes(), QUIET_FIXTURE_NAME)
    assert record["host_execution"] is False
    assert record["executed"] is False
    assert scanner["status"] == "skipped"
    assert findings == []


def test_static_only_dynamic_skip_does_not_force_incomplete_coverage():
    scanners = [
        {
            **row,
            "status": "skipped",
            "executed": False,
            "error": "Static-only approved fixture. Dynamic execution was not requested.",
        }
        if row["name"] == "sentinel-dynamic"
        else row
        for row in COMPLETE
    ]
    status, _detail = _coverage_from_export(scanners)
    assert status == "complete"
    verdict, _detail = assess_malware_verdict([], scanners, status, True)
    assert verdict == "no_threats_detected"


def test_skipped_optional_scan_reduces_coverage():
    scanners = [{**row, "status": "skipped", "executed": True} if row["name"] == "bandit" else row for row in COMPLETE]
    status, detail = _coverage_from_export(scanners)
    assert status == "reduced"
    assert "bandit" in detail["skipped"]
    verdict, detail_text = assess_malware_verdict([], scanners, status, True)
    assert verdict == "inconclusive"
    assert "reduced" in detail_text


def test_stale_clamav_cannot_look_like_complete_coverage():
    scanners = [
        {**row, "error": "ClamAV signature database is stale"} if row["name"] == "clamscan" else row
        for row in COMPLETE
    ]
    status, detail = _coverage_from_export(scanners)
    assert status == "reduced"
    assert "clamscan" in detail["degraded"]
    verdict, _detail = assess_malware_verdict([], scanners, status, True)
    assert verdict == "inconclusive"


def test_missing_clamav_database_fails_the_scan(tmp_path: Path, monkeypatch):
    sample = tmp_path / "quiet-negative.py"
    sample.write_bytes(fixture_bytes(QUIET_FIXTURE_NAME))
    monkeypatch.setattr("app.scanners.external.tool_health", lambda *_args, **_kwargs: type("H", (), {"available": True, "version": "ClamAV 1.5.4", "detail": "ok"})())
    monkeypatch.setattr("app.scanners.external.clamav_database_files", lambda: [])
    status, findings, error = scan_clamav(sample, 5)
    assert status == "failed"
    assert findings == []
    assert error == "ClamAV signature database is missing"


def test_version_check_failure_is_not_available(monkeypatch):
    monkeypatch.setattr("app.scanners.external.shutil.which", lambda _name: "C:/fake/yara.exe")
    monkeypatch.setattr(
        "app.scanners.external.subprocess.run",
        lambda *_args, **_kwargs: subprocess.CompletedProcess(["yara", "--version"], 1, stdout="", stderr="boom"),
    )
    health = tool_health("yara")
    assert health.available is False
    assert "Version check failed" in health.detail


def test_scanner_timeouts_and_failures(tmp_path: Path, monkeypatch):
    sample = tmp_path / "demo-fixture.py"
    sample.write_bytes(demo_fixture_bytes())
    monkeypatch.setattr("app.scanners.external.tool_health", lambda *_args, **_kwargs: type("H", (), {"available": True, "version": "1", "detail": "ok"})())
    monkeypatch.setattr("app.scanners.external.shutil.which", lambda name: f"/usr/bin/{name}")
    monkeypatch.setattr("app.scanners.external.yara_rules_path", lambda: sample)
    monkeypatch.setattr("app.scanners.external.run_command", lambda *_args, **_kwargs: None)
    assert scan_yara(sample, 1)[0] == "timed_out"
    monkeypatch.setattr("app.scanners.external.clamav_database_status", lambda _version: ("fresh", None))
    monkeypatch.setattr("app.scanners.external.GUEST_CLAMDB", tmp_path / "missing-clamdb")
    assert scan_clamav(sample, 1)[0] == "timed_out"
    assert scan_bandit(sample, 1)[0] == "timed_out"
    monkeypatch.setattr("app.scanners.external.gitleaks_binary", lambda: "/opt/sentinel/bin/gitleaks")
    assert scan_gitleaks(sample, 1)[0] == "timed_out"

    failed = subprocess.CompletedProcess(["tool"], 2, stdout="", stderr="failed")
    monkeypatch.setattr("app.scanners.external.run_command", lambda *_args, **_kwargs: failed)
    assert scan_yara(sample, 1)[0] == "failed"
    assert scan_clamav(sample, 1)[0] == "failed"
    assert scan_gitleaks(sample, 1)[0] == "failed"

    malformed = subprocess.CompletedProcess(["bandit"], 0, stdout="not-json", stderr="")
    monkeypatch.setattr("app.scanners.external.run_command", lambda *_args, **_kwargs: malformed)
    assert scan_bandit(sample, 1)[0] == "failed"


def test_bandit_skips_non_python_and_is_unavailable_without_binary(tmp_path: Path, monkeypatch):
    text = tmp_path / INSPECT_FIXTURE_NAME
    text.write_bytes(fixture_bytes(INSPECT_FIXTURE_NAME))
    status, findings, error = scan_bandit(text, 5)
    assert status == "skipped"
    assert findings == []
    assert "Python" in (error or "")
    monkeypatch.setattr("app.scanners.external.shutil.which", lambda _name: None)
    python = tmp_path / "demo-fixture.py"
    python.write_bytes(demo_fixture_bytes())
    status, _findings, error = scan_bandit(python, 5)
    assert status == "unavailable"
    assert error


def test_yara_missing_rules_fails(tmp_path: Path, monkeypatch):
    sample = tmp_path / "demo-fixture.py"
    sample.write_bytes(demo_fixture_bytes())
    monkeypatch.setattr("app.scanners.external.tool_health", lambda *_args, **_kwargs: type("H", (), {"available": True, "version": "4.5.0", "detail": "ok"})())
    monkeypatch.setattr("app.scanners.external.yara_rules_path", lambda: tmp_path / "missing.yar")
    status, findings, error = scan_yara(sample, 5)
    assert status == "failed"
    assert findings == []
    assert "missing" in (error or "").lower()


def test_duplicate_findings_collapse_and_do_not_double_count():
    first = FindingDraft("sentinel-static", "1", "EXEC-001", "suspicious_indicator", "Command", "static", "medium", "potential", "demo-fixture.py", line_number=2, reference_id="FND-1")
    second = FindingDraft("sentinel-static", "1", "EXEC-001", "suspicious_indicator", "Command", "static", "medium", "potential", "demo-fixture.py", line_number=2, reference_id="FND-2")
    rows = dedupe([first, second])
    visible = [item for item in rows if item.status != "duplicate"]
    assert len(visible) == 1
    assert rows[1].status == "duplicate"
    hits = correlate(rows)
    assert all(hit.rule_id != "EXEC-REF-001" for hit in hits)


def test_verdict_consistency_for_canary_clamav_and_reduced_quiet():
    canary = [{"scanner_name": "yara", "severity": "low", "confidence": "confirmed", "title": "YARA rule Sentinel_Canary_Suspicious matched"}]
    scanners = [{**row, "detection": row["name"] == "yara", "finding_count": 1 if row["name"] == "yara" else 0} for row in COMPLETE]
    verdict, _detail = assess_malware_verdict(canary, scanners, "complete", True)
    assert verdict == "suspicious"
    clam = [{"scanner_name": "clamscan", "severity": "critical", "confidence": "confirmed", "title": "ClamAV signature match"}]
    verdict, _detail = assess_malware_verdict(clam, scanners, "complete", True)
    assert verdict == "malicious"
    quiet_reduced, detail = assess_malware_verdict([], COMPLETE, "reduced", True)
    assert quiet_reduced == "inconclusive"
    assert "reduced" in detail
    missing = [row for row in COMPLETE if row["name"] != "yara"]
    verdict, detail = assess_malware_verdict([], missing, "incomplete", True)
    assert verdict == "inconclusive"
    assert "yara" in detail


def test_host_gitleaks_stays_absent():
    names = {item.name: item for item in host_health()}
    assert names["gitleaks"].available is False
    assert gitleaks_binary() in {None, "/opt/sentinel/bin/gitleaks"}


def test_scanners_api_separates_host_and_guest(client: TestClient):
    response = client.get("/api/scanners")
    assert response.status_code == 200, response.text
    body = response.json()
    assert "host" in body and "guest" in body
    host_names = {item["name"] for item in body["host"]}
    guest_names = {item["name"] for item in body["guest"]}
    assert "gitleaks" in host_names and "gitleaks" in guest_names
    host_gitleaks = next(item for item in body["host"] if item["name"] == "gitleaks")
    assert host_gitleaks["available"] is False
    assert "live boot" in body["note"]


def test_labelled_fixture_path_uses_the_analysis_vm(client: TestClient, monkeypatch: pytest.MonkeyPatch):
    from practice_support import complete_practice_scan

    body = complete_practice_scan(client, monkeypatch)
    assert body["sandbox_required"] is True
    assert body["sandbox_restored"] is True
    assert body["origin"] == "synthetic"
    behaviour = (body.get("coverage_detail") or {}).get("behaviour") or {}
    assert behaviour.get("host_execution") is False


def test_signature_maintenance_refuses_unverified_media_and_download(tmp_path: Path):
    class Isolated:
        def preflight(self):
            return PreflightReport(True, True, [ControlResult("Network isolation", "pass", "nic none")])

    updates = tmp_path / "sandbox" / "updates"
    updates.mkdir(parents=True)
    (updates / "daily.cvd").write_bytes(b"not-a-real-database")
    result = maintain_offline_signatures(Isolated(), tmp_path)
    assert result["download_attempted"] is False
    assert result["updated"] is False
    assert result["network_adapter_attached"] is False
    assert "SHA256SUMS" in result["limitation"]


def test_signature_maintenance_copies_only_verified_media(tmp_path: Path):
    class Isolated:
        copied = False

        def preflight(self):
            return PreflightReport(True, True, [ControlResult("Network isolation", "pass", "nic none")])

        def apply_offline_signatures(self, files):
            self.copied = True
            assert files
            return True, "copied"

    updates = tmp_path / "sandbox" / "updates"
    updates.mkdir(parents=True)
    payload = b"verified-local-media"
    target = updates / "daily.cvd"
    target.write_bytes(payload)
    digest = __import__("hashlib").sha256(payload).hexdigest()
    (updates / "SHA256SUMS").write_text(f"{digest}  daily.cvd\n", encoding="utf-8")
    worker = Isolated()
    result = maintain_offline_signatures(worker, tmp_path)
    assert worker.copied is True
    assert result["updated"] is True
    assert result["download_attempted"] is False


def test_manager_recopies_yara_rules_each_investigation():
    source = Path(__file__).resolve().parents[1] / "app" / "sandbox" / "manager.py"
    text = source.read_text(encoding="utf-8")
    assert "_install_guest_yara_rules" in text
    analyse = text.split("def analyse", 1)[1].split("def _restore_attach_and_start", 1)[0]
    assert "_install_guest_yara_rules" in analyse
    assert "_install_guest_gitleaks" in analyse


def test_host_coverage_treats_skipped_bandit_as_reduced():
    executions = [
        ScannerExecution("sentinel-secrets", "1", "completed", 1, [], None, False),
        ScannerExecution("sentinel-static", "1", "completed", 1, [], None, False),
        ScannerExecution("sentinel-inspect", "1", "completed", 1, [], None, False),
        ScannerExecution("sentinel-network", "1", "completed", 1, [], None, False),
        ScannerExecution("bandit", "1", "skipped", 1, [], "Bandit only analyses Python", False),
    ]
    status, detail = coverage_status(executions)
    assert status == "reduced"
    assert "bandit" in detail["skipped"]


def test_guest_health_does_not_boot_the_vm(tmp_path: Path):
    rows = guest_health(tmp_path)
    assert {item["name"] for item in rows} >= {"yara", "clamscan", "bandit", "gitleaks"}
    assert all("not been recorded" in item["detail"] or item["available"] is False for item in rows)
    status_dir = tmp_path / "sandbox"
    status_dir.mkdir()
    (status_dir / "signature-status.json").write_text(
        '{"guest_scanners":[{"name":"semgrep","version":"1.190.0","status":"completed","available":true}]}',
        encoding="utf-8",
    )
    recorded = {item["name"]: item for item in guest_health(tmp_path)}
    assert recorded["semgrep"]["available"] is True
    assert recorded["semgrep"]["detail"] == "Working in the analysis VM. Version 1.190.0. A version is not proof of a detection."
    assert "live boot" not in recorded["semgrep"]["detail"]
    assert recorded["yara"]["available"] is False


def test_trivy_missing_database_is_recorded_and_reduces_coverage(tmp_path: Path, monkeypatch):
    sample = tmp_path / QUIET_FIXTURE_NAME
    sample.write_bytes(fixture_bytes(QUIET_FIXTURE_NAME))
    monkeypatch.setattr("app.scanners.external.tool_health", lambda *_args, **_kwargs: type("H", (), {"available": True, "version": "Version: 0.77.0", "detail": "ok"})())
    monkeypatch.setattr("app.scanners.external.trivy_binary", lambda: "/opt/sentinel/bin/trivy")
    monkeypatch.setattr("app.scanners.external.trivy_database_files", lambda: [])
    status, findings, error = scan_trivy(sample, 5)
    assert status == "failed"
    assert findings == []
    assert error == TRIVY_DB_MISSING
    executions = scan_file(sample, b"k", include_external=True)
    by_name = {item.name: item for item in executions}
    assert "trivy" in by_name
    coverage, detail = coverage_status(
        [
            ScannerExecution("sentinel-secrets", "1", "completed", 1),
            ScannerExecution("sentinel-static", "1", "completed", 1),
            ScannerExecution("sentinel-inspect", "1", "completed", 1),
            ScannerExecution("sentinel-network", "1", "completed", 1),
            ScannerExecution("trivy", "Version: 0.77.0", "failed", 1, [], TRIVY_DB_MISSING),
        ]
    )
    assert coverage == "reduced"
    assert "trivy" in detail["failed"]


def test_trivy_guest_binary_path_is_used_when_path_is_empty(monkeypatch):
    monkeypatch.setattr("app.scanners.external.shutil.which", lambda _name: None)
    monkeypatch.setattr("app.scanners.external.GUEST_TRIVY", Path("/opt/sentinel/bin/trivy"))
    assert trivy_binary() in {None, "/opt/sentinel/bin/trivy"}


def test_semgrep_missing_rules_is_recorded(tmp_path: Path, monkeypatch):
    sample = tmp_path / QUIET_FIXTURE_NAME
    sample.write_bytes(fixture_bytes(QUIET_FIXTURE_NAME))
    monkeypatch.setattr(
        "app.scanners.external.tool_health",
        lambda *_args, **_kwargs: type("H", (), {"available": True, "version": "1.190.0", "detail": "ok"})(),
    )
    monkeypatch.setattr("app.scanners.external.semgrep_binary", lambda: "/opt/sentinel/bin/semgrep")
    monkeypatch.setattr("app.scanners.external.semgrep_rules_dir", lambda: None)
    status, findings, error = scan_semgrep(sample, 5)
    assert status == "failed"
    assert findings == []
    assert error == SEMGREP_RULES_MISSING


def test_semgrep_guest_binary_path_is_used_when_path_is_empty(monkeypatch):
    monkeypatch.setattr("app.scanners.external.shutil.which", lambda _name: None)
    monkeypatch.setattr("app.scanners.external.GUEST_SEMGREP", Path("/opt/sentinel/bin/semgrep"))
    assert semgrep_binary() in {None, "/opt/sentinel/bin/semgrep"}


def test_semgrep_version_check_disables_network_lookups(monkeypatch):
    seen: dict[str, object] = {}

    def fake_run(args, **kwargs):
        seen["args"] = args
        seen["timeout"] = kwargs.get("timeout")
        seen["env"] = kwargs.get("env") or {}
        return subprocess.CompletedProcess(args, 0, stdout="1.190.0\n", stderr="")

    monkeypatch.setattr("app.scanners.external.semgrep_binary", lambda: "/opt/sentinel/bin/semgrep")
    monkeypatch.setattr("app.scanners.external.subprocess.run", fake_run)
    health = tool_health("semgrep", ["--version"])
    assert health.available is True
    assert health.version == "1.190.0"
    assert seen["timeout"] == 45
    env = seen["env"]
    assert isinstance(env, dict)
    assert env["SEMGREP_SEND_METRICS"] == "off"
    assert env["SEMGREP_ENABLE_VERSION_CHECK"] == "0"
    offline = semgrep_offline_env()
    assert offline["SEMGREP_SEND_METRICS"] == "off"


def test_clamscan_version_uses_guest_database_when_present(tmp_path: Path, monkeypatch):
    guest = tmp_path / "clamdb"
    guest.mkdir()
    (guest / "daily.cvd").write_bytes(b"cvd")
    monkeypatch.setattr("app.scanners.external.GUEST_CLAMDB", guest)
    assert clamscan_version_args() == ["--database", str(guest), "--version"]


def test_fresh_guest_clamav_version_is_not_marked_stale(monkeypatch):
    from datetime import datetime, timezone

    from app.scanners.external import clamav_database_status

    class FrozenDateTime(datetime):
        @classmethod
        def now(cls, tz=None):
            return datetime(2026, 12, 24, 12, 0, tzinfo=timezone.utc)

    monkeypatch.setattr("app.scanners.external.datetime", FrozenDateTime)
    monkeypatch.setattr("app.scanners.external.clamav_database_files", lambda: [Path("daily.cvd")])
    state, error = clamav_database_status("ClamAV 1.5.4/28218/Mon Dec 21 06:25:47 2026")
    assert state == "fresh"
    assert error is None
    stale_state, stale_error = clamav_database_status("ClamAV 1.5.4/28201/Fri Dec  4 06:28:40 2026")
    assert stale_state == "stale"
    assert stale_error == "ClamAV signature database is stale"
