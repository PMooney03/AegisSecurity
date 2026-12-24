from __future__ import annotations

import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.core.config import reset_settings
from app.core.database import reset_engine, session_factory
from app.core.synthetic_mode import demo_fixture_bytes, labelled_fixture_bytes
from app.main import create_app
from app.models.entities import Investigation, Job
from app.sandbox.manager import ControlResult, PreflightReport, SandboxManager
from app.sandbox.recovery import write_recovery_state
from app.scanners.registry import coverage_status, scan_file
from app.services.platform import keyring, process_sandbox_job
from app.worker.signatures import LIMITATION


def _isolated_listing(tmp_path: Path) -> str:
    return "\n".join(
        [
            'name="AegisSecurity"',
            'SnapshotName="clean"',
            'CurrentSnapshotName="clean"',
            'CurrentSnapshotUUID="3a7ea5ec-2af4-4cac-80a6-85fe3d9c8d45"',
            'SnapshotUUID="3a7ea5ec-2af4-4cac-80a6-85fe3d9c8d45"',
            'VMState="poweroff"',
            '"SATA Controller-0-0"="C:\\\\vms\\\\AegisSecurity.vmdk"',
            '"SATA Controller-1-0"="none"',
            'nic1="none"',
            'clipboard="disabled"',
            'draganddrop="disabled"',
            'usb="off"',
            'storagecontrollername1="SATA Controller"',
            f'CfgFile="{tmp_path / "vm.vbox"}"',
        ]
    )


def _prepare_manager_files(tmp_path: Path) -> None:
    sandbox = tmp_path / "sandbox"
    sandbox.mkdir()
    (sandbox / "guest.pass").write_text("unused", encoding="utf-8")
    (sandbox / "clean-snapshot.json").write_text(
        json.dumps({"listing": 'SnapshotUUID="3a7ea5ec-2af4-4cac-80a6-85fe3d9c8d45"\n'}),
        encoding="utf-8",
    )
    (tmp_path / "vm.vbox").write_text(
        '<Machine name="AegisSecurity" currentSnapshot="{3a7ea5ec-2af4-4cac-80a6-85fe3d9c8d45}" currentStateModified="false">\n',
        encoding="utf-8",
    )


def _export_payload() -> str:
    return json.dumps(
        {
            "evidence_sha256": "a" * 64,
            "findings": [],
            "errors": [],
            "scanners": [
                {
                    "name": "clamscan",
                    "version": "1.5.4",
                    "available": True,
                    "executed": True,
                    "status": "completed",
                    "detection": False,
                    "finding_count": 0,
                    "duration_ms": 1,
                    "error": None,
                }
            ],
            "behaviour": {
                "executed": False,
                "skipped": True,
                "reason": "Static-only approved fixture. Dynamic execution was not requested.",
                "host_execution": False,
                "approved_hash": True,
                "sha256": "a" * 64,
                "filename": "quiet-negative.py",
            },
        }
    )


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


def test_gitleaks_ready_retries_a_transient_version_failure(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr("app.sandbox.manager.time.sleep", lambda _seconds: None)
    versions = {"count": 0}

    def runner(args: list[str]) -> tuple[int, str, str]:
        command = args[1] if len(args) > 1 else ""
        if command == "showvminfo":
            return 0, _isolated_listing(tmp_path), ""
        if command == "guestproperty":
            if args[-1].endswith("Version"):
                return 0, "Value: 7.2.4", ""
            return 0, "Value: Linux", ""
        if command == "guestcontrol" and "run" in args:
            if "/opt/sentinel/bin/gitleaks" in args and "version" in args:
                versions["count"] += 1
                if versions["count"] == 1:
                    return 1, "", "guestcontrol busy"
                return 0, "8.30.1", ""
            return 0, "", ""
        if command == "guestcontrol" and "copyfrom" in args:
            dest = Path(args[-1])
            dest.write_text(_export_payload(), encoding="utf-8")
            return 0, "", ""
        return 0, "", ""

    _prepare_manager_files(tmp_path)
    iso = tmp_path / "INV-TEST.iso"
    iso.write_bytes(b"iso")
    manager = SandboxManager("AegisSecurity", tmp_path, runner=runner)
    ok, detail, payload = manager.analyse(iso, "a" * 64)
    assert ok is True, detail
    assert payload is not None
    assert versions["count"] >= 2


def test_gitleaks_failure_is_visible_when_version_never_succeeds(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr("app.sandbox.manager.time.sleep", lambda _seconds: None)

    def runner(args: list[str]) -> tuple[int, str, str]:
        command = args[1] if len(args) > 1 else ""
        if command == "showvminfo":
            return 0, _isolated_listing(tmp_path), ""
        if command == "guestproperty":
            if args[-1].endswith("Version"):
                return 0, "Value: 7.2.4", ""
            return 0, "Value: Linux", ""
        if command == "guestcontrol" and "run" in args:
            if "/opt/sentinel/bin/gitleaks" in args and "version" in args:
                return 1, "", "version check failed"
            return 0, "", ""
        return 0, "", ""

    _prepare_manager_files(tmp_path)
    iso = tmp_path / "INV-TEST.iso"
    iso.write_bytes(b"iso")
    manager = SandboxManager("AegisSecurity", tmp_path, runner=runner)
    ok, detail, payload = manager.analyse(iso, "a" * 64)
    assert ok is False
    assert payload is None
    assert "Guest Gitleaks version check failed" in detail


def test_missing_guest_gitleaks_fails_closed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr("app.sandbox.manager.time.sleep", lambda _seconds: None)

    def runner(args: list[str]) -> tuple[int, str, str]:
        command = args[1] if len(args) > 1 else ""
        if command == "showvminfo":
            return 0, _isolated_listing(tmp_path), ""
        if command == "guestproperty":
            if args[-1].endswith("Version"):
                return 0, "Value: 7.2.4", ""
            return 0, "Value: Linux", ""
        if command == "guestcontrol" and "run" in args and "/usr/bin/test" in args:
            return 1, "", ""
        return 0, "", ""

    _prepare_manager_files(tmp_path)
    iso = tmp_path / "INV-TEST.iso"
    iso.write_bytes(b"iso")
    manager = SandboxManager("AegisSecurity", tmp_path, runner=runner)
    ok, detail, payload = manager.analyse(iso, "a" * 64)
    assert ok is False
    assert payload is None
    assert "Guest Gitleaks binary is missing after copy" in detail


def test_labelled_host_scan_keeps_the_python_filename(tmp_path: Path):
    sample = tmp_path / "original.bin"
    sample.write_bytes(labelled_fixture_bytes())
    skipped = {item.name: item for item in scan_file(sample, b"k", include_external=True)}
    assert skipped["bandit"].status == "skipped"
    named = tmp_path / "synthetic-credential-indicator.py"
    named.write_bytes(labelled_fixture_bytes())
    honest = {item.name: item for item in scan_file(named, b"k", include_external=True)}
    assert honest["bandit"].status != "skipped" or honest["bandit"].error != "Bandit only analyses Python"


def test_labelled_investigation_does_not_skip_bandit_as_non_python(client: TestClient, monkeypatch: pytest.MonkeyPatch):
    from practice_support import complete_practice_scan

    created = complete_practice_scan(client, monkeypatch)
    scanners = {row["name"]: row for row in (created.get("coverage_detail") or {}).get("scanners") or []}
    assert "bandit" in scanners
    assert scanners["bandit"].get("error") != "Bandit only analyses Python"


def test_skipped_scan_is_not_marked_executed(tmp_path: Path):
    sample = tmp_path / "inspect-mismatch.txt"
    sample.write_text("MZ SENTINEL inspect-positive fixture. Harmless header mismatch only. Not an executable.\n", encoding="utf-8")
    executions = scan_file(sample, b"k", include_external=True)
    _status, detail = coverage_status(executions)
    bandit = next(row for row in detail["scanners"] if row["name"] == "bandit")
    assert bandit["status"] == "skipped"
    assert bandit["executed"] is False


class FailingWorker:
    name = "fake-local"
    kind = "local"

    def __init__(self, recover_ok: bool = True):
        self.recover_ok = recover_ok
        self.recovered = False

    def describe(self) -> dict:
        return {"name": self.name, "kind": self.kind, "remote_configured": False, "detail": "fake"}

    def preflight(self, ignore_transfer: str | None = None) -> PreflightReport:
        _ = ignore_transfer
        return PreflightReport(True, True, [ControlResult("Network isolation", "pass", "fake")])

    def recover(self) -> dict:
        self.recovered = True
        return {
            "blocked": not self.recover_ok,
            "infrastructure_status": "healthy" if self.recover_ok else "critical",
            "reason": "fake recover",
        }

    def build_iso(self, filename: str, content: bytes) -> bytes:
        _ = filename
        return content

    def analyse(self, iso_path: Path, expected_sha256: str | None = None) -> tuple[bool, str, bytes | None]:
        _ = (iso_path, expected_sha256)
        return False, "Guest Gitleaks version check failed: guestcontrol busy", None

    def restore(self) -> tuple[bool, str]:
        return True, "restored"

    def signature_status(self) -> dict:
        return {"updated": False, "download_attempted": False, "limitation": LIMITATION}

    def maintain_signatures(self) -> dict:
        return self.signature_status()


def test_failed_sandbox_job_records_restore_and_infrastructure(client: TestClient, monkeypatch: pytest.MonkeyPatch):
    write_recovery_state(client.data_dir, {"blocked": False, "infrastructure_status": "healthy", "reason": "verified"})
    worker = FailingWorker(recover_ok=True)
    monkeypatch.setattr("app.api.routes._worker", lambda: worker)
    payload = demo_fixture_bytes()
    created = client.post(
        "/api/investigations/upload?fresh=true",
        files={"file": ("demo-fixture.py", payload, "text/plain")},
        headers=client.csrf,
    )
    assert created.status_code == 200, created.text
    public_id = created.json()["public_id"]
    with session_factory()() as session:
        investigation = session.query(Investigation).filter(Investigation.public_id == public_id).one()
        job = Job(kind="sandbox_analysis", payload={"investigation_id": investigation.id}, status="running")
        session.add(job)
        session.flush()
        process_sandbox_job(session, job, keyring(), __import__("app.core.config", fromlist=["get_settings"]).get_settings(), worker)
        session.commit()
        investigation = session.query(Investigation).filter(Investigation.public_id == public_id).one()
        assert investigation.state == "failed"
        assert investigation.sandbox_restored is True
        assert investigation.infrastructure_status == "healthy"
        assert investigation.malware_verdict == "inconclusive"
        assert "Guest Gitleaks version check failed" in (investigation.block_reason or "")
    detail = client.get(f"/api/investigations/{public_id}")
    assert detail.json()["sandbox_restored"] is True
    assert detail.json()["infrastructure_status"] == "healthy"


def test_failed_recovery_keeps_infrastructure_critical(client: TestClient, monkeypatch: pytest.MonkeyPatch):
    write_recovery_state(client.data_dir, {"blocked": False, "infrastructure_status": "healthy", "reason": "verified"})
    worker = FailingWorker(recover_ok=False)
    monkeypatch.setattr("app.api.routes._worker", lambda: worker)
    payload = demo_fixture_bytes()
    created = client.post(
        "/api/investigations/upload?fresh=true",
        files={"file": ("demo-fixture.py", payload, "text/plain")},
        headers=client.csrf,
    )
    public_id = created.json()["public_id"]
    with session_factory()() as session:
        investigation = session.query(Investigation).filter(Investigation.public_id == public_id).one()
        job = Job(kind="sandbox_analysis", payload={"investigation_id": investigation.id}, status="running")
        session.add(job)
        session.flush()
        process_sandbox_job(session, job, keyring(), __import__("app.core.config", fromlist=["get_settings"]).get_settings(), worker)
        session.commit()
        investigation = session.query(Investigation).filter(Investigation.public_id == public_id).one()
        assert investigation.sandbox_restored is False
        assert investigation.infrastructure_status == "critical"


def test_unknown_sample_and_public_url_are_rejected(client: TestClient):
    denied = client.post(
        "/api/investigations/upload",
        files={"file": ("unknown.bin", b"unknown external sample", "application/octet-stream")},
        headers=client.csrf,
    )
    assert denied.status_code == 403
    rejected = client.post("/api/investigations/url", json={"url": "https://example.test/sample.bin"}, headers=client.csrf)
    assert rejected.status_code == 403
