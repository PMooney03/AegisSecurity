import pytest
from fastapi.testclient import TestClient

from app.core.config import reset_settings
from app.core.database import reset_engine
from app.main import create_app
from practice_support import complete_practice_scan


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
        yield test


def test_login_and_dashboard_are_real_zeros(client: TestClient):
    dashboard = client.get("/api/dashboard")
    assert dashboard.status_code == 200
    body = dashboard.json()
    assert body["files_analysed"] == 0
    assert "physical_disk_note" in body
    assert body["active_findings"] == 0
    assert body["sandbox"]["passed"] is False
    assert any(item["status"] != "pass" for item in body["sandbox"]["controls"])


def test_viewer_cannot_submit(client: TestClient):
    created = client.post(
        "/api/users",
        json={"username": "viewer1", "password": "viewer-password-ok", "role": "viewer"},
        headers=client.csrf,
    )
    assert created.status_code == 200, created.text
    signed = client.post("/api/auth/login", json={"username": "viewer1", "password": "viewer-password-ok"})
    csrf = {"X-CSRF-Token": signed.json()["csrf_token"]}
    denied = client.post("/api/investigations/synthetic", headers=csrf)
    assert denied.status_code == 403


def test_synthetic_investigation_redacts_secrets(client: TestClient, monkeypatch: pytest.MonkeyPatch):
    body = complete_practice_scan(client, monkeypatch)
    assert body["origin"] == "synthetic"
    assert body["sandbox_required"] is True
    assert body["state"] == "completed"
    assert body["sandbox_restored"] is True
    assert body["findings"]
    assert body["risk_explanation"]
    rendered = str(body)
    assert "AKIAFAKEFAKEFAKEFAKE" not in rendered
    report = next(item for item in body["reports"] if item["format"] == "txt")
    downloaded = client.get(f"/api/reports/{report['public_id']}/download")
    assert downloaded.status_code == 200
    assert "AKIAFAKEFAKEFAKEFAKE" not in downloaded.text
    assert "not proof" in downloaded.text.lower() or "not a statement" in downloaded.text.lower() or "does not" in downloaded.text.lower()
    verified = client.post(f"/api/reports/{report['public_id']}/verify", headers=client.csrf)
    assert verified.json()["verified"] is True
    audit = client.get("/api/audit/verify")
    assert audit.json()["valid"] is True
    hidden = client.get("/api/dashboard")
    assert hidden.json()["files_analysed"] == 0
    assert hidden.json()["latest_result"]["public_id"] == body["public_id"]
    assert hidden.json()["latest_result"]["state"] == "completed"
    shown = client.get("/api/dashboard?include_synthetic=true")
    assert shown.json()["files_analysed"] == 1
    assert shown.json()["latest_result"]["public_id"] == body["public_id"]


def test_unknown_upload_is_rejected_in_synthetic_only_mode(client: TestClient):
    response = client.post("/api/investigations/upload", files={"file": ("note.txt", b"hello sentinel", "text/plain")}, headers=client.csrf)
    assert response.status_code == 403, response.text
    assert "approved harmless fixtures" in response.json()["detail"]
    assert "AKIA" not in response.text


def test_external_url_fetch_is_rejected(client: TestClient):
    response = client.post("/api/investigations/url", json={"url": "https://example.test/sample.bin"}, headers=client.csrf)
    assert response.status_code == 403, response.text
    assert "URL" in response.json()["detail"]


def test_demo_fixture_upload_is_blocked_without_a_verified_sandbox(client: TestClient):
    from app.core.synthetic_mode import demo_fixture_bytes

    payload = demo_fixture_bytes()
    response = client.post("/api/investigations/upload", files={"file": ("demo-fixture.py", payload, "text/plain")}, headers=client.csrf)
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["state"] in {"blocked_by_security_control", "queued"}
    assert body["reused"] is False
    if body["state"] == "blocked_by_security_control":
        assert body["findings"] == []
        again = client.post("/api/investigations/upload", files={"file": ("demo-fixture.py", payload, "text/plain")}, headers=client.csrf)
        assert again.status_code == 200, again.text
        assert again.json()["public_id"] != body["public_id"]
        assert again.json()["reused"] is False


def test_path_traversal_filename_is_rejected(client: TestClient):
    response = client.post(
        "/api/investigations/upload",
        files={"file": ("../escape.txt", b"hello", "text/plain")},
        headers=client.csrf,
    )
    assert response.status_code == 400


def test_file_integrity_detects_add_modify_delete(client: TestClient, tmp_path):
    watched = tmp_path / "watched"
    watched.mkdir()
    (watched / "keep.txt").write_text("one", encoding="utf-8")
    (watched / "edit.txt").write_text("before", encoding="utf-8")
    (watched / "gone.txt").write_text("remove", encoding="utf-8")
    created = client.post("/api/integrity/directories", json={"path": str(watched)}, headers=client.csrf)
    assert created.status_code == 200, created.text
    directory_id = created.json()["id"]
    baseline = client.post(f"/api/integrity/directories/{directory_id}/baseline?approve=true", headers=client.csrf)
    assert baseline.status_code == 200, baseline.text
    (watched / "edit.txt").write_text("after", encoding="utf-8")
    (watched / "fresh.txt").write_text("new", encoding="utf-8")
    (watched / "gone.txt").unlink()
    scanned = client.post(f"/api/integrity/directories/{directory_id}/scan", headers=client.csrf)
    assert scanned.status_code == 200, scanned.text
    kinds = {item["kind"] for item in scanned.json()}
    assert {"added", "modified", "deleted"} <= kinds
    modified = next(item for item in scanned.json() if item["kind"] == "modified")
    assert modified["old_hash"] != modified["new_hash"]
    incident = client.post(
        "/api/incidents",
        json={"title": "Unexpected edit", "severity": "medium", "description": "Review the integrity event."},
        headers=client.csrf,
    )
    assert incident.status_code == 200
    assert incident.json()["status"] == "open"


def test_dashboard_latest_result_skips_a_later_incomplete_investigation(client: TestClient, monkeypatch: pytest.MonkeyPatch):
    from app.core.database import session_factory
    from app.models.entities import Investigation

    completed = complete_practice_scan(client, monkeypatch)
    completed_id = completed["public_id"]
    with session_factory()() as session:
        session.add(
            Investigation(
                public_id="INV-FAIL-LATEST",
                state="failed",
                origin="synthetic",
                title="later failed practice",
            )
        )
        session.commit()
    hidden = client.get("/api/dashboard")
    assert hidden.json()["latest_result"]["public_id"] == completed_id
    assert hidden.json()["latest_result"]["state"] == "completed"


def test_unauthenticated_report_access_is_rejected(client: TestClient, monkeypatch: pytest.MonkeyPatch):
    created = complete_practice_scan(client, monkeypatch)
    report = next(item for item in created["reports"] if item["format"] == "txt")
    outsider = TestClient(client.app)
    denied = outsider.get(f"/api/reports/{report['public_id']}/download")
    assert denied.status_code == 401
