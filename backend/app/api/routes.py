from __future__ import annotations

import json
import time
from pathlib import Path

from fastapi import APIRouter, Depends, File, HTTPException, Query, Request, UploadFile
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.ai.analyst import AIUnavailable, explain, health as ai_health
from app.api.deps import current_user, get_db, require_admin, require_csrf, require_writer
from app.core.canon import verify_mac
from app.core.config import get_settings
from app.core.security import hash_token, new_token, session_expiry, verify_password
from app.core.readiness import operator_readiness
from app.core.synthetic_mode import SampleRejected, approved_fixture_catalog, synthetic_only_enabled
from app.evaluation.lab import evaluate, generate_dataset
from app.intelligence.attack import load_attack
from app.models.entities import (
    AuditEvent,
    Baseline,
    EvaluationRun,
    EvidenceItem,
    Incident,
    IncidentNote,
    IntegrityEvent,
    Investigation,
    Ioc,
    MonitoredDirectory,
    Report,
    SandboxRun,
    Session as UserSession,
    SupplyComponent,
    SupplyVulnerability,
    User,
    utcnow,
)
from app.sandbox.recovery import investigations_blocked, read_recovery_state
from app.worker.registry import get_worker
from app.scanners.registry import builtin_health, host_health, optional_health
from app.worker.signatures import guest_health
from app.services.platform import (
    approve_baseline,
    create_baseline,
    create_incident,
    create_user,
    dashboard,
    import_iocs,
    investigation_detail,
    keyring,
    record_audit,
    register_directory,
    remember_supply,
    run_synthetic,
    safe_filename,
    save_settings,
    scan_monitored,
    settings_document,
    submit_demo_fixture,
    submit_sandbox,
    submit_url,
    verify_audit,
)

router = APIRouter(prefix="/api")
_attempts: dict[str, list[float]] = {}


class LoginBody(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=200)


class DirectoryBody(BaseModel):
    path: str


class IncidentBody(BaseModel):
    title: str = ""
    severity: str = "medium"
    finding_id: str | None = None
    description: str = ""


class NoteBody(BaseModel):
    body: str = Field(min_length=1, max_length=4000)


class StatusBody(BaseModel):
    status: str


class UserBody(BaseModel):
    username: str = Field(min_length=3, max_length=64)
    password: str = Field(min_length=12, max_length=200)
    role: str


class SettingsBody(BaseModel):
    document: dict


class ProjectBody(BaseModel):
    path: str


class AskBody(BaseModel):
    investigation_id: str
    question: str = Field(min_length=1, max_length=2000)


class UrlBody(BaseModel):
    url: str = Field(min_length=1, max_length=2000)


def _limited(ip: str) -> bool:
    now = time.time()
    window = [item for item in _attempts.get(ip, []) if now - item < 300]
    if len(window) >= 8:
        _attempts[ip] = window
        return True
    window.append(now)
    _attempts[ip] = window
    return False


def _worker():
    return get_worker(get_settings())


@router.get("/health")
def health(db: Session = Depends(get_db)):
    users = db.scalar(select(func.count()).select_from(User)) or 0
    payload = operator_readiness(db, get_settings())
    payload["setup_required"] = users == 0
    if users == 0 and payload["status"] == "ok":
        payload["status"] = "degraded"
        payload["reasons"] = list(payload.get("reasons") or []) + ["Administrator setup is required."]
    return payload


@router.post("/auth/login")
def login(body: LoginBody, request: Request, db: Session = Depends(get_db)):
    ip = request.client.host if request.client else "unknown"
    if _limited(ip):
        raise HTTPException(status_code=429, detail="Too many authentication attempts")
    user = db.scalar(select(User).where(User.username == body.username, User.is_active.is_(True)))
    if user is None or not verify_password(body.password, user.password_hash):
        raise HTTPException(status_code=401, detail="Invalid username or password")
    settings = get_settings()
    token = new_token()
    csrf = new_token()
    db.add(UserSession(user_id=user.id, token_hash=hash_token(token), csrf_token=csrf, expires_at=session_expiry(settings)))
    record_audit(db, keyring(settings), user.username, "auth.login", user.username, "success", {})
    from fastapi.responses import JSONResponse

    response = JSONResponse({"username": user.username, "role": user.role, "csrf_token": csrf})
    response.set_cookie("sentinel_session", token, httponly=True, samesite="lax", path="/")
    response.set_cookie("sentinel_csrf", csrf, httponly=False, samesite="lax", path="/")
    _attempts.pop(ip, None)
    return response


@router.post("/auth/logout")
def logout(request: Request, user: User = Depends(require_csrf), db: Session = Depends(get_db)):
    token = request.cookies.get("sentinel_session", "")
    row = db.scalar(select(UserSession).where(UserSession.token_hash == hash_token(token)))
    if row is not None:
        db.delete(row)
    record_audit(db, keyring(), user.username, "auth.logout", user.username, "success", {})
    from fastapi.responses import JSONResponse

    response = JSONResponse({"status": "signed out"})
    response.delete_cookie("sentinel_session", path="/")
    response.delete_cookie("sentinel_csrf", path="/")
    return response


@router.get("/auth/me")
def me(user: User = Depends(current_user)):
    return {"username": user.username, "role": user.role}


@router.get("/dashboard")
def dashboard_route(include_synthetic: bool = False, user: User = Depends(current_user), db: Session = Depends(get_db)):
    _ = user
    payload = dashboard(db, include_synthetic, _worker())
    payload["scanners"] = [item.__dict__ for item in builtin_health()]
    payload["host_scanners"] = [item.__dict__ for item in host_health()]
    payload["guest_scanners"] = guest_health(get_settings().data_dir)
    payload["readiness"] = operator_readiness(db, get_settings())
    return payload


@router.get("/scanners")
def scanners(user: User = Depends(current_user)):
    _ = user
    host = [item.__dict__ for item in host_health()]
    return {
        "builtin": [item.__dict__ for item in builtin_health()],
        "optional": host,
        "host": host,
        "guest": guest_health(get_settings().data_dir),
        "note": "Host health is this PC. Guest health is the last recorded analysis VM coverage, not a live boot. A recorded binary or version is not detection verification.",
        "verified": False,
        "readiness": operator_readiness(None, get_settings()),
    }


@router.get("/investigations")
def investigations(include_synthetic: bool = True, user: User = Depends(current_user), db: Session = Depends(get_db)):
    _ = user
    statement = select(Investigation).order_by(Investigation.id.desc()).limit(100)
    if not include_synthetic:
        statement = statement.where(Investigation.origin != "synthetic")
    rows = db.scalars(statement).all()
    return [
        {
            "public_id": row.public_id,
            "title": row.title,
            "state": row.state,
            "origin": row.origin,
            "risk_score": row.risk_score,
            "risk_band": row.risk_band,
            "coverage_status": row.coverage_status,
            "malware_verdict": row.malware_verdict,
            "infrastructure_status": row.infrastructure_status,
            "created_at": row.created_at.isoformat(),
        }
        for row in rows
    ]


@router.post("/investigations/synthetic")
def synthetic(user: User = Depends(require_csrf), writer: User = Depends(require_writer), db: Session = Depends(get_db)):
    _ = user
    settings = get_settings()
    investigation = run_synthetic(db, writer, keyring(settings), settings, _worker())
    detail = investigation_detail(db, investigation.public_id)
    detail["reused"] = bool(getattr(investigation, "reused", False))
    return detail


@router.get("/investigations/fixtures")
def fixtures(user: User = Depends(current_user)):
    _ = user
    return {
        "synthetic_only": synthetic_only_enabled(),
        "approved": approved_fixture_catalog(get_settings()),
        "fixture_url": __import__("app.acquisition.reputation", fromlist=["approved_fixture_url"]).approved_fixture_url(),
        "note": "This development PC accepts only approved harmless fixtures. Public internet URLs are not fetched. The approved URL is the localhost fixture. Virtual disks still store sample bytes on this PC. Defender stays enabled.",
    }


@router.post("/investigations/demo")
def demo(fresh: bool = False, user: User = Depends(require_csrf), writer: User = Depends(require_writer), db: Session = Depends(get_db)):
    _ = user
    settings = get_settings()
    try:
        investigation = submit_demo_fixture(db, writer, keyring(settings), settings, _worker(), fresh=fresh)
    except SampleRejected as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except FileNotFoundError as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc
    detail = investigation_detail(db, investigation.public_id)
    detail["reused"] = bool(getattr(investigation, "reused", False))
    return detail


@router.post("/investigations/url")
def url_intake(body: UrlBody, fresh: bool = False, user: User = Depends(require_csrf), writer: User = Depends(require_writer), db: Session = Depends(get_db)):
    settings = get_settings()
    try:
        investigation = submit_url(db, writer, keyring(settings), settings, body.url, _worker(), fresh=fresh)
    except SampleRejected as exc:
        record_audit(db, keyring(settings), writer.username, "investigation.reject", "url", "rejected", {"reason": "synthetic-only", "third_party_lookup": False, "downloaded": False})
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    detail = investigation_detail(db, investigation.public_id)
    detail["reused"] = False
    return detail


@router.post("/investigations/upload")
def upload(file: UploadFile = File(...), fresh: bool = False, user: User = Depends(require_csrf), writer: User = Depends(require_writer), db: Session = Depends(get_db)):
    _ = user
    settings = get_settings()
    content = file.file.read(settings.max_upload_bytes + 1)
    if len(content) > settings.max_upload_bytes:
        raise HTTPException(status_code=413, detail="File exceeds the upload limit")
    try:
        filename = safe_filename(file.filename or "upload.bin")
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    try:
        investigation = submit_sandbox(db, writer, keyring(settings), settings, _worker(), content, filename, fresh=fresh)
    except SampleRejected as exc:
        record_audit(db, keyring(settings), writer.username, "investigation.reject", filename, "rejected", {"reason": "synthetic-only"})
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    detail = investigation_detail(db, investigation.public_id)
    detail["reused"] = bool(getattr(investigation, "reused", False))
    return detail


@router.get("/investigations/{public_id}")
def investigation(public_id: str, user: User = Depends(current_user), db: Session = Depends(get_db)):
    _ = user
    detail = investigation_detail(db, public_id)
    if detail is None:
        raise HTTPException(status_code=404, detail="Investigation not found")
    return detail


@router.get("/evidence")
def evidence(user: User = Depends(current_user), db: Session = Depends(get_db)):
    _ = user
    rows = db.scalars(select(EvidenceItem).order_by(EvidenceItem.id.desc()).limit(200)).all()
    return [
        {
            "public_id": row.public_id,
            "filename": row.original_filename,
            "sha256": row.sha256,
            "size": row.size,
            "file_type": row.file_type,
            "integrity_status": row.integrity_status,
            "deletion_status": row.deletion_status,
            "source": row.source,
            "created_at": row.created_at.isoformat(),
        }
        for row in rows
    ]


@router.post("/evidence/{public_id}/deletion-request")
def deletion_request(public_id: str, user: User = Depends(require_csrf), writer: User = Depends(require_writer), db: Session = Depends(get_db)):
    _ = user
    row = db.scalar(select(EvidenceItem).where(EvidenceItem.public_id == public_id))
    if row is None:
        raise HTTPException(status_code=404, detail="Evidence not found")
    row.deletion_status = "requested"
    record_audit(db, keyring(), writer.username, "evidence.deletion_request", public_id, "requested", {})
    return {"public_id": public_id, "deletion_status": row.deletion_status}


@router.post("/evidence/{public_id}/deletion-confirm")
def deletion_confirm(public_id: str, user: User = Depends(require_csrf), admin: User = Depends(require_admin), db: Session = Depends(get_db)):
    _ = user
    row = db.scalar(select(EvidenceItem).where(EvidenceItem.public_id == public_id))
    if row is None or row.deletion_status != "requested":
        raise HTTPException(status_code=400, detail="Deletion must be requested first")
    path = get_settings().data_dir / "evidence" / row.stored_name / "original.bin"
    if path.exists():
        path.unlink()
    row.deletion_status = "deleted"
    row.integrity_status = "deleted"
    record_audit(db, keyring(), admin.username, "evidence.delete", public_id, "deleted", {"sha256": row.sha256})
    return {"public_id": public_id, "deletion_status": "deleted"}


@router.get("/integrity/directories")
def directories(user: User = Depends(current_user), db: Session = Depends(get_db)):
    _ = user
    rows = db.scalars(select(MonitoredDirectory).order_by(MonitoredDirectory.id)).all()
    return [_directory_dict(db, row) for row in rows]


@router.post("/integrity/directories")
def add_directory(body: DirectoryBody, user: User = Depends(require_csrf), writer: User = Depends(require_writer), db: Session = Depends(get_db)):
    _ = user
    try:
        directory = register_directory(db, writer, keyring(), get_settings(), body.path)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return _directory_dict(db, directory)


@router.post("/integrity/directories/{directory_id}/baseline")
def baseline(directory_id: int, approve: bool = True, user: User = Depends(require_csrf), writer: User = Depends(require_writer), db: Session = Depends(get_db)):
    _ = user
    directory = db.get(MonitoredDirectory, directory_id)
    if directory is None:
        raise HTTPException(status_code=404, detail="Directory not found")
    row = create_baseline(db, writer, keyring(), directory, approve)
    return {"id": row.id, "version": row.version, "approved": row.approved, "file_count": row.file_count}


@router.post("/integrity/baselines/{baseline_id}/approve")
def approve(baseline_id: int, user: User = Depends(require_csrf), writer: User = Depends(require_writer), db: Session = Depends(get_db)):
    _ = user
    row = db.get(Baseline, baseline_id)
    if row is None:
        raise HTTPException(status_code=404, detail="Baseline not found")
    try:
        approve_baseline(db, writer, keyring(), row)
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    return {"id": row.id, "approved": True}


@router.post("/integrity/directories/{directory_id}/scan")
def scan(directory_id: int, user: User = Depends(require_csrf), writer: User = Depends(require_writer), db: Session = Depends(get_db)):
    _ = user
    directory = db.get(MonitoredDirectory, directory_id)
    if directory is None:
        raise HTTPException(status_code=404, detail="Directory not found")
    try:
        events = scan_monitored(db, writer, keyring(), directory)
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    return [_event_dict(event, writer.role) for event in events]


@router.post("/integrity/directories/{directory_id}/pause")
def pause(directory_id: int, paused: bool = True, user: User = Depends(require_csrf), writer: User = Depends(require_writer), db: Session = Depends(get_db)):
    _ = user
    directory = db.get(MonitoredDirectory, directory_id)
    if directory is None:
        raise HTTPException(status_code=404, detail="Directory not found")
    directory.paused = paused
    record_audit(db, keyring(), writer.username, "integrity.pause" if paused else "integrity.resume", directory.path, "recorded", {})
    return {"id": directory.id, "paused": directory.paused}


@router.get("/integrity/events")
def integrity_events(user: User = Depends(current_user), db: Session = Depends(get_db)):
    rows = db.scalars(select(IntegrityEvent).order_by(IntegrityEvent.id.desc()).limit(200)).all()
    return [_event_dict(row, user.role) for row in rows]


@router.get("/sandbox")
def sandbox(user: User = Depends(current_user), db: Session = Depends(get_db)):
    _ = user
    worker = _worker()
    report = worker.preflight()
    runs = db.scalars(select(SandboxRun).order_by(SandboxRun.id.desc()).limit(20)).all()
    recovery = read_recovery_state(get_settings().data_dir)
    preflight = report.as_dict()
    if recovery.get("blocked") or investigations_blocked(get_settings().data_dir, get_settings().environment):
        preflight["passed"] = False
    return {
        "preflight": preflight,
        "recovery": recovery,
        "readiness": operator_readiness(db, get_settings()),
        "worker": worker.describe(),
        "signatures": worker.signature_status(),
        "acquisition": __import__("app.acquisition.status", fromlist=["acquisition_status"]).acquisition_status(),
        "dynamic": {
            "host_execution": False,
            "guest_only": True,
            "approved_fixtures_only": True,
            "limitation": "Dynamic checks run only inside the offline analysis VM for approved harmless fixtures. Gitleaks runs in that same offline VM. Trivy is wired into the guest scan path. A missing vulnerability database is recorded and coverage stays reduced. Detection is not verified.",
        },
        "runs": [{"phase": row.phase, "passed": row.passed, "detail": row.detail, "controls": row.controls, "created_at": row.created_at.isoformat()} for row in runs],
    }


@router.post("/sandbox/preflight")
def sandbox_preflight(user: User = Depends(require_csrf), writer: User = Depends(require_writer), db: Session = Depends(get_db)):
    report = _worker().preflight()
    db.add(SandboxRun(phase="preflight", passed=report.passed, controls=[item.as_dict() for item in report.controls], detail="manual preflight"))
    record_audit(db, keyring(), writer.username, "sandbox.preflight", get_settings().sandbox_vm, "passed" if report.passed else "failed", report.as_dict())
    payload = report.as_dict()
    payload["recovery"] = read_recovery_state(get_settings().data_dir)
    return payload


@router.post("/sandbox/recover")
def sandbox_recover(user: User = Depends(require_csrf), writer: User = Depends(require_writer), db: Session = Depends(get_db)):
    _ = user
    settings = get_settings()
    if settings.environment == "test":
        recovery = read_recovery_state(settings.data_dir)
        record_audit(db, keyring(settings), writer.username, "sandbox.recover", settings.sandbox_vm, "skipped", {"reason": "test environment"})
        return recovery
    recovery = _worker().recover()
    record_audit(
        db,
        keyring(settings),
        writer.username,
        "sandbox.recover",
        settings.sandbox_vm,
        "passed" if not recovery.get("blocked") else "blocked",
        {"blocked": recovery.get("blocked"), "reason": recovery.get("reason"), "cleaned": recovery.get("cleaned"), "preserved": recovery.get("preserved")},
    )
    return recovery


@router.post("/sandbox/signatures/maintain")
def sandbox_signatures(user: User = Depends(require_csrf), admin: User = Depends(require_admin), db: Session = Depends(get_db)):
    settings = get_settings()
    if settings.environment == "test":
        result = _worker().signature_status()
        record_audit(db, keyring(settings), admin.username, "sandbox.signatures", settings.sandbox_vm, "skipped", {"reason": "test environment", "download_attempted": False})
        return result
    result = _worker().maintain_signatures()
    record_audit(
        db,
        keyring(settings),
        admin.username,
        "sandbox.signatures",
        settings.sandbox_vm,
        "updated" if result.get("updated") else "limited",
        {
            "updated": result.get("updated"),
            "download_attempted": result.get("download_attempted"),
            "network_adapter_attached": result.get("network_adapter_attached"),
            "limitation": result.get("limitation"),
        },
    )
    _ = user
    return result


@router.get("/incidents")
def incidents(status: str | None = None, user: User = Depends(current_user), db: Session = Depends(get_db)):
    _ = user
    statement = select(Incident).order_by(Incident.id.desc())
    if status:
        statement = statement.where(Incident.status == status)
    return [_incident_dict(db, row) for row in db.scalars(statement).all()]


@router.post("/incidents")
def add_incident(body: IncidentBody, user: User = Depends(require_csrf), writer: User = Depends(require_writer), db: Session = Depends(get_db)):
    _ = user
    try:
        incident = create_incident(db, writer, keyring(), body.title, body.severity, body.finding_id, body.description)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    return _incident_dict(db, incident)


@router.post("/incidents/{public_id}/notes")
def add_note(public_id: str, body: NoteBody, user: User = Depends(require_csrf), writer: User = Depends(require_writer), db: Session = Depends(get_db)):
    _ = user
    incident = db.scalar(select(Incident).where(Incident.public_id == public_id))
    if incident is None:
        raise HTTPException(status_code=404, detail="Incident not found")
    db.add(IncidentNote(incident_id=incident.id, author_id=writer.id, body=body.body))
    incident.updated_at = utcnow()
    record_audit(db, keyring(), writer.username, "incident.note", public_id, "recorded", {})
    return _incident_dict(db, incident)


@router.patch("/incidents/{public_id}")
def update_incident(public_id: str, body: StatusBody, user: User = Depends(require_csrf), writer: User = Depends(require_writer), db: Session = Depends(get_db)):
    _ = user
    allowed = {"open", "under_investigation", "awaiting_approval", "remediation_planned", "resolved", "false_positive"}
    if body.status not in allowed:
        raise HTTPException(status_code=400, detail="Unknown incident status")
    incident = db.scalar(select(Incident).where(Incident.public_id == public_id))
    if incident is None:
        raise HTTPException(status_code=404, detail="Incident not found")
    incident.status = body.status
    incident.updated_at = utcnow()
    record_audit(db, keyring(), writer.username, "incident.update", public_id, body.status, {})
    return _incident_dict(db, incident)


@router.get("/reports")
def reports(user: User = Depends(current_user), db: Session = Depends(get_db)):
    _ = user
    rows = db.scalars(select(Report).order_by(Report.id.desc()).limit(200)).all()
    return [_report_row(db, row) for row in rows]


@router.get("/reports/{public_id}/download")
def download_report(public_id: str, user: User = Depends(current_user), db: Session = Depends(get_db)):
    _ = user
    row = db.scalar(select(Report).where(Report.public_id == public_id))
    if row is None or not Path(row.stored_path).is_file():
        raise HTTPException(status_code=404, detail="Report not found")
    media = {"txt": "text/plain", "json": "application/json", "html": "text/html", "pdf": "application/pdf"}[row.fmt]
    return FileResponse(row.stored_path, media_type=media, filename=f"{public_id}.{row.fmt}")


@router.post("/reports/{public_id}/verify")
def verify_report(public_id: str, user: User = Depends(require_csrf), db: Session = Depends(get_db)):
    _ = user
    row = db.scalar(select(Report).where(Report.public_id == public_id))
    if row is None:
        raise HTTPException(status_code=404, detail="Report not found")
    path = Path(row.stored_path)
    data = path.read_bytes()
    import hashlib

    digest_ok = hashlib.sha256(data).hexdigest() == row.sha256
    mac_ok = False
    if row.fmt == "txt":
        text = data.decode("utf-8", errors="replace")
        marker = "## Report authentication\n"
        unsigned = text[: text.rfind(marker)] if marker in text else ""
        presented = text[text.rfind(marker) :].split()[-1] if marker in text else ""
        mac_ok = verify_mac(keyring().report, unsigned.encode("utf-8"), presented) and presented == row.mac
    return {"sha256_matches": digest_ok, "authentication_matches": mac_ok, "verified": digest_ok and (mac_ok or row.fmt != "txt")}


@router.get("/audit")
def audit(user: User = Depends(current_user), db: Session = Depends(get_db)):
    _ = user
    rows = db.scalars(select(AuditEvent).order_by(AuditEvent.id.desc()).limit(200)).all()
    return [
        {"public_id": row.public_id, "created_at": row.authenticated_at, "actor": row.actor, "action": row.action, "resource": row.resource, "outcome": row.outcome}
        for row in rows
    ]


@router.get("/audit/verify")
def audit_verify(user: User = Depends(current_user), db: Session = Depends(get_db)):
    _ = user
    return verify_audit(db, keyring())


@router.get("/intelligence/techniques")
def techniques(user: User = Depends(current_user)):
    _ = user
    return list(load_attack().values())


@router.get("/intelligence/iocs")
def iocs(include_synthetic: bool = False, user: User = Depends(current_user), db: Session = Depends(get_db)):
    _ = user
    statement = select(Ioc).order_by(Ioc.id.desc())
    if not include_synthetic:
        statement = statement.where(Ioc.synthetic.is_(False))
    rows = db.scalars(statement).all()
    return [
        {"type": row.ioc_type, "value": row.value, "source": row.source, "confidence": row.confidence, "synthetic": row.synthetic, "dataset_version": row.dataset_version}
        for row in rows
    ]


@router.post("/intelligence/iocs/import")
async def import_intel(request: Request, user: User = Depends(require_csrf), admin: User = Depends(require_admin), db: Session = Depends(get_db)):
    _ = user
    try:
        document = json.loads((await request.body()).decode("utf-8"))
    except json.JSONDecodeError as exc:
        raise HTTPException(status_code=400, detail="Intelligence file is not valid JSON") from exc
    count = import_iocs(db, admin, keyring(), document)
    return {"imported": count}


@router.post("/supply-chain/scan")
def supply_scan(body: ProjectBody, user: User = Depends(require_csrf), writer: User = Depends(require_writer), db: Session = Depends(get_db)):
    _ = user
    path = Path(body.path)
    try:
        result = remember_supply(db, writer, keyring(), path)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return result


@router.get("/supply-chain")
def supply(user: User = Depends(current_user), db: Session = Depends(get_db)):
    _ = user
    components = db.scalars(select(SupplyComponent).order_by(SupplyComponent.id.desc()).limit(300)).all()
    vulns = db.scalars(select(SupplyVulnerability).order_by(SupplyVulnerability.id.desc()).limit(300)).all()
    return {
        "components": [{"name": row.name, "version": row.version, "ecosystem": row.ecosystem, "purl": row.purl, "manifest": row.manifest, "project": row.project_path} for row in components],
        "vulnerabilities": [{"vuln_id": row.vuln_id, "severity": row.severity, "fixed_version": row.fixed_version, "source": row.source, "synthetic": row.synthetic, "remediation": row.remediation} for row in vulns],
        "coverage_note": "Local advisory coverage is a synthetic snapshot. Unlisted packages are not claimed to be vulnerability-free.",
    }


@router.get("/settings")
def get_settings_route(user: User = Depends(current_user), db: Session = Depends(get_db)):
    if user.role == "viewer":
        raise HTTPException(status_code=403, detail="Forbidden")
    return settings_document(db)


@router.put("/settings")
def put_settings(body: SettingsBody, user: User = Depends(require_csrf), admin: User = Depends(require_admin), db: Session = Depends(get_db)):
    try:
        document = save_settings(db, body.document)
    except TypeError as exc:
        raise HTTPException(status_code=400, detail="Risk policy was not valid") from exc
    record_audit(db, keyring(), admin.username, "settings.update", "platform", "recorded", {})
    return document


@router.get("/users")
def users(user: User = Depends(require_admin), db: Session = Depends(get_db)):
    _ = user
    rows = db.scalars(select(User).order_by(User.id)).all()
    return [{"username": row.username, "role": row.role, "is_active": row.is_active} for row in rows]


@router.post("/users")
def add_user(body: UserBody, user: User = Depends(require_csrf), admin: User = Depends(require_admin), db: Session = Depends(get_db)):
    _ = user
    try:
        created = create_user(db, body.username, body.password, body.role)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    record_audit(db, keyring(), admin.username, "user.create", created.username, "recorded", {"role": created.role})
    return {"username": created.username, "role": created.role}


@router.get("/ai/health")
def ai(user: User = Depends(current_user)):
    _ = user
    settings = get_settings()
    return ai_health(settings.ollama_url) | {"model": settings.ollama_model}


@router.post("/ai/ask")
def ask(body: AskBody, user: User = Depends(require_csrf), db: Session = Depends(get_db)):
    detail = investigation_detail(db, body.investigation_id)
    if detail is None:
        raise HTTPException(status_code=404, detail="Investigation not found")
    findings = [
        {"id": item["public_id"], "title": item["title"], "severity": item["severity"], "category": item["category"], "evidence": item["evidence"]}
        for item in detail["findings"]
        if item["status"] != "duplicate"
    ]
    settings = get_settings()
    try:
        commentary = explain(settings.ollama_url, settings.ollama_model, body.question, findings)
    except AIUnavailable as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc
    record_audit(db, keyring(settings), user.username, "ai.ask", body.investigation_id, "recorded", {})
    return {"label": "AI interpretation", "overrides_findings": False, **commentary.model_dump()}


@router.post("/evaluation/run")
def evaluation(count: int = Query(default=1000, ge=10, le=2000), user: User = Depends(require_csrf), writer: User = Depends(require_writer), db: Session = Depends(get_db)):
    _ = user
    root = get_settings().data_dir / "evaluation" / "dataset"
    if root.exists():
        import shutil

        shutil.rmtree(root)
    generate_dataset(root, count=count)
    result = evaluate(root, keyring().fingerprint)
    db.add(EvaluationRun(dataset_version=result["dataset"], results=result))
    record_audit(db, keyring(), writer.username, "evaluation.run", result["dataset"], "recorded", {"files": count})
    return result


@router.get("/evaluation/latest")
def evaluation_latest(user: User = Depends(current_user), db: Session = Depends(get_db)):
    _ = user
    row = db.scalar(select(EvaluationRun).order_by(EvaluationRun.id.desc()).limit(1))
    if row is None:
        return {"results": None}
    return {"created_at": row.created_at.isoformat(), "dataset": row.dataset_version, "results": row.results}


def _directory_dict(db: Session, row: MonitoredDirectory) -> dict:
    baseline = db.scalar(select(Baseline).where(Baseline.directory_id == row.id, Baseline.approved.is_(True)).order_by(Baseline.version.desc()).limit(1))
    return {
        "id": row.id,
        "path": row.path,
        "paused": row.paused,
        "policy": row.policy,
        "last_scan_at": row.last_scan_at.isoformat() if row.last_scan_at else None,
        "last_error": row.last_error,
        "baseline": None if baseline is None else {"id": baseline.id, "version": baseline.version, "files": baseline.file_count, "approved": baseline.approved},
    }


def _event_dict(event: IntegrityEvent, role: str) -> dict:
    return {
        "public_id": event.public_id,
        "kind": event.kind,
        "path": event.path,
        "old_hash": event.old_hash,
        "new_hash": event.new_hash,
        "detail": event.detail,
        "diff": event.diff_text if role in {"administrator", "analyst"} else None,
        "created_at": event.created_at.isoformat() if event.created_at else None,
    }


def _incident_dict(db: Session, incident: Incident) -> dict:
    notes = db.scalars(select(IncidentNote).where(IncidentNote.incident_id == incident.id).order_by(IncidentNote.id)).all()
    return {
        "public_id": incident.public_id,
        "title": incident.title,
        "description": incident.description,
        "severity": incident.severity,
        "status": incident.status,
        "finding_ids": incident.finding_ids,
        "investigation_ids": incident.investigation_ids,
        "evidence_ids": incident.evidence_ids,
        "recommended_actions": incident.recommended_actions,
        "resolution": incident.resolution,
        "notes": [{"body": note.body, "created_at": note.created_at.isoformat()} for note in notes],
    }


def _report_row(db: Session, row: Report) -> dict:
    investigation = db.get(Investigation, row.investigation_id)
    return {
        "public_id": row.public_id,
        "format": row.fmt,
        "sha256": row.sha256,
        "investigation_id": investigation.public_id if investigation else None,
        "origin": investigation.origin if investigation else None,
        "created_at": row.created_at.isoformat(),
    }
