from __future__ import annotations

import difflib
import hashlib
import json
import secrets
from datetime import datetime, timezone
from pathlib import Path

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.audit.chain import GENESIS, event_body, seal, verify_chain, verify_checkpoint, write_checkpoint
from app.core.config import Settings, get_settings
from app.core.redact import redact_text
from app.core.synthetic_mode import (
    DEMO_FIXTURE_NAME,
    LABELLED_FIXTURE_NAME,
    SampleRejected,
    assert_approved_sample,
    demo_fixture_bytes,
    labelled_fixture_bytes,
    reject_external_url,
    synthetic_only_enabled,
)
from app.core.security import hash_password, load_or_create_key
from app.correlation.engine import correlate, dedupe
from app.integrity.engine import (
    Observation,
    assert_monitorable,
    diff_observations,
    manifest_records,
    scan_directory,
    sign_manifest,
    verify_manifest,
)
from app.intelligence.attack import map_findings, unmapped_notes
from app.intelligence.local import match_local_intelligence
from app.models.entities import (
    AuditEvent,
    Baseline,
    BaselineFile,
    Correlation,
    Counter,
    EvidenceItem,
    Finding,
    Incident,
    IncidentNote,
    IntegrityEvent,
    Investigation,
    Ioc,
    Job,
    MonitoredDirectory,
    PlatformSetting,
    Report,
    SandboxRun,
    SupplyComponent,
    SupplyVulnerability,
    User,
    utcnow,
)
from app.reporting.report import ReportInput, build_html, build_pdf, build_txt, sha256_text
from app.risk.engine import RiskPolicy, assess
from app.sandbox.manager import validate_export
from app.sandbox.recovery import investigations_blocked, read_recovery_state
from app.scanners.base import FindingDraft
from app.supply.analyse import scan_project
from app.verdict.engine import assess_malware_verdict, coverage_ready, infrastructure_status_for
from app.verdict.plain import coverage_label, infrastructure_label, scanner_summary, verdict_label
from app.worker.registry import as_worker
from app.worker.signatures import record_coverage_versions

ACTIVE_FINDING = ("low", "medium", "high", "critical")
TRANSITIONS = {
    "submitted": {"validating", "failed", "cancelled"},
    "validating": {"queued", "analysing", "blocked_by_security_control", "failed", "cancelled"},
    "queued": {"preparing_sandbox", "cancelled", "failed", "blocked_by_security_control"},
    "preparing_sandbox": {"analysing", "failed", "blocked_by_security_control"},
    "analysing": {"processing_findings", "failed"},
    "processing_findings": {"generating_report", "failed"},
    "generating_report": {"restoring_sandbox", "completed", "failed"},
    "restoring_sandbox": {"completed", "failed"},
    "completed": set(),
    "failed": set(),
    "cancelled": set(),
    "blocked_by_security_control": set(),
}


class KeyRing:
    def __init__(self, settings: Settings):
        self.audit = load_or_create_key(settings, "sentinel_audit_key", "audit.key")
        self.report = load_or_create_key(settings, "sentinel_report_key", "report.key")
        self.baseline = load_or_create_key(settings, "sentinel_baseline_key", "baseline.key")
        self.fingerprint = load_or_create_key(settings, "sentinel_fingerprint_key", "fingerprint.key")


def keyring(settings: Settings | None = None) -> KeyRing:
    return KeyRing(settings or get_settings())


def allocate(session: Session, name: str, prefix: str, width: int = 4) -> str:
    statement = select(Counter).where(Counter.name == name)
    bind = session.get_bind()
    if bind is not None and bind.dialect.name != "sqlite":
        statement = statement.with_for_update()
    row = session.scalar(statement)
    if row is None:
        row = Counter(name=name, value=0)
        session.add(row)
        session.flush()
    row.value += 1
    session.flush()
    return f"{prefix}-{row.value:0{width}d}"


def record_audit(session: Session, keys: KeyRing, actor: str, action: str, resource: str, outcome: str, detail: dict | None = None) -> AuditEvent:
    safe_detail = _scrub(detail or {})
    previous = session.scalar(select(AuditEvent).order_by(AuditEvent.id.desc()).limit(1))
    prev_mac = previous.mac if previous else GENESIS
    public_id = allocate(session, "audit", "AUD", 6)
    created = datetime.now(timezone.utc).isoformat()
    stored_resource = resource[:240]
    body = event_body(public_id, created, actor, action, stored_resource, outcome, safe_detail)
    event = AuditEvent(
        public_id=public_id,
        actor=actor,
        action=action,
        resource=stored_resource,
        outcome=outcome,
        detail=safe_detail,
        prev_mac=prev_mac,
        mac=seal(prev_mac, body, keys.audit),
        authenticated_at=created,
        created_at=datetime.now(timezone.utc),
    )
    session.add(event)
    session.flush()
    return event


def refresh_checkpoint(session: Session, keys: KeyRing | None = None) -> None:
    keys = keys or keyring()
    chain = verify_chain(_chain(session), keys.audit)
    if not chain.get("valid"):
        return
    write_checkpoint(get_settings().data_dir / "audit" / "checkpoint.json", chain["checked"], chain["head"], keys.audit)


def _scrub(value):
    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, dict):
        return {str(key): _scrub(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_scrub(item) for item in value]
    if isinstance(value, (int, float, bool)) or value is None:
        return value
    return redact_text(str(value))


def verify_audit(session: Session, keys: KeyRing) -> dict:
    chain = verify_chain(_chain(session), keys.audit)
    checkpoint = verify_checkpoint(get_settings().data_dir / "audit" / "checkpoint.json", chain, keys.audit)
    return {"chain": chain, "checkpoint": checkpoint, "valid": bool(chain.get("valid") and checkpoint.get("valid"))}


def _chain(session: Session) -> list[tuple[dict, str]]:
    entries = []
    for event in session.scalars(select(AuditEvent).order_by(AuditEvent.id)).all():
        body = event_body(
            event.public_id,
            event.authenticated_at,
            event.actor,
            event.action,
            event.resource,
            event.outcome,
            event.detail or {},
        )
        entries.append((body, event.mac))
    return entries


def move(investigation: Investigation, state: str) -> None:
    if state not in TRANSITIONS.get(investigation.state, set()):
        raise ValueError(f"Cannot move {investigation.public_id} from {investigation.state} to {state}")
    investigation.state = state
    investigation.updated_at = utcnow()


def settings_document(session: Session) -> dict:
    row = session.get(PlatformSetting, 1)
    if row is None:
        row = PlatformSetting(id=1, document=_default_settings())
        session.add(row)
        session.flush()
    return row.document


def save_settings(session: Session, document: dict) -> dict:
    current = settings_document(session)
    merged = {**current, **document}
    if "risk_policy" in document:
        RiskPolicy(**{key: value for key, value in document["risk_policy"].items() if key in RiskPolicy.__dataclass_fields__})
        merged["risk_policy"] = document["risk_policy"]
    row = session.get(PlatformSetting, 1)
    assert row is not None
    row.document = merged
    row.updated_at = utcnow()
    return merged


def _default_settings() -> dict:
    return {
        "risk_policy": RiskPolicy().as_dict(),
        "retention_days": 365,
        "scanner_timeout_seconds": 60,
        "ai_enabled": True,
        "disabled_correlation_rules": [],
    }


def _policy(document: dict) -> RiskPolicy:
    raw = document.get("risk_policy") or {}
    fields = {key: raw[key] for key in RiskPolicy.__dataclass_fields__ if key in raw}
    try:
        return RiskPolicy(**fields)
    except TypeError:
        return RiskPolicy()


def ensure_admin(session: Session, settings: Settings) -> None:
    if session.scalar(select(func.count()).select_from(User)):
        return
    if not settings.admin_username or not settings.admin_password:
        return
    if len(settings.admin_password) < 12:
        raise RuntimeError("The administrator password must be at least 12 characters")
    session.add(
        User(
            username=settings.admin_username,
            password_hash=hash_password(settings.admin_password),
            role="administrator",
        )
    )
    session.commit()


def create_user(session: Session, username: str, password: str, role: str) -> User:
    if role not in {"administrator", "analyst", "viewer"}:
        raise ValueError("Unknown role")
    if len(password) < 12:
        raise ValueError("Password must be at least 12 characters")
    if session.scalar(select(User).where(User.username == username)):
        raise ValueError("Username already exists")
    user = User(username=username, password_hash=hash_password(password), role=role)
    session.add(user)
    session.flush()
    return user


def safe_filename(name: str) -> str:
    if not name or any(char in name for char in "\\/\x00") or ".." in Path(name).parts or name.startswith(".."):
        raise ValueError("Filename is not allowed")
    base = Path(name).name
    if not base or base in {".", ".."}:
        raise ValueError("Filename is not allowed")
    return base[:180]


def store_bytes(settings: Settings, content: bytes) -> tuple[Path, str]:
    digest = hashlib.sha256(content).hexdigest()
    folder = settings.data_dir / "evidence" / secrets.token_hex(16)
    folder.mkdir(parents=True, exist_ok=False)
    target = folder / "original.bin"
    target.write_bytes(content)
    return target, digest


def run_synthetic(session: Session, user: User, keys: KeyRing, settings: Settings, worker, fresh: bool = False) -> Investigation:
    content = labelled_fixture_bytes()
    assert_approved_sample(content, settings)
    return submit_sandbox(
        session,
        user,
        keys,
        settings,
        worker,
        content,
        LABELLED_FIXTURE_NAME,
        fresh=fresh,
        origin="synthetic",
        title="Practice scan",
        source="synthetic",
    )


def submit_demo_fixture(session, user, keys, settings, worker, fresh: bool = False) -> Investigation:
    content = demo_fixture_bytes()
    assert_approved_sample(content, settings)
    return submit_sandbox(session, user, keys, settings, worker, content, DEMO_FIXTURE_NAME, fresh=fresh)


def submit_url(session, user, keys, settings, url: str, worker=None, fresh: bool = False) -> Investigation:
    from app.acquisition.reputation import assess_url

    reputation = assess_url(url, settings)
    if not reputation.allowed:
        raise SampleRejected(reputation.reason)
    worker = as_worker(worker, settings)
    investigation = Investigation(
        public_id=allocate(session, "investigation", "INV"),
        state="submitted",
        origin="url",
        sandbox_required=True,
        title="localhost fixture URL",
        submitted_by_id=user.id,
    )
    session.add(investigation)
    session.flush()
    record_audit(session, keys, user.username, "investigation.submit", investigation.public_id, "recorded", {"origin": "url", "reputation": reputation.as_dict()})
    move(investigation, "validating")
    if investigations_blocked(settings.data_dir, settings.environment):
        recovery = read_recovery_state(settings.data_dir)
        investigation.block_reason = "Analysis blocked until crash recovery verifies cleanup and isolation: " + str(recovery.get("reason") or "recovery required")
        investigation.malware_verdict = "inconclusive"
        investigation.malware_verdict_detail = "Isolation failure before analysis. The malware verdict is inconclusive."
        investigation.infrastructure_status = "critical"
        investigation.infrastructure_detail = "Crash recovery has not verified cleanup and isolation."
        move(investigation, "blocked_by_security_control")
        record_audit(session, keys, user.username, "investigation.block", investigation.public_id, "blocked", {"recovery": recovery.get("reason")})
        return investigation
    preflight = worker.preflight()
    session.add(
        SandboxRun(
            investigation_id=investigation.id,
            phase="preflight",
            passed=preflight.passed,
            controls=[item.as_dict() for item in preflight.controls],
            detail="Mandatory isolation checks completed" if preflight.passed else "One or more mandatory isolation checks failed",
        )
    )
    record_audit(session, keys, user.username, "sandbox.preflight", investigation.public_id, "passed" if preflight.passed else "blocked", preflight.as_dict())
    if not preflight.passed:
        failed = [item.name for item in preflight.controls if item.mandatory and item.status != "pass"]
        investigation.block_reason = "Analysis blocked. Mandatory sandbox controls did not pass: " + ", ".join(failed)
        investigation.malware_verdict = "inconclusive"
        investigation.malware_verdict_detail = "Isolation failure before analysis. The malware verdict is inconclusive."
        investigation.infrastructure_status = "critical"
        investigation.infrastructure_detail = "A mandatory isolation check failed before analysis."
        move(investigation, "blocked_by_security_control")
        record_audit(session, keys, user.username, "investigation.block", investigation.public_id, "blocked", {"controls": failed})
        return investigation
    move(investigation, "queued")
    session.add(Job(kind="url_acquisition", payload={"investigation_id": investigation.id, "url": url, "fresh": fresh}, status="queued"))
    _ = fresh
    return investigation


def process_url_job(session, job: Job, keys: KeyRing, settings: Settings, worker) -> None:
    from app.acquisition.fetch import fetch_approved_fixture

    investigation = session.get(Investigation, job.payload["investigation_id"])
    if investigation is None or investigation.state in {"cancelled", "blocked_by_security_control", "completed"}:
        job.status = "done"
        job.finished_at = utcnow()
        return
    if investigations_blocked(settings.data_dir, settings.environment):
        job.status = "queued"
        job.started_at = None
        return
    url = str((job.payload or {}).get("url") or "")
    staging = settings.data_dir / "sandbox" / "acquisition" / investigation.public_id
    try:
        reject_external_url(url, settings)
        content, filename, content_type = fetch_approved_fixture(url, settings)
        staging.mkdir(parents=True, exist_ok=True)
        sample_path = staging / "sample.bin"
        sample_path.write_bytes(content)
        digest = hashlib.sha256(content).hexdigest()
        evidence = EvidenceItem(
            public_id=allocate(session, "evidence", "EVD"),
            investigation_id=investigation.id,
            original_filename=safe_filename(filename),
            stored_name=investigation.public_id,
            sha256=digest,
            size=len(content),
            file_type=Path(filename).suffix.lstrip("."),
            source="url",
            submitted_by_id=investigation.submitted_by_id,
        )
        session.add(evidence)
        session.flush()
        record_audit(session, keys, "worker", "url.acquire", investigation.public_id, "recorded", {"sha256": digest, "size": len(content), "content_type": content_type, "control_plane_download": False})
        process_sandbox_job(session, job, keys, settings, worker)
    except SampleRejected as exc:
        investigation.malware_verdict = "inconclusive"
        investigation.malware_verdict_detail = "URL reputation or local fixture fetch failed before a sample existed."
        _fail(session, investigation, keys, str(exc))
        job.status = "failed"
        job.error = str(exc)
        job.finished_at = utcnow()
    finally:
        if job.status != "queued":
            _cleanup_acquisition_staging(staging)


def submit_sandbox(
    session,
    user,
    keys,
    settings,
    worker,
    content: bytes,
    filename: str,
    fresh: bool = False,
    origin: str = "real",
    title: str | None = None,
    source: str = "upload",
) -> Investigation:
    worker = as_worker(worker, settings)
    filename = safe_filename(filename)
    assert_approved_sample(content, settings)
    digest = hashlib.sha256(content).hexdigest()
    existing = session.scalar(
        select(Investigation)
        .join(EvidenceItem, EvidenceItem.investigation_id == Investigation.id)
        .where(
            EvidenceItem.sha256 == digest,
            Investigation.origin == origin,
            Investigation.sandbox_required.is_(True),
            Investigation.state.notin_(["failed", "cancelled", "blocked_by_security_control"]),
        )
        .order_by(Investigation.id.desc())
    )
    if existing is not None and not fresh:
        existing.reused = True
        return existing
    investigation = Investigation(
        public_id=allocate(session, "investigation", "INV"),
        state="submitted",
        origin=origin,
        sandbox_required=True,
        title=title or filename,
        submitted_by_id=user.id,
    )
    session.add(investigation)
    session.flush()
    move(investigation, "validating")
    if investigations_blocked(settings.data_dir, settings.environment):
        recovery = read_recovery_state(settings.data_dir)
        investigation.block_reason = "Analysis blocked until crash recovery verifies cleanup and isolation: " + str(recovery.get("reason") or "recovery required")
        investigation.malware_verdict = "inconclusive"
        investigation.malware_verdict_detail = "Isolation failure before analysis. The malware verdict is inconclusive."
        investigation.infrastructure_status = "critical"
        investigation.infrastructure_detail = "Crash recovery has not verified cleanup and isolation."
        move(investigation, "blocked_by_security_control")
        record_audit(session, keys, user.username, "investigation.block", investigation.public_id, "blocked", {"recovery": recovery.get("reason")})
        return investigation
    target, digest = store_bytes(settings, content)
    evidence = EvidenceItem(
        public_id=allocate(session, "evidence", "EVD"),
        investigation_id=investigation.id,
        original_filename=filename,
        stored_name=target.parent.name,
        sha256=digest,
        size=len(content),
        file_type=Path(filename).suffix.lstrip("."),
        source=source,
        submitted_by_id=user.id,
    )
    session.add(evidence)
    session.flush()
    preflight = worker.preflight()
    session.add(
        SandboxRun(
            investigation_id=investigation.id,
            phase="preflight",
            passed=preflight.passed,
            controls=[item.as_dict() for item in preflight.controls],
            detail="Mandatory isolation checks completed" if preflight.passed else "One or more mandatory isolation checks failed",
        )
    )
    record_audit(session, keys, user.username, "sandbox.preflight", investigation.public_id, "passed" if preflight.passed else "blocked", preflight.as_dict())
    if not preflight.passed:
        failed = [item.name for item in preflight.controls if item.mandatory and item.status != "pass"]
        investigation.block_reason = "Analysis blocked. Mandatory sandbox controls did not pass: " + ", ".join(failed)
        investigation.malware_verdict = "inconclusive"
        investigation.malware_verdict_detail = "Isolation failure before analysis. The malware verdict is inconclusive."
        investigation.infrastructure_status = "critical"
        investigation.infrastructure_detail = "A mandatory isolation check failed before analysis."
        move(investigation, "blocked_by_security_control")
        record_audit(session, keys, user.username, "investigation.block", investigation.public_id, "blocked", {"controls": failed})
        return investigation
    move(investigation, "queued")
    session.add(Job(kind="sandbox_analysis", payload={"investigation_id": investigation.id}, status="queued"))
    return investigation


def process_sandbox_job(session, job: Job, keys: KeyRing, settings: Settings, worker) -> None:
    worker = as_worker(worker, settings)
    investigation = session.get(Investigation, job.payload["investigation_id"])
    if investigation is None or investigation.state in {"cancelled", "blocked_by_security_control", "completed"}:
        job.status = "done"
        job.finished_at = utcnow()
        return
    if investigations_blocked(settings.data_dir, settings.environment):
        job.status = "queued"
        job.started_at = None
        return
    evidence = session.scalar(select(EvidenceItem).where(EvidenceItem.investigation_id == investigation.id))
    if evidence is None:
        _fail(session, investigation, keys, "Evidence record is missing")
        job.status = "failed"
        job.finished_at = utcnow()
        return
    iso_path = settings.data_dir / "sandbox" / "inbox" / f"{investigation.public_id}.iso"
    try:
        source = _evidence_path(settings, evidence)
        content = source.read_bytes()
        if synthetic_only_enabled(settings):
            try:
                assert_approved_sample(content, settings)
            except SampleRejected as exc:
                _fail(session, investigation, keys, str(exc))
                job.status = "failed"
                job.error = str(exc)
                job.finished_at = utcnow()
                record_audit(session, keys, "sandbox", "investigation.reject", investigation.public_id, "rejected", {"reason": "synthetic-only"})
                return
        move(investigation, "preparing_sandbox")
        preflight = worker.preflight()
        if not preflight.passed:
            investigation.block_reason = "Sandbox preflight failed before analysis started"
            investigation.malware_verdict = "inconclusive"
            investigation.malware_verdict_detail = "Isolation failure before analysis. The malware verdict is inconclusive."
            investigation.infrastructure_status = "critical"
            investigation.infrastructure_detail = "A mandatory isolation check failed before analysis."
            move(investigation, "blocked_by_security_control")
            job.status = "done"
            job.finished_at = utcnow()
            return
        iso_path.parent.mkdir(parents=True, exist_ok=True)
        iso_path.write_bytes(worker.build_iso(evidence.original_filename, content))
        move(investigation, "analysing")
        ok, detail, payload = worker.analyse(iso_path, evidence.sha256)
        session.add(SandboxRun(investigation_id=investigation.id, phase="analyse", passed=ok, controls=[], detail=detail))
        if payload:
            document = validate_export(payload)
            if document.evidence_sha256 != evidence.sha256:
                _fail(session, investigation, keys, "Sandbox export hash does not match the original evidence")
                job.status = "failed"
                job.finished_at = utcnow()
                _record_failed_sandbox_recovery(investigation, worker)
                return
            drafts = [
                FindingDraft(
                    scanner_name=item.scanner_name,
                    scanner_version=item.scanner_version,
                    rule_id=item.rule_id,
                    category=item.category,
                    title=item.title,
                    description=item.description,
                    severity=item.severity,
                    confidence=item.confidence,
                    affected_file=item.affected_file,
                    line_number=item.line_number,
                    evidence=item.evidence,
                    impact=item.impact,
                    remediation=item.remediation,
                    intel_refs=list(item.intel_refs or []),
                )
                for item in document.findings
            ]
            scanner_rows = [item.model_dump() for item in document.scanners]
            coverage, coverage_detail = _coverage_from_export(scanner_rows)
            if document.behaviour is not None:
                coverage_detail["behaviour"] = document.behaviour.model_dump()
            _persist_analysis(session, investigation, evidence, drafts, [], coverage, coverage_detail, keys, settings, sandbox_text=detail)
        if not ok:
            if investigation.state not in {"failed", "blocked_by_security_control", "completed"}:
                _fail(session, investigation, keys, detail)
            job.status = "failed"
            job.error = detail
            job.finished_at = utcnow()
            _record_failed_sandbox_recovery(investigation, worker)
            return
        move(investigation, "restoring_sandbox")
        restored, restore_detail = worker.restore()
        investigation.sandbox_restored = restored
        if not restored:
            worker.recover()
            recovery = read_recovery_state(settings.data_dir)
            status, detail_text = infrastructure_status_for(
                sandbox_required=True,
                restored=False,
                recovery_blocked=bool(recovery.get("blocked")),
                cleanup_ok=True,
            )
            investigation.infrastructure_status = status
            investigation.infrastructure_detail = detail_text
            _rewrite_reports(session, investigation, evidence, keys, settings, detail)
            if investigation.malware_verdict and investigation.evidence_verified and investigation.report_verified:
                investigation.block_reason = redact_text(restore_detail)[:500]
                move(investigation, "completed")
                investigation.completed_at = utcnow()
                job.status = "done"
                job.finished_at = utcnow()
                record_audit(session, keys, "sandbox", "investigation.complete", investigation.public_id, "completed", {"restore": "failed", "infrastructure_status": "critical"})
                return
            _fail(session, investigation, keys, restore_detail)
            job.status = "failed"
            job.finished_at = utcnow()
            return
        if not investigation.evidence_verified or not investigation.report_verified:
            _fail(session, investigation, keys, "Evidence or report verification failed")
            job.status = "failed"
            job.finished_at = utcnow()
            return
        recovery = read_recovery_state(settings.data_dir)
        status, detail_text = infrastructure_status_for(
            sandbox_required=True,
            restored=True,
            recovery_blocked=bool(recovery.get("blocked")),
        )
        investigation.infrastructure_status = status
        investigation.infrastructure_detail = detail_text
        _rewrite_reports(session, investigation, evidence, keys, settings, detail)
        move(investigation, "completed")
        investigation.completed_at = utcnow()
        job.status = "done"
        job.finished_at = utcnow()
        record_audit(session, keys, "sandbox", "investigation.complete", investigation.public_id, "completed", {})
    except Exception as exc:
        reason = redact_text(str(exc) or exc.__class__.__name__)[:500]
        _fail(session, investigation, keys, reason)
        job.status = "failed"
        job.error = reason
        job.finished_at = utcnow()
        _record_failed_sandbox_recovery(investigation, worker)
    finally:
        _cleanup_transfer_media(iso_path)


def _persist_analysis(session, investigation, evidence, drafts, executions, status, detail, keys, settings, sandbox_text: str) -> None:
    move(investigation, "processing_findings")
    drafts = dedupe(drafts)
    for draft in drafts:
        draft.reference_id = allocate(session, "finding", "FND")
    enabled = set(settings_document(session).get("disabled_correlation_rules") or [])
    rule_filter = None if not enabled else {rule for rule in ("CRED-NET-001", "EXEC-REF-001", "SECRET-MULTI-001", "SIGNATURE-PLUS-001", "BEHAV-STATIC-001", "BEHAV-OBS-001") if rule not in enabled}
    correlations = correlate(drafts, rule_filter)
    behaviour = (detail or {}).get("behaviour")
    techniques = map_findings(drafts, behaviour)
    local_intel = match_local_intelligence(session, investigation.id, drafts)
    intel_matches = int(local_intel.get("match_count") or 0)
    risk = assess(drafts, correlations, intel_matches, status, _policy(settings_document(session)))
    for draft in drafts:
        session.add(
            Finding(
                public_id=draft.reference_id,
                investigation_id=investigation.id,
                evidence_id=evidence.id,
                scanner_name=draft.scanner_name,
                scanner_version=draft.scanner_version,
                rule_id=draft.rule_id,
                category=draft.category,
                title=draft.title,
                description=draft.description,
                severity=draft.severity,
                confidence=draft.confidence,
                affected_file=draft.affected_file,
                line_number=draft.line_number,
                byte_offset=draft.byte_offset,
                evidence_excerpt=draft.evidence,
                impact=draft.impact,
                remediation=draft.remediation,
                intel_refs=draft.intel_refs,
                status=draft.status,
                fingerprint=draft.fingerprint,
                duplicate_of=draft.duplicate_of,
            )
        )
    for hit in correlations:
        session.add(
            Correlation(
                investigation_id=investigation.id,
                rule_id=hit.rule_id,
                title=hit.title,
                severity=hit.severity,
                finding_ids=hit.finding_ids,
                explanation=hit.explanation,
            )
        )
    investigation.risk_score = risk.score
    investigation.risk_band = risk.band
    investigation.risk_explanation = risk.explanation
    investigation.coverage_status = status
    investigation.coverage_detail = detail | {
        "attack": techniques,
        "attack_notes": unmapped_notes(drafts, behaviour),
        "local_intel": local_intel,
    }
    finding_rows = [
        {
            "scanner_name": item.scanner_name,
            "severity": item.severity,
            "confidence": item.confidence,
            "title": item.title,
        }
        for item in drafts
        if item.status != "duplicate"
    ]
    verdict, verdict_detail = assess_malware_verdict(
        finding_rows,
        (detail or {}).get("scanners") or [],
        status,
        analysis_completed=True,
        sandbox_required=investigation.sandbox_required,
    )
    investigation.malware_verdict = verdict
    investigation.malware_verdict_detail = verdict_detail
    if not investigation.sandbox_required:
        infra_status, infra_detail = infrastructure_status_for(sandbox_required=False, restored=None, recovery_blocked=False)
        investigation.infrastructure_status = infra_status
        investigation.infrastructure_detail = infra_detail
    else:
        investigation.infrastructure_status = "unknown"
        investigation.infrastructure_detail = "Snapshot restore has not finished yet."
    if investigation.sandbox_required:
        record_coverage_versions(settings.data_dir, (detail or {}).get("scanners") or [])
    move(investigation, "generating_report")
    current_hash = hashlib.sha256(_evidence_path(settings, evidence).read_bytes()).hexdigest()
    investigation.evidence_verified = current_hash == evidence.sha256
    evidence.integrity_status = "verified" if investigation.evidence_verified else "mismatch"
    report_text, signature = _write_reports(session, investigation, evidence, drafts, correlations, techniques, risk, sandbox_text, keys, settings)
    investigation.report_verified = bool(report_text and signature)
    if investigation.sandbox_required:
        return
    if investigation.evidence_verified and investigation.report_verified:
        move(investigation, "completed")
        investigation.completed_at = utcnow()
        record_audit(session, keys, "system", "investigation.complete", investigation.public_id, "completed", {"origin": investigation.origin})
    else:
        _fail(session, investigation, keys, "Evidence verification or report validation failed")


def _restoration_text(investigation) -> str:
    if not investigation.sandbox_required:
        return "Not applicable. This investigation did not use the sandbox."
    if investigation.sandbox_restored is True:
        return "Snapshot restored."
    if investigation.sandbox_restored is False:
        return "Snapshot restore failed. The malware verdict was kept."
    return "Snapshot restore has not finished yet."


def _rewrite_reports(session, investigation, evidence, keys, settings, sandbox_text: str) -> None:
    findings = session.scalars(select(Finding).where(Finding.investigation_id == investigation.id).order_by(Finding.id)).all()
    drafts = [
        FindingDraft(
            scanner_name=item.scanner_name,
            scanner_version=item.scanner_version,
            rule_id=item.rule_id,
            category=item.category,
            title=item.title,
            description=item.description,
            severity=item.severity,
            confidence=item.confidence,
            affected_file=item.affected_file,
            line_number=item.line_number,
            evidence=item.evidence_excerpt or "",
            impact=item.impact or "",
            remediation=item.remediation or "",
            status=item.status,
            reference_id=item.public_id,
        )
        for item in findings
    ]
    correlations = session.scalars(select(Correlation).where(Correlation.investigation_id == investigation.id)).all()
    techniques = (investigation.coverage_detail or {}).get("attack") or []
    risk = type("Risk", (), {"score": investigation.risk_score or 0, "band": investigation.risk_band or "informational", "explanation": investigation.risk_explanation or ""})()
    report_text, signature = _write_reports(session, investigation, evidence, drafts, correlations, techniques, risk, sandbox_text, keys, settings, replace_existing=True)
    investigation.report_verified = bool(report_text and signature)


def _write_reports(session, investigation, evidence, drafts, correlations, techniques, risk, sandbox_text, keys, settings, replace_existing: bool = False) -> tuple[str, str]:
    visible = [item for item in drafts if item.status != "duplicate"]
    report = ReportInput(
        investigation_id=investigation.public_id,
        evidence_id=evidence.public_id,
        analysed_at=datetime.now(timezone.utc).isoformat(),
        duration="recorded with the investigation",
        filename=evidence.original_filename,
        sha256=evidence.sha256,
        metadata=f"size={evidence.size} type={evidence.file_type} source={evidence.source}",
        sandbox=sandbox_text,
        scanners=_report_scanners(investigation, drafts),
        versions=_report_versions(investigation, drafts),
        coverage=_report_coverage(investigation),
        summary=risk.explanation,
        findings=[f"{item.reference_id} {item.severity} {item.title}" for item in visible] or ["No findings."],
        evidence_lines=[f"{item.reference_id} line {item.line_number}: {item.evidence}" for item in visible if item.evidence],
        severity_lines=[f"{item.reference_id} {item.severity}/{item.confidence} {item.rule_id}" for item in visible],
        iocs=[ref for item in visible for ref in item.intel_refs],
        attack=[f"{item['technique_id']} {item['name']} ({item['tactic']}) confidence={item['confidence']}" for item in techniques] or ["No mapped technique."],
        dependencies=["Not part of this file investigation."],
        correlations=[hit.explanation for hit in correlations] or ["No correlation rule matched."],
        risk=f"{risk.score} {risk.band}. {risk.explanation}",
        remediation=sorted({item.remediation for item in visible if item.remediation}) or ["Review the file manually."],
        integrity="verified" if investigation.evidence_verified else "failed",
        limitations=[
            "Static analysis reads the file. Dynamic checks, when recorded, run only inside the offline analysis VM.",
            "The Windows host does not execute submitted samples.",
            "Virtual disks still store sample bytes on this PC while a job runs.",
            "A missing finding is not a clean bill of health.",
            f"Coverage status: {investigation.coverage_status}.",
        ],
        restoration=_restoration_text(investigation),
        origin=investigation.origin,
        malware_verdict=f"{verdict_label(investigation.malware_verdict)}. {investigation.malware_verdict_detail or ''}".strip(),
        analysis_coverage=f"{coverage_label(investigation.coverage_status)}. Score remains supporting detail and is not a malware verdict.",
        infrastructure_status=f"{infrastructure_label(investigation.infrastructure_status)}. {investigation.infrastructure_detail or ''}".strip(),
    )
    if investigation.origin == "synthetic":
        report.extra_limitations.append("Synthetic demonstration. Excluded from Command Centre totals unless the filter is enabled.")
    text, signature = build_txt(report, keys.report)
    folder = settings.data_dir / "reports" / investigation.public_id
    folder.mkdir(parents=True, exist_ok=True)
    formats = {"txt": text.encode(), "json": _report_json(investigation, evidence, visible, correlations, techniques, risk).encode(), "html": build_html(text).encode(), "pdf": build_pdf(text)}
    existing = {}
    if replace_existing:
        existing = {row.fmt: row for row in session.scalars(select(Report).where(Report.investigation_id == investigation.id)).all()}
    for fmt, payload in formats.items():
        target = folder / f"report.{fmt}"
        target.write_bytes(payload)
        digest = hashlib.sha256(payload).hexdigest()
        current = existing.get(fmt)
        if current is not None:
            current.sha256 = digest
            current.mac = signature
            current.stored_path = str(target)
            continue
        session.add(
            Report(
                public_id=allocate(session, "report", "RPT"),
                investigation_id=investigation.id,
                fmt=fmt,
                sha256=digest,
                mac=signature,
                stored_path=str(target),
            )
        )
    _ = sha256_text
    return text, signature


def _report_json(investigation, evidence, findings, correlations, techniques, risk) -> str:
    return json.dumps(
        {
            "investigation": investigation.public_id,
            "evidence": evidence.public_id,
            "sha256": evidence.sha256,
            "origin": investigation.origin,
            "risk": {"score": risk.score, "band": risk.band, "explanation": risk.explanation},
            "malware_verdict": investigation.malware_verdict,
            "analysis_coverage": investigation.coverage_status,
            "infrastructure_status": investigation.infrastructure_status,
            "findings": [
                {"id": item.reference_id, "severity": item.severity, "confidence": item.confidence, "title": item.title, "evidence": item.evidence}
                for item in findings
            ],
            "correlations": [hit.explanation for hit in correlations],
            "attack": techniques,
            "behaviour": (investigation.coverage_detail or {}).get("behaviour"),
            "limitations": [
                "Absence of findings is not proof that a file is safe.",
                "Dynamic checks run only inside the offline analysis VM.",
                "The Windows host does not execute submitted samples.",
                "Virtual disks still store sample bytes on this PC while a job runs.",
            ],
        },
        indent=2,
    )


def _coverage_from_export(scanners: list[dict]) -> tuple[str, dict]:
    if not scanners:
        return "reduced", {"source": "sandbox-export", "scanners": [], "note": "The guest export did not include per-scanner status."}
    unavailable = [item["name"] for item in scanners if item.get("status") == "unavailable" or item.get("available") is False]
    failed = [item["name"] for item in scanners if item.get("status") in {"failed", "timed_out"}]
    skipped = [
        item["name"]
        for item in scanners
        if item.get("status") == "skipped" and item.get("name") != "sentinel-dynamic"
    ]
    degraded = [
        item["name"]
        for item in scanners
        if item.get("status") == "completed" and item.get("error")
    ]
    builtin_failed = [name for name in failed if str(name).startswith("sentinel-")]
    required_failed = [name for name in failed if name in {"yara", "clamscan"}]
    dynamic = next((item for item in scanners if item.get("name") == "sentinel-dynamic"), None)
    static_only = bool(
        dynamic
        and dynamic.get("status") == "skipped"
        and "static-only" in str(dynamic.get("error") or "").lower()
    )
    dynamic_incomplete = (
        dynamic is None or dynamic.get("status") != "completed" or dynamic.get("executed") is False
    ) and not static_only
    if builtin_failed or required_failed or dynamic_incomplete:
        status = "incomplete"
    elif unavailable or failed or skipped or degraded:
        status = "reduced"
    else:
        status = "complete"
    return status, {
        "source": "sandbox-export",
        "scanners": scanners,
        "unavailable": unavailable,
        "failed": failed,
        "skipped": skipped,
        "degraded": degraded,
    }


def _report_scanners(investigation, drafts) -> list[str]:
    rows = (investigation.coverage_detail or {}).get("scanners") or []
    if rows:
        return [scanner_summary(item) for item in rows]
    return sorted({item.scanner_name for item in drafts}) or ["none"]


def _report_versions(investigation, drafts) -> list[str]:
    rows = (investigation.coverage_detail or {}).get("scanners") or []
    if rows:
        return [f"{item.get('name')} {item.get('version')}" for item in rows]
    return sorted({f"{item.scanner_name} {item.scanner_version}" for item in drafts}) or ["none"]


def _report_coverage(investigation) -> str:
    rows = (investigation.coverage_detail or {}).get("scanners") or []
    if not rows:
        return investigation.coverage_status
    return f"{coverage_label(investigation.coverage_status)}. " + " ".join(scanner_summary(item) for item in rows)


def _record_failed_sandbox_recovery(investigation, worker) -> None:
    recovery = worker.recover() or {}
    blocked = bool(recovery.get("blocked"))
    investigation.sandbox_restored = not blocked
    status, detail_text = infrastructure_status_for(
        sandbox_required=True,
        restored=investigation.sandbox_restored,
        recovery_blocked=blocked,
    )
    investigation.infrastructure_status = status
    investigation.infrastructure_detail = detail_text
    if not investigation.malware_verdict:
        scanners = (investigation.coverage_detail or {}).get("scanners") or []
        verdict, verdict_detail = assess_malware_verdict(
            [],
            scanners,
            investigation.coverage_status or "not_started",
            analysis_completed=False,
            sandbox_required=True,
        )
        investigation.malware_verdict = verdict
        investigation.malware_verdict_detail = verdict_detail


def _fail(session, investigation, keys, reason: str) -> None:
    investigation.block_reason = redact_text(reason)[:500]
    if investigation.state not in {"failed", "completed", "blocked_by_security_control"}:
        try:
            move(investigation, "failed")
        except ValueError:
            investigation.state = "failed"
    record_audit(session, keys, "system", "investigation.fail", investigation.public_id, "failed", {"reason": investigation.block_reason})


def _evidence_path(settings: Settings, evidence: EvidenceItem) -> Path:
    if evidence.source == "url":
        return settings.data_dir / "sandbox" / "acquisition" / evidence.stored_name / "sample.bin"
    return settings.data_dir / "evidence" / evidence.stored_name / "original.bin"


def _cleanup_acquisition_staging(staging: Path) -> None:
    sample = staging / "sample.bin"
    try:
        if sample.exists():
            sample.unlink()
        if staging.exists() and not any(staging.iterdir()):
            staging.rmdir()
    except OSError:
        return


def _cleanup_transfer_media(iso_path: Path) -> None:
    try:
        if iso_path.exists():
            iso_path.unlink()
    except OSError:
        return
    inbox = iso_path.parent / iso_path.stem
    if inbox.is_dir():
        exported = inbox / "findings.json"
        try:
            if exported.exists():
                exported.unlink()
            if not any(inbox.iterdir()):
                inbox.rmdir()
        except OSError:
            return


def register_directory(session, user, keys, settings, raw_path: str) -> MonitoredDirectory:
    resolved = assert_monitorable(Path(raw_path), settings.data_dir)
    if session.scalar(select(MonitoredDirectory).where(MonitoredDirectory.path == str(resolved))):
        raise ValueError("Directory is already monitored")
    directory = MonitoredDirectory(
        path=str(resolved),
        policy={"exclusions": [".git", "node_modules", "__pycache__", ".venv"], "realtime": True},
        created_by_id=user.id,
    )
    session.add(directory)
    session.flush()
    record_audit(session, keys, user.username, "integrity.register", str(resolved), "recorded", {})
    return directory


def create_baseline(session, user, keys, directory: MonitoredDirectory, approve: bool) -> Baseline:
    observations, errors = scan_directory(Path(directory.path), directory.policy.get("exclusions", []))
    records = manifest_records(observations)
    version = (session.scalar(select(func.max(Baseline.version)).where(Baseline.directory_id == directory.id)) or 0) + 1
    baseline = Baseline(
        directory_id=directory.id,
        version=version,
        manifest_hmac=sign_manifest(records, keys.baseline),
        approved=approve,
        approved_by_id=user.id if approve else None,
        created_by_id=user.id,
        file_count=len(records),
    )
    session.add(baseline)
    session.flush()
    for item in observations:
        session.add(_baseline_file(baseline.id, item))
        if item.kind == "regular" and item.sha256:
            _snapshot(get_settings(), Path(directory.path) / item.relative_path, item.sha256)
    directory.last_error = "; ".join(errors)[:500] if errors else None
    directory.last_scan_at = utcnow()
    record_audit(session, keys, user.username, "baseline.create", f"{directory.path}#v{version}", "approved" if approve else "proposed", {"files": len(records)})
    return baseline


def approve_baseline(session, user, keys, baseline: Baseline) -> None:
    records = _records_from_baseline(session, baseline)
    if not verify_manifest(records, baseline.manifest_hmac, keys.baseline):
        raise ValueError("Baseline manifest authentication failed")
    baseline.approved = True
    baseline.approved_by_id = user.id
    record_audit(session, keys, user.username, "baseline.approve", str(baseline.id), "approved", {"version": baseline.version})


def scan_monitored(session, user, keys, directory: MonitoredDirectory) -> list[IntegrityEvent]:
    if directory.paused:
        raise ValueError("Monitoring is paused")
    baseline = session.scalar(
        select(Baseline).where(Baseline.directory_id == directory.id, Baseline.approved.is_(True)).order_by(Baseline.version.desc()).limit(1)
    )
    if baseline is None:
        raise ValueError("An approved baseline is required before comparison")
    records = _records_from_baseline(session, baseline)
    if not verify_manifest(records, baseline.manifest_hmac, keys.baseline):
        directory.last_error = "Baseline authentication failed"
        record_audit(session, keys, user.username if user else "monitor", "baseline.tamper", directory.path, "failed", {})
        raise ValueError("Baseline authentication failed. The stored manifest does not match its files.")
    current, errors = scan_directory(Path(directory.path), directory.policy.get("exclusions", []))
    previous = [_observation_from_row(row) for row in session.scalars(select(BaselineFile).where(BaselineFile.baseline_id == baseline.id)).all()]
    events = []
    for change in diff_observations(previous, current):
        if change.kind == "unchanged":
            continue
        diff_text = _diff_for(directory, change) if change.kind == "modified" else None
        event = IntegrityEvent(
            public_id=allocate(session, "integrity", "FIM"),
            directory_id=directory.id,
            baseline_id=baseline.id,
            kind=change.kind,
            path=change.path,
            old_hash=change.old_hash,
            new_hash=change.new_hash,
            detail=change.detail,
            diff_text=diff_text,
            created_at=utcnow(),
        )
        session.add(event)
        events.append(event)
    directory.last_scan_at = utcnow()
    directory.last_error = "; ".join(errors)[:500] if errors else None
    record_audit(session, keys, user.username if user else "monitor", "integrity.scan", directory.path, "recorded", {"changes": len(events)})
    return events


def _records_from_baseline(session: Session, baseline: Baseline) -> list[dict]:
    rows = session.scalars(select(BaselineFile).where(BaselineFile.baseline_id == baseline.id, BaselineFile.kind == "regular")).all()
    records = [
        {
            "created": row.created_ts,
            "file_type": row.file_type,
            "mode": row.mode,
            "modified": row.modified_ts,
            "path": row.relative_path,
            "sha256": row.sha256,
            "size": row.size,
        }
        for row in rows
    ]
    records.sort(key=lambda item: item["path"])
    return records


def _baseline_file(baseline_id: int, item: Observation) -> BaselineFile:
    return BaselineFile(
        baseline_id=baseline_id,
        relative_path=item.relative_path,
        sha256=item.sha256,
        size=item.size,
        created_ts=item.created,
        modified_ts=item.modified,
        file_type=item.file_type,
        mode=item.mode,
        kind=item.kind,
    )


def _observation_from_row(row: BaselineFile) -> Observation:
    return Observation(row.relative_path, row.sha256, row.size, row.created_ts, row.modified_ts, row.file_type, row.mode, row.kind)


def _snapshot(settings: Settings, path: Path, digest: str) -> None:
    try:
        content = path.read_bytes()
    except OSError:
        return
    if len(content) > 100_000 or b"\x00" in content:
        return
    try:
        text = content.decode("utf-8")
    except UnicodeDecodeError:
        return
    target = settings.data_dir / "snapshots" / digest
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(redact_text(text), encoding="utf-8")


def _diff_for(directory: MonitoredDirectory, change) -> str | None:
    if not change.old_hash or not change.new_hash:
        return None
    settings = get_settings()
    old = settings.data_dir / "snapshots" / change.old_hash
    if not old.exists():
        return None
    try:
        new_text = redact_text((Path(directory.path) / change.path).read_text(encoding="utf-8"))
        old_text = old.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return None
    lines = list(difflib.unified_diff(old_text.splitlines(), new_text.splitlines(), fromfile=change.old_hash[:12], tofile=change.new_hash[:12], lineterm=""))
    return "\n".join(lines[:400])


def dashboard(session: Session, include_synthetic: bool, worker) -> dict:
    worker = as_worker(worker)
    inv_ids = select(Investigation.id)
    if not include_synthetic:
        inv_ids = inv_ids.where(Investigation.origin != "synthetic")
    files = session.scalar(select(func.count()).select_from(EvidenceItem).where(EvidenceItem.investigation_id.in_(inv_ids), EvidenceItem.deletion_status == "active")) or 0
    active = session.scalar(
        select(func.count()).select_from(Finding).where(
            Finding.investigation_id.in_(inv_ids),
            Finding.status == "open",
            Finding.severity.in_(ACTIVE_FINDING),
        )
    ) or 0
    critical = session.scalar(
        select(func.count()).select_from(Finding).where(Finding.investigation_id.in_(inv_ids), Finding.severity == "critical", Finding.status == "open")
    ) or 0
    integrity = session.scalar(select(func.count()).select_from(IntegrityEvent)) or 0
    incidents = session.scalar(select(func.count()).select_from(Incident).where(Incident.status.notin_(["resolved", "false_positive"]))) or 0
    investigations = session.scalar(select(func.count()).select_from(Investigation).where(Investigation.id.in_(inv_ids))) or 0
    recent = []
    finding_rows = session.scalars(select(Finding).where(Finding.investigation_id.in_(inv_ids)).order_by(Finding.id.desc()).limit(6)).all()
    for row in finding_rows:
        investigation = session.get(Investigation, row.investigation_id)
        recent.append({"title": row.title, "reference": investigation.public_id if investigation else row.public_id, "severity": row.severity.upper(), "kind": "finding"})
    for row in session.scalars(select(IntegrityEvent).order_by(IntegrityEvent.id.desc()).limit(4)).all():
        recent.append({"title": f"File integrity {row.kind.replace('_', ' ')}", "reference": row.public_id, "severity": "MEDIUM" if row.kind != "link_escape" else "HIGH", "kind": "integrity"})
    preflight = worker.preflight()
    recovery = read_recovery_state(get_settings().data_dir)
    sandbox = preflight.as_dict()
    sandbox["recovery"] = recovery
    sandbox["worker"] = worker.describe()
    if recovery.get("blocked"):
        sandbox["passed"] = False
    latest_query = (
        select(Investigation)
        .where(Investigation.state == "completed")
        .order_by(Investigation.completed_at.desc(), Investigation.id.desc())
        .limit(1)
    )
    latest = session.scalar(latest_query)
    latest_result = None
    if latest is not None:
        _backfill_result_fields(session, latest)
        latest_result = {
            "public_id": latest.public_id,
            "malware_verdict": latest.malware_verdict,
            "malware_verdict_label": verdict_label(latest.malware_verdict),
            "coverage_status": latest.coverage_status,
            "coverage_label": coverage_label(latest.coverage_status),
            "infrastructure_status": latest.infrastructure_status,
            "infrastructure_label": infrastructure_label(latest.infrastructure_status),
            "risk_score": latest.risk_score,
            "state": latest.state,
            "behaviour": (latest.coverage_detail or {}).get("behaviour"),
        }
    return {
        "files_analysed": files,
        "active_findings": active,
        "critical_alerts": critical,
        "integrity_events": integrity,
        "open_incidents": incidents,
        "investigations": investigations,
        "include_synthetic": include_synthetic,
        "trend": _trend(session, inv_ids),
        "recent_events": recent[:8],
        "sandbox": sandbox,
        "latest_result": latest_result,
        "database_backend": __import__("app.core.database", fromlist=["database_backend"]).database_backend,
        "physical_disk_note": "Virtual disks still store sample bytes on this PC while a job runs. Defender stays enabled.",
    }


def _trend(session: Session, inv_ids) -> list[dict]:
    rows = session.scalars(select(Finding).where(Finding.investigation_id.in_(inv_ids)).order_by(Finding.detected_at.desc()).limit(2000)).all()
    buckets: dict[str, dict] = {}
    for row in rows:
        label = row.detected_at.astimezone(timezone.utc).strftime("%d %b") if row.detected_at.tzinfo else row.detected_at.strftime("%d %b")
        bucket = buckets.setdefault(label, {"label": label, "findings": 0, "critical": 0})
        bucket["findings"] += 1
        if row.severity == "critical":
            bucket["critical"] += 1
    if not buckets:
        today = datetime.now(timezone.utc).strftime("%d %b")
        return [{"label": today, "findings": 0, "critical": 0}]
    return list(buckets.values())[:14][::-1]


def investigation_detail(session: Session, public_id: str) -> dict | None:
    investigation = session.scalar(select(Investigation).where(Investigation.public_id == public_id))
    if investigation is None:
        return None
    _backfill_result_fields(session, investigation)
    evidence = session.scalar(select(EvidenceItem).where(EvidenceItem.investigation_id == investigation.id))
    findings = session.scalars(select(Finding).where(Finding.investigation_id == investigation.id).order_by(Finding.id)).all()
    correlations = session.scalars(select(Correlation).where(Correlation.investigation_id == investigation.id)).all()
    reports = session.scalars(select(Report).where(Report.investigation_id == investigation.id)).all()
    sandbox_runs = session.scalars(select(SandboxRun).where(SandboxRun.investigation_id == investigation.id).order_by(SandboxRun.id)).all()
    scanners = (investigation.coverage_detail or {}).get("scanners") or []
    ready = coverage_ready(investigation.coverage_detail, investigation.coverage_status)
    terminal = investigation.state in {"completed", "failed", "cancelled", "blocked_by_security_control"}
    return {
        "public_id": investigation.public_id,
        "state": investigation.state,
        "origin": investigation.origin,
        "sandbox_required": investigation.sandbox_required,
        "title": investigation.title,
        "risk_score": investigation.risk_score,
        "risk_band": investigation.risk_band,
        "risk_explanation": investigation.risk_explanation,
        "coverage_status": investigation.coverage_status,
        "coverage_label": coverage_label(investigation.coverage_status),
        "coverage_detail": investigation.coverage_detail,
        "coverage_ready": ready,
        "result_ready": bool(ready or investigation.state in {"failed", "cancelled", "blocked_by_security_control"}),
        "malware_verdict": investigation.malware_verdict,
        "malware_verdict_label": verdict_label(investigation.malware_verdict),
        "malware_verdict_detail": investigation.malware_verdict_detail,
        "infrastructure_status": investigation.infrastructure_status,
        "infrastructure_label": infrastructure_label(investigation.infrastructure_status),
        "infrastructure_detail": investigation.infrastructure_detail,
        "scanner_summaries": [scanner_summary(row) for row in scanners] if ready else [],
        "block_reason": investigation.block_reason,
        "evidence_verified": investigation.evidence_verified,
        "report_verified": investigation.report_verified,
        "sandbox_restored": investigation.sandbox_restored,
        "evidence": None
        if evidence is None
        else {
            "public_id": evidence.public_id,
            "filename": evidence.original_filename,
            "sha256": evidence.sha256,
            "size": evidence.size,
            "file_type": evidence.file_type,
            "integrity_status": evidence.integrity_status,
            "created_at": evidence.created_at.isoformat(),
        },
        "findings": [_finding_dict(item) for item in findings],
        "correlations": [
            {"rule_id": item.rule_id, "title": item.title, "severity": item.severity, "finding_ids": item.finding_ids, "explanation": item.explanation}
            for item in correlations
        ],
        "attack": (investigation.coverage_detail or {}).get("attack", []),
        "attack_notes": (investigation.coverage_detail or {}).get("attack_notes", []),
        "local_intel": (investigation.coverage_detail or {}).get("local_intel"),
        "behaviour": (investigation.coverage_detail or {}).get("behaviour"),
        "reports": [{"public_id": item.public_id, "format": item.fmt, "sha256": item.sha256} for item in reports],
        "sandbox_runs": [{"phase": item.phase, "passed": item.passed, "detail": item.detail, "controls": item.controls} for item in sandbox_runs],
        "limitations": [
            "Static analysis reads the file. Dynamic checks run only inside the offline analysis VM.",
            "The Windows host does not execute submitted samples.",
            "Virtual disks still store sample bytes on this PC while a job runs.",
            "A completed investigation is not a statement that the file is safe.",
        ],
    }


def _backfill_result_fields(session: Session, investigation: Investigation) -> None:
    findings = session.scalars(select(Finding).where(Finding.investigation_id == investigation.id).order_by(Finding.id)).all()
    scanners = (investigation.coverage_detail or {}).get("scanners") or []
    ready = coverage_ready(investigation.coverage_detail, investigation.coverage_status)
    terminal = investigation.state in {"completed", "failed", "cancelled", "blocked_by_security_control"}
    if not investigation.malware_verdict:
        if not ready and not terminal:
            investigation.malware_verdict = None
        else:
            finding_rows = [
                {
                    "scanner_name": item.scanner_name,
                    "severity": item.severity,
                    "confidence": item.confidence,
                    "title": item.title,
                }
                for item in findings
                if item.status != "duplicate"
            ]
            verdict, detail = assess_malware_verdict(
                finding_rows,
                scanners,
                investigation.coverage_status,
                analysis_completed=ready or investigation.state == "completed",
                sandbox_required=investigation.sandbox_required,
            )
            investigation.malware_verdict = verdict
            investigation.malware_verdict_detail = detail
    if not investigation.infrastructure_status:
        recovery = read_recovery_state(get_settings().data_dir)
        status, detail = infrastructure_status_for(
            sandbox_required=investigation.sandbox_required,
            restored=investigation.sandbox_restored,
            recovery_blocked=bool(recovery.get("blocked")) and investigation.sandbox_required,
            preflight_passed=False if investigation.state == "blocked_by_security_control" else None,
        )
        investigation.infrastructure_status = status
        investigation.infrastructure_detail = detail


def _finding_dict(item: Finding) -> dict:
    return {
        "public_id": item.public_id,
        "scanner": item.scanner_name,
        "version": item.scanner_version,
        "rule_id": item.rule_id,
        "category": item.category,
        "title": item.title,
        "description": item.description,
        "severity": item.severity,
        "confidence": item.confidence,
        "file": item.affected_file,
        "line": item.line_number,
        "evidence": item.evidence_excerpt,
        "impact": item.impact,
        "remediation": item.remediation,
        "status": item.status,
        "intel_refs": item.intel_refs,
        "duplicate_of": item.duplicate_of,
    }


def create_incident(session, user, keys, title: str, severity: str, finding_public_id: str | None, description: str) -> Incident:
    finding_ids = []
    investigation_ids = []
    evidence_ids = []
    actions = "Review the linked finding and apply the recommended remediation."
    if finding_public_id:
        finding = session.scalar(select(Finding).where(Finding.public_id == finding_public_id))
        if finding is None:
            raise ValueError("Finding was not found")
        finding_ids = [finding.public_id]
        investigation = session.get(Investigation, finding.investigation_id)
        if investigation:
            investigation_ids = [investigation.public_id]
        if finding.evidence_id:
            evidence = session.get(EvidenceItem, finding.evidence_id)
            if evidence:
                evidence_ids = [evidence.public_id]
        actions = finding.remediation or actions
        title = title or finding.title
        severity = severity or finding.severity
    incident = Incident(
        public_id=allocate(session, "incident", "INC"),
        title=title or "Untitled incident",
        description=description,
        severity=severity if severity in ACTIVE_FINDING else "medium",
        status="open",
        investigation_ids=investigation_ids,
        evidence_ids=evidence_ids,
        finding_ids=finding_ids,
        recommended_actions=actions,
        created_by_id=user.id,
    )
    session.add(incident)
    session.flush()
    record_audit(session, keys, user.username, "incident.create", incident.public_id, "recorded", {"finding_ids": finding_ids})
    return incident


def remember_supply(session, user, keys, project: Path) -> dict:
    result = scan_project(project)
    for component in result["components"]:
        row = SupplyComponent(
            project_path=str(project),
            name=component["name"],
            version=component["version"],
            ecosystem=component["ecosystem"],
            purl=component["purl"],
            manifest=component["manifest"],
        )
        session.add(row)
        session.flush()
        for vuln in result["vulnerabilities"]:
            if vuln["name"] == component["name"] and vuln["version"] == component["version"]:
                session.add(
                    SupplyVulnerability(
                        component_id=row.id,
                        vuln_id=vuln["vuln_id"],
                        severity=vuln["severity"],
                        fixed_version=vuln["fixed_version"],
                        source=vuln["source"],
                        source_timestamp=vuln["source_timestamp"],
                        synthetic=vuln["synthetic"],
                        remediation=vuln["remediation"],
                    )
                )
    record_audit(session, keys, user.username, "supply.scan", str(project), "recorded", {"components": len(result["components"])})
    return result


def import_iocs(session, user, keys, document: dict) -> int:
    count = 0
    for item in document.get("indicators", []):
        session.add(
            Ioc(
                ioc_type=str(item.get("type", "unknown"))[:32],
                value=str(item.get("value", ""))[:500],
                source=str(item.get("source", "local-import"))[:128],
                confidence=str(item.get("confidence", "low"))[:32],
                synthetic=bool(item.get("synthetic", False)),
                dataset_version=str(document.get("version", ""))[:64],
            )
        )
        count += 1
    record_audit(session, keys, user.username, "intel.import", "ioc-library", "recorded", {"count": count})
    return count
