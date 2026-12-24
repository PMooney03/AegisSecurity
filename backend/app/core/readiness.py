from __future__ import annotations

from sqlalchemy import text
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.core import database as database_module
from app.core.synthetic_mode import synthetic_only_enabled
from app.sandbox.recovery import investigations_blocked, read_recovery_state
from app.scanners.registry import host_health
from app.worker.signatures import guest_health, read_signature_status

VERIFICATION_NOTE = (
    "A recorded binary, version check, or completed scan is not detection verification. "
    "A scanner is verified only when an approved harmless fixture produced the expected detection "
    "or the expected quiet result through the Aegis Security scan path."
)
COVERAGE_NOTE = (
    "Quiet analysis with reduced coverage stays inconclusive. "
    "Missing scanners, stale ClamAV signatures, and unavailable analysis VM coverage are limitations, not a clean result."
)


def _database_ok(db: Session | None) -> bool:
    if db is None:
        return database_module.database_backend not in {"unconfigured", ""}
    try:
        db.execute(text("SELECT 1"))
        return True
    except Exception:
        return False


def _scanner_rows(settings: Settings) -> dict:
    host = []
    for item in host_health():
        host.append(
            {
                "name": item.name,
                "version": item.version,
                "available": item.available,
                "verified": False,
                "detail": item.detail,
            }
        )
    guest = []
    for item in guest_health(settings.data_dir):
        row = dict(item)
        row["verified"] = False
        guest.append(row)
    return {"host": host, "guest": guest}


def _coverage_limitations(settings: Settings, scanners: dict) -> list[str]:
    limitations = [
        "Aegis Security on this development PC is still in progress and limited. It is not finished and is not a production deployment.",
        COVERAGE_NOTE,
    ]
    host_missing = [item["name"] for item in scanners["host"] if not item.get("available")]
    if host_missing:
        limitations.append("Host scanners unavailable on this PC: " + ", ".join(host_missing) + ".")
    guest_missing = [item["name"] for item in scanners["guest"] if not item.get("available")]
    if guest_missing:
        limitations.append("Analysis VM scanners not recorded or unavailable: " + ", ".join(guest_missing) + ".")
    signatures = read_signature_status(settings.data_dir)
    recorded = {str(item.get("name")): item for item in signatures.get("guest_scanners") or [] if isinstance(item, dict)}
    clam = recorded.get("clamscan") or {}
    clam_stale = "stale" in str(clam.get("error") or "").lower()
    if clam_stale or not signatures.get("updated"):
        limitations.append(
            "ClamAV signature databases are stale or have not been refreshed from verified offline media. "
            "Coverage stays reduced until that is done."
        )
    if not (settings.data_dir / "sandbox" / "updates").exists():
        limitations.append("No verified offline signature-update media is present. Signature databases were not downloaded.")
    trivy = recorded.get("trivy") or {}
    trivy_error = str(trivy.get("error") or "")
    if "database is missing" in trivy_error.lower():
        limitations.append(
            "Trivy is installed in the analysis VM, but the vulnerability database is missing. "
            "Coverage stays reduced, and detection is not verified."
        )
    elif trivy and str(trivy.get("status") or "") == "completed":
        limitations.append(
            "Trivy has a local vulnerability database in the analysis VM. "
            "A quiet result is not a verified detection."
        )
    elif not trivy:
        limitations.append("Trivy has not been recorded on a guest investigation. Detection is not verified.")
    limitations.append("Semgrep remains missing and unverified on this development PC.")
    limitations.append(VERIFICATION_NOTE)
    return limitations


def operator_readiness(db: Session | None = None, settings: Settings | None = None) -> dict:
    current = settings or get_settings()
    recovery = read_recovery_state(current.data_dir)
    blocked = investigations_blocked(current.data_dir, current.environment)
    synthetic_only = synthetic_only_enabled(current)
    database_ok = _database_ok(db)
    scanners = _scanner_rows(current)
    limitations = _coverage_limitations(current, scanners)
    bind_host = current.bind_host
    bind_local = bind_host in {"127.0.0.1", "localhost", "::1"}

    reasons: list[str] = []
    if not database_ok:
        reasons.append("The database did not answer a health check.")
    if not synthetic_only:
        reasons.append("Synthetic-only mode is off. This development PC must reject unknown samples.")
    if not bind_local:
        reasons.append("The API bind host is not localhost.")
    if blocked:
        reasons.append(str(recovery.get("reason") or "Crash recovery has not verified cleanup and isolation."))
    if database_module.database_backend != "postgresql" and current.environment != "test":
        reasons.append("PostgreSQL is the supported service. The current database backend is labelled and is not a production deployment.")
        limitations.append("Database backend is " + database_module.database_backend + ".")

    if not database_ok or not synthetic_only or not bind_local:
        status = "error"
    elif blocked:
        status = "blocked"
    elif reasons or any(not item.get("available") for item in scanners["host"]) or any(
        "stale" in str(item).lower() for item in limitations
    ):
        status = "degraded"
    else:
        status = "ok"

    ready_for_vm = status in {"ok", "degraded"} and not blocked and synthetic_only and database_ok
    return {
        "status": status,
        "setup_required": False,
        "database": database_module.database_backend,
        "database_ok": database_ok,
        "synthetic_only": synthetic_only,
        "recovery_blocked": blocked,
        "recovery": {
            "blocked": blocked,
            "infrastructure_status": recovery.get("infrastructure_status") or ("critical" if blocked else "healthy"),
            "reason": recovery.get("reason") or "",
            "preflight_passed": bool(recovery.get("preflight_passed")),
        },
        "bind_host": bind_host,
        "ready_for_analysis": ready_for_vm,
        "ready_for_host_fixture": database_ok and synthetic_only,
        "scanners": scanners,
        "limitations": limitations,
        "reasons": reasons,
        "verification_note": VERIFICATION_NOTE,
        "coverage_note": COVERAGE_NOTE,
        "acquisition_vm": False,
        "remote_worker": False,
        "defender_note": "Windows Defender stays enabled. Sample scanning stays inside the offline analysis VM.",
    }


def assert_safe_startup(settings: Settings | None = None) -> None:
    current = settings or get_settings()
    if current.environment == "test":
        return
    if current.bind_host not in {"127.0.0.1", "localhost", "::1"}:
        raise RuntimeError("Aegis Security refuses to bind outside localhost on this development PC.")
    if current.environment != "production" and not synthetic_only_enabled(current):
        raise RuntimeError("This development PC requires synthetic-only mode. Unknown samples stay rejected.")
    if (current.sentinel_worker or "local").strip().lower() == "remote":
        raise RuntimeError("Remote analysis is not built on this development PC. The local worker stays required.")
