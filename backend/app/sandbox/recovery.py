from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from app.sandbox.manager import PROTECTED_HISTORICAL_TRANSFER, SandboxManager


STATE_NAME = "recovery-state.json"


def recovery_state_path(data_dir: Path) -> Path:
    return data_dir / "sandbox" / STATE_NAME


def read_recovery_state(data_dir: Path) -> dict:
    path = recovery_state_path(data_dir)
    if not path.exists():
        return {
            "blocked": True,
            "infrastructure_status": "critical",
            "reason": "Crash recovery has not verified isolation yet",
            "checked_at": "",
            "historical_leftovers_preserved": True,
        }
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, UnicodeError):
        return {
            "blocked": True,
            "infrastructure_status": "critical",
            "reason": "Recovery state could not be read",
            "checked_at": "",
            "historical_leftovers_preserved": True,
        }
    if not isinstance(document, dict):
        return {
            "blocked": True,
            "infrastructure_status": "critical",
            "reason": "Recovery state was malformed",
            "checked_at": "",
            "historical_leftovers_preserved": True,
        }
    document.setdefault("blocked", True)
    document.setdefault("infrastructure_status", "critical" if document.get("blocked") else "healthy")
    document.setdefault("historical_leftovers_preserved", True)
    return document


def write_recovery_state(data_dir: Path, document: dict) -> dict:
    path = recovery_state_path(data_dir)
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "blocked": bool(document.get("blocked", True)),
        "infrastructure_status": document.get("infrastructure_status") or ("critical" if document.get("blocked", True) else "healthy"),
        "reason": str(document.get("reason") or "")[:500],
        "checked_at": document.get("checked_at") or datetime.now(timezone.utc).isoformat(),
        "historical_leftovers_preserved": True,
        "cleaned": list(document.get("cleaned") or []),
        "preserved": list(document.get("preserved") or []),
        "preflight_passed": bool(document.get("preflight_passed")),
    }
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return payload


def investigations_blocked(data_dir: Path, environment: str | None = None) -> bool:
    path = recovery_state_path(data_dir)
    if environment == "test" and not path.exists():
        return False
    return bool(read_recovery_state(data_dir).get("blocked", True))


def cleanup_interrupted_transfer_media(data_dir: Path) -> dict:
    inbox = data_dir / "sandbox" / "inbox"
    cleaned: list[str] = []
    preserved: list[str] = []
    if not inbox.exists():
        return {"cleaned": cleaned, "preserved": preserved}
    for path in sorted(inbox.iterdir(), key=lambda item: item.name):
        stem = path.stem if path.suffix.lower() == ".iso" else path.name
        if stem in PROTECTED_HISTORICAL_TRANSFER or path.name in PROTECTED_HISTORICAL_TRANSFER:
            preserved.append(path.name)
            continue
        if path.is_file() and path.suffix.lower() == ".iso":
            path.unlink()
            cleaned.append(path.name)
            continue
        if path.is_dir() and path.name.startswith("INV-"):
            export = path / "findings.json"
            if export.exists():
                export.unlink()
                cleaned.append(f"{path.name}/findings.json")
            try:
                if not any(path.iterdir()):
                    path.rmdir()
                    cleaned.append(path.name)
            except OSError:
                preserved.append(path.name)
        elif path.is_file() or path.is_dir():
            preserved.append(path.name)
    return {"cleaned": cleaned, "preserved": preserved}


def _cleanup_acquisition_media(data_dir: Path) -> list[str]:
    folder = data_dir / "sandbox" / "acquisition"
    cleaned: list[str] = []
    if not folder.exists():
        return cleaned
    for path in sorted(folder.iterdir(), key=lambda item: item.name):
        if not path.name.startswith("INV-"):
            continue
        sample = path / "sample.bin" if path.is_dir() else path
        try:
            if sample.exists() and sample.is_file():
                sample.unlink()
                cleaned.append(f"acquisition/{path.name}/sample.bin")
            if path.is_dir() and not any(path.iterdir()):
                path.rmdir()
                cleaned.append(f"acquisition/{path.name}")
        except OSError:
            continue
    return cleaned


def recover_sandbox(manager: SandboxManager) -> dict:
    data_dir = manager.data_dir
    write_recovery_state(
        data_dir,
        {
            "blocked": True,
            "infrastructure_status": "critical",
            "reason": "Crash recovery is verifying isolation",
            "preflight_passed": False,
        },
    )
    powered, power_detail = manager.power_off()
    restored, restore_detail = manager.restore()
    cleanup = cleanup_interrupted_transfer_media(data_dir)
    cleanup["cleaned"].extend(_cleanup_acquisition_media(data_dir))
    preflight = manager.preflight()
    passed = bool(powered and restored and preflight.passed)
    reason = "Cleanup and isolation verified" if passed else "; ".join(
        item
        for item in [
            None if powered else power_detail,
            None if restored else restore_detail,
            None if preflight.passed else "Isolation preflight failed after recovery",
        ]
        if item
    )
    return write_recovery_state(
        data_dir,
        {
            "blocked": not passed,
            "infrastructure_status": "healthy" if passed else "critical",
            "reason": reason,
            "preflight_passed": preflight.passed,
            "cleaned": cleanup["cleaned"],
            "preserved": cleanup["preserved"],
        },
    )
