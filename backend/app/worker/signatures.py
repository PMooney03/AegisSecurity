from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from app.sandbox.manager import SandboxManager


STATUS_NAME = "signature-status.json"
LIMITATION = (
    "Signature databases cannot be refreshed on this development PC without downloading them. "
    "The analysis VM has no network adapter, and this phase does not download signature databases. "
    "Current guest signatures remain the last copies recorded in coverage."
)


def signature_status_path(data_dir: Path) -> Path:
    return data_dir / "sandbox" / STATUS_NAME


def read_signature_status(data_dir: Path) -> dict:
    path = signature_status_path(data_dir)
    if not path.exists():
        return {
            "updated": False,
            "offline": True,
            "network_adapter_attached": False,
            "download_attempted": False,
            "limitation": LIMITATION,
            "versions": {},
            "checked_at": "",
        }
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, UnicodeError):
        return {
            "updated": False,
            "offline": True,
            "network_adapter_attached": False,
            "download_attempted": False,
            "limitation": "Signature status could not be read. " + LIMITATION,
            "versions": {},
            "checked_at": "",
        }
    if not isinstance(document, dict):
        document = {}
    document.setdefault("updated", False)
    document.setdefault("offline", True)
    document.setdefault("download_attempted", False)
    document.setdefault("limitation", LIMITATION)
    return document


def _local_update_media(data_dir: Path) -> list[str]:
    folder = data_dir / "sandbox" / "updates"
    if not folder.exists():
        return []
    names = []
    for path in sorted(folder.iterdir(), key=lambda item: item.name):
        if path.is_file() and path.suffix.lower() in {".cvd", ".cld", ".yar", ".yara"}:
            names.append(path.name)
    return names


def record_coverage_versions(data_dir: Path, scanners: list[dict]) -> None:
    status = read_signature_status(data_dir)
    versions = {
        str(item.get("name")): item.get("version")
        for item in scanners
        if item.get("name") in {"yara", "clamscan", "bandit", "gitleaks"}
    }
    if not versions:
        return
    status["versions"] = versions
    status.setdefault("updated", False)
    status.setdefault("offline", True)
    status.setdefault("download_attempted", False)
    path = signature_status_path(data_dir)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(status, indent=2), encoding="utf-8")


def maintain_offline_signatures(manager: SandboxManager, data_dir: Path) -> dict:
    preflight = manager.preflight()
    nic_ok = any(item.name == "Network isolation" and item.status == "pass" for item in preflight.controls)
    media = _local_update_media(data_dir)
    result = {
        "updated": False,
        "offline": True,
        "network_adapter_attached": not nic_ok,
        "download_attempted": False,
        "local_update_media": media,
        "preflight_passed": preflight.passed,
        "versions": {},
        "checked_at": datetime.now(timezone.utc).isoformat(),
        "limitation": LIMITATION,
    }
    if not nic_ok:
        result["limitation"] = "Signature maintenance stopped because the analysis VM network isolation check failed. No adapter was attached."
        return result
    if not preflight.passed:
        result["limitation"] = "Signature maintenance stopped because isolation preflight failed. " + LIMITATION
        return result
    if media:
        result["limitation"] = (
            "Local update media is present, but this phase does not copy new databases into the isolated VM "
            "and does not retake the clean snapshot. " + LIMITATION
        )
        return result
    result["limitation"] = LIMITATION
    return result
