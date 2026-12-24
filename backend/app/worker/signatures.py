from __future__ import annotations

import hashlib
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


def _verified_update_media(data_dir: Path) -> tuple[list[Path], str | None]:
    folder = data_dir / "sandbox" / "updates"
    names = _local_update_media(data_dir)
    if not names:
        return [], None
    sums = folder / "SHA256SUMS"
    if not sums.is_file():
        return [], "Local update media is present, but SHA256SUMS is missing. Unverified media was not copied."
    expected: dict[str, str] = {}
    for line in sums.read_text(encoding="utf-8").splitlines():
        text = line.strip()
        if not text or text.startswith("#"):
            continue
        parts = text.split()
        if len(parts) < 2:
            return [], "SHA256SUMS is malformed. Unverified media was not copied."
        expected[parts[-1].lstrip("*")] = parts[0].lower()
    verified = []
    for name in names:
        path = folder / name
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        if expected.get(name) != digest:
            return [], f"Local update media {name} failed hash verification. It was not copied."
        verified.append(path)
    return verified, None


GUEST_SCANNERS = ("yara", "clamscan", "bandit", "gitleaks", "semgrep", "trivy")


def guest_health(data_dir: Path) -> list[dict]:
    status = read_signature_status(data_dir)
    versions = status.get("versions") or {}
    recorded = {str(item.get("name")): item for item in status.get("guest_scanners") or [] if isinstance(item, dict)}
    rows = []
    for name in GUEST_SCANNERS:
        last = recorded.get(name) or {}
        version = str(last.get("version") or versions.get(name) or "not-recorded")
        last_status = str(last.get("status") or "")
        if last_status in {"completed", "skipped"}:
            available = True
            detail = f"Working in the analysis VM. Version {version[:120]}. A version is not proof of a detection."
        elif version not in {"", "not-recorded", "not-installed", "unknown"} and last_status not in {"unavailable", "failed", "timed_out"}:
            available = True
            detail = f"Working in the analysis VM. Version {version[:120]}. A version is not proof of a detection."
        else:
            available = False
            detail = last.get("error") or "Guest scanner health has not been recorded, or the last guest record shows the engine missing."
        rows.append(
            {
                "name": name,
                "version": version[:120],
                "available": available,
                "detail": str(detail)[:240],
                "last_status": last_status or "not-recorded",
            }
        )
    return rows


def record_coverage_versions(data_dir: Path, scanners: list[dict]) -> None:
    status = read_signature_status(data_dir)
    versions = {
        str(item.get("name")): item.get("version")
        for item in scanners
        if item.get("name") in {"yara", "clamscan", "bandit", "gitleaks", "trivy"}
    }
    if not versions:
        return
    status["versions"] = versions
    status["guest_scanners"] = [
        {
            "name": item.get("name"),
            "version": item.get("version"),
            "status": item.get("status"),
            "available": item.get("available"),
            "error": item.get("error"),
        }
        for item in scanners
        if item.get("name") in {"yara", "clamscan", "bandit", "gitleaks", "semgrep", "trivy"}
    ]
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
    if not media:
        result["limitation"] = LIMITATION
        return result
    verified, problem = _verified_update_media(data_dir)
    if problem:
        result["limitation"] = problem + " " + LIMITATION
        return result
    apply = getattr(manager, "apply_offline_signatures", None)
    if apply is None:
        result["limitation"] = (
            "Verified local update media is present, but this manager cannot copy it into the isolated VM. "
            + LIMITATION
        )
        return result
    copied, copy_detail = apply(verified)
    result["copy_detail"] = copy_detail
    if not copied:
        result["limitation"] = copy_detail + " " + LIMITATION
        return result
    result["updated"] = True
    result["limitation"] = (
        "Verified local signature media was copied into the isolated analysis VM with no network adapter. "
        "The clean snapshot was retaken. No database was downloaded."
    )
    return result
