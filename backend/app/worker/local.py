from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from app.core.config import Settings
from app.sandbox.manager import PreflightReport, SandboxManager
from app.sandbox.recovery import recover_sandbox, write_recovery_state
from app.worker.signatures import maintain_offline_signatures, read_signature_status


class LocalAnalysisWorker:
    name = "local-virtualbox"
    kind = "local"

    def __init__(self, settings: Settings, manager: SandboxManager | None = None):
        self.settings = settings
        self.manager = manager or SandboxManager(settings.sandbox_vm, settings.data_dir)

    def describe(self) -> dict:
        return {
            "name": self.name,
            "kind": self.kind,
            "remote_configured": False,
            "detail": "Local VirtualBox worker. The control plane does not call VBoxManage.",
        }

    def preflight(self, ignore_transfer: str | None = None) -> PreflightReport:
        return self.manager.preflight(ignore_transfer=ignore_transfer)

    def recover(self) -> dict:
        return recover_sandbox(self.manager)

    def build_iso(self, filename: str, content: bytes) -> bytes:
        return self.manager.build_iso(filename, content)

    def analyse(self, iso_path: Path, expected_sha256: str | None = None) -> tuple[bool, str, bytes | None]:
        return self.manager.analyse(iso_path, expected_sha256)

    def restore(self) -> tuple[bool, str]:
        return self.manager.restore()

    def signature_status(self) -> dict:
        return read_signature_status(self.settings.data_dir)

    def maintain_signatures(self) -> dict:
        write_recovery_state(
            self.settings.data_dir,
            {
                "blocked": True,
                "infrastructure_status": "critical",
                "reason": "Signature maintenance is verifying offline isolation",
                "preflight_passed": False,
            },
        )
        result = maintain_offline_signatures(self.manager, self.settings.data_dir)
        recovery = self.recover()
        result["recovery"] = recovery
        result["checked_at"] = datetime.now(timezone.utc).isoformat()
        path = self.settings.data_dir / "sandbox" / "signature-status.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(result, indent=2), encoding="utf-8")
        return result
