from __future__ import annotations

from pathlib import Path

from app.sandbox.manager import ControlResult, PreflightReport


class RemoteWorkerNotConfigured(RuntimeError):
    pass


class RemoteAnalysisWorker:
    name = "remote-slot"
    kind = "remote"

    def describe(self) -> dict:
        return {
            "name": self.name,
            "kind": self.kind,
            "remote_configured": False,
            "detail": "Remote worker slot is present. No remote worker is configured on this development PC.",
        }

    def preflight(self, ignore_transfer: str | None = None) -> PreflightReport:
        _ = ignore_transfer
        return PreflightReport(
            False,
            False,
            [ControlResult("Remote worker", "fail", "Remote worker is not configured on this development PC")],
        )

    def recover(self) -> dict:
        return {
            "blocked": True,
            "infrastructure_status": "critical",
            "reason": "Remote worker is not configured on this development PC",
            "preflight_passed": False,
        }

    def build_iso(self, filename: str, content: bytes) -> bytes:
        raise RemoteWorkerNotConfigured("Remote worker is not configured on this development PC")

    def analyse(self, iso_path: Path, expected_sha256: str | None = None) -> tuple[bool, str, bytes | None]:
        raise RemoteWorkerNotConfigured("Remote worker is not configured on this development PC")

    def restore(self) -> tuple[bool, str]:
        return False, "Remote worker is not configured on this development PC"

    def signature_status(self) -> dict:
        return {
            "updated": False,
            "offline": True,
            "limitation": "Remote worker is not configured. Signature updates were not attempted.",
        }

    def maintain_signatures(self) -> dict:
        raise RemoteWorkerNotConfigured("Remote worker is not configured on this development PC")
