from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Protocol

from app.sandbox.manager import PreflightReport


@dataclass
class WorkerJob:
    investigation_id: str
    origin: str
    sample_handle: str
    sha256: str
    filename: str
    size: int
    file_type: str
    policy: dict = field(default_factory=dict)
    isolation_profile: str = "offline-analysis"


@dataclass
class WorkerResult:
    ok: bool
    detail: str
    sha256: str
    size: int
    file_type: str
    findings: list[dict] = field(default_factory=list)
    scanners: list[dict] = field(default_factory=list)
    coverage_status: str = "incomplete"
    coverage_detail: dict = field(default_factory=dict)
    infrastructure_status: str = "critical"
    restored: bool = False
    cleanup_ok: bool = False
    payload: bytes | None = None


class AnalysisWorker(Protocol):
    name: str
    kind: str

    def describe(self) -> dict: ...

    def preflight(self, ignore_transfer: str | None = None) -> PreflightReport: ...

    def recover(self) -> dict: ...

    def build_iso(self, filename: str, content: bytes) -> bytes: ...

    def analyse(self, iso_path: Path, expected_sha256: str | None = None) -> tuple[bool, str, bytes | None]: ...

    def restore(self) -> tuple[bool, str]: ...

    def signature_status(self) -> dict: ...

    def maintain_signatures(self) -> dict: ...
