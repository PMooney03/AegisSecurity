from __future__ import annotations

import time
from pathlib import Path

from app.core.redact import redact_text
from app.scanners.base import FindingDraft, ScannerExecution, ScannerHealth
from app.scanners.external import (
    clamscan_version_args,
    scan_bandit,
    scan_clamav,
    scan_gitleaks,
    scan_semgrep,
    scan_trivy,
    scan_yara,
    tool_health,
)
from app.scanners.inspection import VERSION as INSPECT_VERSION
from app.scanners.inspection import scan_path as inspect_path
from app.scanners.network import VERSION as NETWORK_VERSION
from app.scanners.network import scan_path as network_path
from app.scanners.secrets import VERSION as SECRET_VERSION
from app.scanners.secrets import scan_path as secret_path
from app.scanners.static_indicators import VERSION as STATIC_VERSION
from app.scanners.static_indicators import scan_path as static_path


def builtin_health() -> list[ScannerHealth]:
    return [
        ScannerHealth("sentinel-secrets", SECRET_VERSION, True, "Built in"),
        ScannerHealth("sentinel-static", STATIC_VERSION, True, "Built in"),
        ScannerHealth("sentinel-inspect", INSPECT_VERSION, True, "Built in"),
        ScannerHealth("sentinel-network", NETWORK_VERSION, True, "Built in"),
    ]


def optional_health() -> list[ScannerHealth]:
    return host_health()


def host_health() -> list[ScannerHealth]:
    return [
        tool_health("yara"),
        tool_health("clamscan", clamscan_version_args()),
        tool_health("bandit", ["--version"]),
        tool_health("gitleaks", ["version"]),
        tool_health("semgrep", ["--version"]),
        tool_health("trivy", ["--version"]),
    ]


def scan_file(path: Path, fingerprint_key: bytes, timeout: int = 60, include_external: bool = True) -> list[ScannerExecution]:
    started = time.perf_counter()
    executions: list[ScannerExecution] = []

    def timed(name: str, version: str, status: str, findings: list[FindingDraft], error: str | None, truncated: bool, began: float) -> None:
        for finding in findings:
            finding.evidence = redact_text(finding.evidence)
            finding.description = redact_text(finding.description)
        executions.append(
            ScannerExecution(
                name=name,
                version=version,
                status=status,
                duration_ms=int((time.perf_counter() - began) * 1000),
                findings=findings,
                error=redact_text(error or "") or None,
                truncated=truncated,
            )
        )

    began = time.perf_counter()
    try:
        findings, truncated = secret_path(path, fingerprint_key)
        timed("sentinel-secrets", SECRET_VERSION, "completed", findings, None, truncated, began)
    except Exception as exc:
        timed("sentinel-secrets", SECRET_VERSION, "failed", [], exc.__class__.__name__, False, began)

    began = time.perf_counter()
    try:
        findings, truncated = static_path(path)
        timed("sentinel-static", STATIC_VERSION, "completed", findings, None, truncated, began)
    except Exception as exc:
        timed("sentinel-static", STATIC_VERSION, "failed", [], exc.__class__.__name__, False, began)

    began = time.perf_counter()
    try:
        findings, truncated = inspect_path(path)
        timed("sentinel-inspect", INSPECT_VERSION, "completed", findings, None, truncated, began)
    except Exception as exc:
        timed("sentinel-inspect", INSPECT_VERSION, "failed", [], exc.__class__.__name__, False, began)

    began = time.perf_counter()
    try:
        findings = network_path(path)
        timed("sentinel-network", NETWORK_VERSION, "completed", findings, None, False, began)
    except Exception as exc:
        timed("sentinel-network", NETWORK_VERSION, "failed", [], exc.__class__.__name__, False, began)

    if include_external:
        versions = {item.name: item.version for item in optional_health()}
        for runner, name in (
            (scan_yara, "yara"),
            (scan_clamav, "clamscan"),
            (scan_bandit, "bandit"),
            (scan_gitleaks, "gitleaks"),
            (scan_semgrep, "semgrep"),
            (scan_trivy, "trivy"),
        ):
            began = time.perf_counter()
            try:
                status, findings, error = runner(path, timeout)
                timed(name, versions.get(name, "unknown"), status, findings, error, False, began)
            except Exception as exc:
                timed(name, "unknown", "failed", [], exc.__class__.__name__, False, began)

    _ = started
    return executions


def coverage_status(executions: list[ScannerExecution]) -> tuple[str, dict]:
    builtin = [item for item in executions if item.name.startswith("sentinel-")]
    optional = [item for item in executions if not item.name.startswith("sentinel-")]
    failed = [item.name for item in builtin if item.status != "completed"]
    truncated = any(item.truncated for item in executions)
    unavailable = [item.name for item in optional if item.status == "unavailable"]
    optional_failed = [item.name for item in optional if item.status in {"failed", "timed_out"}]
    skipped = [item.name for item in optional if item.status == "skipped"]
    degraded = [item.name for item in executions if item.status == "completed" and item.error]
    if failed or truncated:
        status = "incomplete"
    elif unavailable or optional_failed or skipped or degraded:
        status = "reduced"
    else:
        status = "complete"
    return status, {
        "skipped": skipped,
        "degraded": degraded,
        "scanners": [
            {
                "name": item.name,
                "version": item.version,
                "available": item.status != "unavailable",
                "executed": item.status in {"completed", "timed_out", "failed"},
                "status": item.status,
                "detection": bool(item.findings),
                "error": item.error,
                "finding_count": len(item.findings),
                "duration_ms": item.duration_ms,
            }
            for item in executions
        ],
        "unavailable": unavailable,
        "failed": failed + optional_failed,
        "truncated": truncated,
    }
