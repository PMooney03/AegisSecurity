from __future__ import annotations

REQUIRED_SCANNERS = {
    "sentinel-secrets",
    "sentinel-static",
    "sentinel-inspect",
    "sentinel-network",
    "yara",
    "clamscan",
    "sentinel-dynamic",
}
SIGNATURE_SCANNERS = {"clamscan", "yara"}
ACTIVE = {"low", "medium", "high", "critical"}


def _expected_static_only_skip(item: dict) -> bool:
    return (
        item.get("name") == "sentinel-dynamic"
        and item.get("status") == "skipped"
        and "static-only" in str(item.get("error") or item.get("reason") or "").lower()
    )


def coverage_ready(coverage_detail: dict | None, coverage_status: str | None = None) -> bool:
    scanners = (coverage_detail or {}).get("scanners") or []
    if scanners:
        return all(isinstance(item, dict) and item.get("name") and "detection" in item and "finding_count" in item for item in scanners)
    return coverage_status not in {None, "", "not_started"}


def assess_malware_verdict(
    findings: list[dict],
    scanners: list[dict],
    coverage_status: str,
    analysis_completed: bool,
    sandbox_required: bool = True,
) -> tuple[str, str]:
    if not analysis_completed:
        return "inconclusive", "Analysis did not complete, so the malware verdict is inconclusive."
    by_name = {str(item.get("name")): item for item in scanners}
    required = REQUIRED_SCANNERS if sandbox_required else {name for name in REQUIRED_SCANNERS if name.startswith("sentinel-") and name != "sentinel-dynamic"}
    missing_required = []
    for name in required:
        item = by_name.get(name)
        if item is None:
            missing_required.append(name)
            continue
        if _expected_static_only_skip(item):
            continue
        if (
            item.get("status") in {"failed", "timed_out", "unavailable", "skipped"}
            or item.get("available") is False
            or (name == "sentinel-dynamic" and item.get("executed") is False)
        ):
            missing_required.append(name)
    if coverage_status == "incomplete" or missing_required:
        detail = "Required analysis coverage is incomplete"
        if missing_required:
            detail += ": " + ", ".join(missing_required)
        return "inconclusive", detail + ". Incomplete coverage is not treated as no threats detected."
    malicious = []
    for finding in findings:
        scanner = str(finding.get("scanner_name") or finding.get("scanner") or "")
        severity = str(finding.get("severity") or "")
        confidence = str(finding.get("confidence") or "")
        if scanner == "clamscan" and finding:
            malicious.append(finding.get("title") or scanner)
        elif scanner in SIGNATURE_SCANNERS and severity in {"high", "critical"} and confidence == "confirmed":
            malicious.append(finding.get("title") or scanner)
    if malicious:
        return "malicious", "A completed signature scanner produced a high-confidence match. This is not a substitute for human review."
    meaningful = [
        finding
        for finding in findings
        if str(finding.get("severity") or "") in ACTIVE or str(finding.get("scanner_name") or finding.get("scanner") or "") in SIGNATURE_SCANNERS
    ]
    if meaningful:
        return "suspicious", "Completed analysis produced indicators. Static strings alone are not a malware verdict of malicious."
    if coverage_status != "complete":
        return "inconclusive", "Coverage is reduced, so a quiet result is inconclusive rather than no threats detected."
    return "no_threats_detected", "Required analysis completed with no indicator at the suspicious or malicious bar. This is not proof the file is safe."


def infrastructure_status_for(
    *,
    sandbox_required: bool,
    restored: bool | None,
    recovery_blocked: bool,
    preflight_passed: bool | None = None,
    cleanup_ok: bool = True,
) -> tuple[str, str]:
    if not sandbox_required:
        return "not_applicable", "This investigation did not use the analysis worker."
    if restored is False:
        return "critical", "Snapshot restore failed after analysis. The malware verdict was kept."
    if recovery_blocked:
        return "critical", "Crash recovery has not verified cleanup and isolation."
    if preflight_passed is False:
        return "critical", "A mandatory isolation check failed."
    if not cleanup_ok:
        return "critical", "Transfer cleanup failed after analysis."
    if restored is True:
        return "healthy", "Isolation, snapshot restore, and cleanup were verified for this job."
    return "unknown", "Infrastructure status has not been recorded yet."
