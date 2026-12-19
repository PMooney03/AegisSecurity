from __future__ import annotations

SCANNER_LABELS = {
    "sentinel-secrets": "Secrets scanner",
    "sentinel-static": "Static indicator scanner",
    "sentinel-inspect": "File inspection",
    "sentinel-network": "Network indicator scanner",
    "yara": "YARA",
    "clamscan": "ClamAV",
    "bandit": "Bandit",
    "gitleaks": "Gitleaks",
    "sentinel-dynamic": "Dynamic behaviour check",
}


def scanner_summary(row: dict) -> str:
    name = SCANNER_LABELS.get(str(row.get("name")), str(row.get("name") or "Scanner"))
    status = str(row.get("status") or "unknown")
    count = int(row.get("finding_count") or 0)
    if status == "unavailable":
        return f"{name} did not run because it is not available."
    if status == "skipped":
        reason = row.get("error") or "this file type is outside its scope"
        return f"{name} skipped this sample: {reason}."
    if status == "timed_out":
        return f"{name} timed out before it finished."
    if status == "failed":
        return f"{name} failed and did not finish."
    if status != "completed":
        return f"{name} has not finished yet."
    if row.get("detection") and count:
        noun = "match" if count == 1 else "matches"
        return f"{name} finished and found {count} {noun}."
    return f"{name} finished and found no matches."


def verdict_label(value: str | None) -> str:
    labels = {
        "malicious": "Malicious",
        "suspicious": "Suspicious",
        "no_threats_detected": "No threats detected",
        "inconclusive": "Inconclusive",
    }
    return labels.get(value or "", "Inconclusive")


def coverage_label(value: str | None) -> str:
    labels = {
        "complete": "Complete",
        "reduced": "Reduced",
        "incomplete": "Incomplete",
        "not_started": "Not started",
    }
    return labels.get(value or "", value or "Unknown")


def infrastructure_label(value: str | None) -> str:
    labels = {
        "healthy": "Healthy",
        "critical": "Critical",
        "not_applicable": "Not applicable",
        "unknown": "Unknown",
    }
    return labels.get(value or "", value or "Unknown")
