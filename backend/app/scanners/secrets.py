from __future__ import annotations

import math
import re
from pathlib import Path

from app.core.redact import PATTERNS, fingerprint, is_placeholder, redact_text
from app.scanners.base import FindingDraft

VERSION = "1.0.0"
MAX_BYTES = 5 * 1024 * 1024
KEY_CONTEXT = re.compile(r"(?i)\b(api[_-]?key|apikey|secret|token|access[_-]?key|password|passwd)\b")


def _entropy(value: str) -> float:
    if not value:
        return 0.0
    counts: dict[str, int] = {}
    for char in value:
        counts[char] = counts.get(char, 0) + 1
    total = len(value)
    return -sum((count / total) * math.log2(count / total) for count in counts.values())


def scan_text(text: str, filename: str, key: bytes, truncated: bool = False) -> list[FindingDraft]:
    findings: list[FindingDraft] = []
    lines = text.splitlines()
    for number, line in enumerate(lines, start=1):
        for rule_id, pattern in PATTERNS:
            for match in pattern.finditer(line):
                raw = match.group(1) if match.lastindex else match.group(0)
                placeholder = is_placeholder(raw)
                severity = "informational" if placeholder else _severity(rule_id)
                confidence = "hypothesis" if placeholder else "potential"
                findings.append(
                    FindingDraft(
                        scanner_name="sentinel-secrets",
                        scanner_version=VERSION,
                        rule_id=rule_id,
                        category="secret",
                        title=_title(rule_id, placeholder),
                        description=_description(rule_id, placeholder),
                        severity=severity,
                        confidence=confidence,
                        affected_file=filename,
                        line_number=number,
                        evidence=redact_text(line.strip())[:500],
                        impact="Exposed credential material can be reused if it is genuine. This detection is a pattern match, not proof the credential is active.",
                        remediation="Remove the value from source, rotate it if it was ever real, and store replacements in a secret manager.",
                        fingerprint=fingerprint(rule_id, raw, key),
                    )
                )
        findings.extend(_entropy_findings(line, number, filename, key))
    if truncated:
        findings.append(
            FindingDraft(
                scanner_name="sentinel-secrets",
                scanner_version=VERSION,
                rule_id="coverage.truncated",
                category="coverage",
                title="Secret scan covered only the first part of the file",
                description="The file exceeded the scanner read limit. Findings above this point were not searched.",
                severity="informational",
                confidence="confirmed",
                affected_file=filename,
                impact="Coverage is incomplete.",
                remediation="Split or re-scan the file within the supported size.",
            )
        )
    return findings


def scan_path(path: Path, key: bytes) -> tuple[list[FindingDraft], bool]:
    data = path.read_bytes()
    truncated = len(data) > MAX_BYTES
    text = data[:MAX_BYTES].decode("utf-8", errors="replace")
    return scan_text(text, path.name, key, truncated), truncated


def _entropy_findings(line: str, number: int, filename: str, key: bytes) -> list[FindingDraft]:
    if not KEY_CONTEXT.search(line):
        return []
    match = re.search(r"['\"]([A-Za-z0-9+/=_\-]{24,})['\"]", line)
    if not match:
        return []
    value = match.group(1)
    if is_placeholder(value) or _entropy(value) < 3.5:
        return []
    if any(pattern.search(line) for _, pattern in PATTERNS):
        return []
    return [
        FindingDraft(
            scanner_name="sentinel-secrets",
            scanner_version=VERSION,
            rule_id="high_entropy_assignment",
            category="secret",
            title="High-entropy value assigned beside a credential name",
            description="A long high-entropy literal sits next to a credential-like name. This is a heuristic, not a verified secret.",
            severity="medium",
            confidence="hypothesis",
            affected_file=filename,
            line_number=number,
            evidence=redact_text(line.strip())[:500],
            impact="The value may be credential material.",
            remediation="Replace embedded secrets with references to a secret store and rotate anything that was committed.",
            fingerprint=fingerprint("high_entropy_assignment", value, key),
        )
    ]


def _severity(rule_id: str) -> str:
    if rule_id in {"private_key", "aws_access_key", "github_token", "connection_string"}:
        return "high"
    if rule_id in {"jwt", "bearer_token", "slack_token", "generic_password", "assigned_secret"}:
        return "medium"
    return "low"


def _title(rule_id: str, placeholder: bool) -> str:
    if placeholder:
        return "Placeholder credential pattern"
    labels = {
        "private_key": "Private key header",
        "aws_access_key": "Cloud access key pattern",
        "github_token": "Source-control token pattern",
        "slack_token": "Chat token pattern",
        "jwt": "JSON web token pattern",
        "bearer_token": "Bearer token pattern",
        "connection_string": "Database connection string pattern",
        "generic_password": "Hard-coded password assignment",
        "assigned_secret": "Assigned secret pattern",
    }
    return labels.get(rule_id, "Secret pattern")


def _description(rule_id: str, placeholder: bool) -> str:
    if placeholder:
        return "The matched value is a known placeholder. It is recorded as informational and is not treated as a verified credential."
    return f"Rule {rule_id} matched. The raw value was redacted before this finding was created. No external service was contacted to validate it."
