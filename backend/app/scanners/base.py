from __future__ import annotations

from dataclasses import dataclass, field


SEVERITIES = ("informational", "low", "medium", "high", "critical")
CONFIDENCE = ("hypothesis", "potential", "confirmed")


@dataclass
class FindingDraft:
    scanner_name: str
    scanner_version: str
    rule_id: str
    category: str
    title: str
    description: str
    severity: str
    confidence: str
    affected_file: str
    line_number: int | None = None
    byte_offset: int | None = None
    evidence: str = ""
    impact: str = ""
    remediation: str = ""
    intel_refs: list[str] = field(default_factory=list)
    fingerprint: str = ""
    reference_id: str = ""
    duplicate_of: str | None = None
    status: str = "open"


@dataclass
class ScannerHealth:
    name: str
    version: str
    available: bool
    detail: str


@dataclass
class ScannerExecution:
    name: str
    version: str
    status: str
    duration_ms: int
    findings: list[FindingDraft] = field(default_factory=list)
    error: str | None = None
    truncated: bool = False
