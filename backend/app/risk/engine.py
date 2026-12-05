from __future__ import annotations

from dataclasses import dataclass, field

from app.correlation.engine import CorrelationHit
from app.scanners.base import FindingDraft

PRIMARY = {"informational": 0, "low": 15, "medium": 35, "high": 60, "critical": 85}
MULTIPLIER = {"hypothesis": 0.6, "potential": 0.8, "confirmed": 1.0}
BANDS = (
    (19, "minimal"),
    (39, "low"),
    (59, "moderate"),
    (79, "high"),
    (100, "critical"),
)


@dataclass
class RiskPolicy:
    primary: dict[str, int] = field(default_factory=lambda: dict(PRIMARY))
    multiplier: dict[str, float] = field(default_factory=lambda: dict(MULTIPLIER))
    extra_finding_points: int = 4
    extra_finding_cap: int = 16
    extra_category_points: int = 6
    extra_category_cap: int = 12
    correlation_points: int = 10
    correlation_cap: int = 20
    intel_points: int = 5
    intel_cap: int = 10

    def as_dict(self) -> dict:
        return {
            "primary": self.primary,
            "multiplier": self.multiplier,
            "extra_finding_points": self.extra_finding_points,
            "extra_finding_cap": self.extra_finding_cap,
            "extra_category_points": self.extra_category_points,
            "extra_category_cap": self.extra_category_cap,
            "correlation_points": self.correlation_points,
            "correlation_cap": self.correlation_cap,
            "intel_points": self.intel_points,
            "intel_cap": self.intel_cap,
            "bands": {
                "0-19": "minimal observed risk",
                "20-39": "low",
                "40-59": "moderate",
                "60-79": "high",
                "80-100": "critical",
            },
            "limitations": [
                "The score is a transparent weighting of static indicators.",
                "Additional findings add a capped amount so repeated matches do not increase the score without limit.",
                "Scan coverage is reported separately and is not converted into a low score.",
                "A score of zero does not mean a file is safe.",
            ],
        }


@dataclass
class RiskResult:
    score: int
    band: str
    explanation: str


def band_for(score: int) -> str:
    for limit, name in BANDS:
        if score <= limit:
            return name
    return "critical"


def assess(
    findings: list[FindingDraft],
    correlations: list[CorrelationHit],
    intel_matches: int,
    coverage_status: str,
    policy: RiskPolicy | None = None,
) -> RiskResult:
    policy = policy or RiskPolicy()
    usable = [item for item in findings if item.status != "duplicate" and item.category != "coverage" and item.severity in policy.primary]
    if not usable:
        explanation = "No scored indicators were produced by the scanners that completed. Absence of findings is not proof that a file is safe."
        if coverage_status != "complete":
            explanation += f" Scan coverage is {coverage_status} and is reported separately from this score."
        return RiskResult(0, "minimal", explanation)

    def weighted(item: FindingDraft) -> float:
        return policy.primary[item.severity] * policy.multiplier.get(item.confidence, 0.8)

    lead = max(usable, key=weighted)
    score = int(round(weighted(lead)))
    reasons = [
        f"Highest indicator {lead.fingerprint or lead.rule_id} is {lead.severity} with {lead.confidence} confidence, contributing {score}."
    ]
    extras = [item for item in usable if item is not lead]
    extra_points = min(policy.extra_finding_cap, policy.extra_finding_points * len(extras))
    if extra_points:
        score += extra_points
        reasons.append(f"{len(extras)} additional indicator(s) contribute {extra_points}, capped at {policy.extra_finding_cap}.")
    categories = {item.category for item in usable}
    category_points = min(policy.extra_category_cap, policy.extra_category_points * max(0, len(categories) - 1))
    if category_points:
        score += category_points
        reasons.append(f"{len(categories)} indicator categories contribute {category_points}.")
    if correlations:
        correlation_points = min(policy.correlation_cap, policy.correlation_points * len(correlations))
        score += correlation_points
        ids = ", ".join(hit.rule_id for hit in correlations)
        reasons.append(f"Correlation rules {ids} contribute {correlation_points}.")
    if intel_matches:
        intel_points = min(policy.intel_cap, policy.intel_points * intel_matches)
        score += intel_points
        reasons.append(f"{intel_matches} local intelligence match(es) contribute {intel_points}.")
    score = max(0, min(100, score))
    reasons.append(f"Overall score {score} is classified as {band_for(score)}.")
    if coverage_status != "complete":
        reasons.append(f"Scan coverage is {coverage_status}. Incomplete coverage is not represented as a low risk score and is not a safety claim.")
    reasons.append("This score does not prove the file is safe or malicious.")
    return RiskResult(score, band_for(score), " ".join(reasons))
