from __future__ import annotations

from dataclasses import dataclass

from app.scanners.base import FindingDraft

RANK = {"informational": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


@dataclass
class CorrelationHit:
    rule_id: str
    title: str
    severity: str
    finding_ids: list[str]
    explanation: str


def correlate(findings: list[FindingDraft], enabled: set[str] | None = None) -> list[CorrelationHit]:
    usable = [item for item in findings if item.status != "duplicate" and item.category != "coverage"]
    hits: list[CorrelationHit] = []
    rules = (
        ("CRED-NET-001", "Credential material appears with a network indicator", "high", _cred_net),
        ("EXEC-REF-001", "Multiple suspicious behaviour references", "medium", _multi_static),
        ("SECRET-MULTI-001", "More than one secret rule matched", "high", _multi_secret),
        ("SIGNATURE-PLUS-001", "A signature match accompanies another indicator", "high", _signature_plus),
        ("BEHAV-STATIC-001", "Static execution strings were not observed as runtime behaviour", "medium", _static_not_observed),
        ("BEHAV-OBS-001", "Guest dynamic checks observed a side effect", "medium", _behaviour_observed),
    )
    for rule_id, title, severity, function in rules:
        if enabled is not None and rule_id not in enabled:
            continue
        matched = function(usable)
        if not matched:
            continue
        ids = sorted(set(matched))
        hits.append(
            CorrelationHit(
                rule_id=rule_id,
                title=title,
                severity=severity,
                finding_ids=ids,
                explanation=(
                    f"{title}. Contributing findings: {', '.join(ids)}. "
                    "This is a deterministic correlation of recorded findings, not confirmation of adversary activity or malware."
                ),
            )
        )
    return hits


def dedupe(findings: list[FindingDraft]) -> list[FindingDraft]:
    seen: dict[str, FindingDraft] = {}
    for item in findings:
        if not item.fingerprint:
            item.fingerprint = f"{item.rule_id}|{item.affected_file}|{item.line_number}"
        key = item.fingerprint
        if key in seen:
            item.status = "duplicate"
            item.duplicate_of = seen[key].reference_id or seen[key].fingerprint
            continue
        seen[key] = item
    return findings


def _ids(items: list[FindingDraft]) -> list[str]:
    return [item.reference_id or item.rule_id for item in items]


def _cred_net(findings: list[FindingDraft]) -> list[str] | None:
    secrets = [item for item in findings if item.category == "secret" and RANK[item.severity] >= RANK["medium"]]
    networks = [item for item in findings if item.category == "network_indicator" and RANK[item.severity] >= RANK["low"]]
    if secrets and networks:
        return _ids(secrets + networks)
    return None


def _multi_static(findings: list[FindingDraft]) -> list[str] | None:
    static = [item for item in findings if item.category == "suspicious_indicator" and RANK[item.severity] >= RANK["medium"]]
    rules = {item.rule_id for item in static}
    if len(rules) >= 2:
        return _ids(static)
    return None


def _multi_secret(findings: list[FindingDraft]) -> list[str] | None:
    secrets = [item for item in findings if item.category == "secret" and RANK[item.severity] >= RANK["medium"]]
    if len({item.rule_id for item in secrets}) >= 2:
        return _ids(secrets)
    return None


def _signature_plus(findings: list[FindingDraft]) -> list[str] | None:
    signatures = [item for item in findings if item.category == "signature" and item.confidence == "confirmed" and item.severity in {"high", "critical"}]
    others = [item for item in findings if item.category in {"secret", "suspicious_indicator", "network_indicator"} and RANK[item.severity] >= RANK["medium"]]
    if signatures and others:
        return _ids(signatures + others)
    return None


def _static_not_observed(findings: list[FindingDraft]) -> list[str] | None:
    static = [item for item in findings if item.category == "suspicious_indicator"]
    quiet = [item for item in findings if item.rule_id == "DYN-QUIET"]
    if static and quiet:
        return _ids(static + quiet)
    return None


def _behaviour_observed(findings: list[FindingDraft]) -> list[str] | None:
    observed = [item for item in findings if item.rule_id in {"DYN-OBSERVED", "DYN-TIMEOUT"}]
    if observed:
        return _ids(observed)
    return None
