from __future__ import annotations

import json
from functools import lru_cache

from app.core.config import ROOT
from app.scanners.base import FindingDraft

DATASET = ROOT / "security" / "rules" / "attack-subset.json"
CATEGORY_TECHNIQUE = {
    "secret": "T1552.001",
    "suspicious_indicator": "T1059",
    "network_indicator": "T1071",
    "file_mismatch": "T1036",
    "archive": "T1027",
    "entropy": "T1027",
    "supply_chain": "T1195",
}
RULE_TECHNIQUE = {
    "text.command_execution": "T1059",
    "text.process_creation": "T1059",
    "text.dynamic_eval": "T1059",
    "text.dynamic_exec": "T1059",
    "text.encoded_content": "T1027",
    "text.security_control_modification": "T1562.001",
    "text.persistence": "T1547.001",
    "python.call.os.system": "T1059.006",
    "python.call.subprocess": "T1059.006",
    "python.call.eval": "T1059.006",
    "python.call.exec": "T1059.006",
    "B105": "T1552.001",
    "aws-access-token": "T1552.001",
    "aws_access_key": "T1552.001",
    "assigned_secret": "T1552.001",
}
UNMAPPED_CATEGORIES = {"test_indicator", "signature", "coverage", "behaviour"}
STATIC_STATEMENT = (
    "Local indicators overlap a published technique definition in the on-disk ATT&CK subset. "
    "This is not confirmation of adversary behaviour."
)
BEHAVIOUR_STATEMENT = (
    "A guest behaviour observation overlaps a published technique definition in the on-disk ATT&CK subset. "
    "This is not confirmation of adversary behaviour."
)


@lru_cache
def load_attack() -> dict[str, dict]:
    document = json.loads(DATASET.read_text(encoding="utf-8"))
    return {item["id"]: item | {"dataset_version": document["version"]} for item in document["techniques"]}


def technique_for_finding(finding: FindingDraft) -> str | None:
    if finding.status == "duplicate":
        return None
    if finding.category in UNMAPPED_CATEGORIES or finding.rule_id in {"canary", "DYN-QUIET", "DYN-TIMEOUT"}:
        return None
    if finding.rule_id == "text.command_execution" and "PowerShell" in (finding.title or ""):
        return "T1059.001"
    if finding.rule_id == "text.persistence" and "Scheduled task" in (finding.title or ""):
        return "T1053.005"
    if finding.rule_id in RULE_TECHNIQUE:
        return RULE_TECHNIQUE[finding.rule_id]
    if finding.rule_id.startswith("python.call."):
        return "T1059.006"
    return CATEGORY_TECHNIQUE.get(finding.category)


def map_findings(findings: list[FindingDraft], behaviour: dict | None = None) -> list[dict]:
    dataset = load_attack()
    grouped: dict[str, dict] = {}
    for finding in findings:
        technique_id = technique_for_finding(finding)
        if technique_id not in dataset:
            continue
        _add_mapping(
            grouped,
            dataset,
            technique_id,
            source="finding",
            reference=finding.reference_id or finding.rule_id,
            evidence=finding.title,
            statement=STATIC_STATEMENT,
        )
    for technique_id, evidence in _behaviour_techniques(behaviour):
        if technique_id not in dataset:
            continue
        _add_mapping(
            grouped,
            dataset,
            technique_id,
            source="behaviour",
            reference="behaviour",
            evidence=evidence,
            statement=BEHAVIOUR_STATEMENT,
        )
    return list(grouped.values())


def unmapped_notes(findings: list[FindingDraft], behaviour: dict | None = None) -> list[str]:
    notes: list[str] = []
    for finding in findings:
        if finding.status == "duplicate":
            continue
        if technique_for_finding(finding):
            continue
        if finding.rule_id == "canary" or finding.category == "test_indicator":
            notes.append("The Aegis Security synthetic canary is a test marker and is not mapped to ATT&CK.")
        elif finding.category == "signature":
            notes.append(f"{finding.title} is a signature or rule hit and is not mapped to ATT&CK by itself.")
        elif finding.rule_id == "DYN-QUIET":
            notes.append("The guest run finished without a child process, a new file, or a network socket, so behaviour was not mapped to an execution or network technique.")
        elif finding.rule_id == "DYN-TIMEOUT":
            notes.append("The guest run timed out. A timeout alone is not mapped to ATT&CK.")
        elif finding.category == "behaviour":
            notes.append(f"{finding.title} was recorded and did not match a local ATT&CK mapping.")
    if behaviour and behaviour.get("skipped"):
        notes.append("Dynamic execution was skipped, so no behaviour technique was mapped.")
    if behaviour and int(behaviour.get("network_sockets") or 0) == 0 and behaviour.get("executed"):
        notes.append("The guest recorded no network sockets.")
    # Keep order, drop duplicates.
    unique: list[str] = []
    for note in notes:
        if note not in unique:
            unique.append(note)
    return unique


def _behaviour_techniques(behaviour: dict | None) -> list[tuple[str, str]]:
    if not behaviour or not behaviour.get("executed") or behaviour.get("skipped"):
        return []
    mapped: list[tuple[str, str]] = []
    children = behaviour.get("child_processes") or []
    sockets = int(behaviour.get("network_sockets") or 0)
    if children:
        mapped.append(("T1059", "Guest recorded a child process during the approved fixture run."))
    if sockets > 0:
        mapped.append(("T1071", "Guest recorded a network socket during the approved fixture run."))
    return mapped


def _add_mapping(
    grouped: dict[str, dict],
    dataset: dict[str, dict],
    technique_id: str,
    *,
    source: str,
    reference: str,
    evidence: str,
    statement: str,
) -> None:
    entry = grouped.get(technique_id)
    if entry is None:
        technique = dataset[technique_id]
        entry = {
            "technique_id": technique["id"],
            "name": technique["name"],
            "tactic": technique["tactic"],
            "url": technique["url"],
            "dataset_version": technique["dataset_version"],
            "confidence": "low",
            "finding_ids": [],
            "evidence": [],
            "sources": [],
            "statement": statement,
        }
        grouped[technique_id] = entry
    if reference not in entry["finding_ids"]:
        entry["finding_ids"].append(reference)
    if evidence and evidence not in entry["evidence"]:
        entry["evidence"].append(evidence)
    if source not in entry["sources"]:
        entry["sources"].append(source)
    if source == "behaviour":
        entry["statement"] = BEHAVIOUR_STATEMENT
