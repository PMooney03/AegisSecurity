from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path

from app.core.config import ROOT
from app.scanners.base import FindingDraft

DATASET = ROOT / "security" / "rules" / "attack-subset.json"
CATEGORY_TECHNIQUE = {
    "secret": "T1552",
    "suspicious_indicator": "T1059",
    "network_indicator": "T1071",
    "file_mismatch": "T1036",
    "archive": "T1027",
    "entropy": "T1027",
    "supply_chain": "T1195",
}


@lru_cache
def load_attack() -> dict[str, dict]:
    document = json.loads(DATASET.read_text(encoding="utf-8"))
    return {item["id"]: item | {"dataset_version": document["version"]} for item in document["techniques"]}


def map_findings(findings: list[FindingDraft]) -> list[dict]:
    dataset = load_attack()
    grouped: dict[str, dict] = {}
    for finding in findings:
        if finding.status == "duplicate":
            continue
        technique_id = CATEGORY_TECHNIQUE.get(finding.category)
        if technique_id not in dataset:
            continue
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
            }
            grouped[technique_id] = entry
        reference = finding.reference_id or finding.rule_id
        if reference not in entry["finding_ids"]:
            entry["finding_ids"].append(reference)
        if finding.title not in entry["evidence"]:
            entry["evidence"].append(finding.title)
    for entry in grouped.values():
        entry["statement"] = (
            "Static indicators in this investigation overlap a published technique definition. "
            "This is not confirmation of adversary behaviour."
        )
    return list(grouped.values())
