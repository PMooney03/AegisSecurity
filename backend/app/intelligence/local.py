from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.entities import Ioc, IocLink
from app.scanners.base import FindingDraft


def match_local_intelligence(session: Session, investigation_id: int, findings: list[FindingDraft]) -> dict:
    rows = session.scalars(select(Ioc)).all()
    library = [_normalise(row.ioc_type, row.value) for row in rows]
    matches: list[dict] = []
    unmatched: list[str] = []
    seen_refs: set[str] = set()
    for finding in findings:
        if finding.status == "duplicate":
            continue
        for ref in finding.intel_refs or []:
            if ref in seen_refs:
                continue
            seen_refs.add(ref)
            kind, _, value = ref.partition(":")
            key = _normalise(kind, value)
            hit = next((row for row, item in zip(rows, library) if item == key or item[1] == key[1]), None)
            if hit is None:
                unmatched.append(ref)
                continue
            matches.append(
                {
                    "reference": ref,
                    "type": hit.ioc_type,
                    "value": hit.value,
                    "source": hit.source,
                    "confidence": hit.confidence,
                    "synthetic": hit.synthetic,
                    "dataset_version": hit.dataset_version,
                    "finding_id": finding.reference_id or finding.rule_id,
                }
            )
            session.add(IocLink(ioc_id=hit.id, investigation_id=investigation_id))
    return {
        "external_lookup": False,
        "library_size": len(rows),
        "match_count": len(matches),
        "matches": matches,
        "unmatched": unmatched,
        "note": (
            "Indicators were compared with the local IOC library only. "
            "No external threat-intelligence service was queried, and extracted values were not contacted."
        ),
    }


def _normalise(kind: str, value: str) -> tuple[str, str]:
    return (kind or "").strip().lower(), (value or "").strip().lower()
