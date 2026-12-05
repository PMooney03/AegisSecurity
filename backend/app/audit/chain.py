from __future__ import annotations

import json
from pathlib import Path

from app.core.canon import canonical, mac_hex, verify_mac

GENESIS = "0" * 64


def event_body(public_id: str, created_at: str, actor: str, action: str, resource: str, outcome: str, detail: dict) -> dict:
    return {
        "action": action,
        "actor": actor,
        "created_at": created_at,
        "detail": detail,
        "outcome": outcome,
        "public_id": public_id,
        "resource": resource,
    }


def seal(prev_mac: str, body: dict, key: bytes) -> str:
    payload = prev_mac.encode("utf-8") + b"\n" + canonical(body)
    return mac_hex(key, payload)


def verify_chain(entries: list[tuple[dict, str]], key: bytes) -> dict:
    previous = GENESIS
    for index, (body, mac) in enumerate(entries):
        expected = seal(previous, body, key)
        if not verify_mac(key, previous.encode("utf-8") + b"\n" + canonical(body), mac):
            return {"valid": False, "reason": f"Audit chain broke at position {index}", "checked": index, "head": previous}
        previous = expected
    return {"valid": True, "reason": "Audit chain matches", "checked": len(entries), "head": previous}


def write_checkpoint(path: Path, count: int, head: str, key: bytes) -> None:
    body = {"count": count, "head": head}
    document = {**body, "mac": mac_hex(key, canonical(body))}
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(document, sort_keys=True), encoding="utf-8")


def verify_checkpoint(path: Path, chain_result: dict, key: bytes) -> dict:
    if not path.exists():
        return {"valid": False, "reason": "Trusted audit checkpoint file is missing"}
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return {"valid": False, "reason": "Audit checkpoint file is not valid JSON"}
    body = {"count": document.get("count"), "head": document.get("head")}
    if not verify_mac(key, canonical(body), str(document.get("mac", ""))):
        return {"valid": False, "reason": "Audit checkpoint authentication failed"}
    if not chain_result.get("valid"):
        return {"valid": False, "reason": chain_result.get("reason", "Audit chain failed")}
    if body["count"] != chain_result["checked"] or body["head"] != chain_result["head"]:
        return {
            "valid": False,
            "reason": "Audit history does not match the trusted checkpoint. Entries may have been deleted or appended incorrectly.",
        }
    return {"valid": True, "reason": "Audit chain and checkpoint match", "count": body["count"]}
