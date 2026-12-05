from __future__ import annotations

import hashlib
import hmac
import json
from typing import Any


def canonical(data: Any) -> bytes:
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=True, default=str).encode("utf-8")


def mac_hex(key: bytes, payload: bytes) -> str:
    return hmac.new(key, payload, hashlib.sha256).hexdigest()


def verify_mac(key: bytes, payload: bytes, presented: str) -> bool:
    if not presented:
        return False
    expected = mac_hex(key, payload)
    return hmac.compare_digest(expected, presented)
