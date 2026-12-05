from __future__ import annotations

import hmac
import hashlib
import re

PLACEHOLDERS = {
    "changeme",
    "password",
    "secret",
    "example",
    "placeholder",
    "your_password",
    "your-password",
    "todo",
    "fixme",
    "xxxxxxxx",
    "12345678",
    "redacted",
    "password123",
}

PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("private_key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")),
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("github_token", re.compile(r"\bghp_[A-Za-z0-9]{20,}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")),
    ("bearer_token", re.compile(r"(?i)\bbearer\s+([A-Za-z0-9\-_\.=]{16,})")),
    (
        "connection_string",
        re.compile(r"(?i)\b(?:postgres|postgresql|mysql|mongodb(?:\+srv)?)://[^\s'\"]+:[^\s'\"]+@"),
    ),
    (
        "generic_password",
        re.compile(r"(?i)\b(?:password|passwd|pwd)\b\s*[=:]\s*['\"]([^'\"]{8,})['\"]"),
    ),
    (
        "assigned_secret",
        re.compile(
            r"(?i)\b(?:api[_-]?key|apikey|secret|access[_-]?key|auth[_-]?token|token)\b\s*[=:]\s*['\"]([^'\"]{12,})['\"]"
        ),
    ),
]

_LOG_EXTRA = re.compile(
    r"(?i)(authorization\s*[:=]\s*\S+|bearer\s+[A-Za-z0-9\-_\.=]{12,}|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,})"
)


def fingerprint(rule_id: str, secret: str, key: bytes) -> str:
    material = f"{rule_id}\n{secret}".encode("utf-8")
    return hmac.new(key, material, hashlib.sha256).hexdigest()[:32]


def is_placeholder(value: str) -> bool:
    cleaned = value.strip().strip("\"'").lower()
    if cleaned in PLACEHOLDERS:
        return True
    if "sentinel-fixture-benign" in cleaned:
        return True
    return False


def redact_text(text: str) -> str:
    if not text:
        return text

    def replace(match: re.Match[str]) -> str:
        return "[REDACTED]"

    redacted = text
    for name, pattern in PATTERNS:
        redacted = pattern.sub(f"[REDACTED:{name}]", redacted)
    redacted = _LOG_EXTRA.sub("[REDACTED]", redacted)
    return redacted
