from __future__ import annotations

from dataclasses import dataclass
from urllib.parse import parse_qs, urlparse

from app.core.config import Settings, get_settings
from app.core.synthetic_mode import synthetic_only_enabled

CONFIDENTIAL_KEYS = {"token", "access_token", "password", "passwd", "secret", "session", "sessionid", "auth", "api_key", "apikey", "key"}
ALLOWED_HOSTS = {"127.0.0.1", "localhost"}
PUBLIC_REJECT = (
    "Public internet sample URLs are rejected on this development PC. "
    "The API does not download remote files. Use the localhost fixture URL or demo-fixture.py."
)


@dataclass
class ReputationResult:
    allowed: bool
    reason: str
    confidential: bool
    destination_class: str
    third_party_lookup: bool = False
    downloaded: bool = False

    def as_dict(self) -> dict:
        return {
            "allowed": self.allowed,
            "reason": self.reason,
            "confidential": self.confidential,
            "destination_class": self.destination_class,
            "third_party_lookup": self.third_party_lookup,
            "downloaded": False,
        }


def approved_fixture_url(settings: Settings | None = None) -> str:
    current = settings or get_settings()
    return f"http://127.0.0.1:{current.sentinel_fixture_port}/demo-fixture.py"


def _confidential(parsed) -> bool:
    if parsed.username or parsed.password:
        return True
    query = parse_qs(parsed.query, keep_blank_values=True)
    return any(key.lower() in CONFIDENTIAL_KEYS for key in query)


def assess_url(url: str, settings: Settings | None = None) -> ReputationResult:
    current = settings or get_settings()
    text = (url or "").strip()
    if not text:
        return ReputationResult(False, "A URL is required.", False, "missing")
    parsed = urlparse(text)
    confidential = _confidential(parsed)
    if parsed.scheme not in {"http", "https"}:
        return ReputationResult(False, "Only http and https URLs are accepted.", confidential, "scheme")
    if parsed.username or parsed.password:
        return ReputationResult(False, "URLs with credentials are rejected. The confidential URL was not sent to a third party.", True, "credentials")
    host = (parsed.hostname or "").lower()
    if not host:
        return ReputationResult(False, "The URL has no host.", confidential, "missing")
    if host in {"169.254.169.254", "metadata.google.internal"}:
        return ReputationResult(False, "Cloud metadata destinations are rejected.", confidential, "metadata")
    if host.endswith(".local") or host.endswith(".lan"):
        return ReputationResult(False, "LAN destinations are rejected.", confidential, "lan")
    approved = approved_fixture_url(current)
    localhost_fixture = (
        parsed.scheme == "http"
        and host in ALLOWED_HOSTS
        and (parsed.port or 80) == current.sentinel_fixture_port
        and parsed.path == "/demo-fixture.py"
        and not parsed.query
        and not parsed.fragment
    )
    if synthetic_only_enabled(current):
        if localhost_fixture:
            return ReputationResult(True, "Localhost fixture URL accepted. Reputation used local checks only.", confidential, "localhost-fixture")
        if host in ALLOWED_HOSTS or host.startswith("127.") or host == "::1":
            return ReputationResult(False, "Only the approved localhost fixture URL is accepted on this development PC.", confidential, "localhost-other")
        if host.startswith("10.") or host.startswith("192.168.") or host.startswith("172."):
            return ReputationResult(False, "LAN destinations are rejected.", confidential, "lan")
        return ReputationResult(False, PUBLIC_REJECT, confidential, "public")
    if confidential:
        return ReputationResult(False, "Confidential URLs are not downloaded, and they are not sent to a third-party reputation service.", True, "confidential")
    if localhost_fixture:
        return ReputationResult(True, "Localhost fixture URL accepted. Reputation used local checks only.", False, "localhost-fixture")
    return ReputationResult(False, "URL acquisition is limited to the approved localhost fixture on this worker.", confidential, "unsupported")
