from __future__ import annotations

import hashlib
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

from app.acquisition.reputation import assess_url
from app.core.config import Settings
from app.core.synthetic_mode import SampleRejected, assert_approved_sample


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise SampleRejected("URL redirects are rejected on this development PC")


def fetch_approved_fixture(url: str, settings: Settings) -> tuple[bytes, str, str]:
    reputation = assess_url(url, settings)
    if not reputation.allowed:
        raise SampleRejected(reputation.reason)
    opener = build_opener(ProxyHandler({}), _NoRedirect)
    request = Request(url, method="GET", headers={"User-Agent": "SENTINEL-local-fixture"})
    try:
        with opener.open(request, timeout=10) as response:
            final = response.geturl()
            final_check = assess_url(final, settings)
            if not final_check.allowed:
                raise SampleRejected("The fixture response left the approved localhost URL")
            content_type = response.headers.get("Content-Type", "application/octet-stream")
            payload = response.read(settings.max_upload_bytes + 1)
    except SampleRejected:
        raise
    except HTTPError as exc:
        raise SampleRejected(f"Local fixture fetch failed with HTTP {exc.code}") from exc
    except URLError as exc:
        raise SampleRejected("Local fixture fetch failed. The fixture server is not reachable on localhost.") from exc
    if len(payload) > settings.max_upload_bytes:
        raise SampleRejected("Fetched fixture exceeds the upload limit")
    if not payload:
        raise SampleRejected("Fetched fixture was empty")
    assert_approved_sample(payload, settings)
    parsed = urlparse(url)
    filename = (parsed.path.rsplit("/", 1)[-1] or "demo-fixture.py")[:180]
    digest = hashlib.sha256(payload).hexdigest()
    _ = digest
    return payload, filename, content_type.split(";")[0].strip()
