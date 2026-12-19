from __future__ import annotations

import hashlib
from pathlib import Path

from app.core.config import ROOT, Settings, get_settings

LABELLED_FIXTURE_NAME = "synthetic-credential-indicator.py"
DEMO_FIXTURE_NAME = "demo-fixture.py"

LABELLED_FIXTURE_BYTES = (
    "# SENTINEL synthetic fixture. This file is inert and is not executed.\n"
    "INDICATOR = \"os.system('echo sentinel-synthetic')\"\n"
    "OTHER = \"Invoke-Expression sentinel-synthetic\"\n"
    "TOKEN = \"AKIAFAKEFAKEFAKEFAKE\"\n"
    "ENDPOINT = \"https://updates.example.test/callback\"\n"
    "ADDRESS = \"203.0.113.50\"\n"
).encode()

REJECT_SAMPLE = (
    "This development PC accepts only approved harmless fixtures. "
    "Unknown or external samples are rejected. Use Run labelled fixture or demo-fixture.py."
)
REJECT_URL = (
    "Public internet sample URLs are rejected on this development PC. "
    "The API does not download remote files. Use the localhost fixture URL or demo-fixture.py."
)


class SampleRejected(ValueError):
    """Raised when synthetic-only mode refuses a sample or URL."""


def synthetic_only_enabled(settings: Settings | None = None) -> bool:
    current = settings or get_settings()
    return bool(current.sentinel_synthetic_only)


def labelled_fixture_bytes() -> bytes:
    return LABELLED_FIXTURE_BYTES


def demo_fixture_path() -> Path:
    return ROOT / DEMO_FIXTURE_NAME


def demo_fixture_bytes() -> bytes:
    path = demo_fixture_path()
    if not path.is_file():
        raise FileNotFoundError("demo-fixture.py is missing from the repository root")
    return path.read_bytes()


def _digest(content: bytes) -> str:
    return hashlib.sha256(content).hexdigest()


def approved_sample_hashes() -> set[str]:
    hashes = {_digest(labelled_fixture_bytes())}
    path = demo_fixture_path()
    if path.is_file():
        hashes.add(_digest(path.read_bytes()))
    return hashes


def is_approved_sample(content: bytes, settings: Settings | None = None) -> bool:
    if not synthetic_only_enabled(settings):
        return True
    return _digest(content) in approved_sample_hashes()


def assert_approved_sample(content: bytes, settings: Settings | None = None) -> None:
    if not is_approved_sample(content, settings):
        raise SampleRejected(REJECT_SAMPLE)


def reject_external_url(url: str | None = None, settings: Settings | None = None) -> None:
    from app.acquisition.reputation import assess_url

    result = assess_url(url or "", settings)
    if not result.allowed:
        raise SampleRejected(result.reason or REJECT_URL)


def approved_fixture_catalog(settings: Settings | None = None) -> list[dict[str, str | int]]:
    items = [
        {
            "name": LABELLED_FIXTURE_NAME,
            "sha256": _digest(labelled_fixture_bytes()),
            "size": len(labelled_fixture_bytes()),
            "path": "labelled synthetic fixture",
        }
    ]
    path = demo_fixture_path()
    if path.is_file():
        content = path.read_bytes()
        items.append(
            {
                "name": DEMO_FIXTURE_NAME,
                "sha256": _digest(content),
                "size": len(content),
                "path": DEMO_FIXTURE_NAME,
            }
        )
    from app.acquisition.reputation import approved_fixture_url

    items.append(
        {
            "name": "localhost-demo-fixture",
            "sha256": _digest(path.read_bytes()) if path.is_file() else "",
            "size": path.stat().st_size if path.is_file() else 0,
            "path": approved_fixture_url(settings),
        }
    )
    return items
