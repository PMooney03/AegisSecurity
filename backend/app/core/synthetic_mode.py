from __future__ import annotations

import hashlib
from pathlib import Path

from app.core.config import ROOT, Settings, get_settings

LABELLED_FIXTURE_NAME = "synthetic-credential-indicator.py"
DEMO_FIXTURE_NAME = "demo-fixture.py"
QUIET_FIXTURE_NAME = "quiet-negative.py"
GITLEAKS_FIXTURE_NAME = "gitleaks-canary.py"
INSPECT_FIXTURE_NAME = "inspect-mismatch.txt"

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
    "Unknown or external samples are rejected. Use Run labelled fixture or an approved fixture file."
)
REJECT_URL = (
    "Public internet sample URLs are rejected on this development PC. "
    "The API does not download remote files. Use the localhost fixture URL or demo-fixture.py."
)

FILE_FIXTURES = (
    DEMO_FIXTURE_NAME,
    QUIET_FIXTURE_NAME,
    GITLEAKS_FIXTURE_NAME,
    INSPECT_FIXTURE_NAME,
)
STATIC_ONLY_FIXTURES = {QUIET_FIXTURE_NAME, GITLEAKS_FIXTURE_NAME, INSPECT_FIXTURE_NAME}
EXECUTABLE_FIXTURES = {DEMO_FIXTURE_NAME, LABELLED_FIXTURE_NAME}


class SampleRejected(ValueError):
    """Raised when synthetic-only mode refuses a sample or URL."""


def synthetic_only_enabled(settings: Settings | None = None) -> bool:
    current = settings or get_settings()
    if current.environment != "production":
        return True
    return bool(current.sentinel_synthetic_only)


def labelled_fixture_bytes() -> bytes:
    return LABELLED_FIXTURE_BYTES


def fixture_path(name: str) -> Path:
    return ROOT / name


def fixture_bytes(name: str) -> bytes:
    path = fixture_path(name)
    if not path.is_file():
        raise FileNotFoundError(f"{name} is missing from the repository root")
    return path.read_bytes()


def demo_fixture_path() -> Path:
    return fixture_path(DEMO_FIXTURE_NAME)


def demo_fixture_bytes() -> bytes:
    return fixture_bytes(DEMO_FIXTURE_NAME)


def _digest(content: bytes) -> str:
    return hashlib.sha256(content).hexdigest()


def approved_fixture_records() -> list[dict[str, str | int | bool]]:
    records = [
        {
            "name": LABELLED_FIXTURE_NAME,
            "sha256": _digest(labelled_fixture_bytes()),
            "size": len(labelled_fixture_bytes()),
            "path": "labelled synthetic fixture",
            "execute": True,
        }
    ]
    for name in FILE_FIXTURES:
        path = fixture_path(name)
        if not path.is_file():
            continue
        content = path.read_bytes()
        records.append(
            {
                "name": name,
                "sha256": _digest(content),
                "size": len(content),
                "path": name,
                "execute": name in EXECUTABLE_FIXTURES,
            }
        )
    return records


def approved_sample_hashes() -> set[str]:
    return {str(item["sha256"]) for item in approved_fixture_records()}


def static_only_hashes() -> set[str]:
    return {str(item["sha256"]) for item in approved_fixture_records() if item["name"] in STATIC_ONLY_FIXTURES}


def executable_hashes() -> set[str]:
    hashes = {_digest(labelled_fixture_bytes())}
    path = demo_fixture_path()
    if path.is_file():
        hashes.add(_digest(path.read_bytes()))
    return hashes


def is_approved_sample(content: bytes, settings: Settings | None = None) -> bool:
    if not synthetic_only_enabled(settings):
        return True
    return _digest(content) in approved_sample_hashes()


def is_static_only_sample(content: bytes) -> bool:
    return _digest(content) in static_only_hashes()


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
            "name": str(item["name"]),
            "sha256": str(item["sha256"]),
            "size": int(item["size"]),
            "path": str(item["path"]),
        }
        for item in approved_fixture_records()
    ]
    path = demo_fixture_path()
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
