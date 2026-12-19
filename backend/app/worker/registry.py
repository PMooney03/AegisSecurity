from __future__ import annotations

from app.core.config import Settings, get_settings
from app.sandbox.manager import SandboxManager
from app.worker.local import LocalAnalysisWorker
from app.worker.remote import RemoteAnalysisWorker


def get_worker(settings: Settings | None = None):
    current = settings or get_settings()
    kind = (current.sentinel_worker or "local").strip().lower()
    if kind == "remote":
        return RemoteAnalysisWorker()
    return LocalAnalysisWorker(current)


def as_worker(value, settings: Settings | None = None):
    if getattr(value, "kind", None) in {"local", "remote"}:
        return value
    current = settings or get_settings()
    if isinstance(value, SandboxManager):
        return LocalAnalysisWorker(current, manager=value)
    return get_worker(current)
