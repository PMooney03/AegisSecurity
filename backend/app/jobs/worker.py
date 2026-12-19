from __future__ import annotations

import logging
import threading
import time

from sqlalchemy import select

from app.core.config import get_settings
from app.core.database import session_factory
from app.core.synthetic_mode import SampleRejected, reject_external_url
from app.models.entities import Job, MonitoredDirectory, utcnow
from app.sandbox.recovery import investigations_blocked
from app.services.platform import keyring, process_sandbox_job, process_url_job, scan_monitored
from app.worker.registry import get_worker

log = logging.getLogger("sentinel.worker")


def worker_loop(stop: threading.Event) -> None:
    last_scan = 0.0
    while not stop.is_set():
        try:
            _drain_jobs()
            now = time.time()
            if now - last_scan > 30:
                _reconcile()
                last_scan = now
        except Exception:
            log.exception("background task failed")
        stop.wait(2)


def _drain_jobs() -> None:
    settings = get_settings()
    keys = keyring(settings)
    worker = get_worker(settings)
    with session_factory()() as session:
        job = session.scalar(select(Job).where(Job.status == "queued").order_by(Job.id).limit(1))
        if job is None:
            return
        if job.kind in {"sandbox_analysis", "url_acquisition"} and investigations_blocked(settings.data_dir, settings.environment):
            return
        job.status = "running"
        job.started_at = utcnow()
        session.commit()
        job_id = job.id
    with session_factory()() as session:
        job = session.get(Job, job_id)
        if job is None:
            return
        try:
            if job.kind == "sandbox_analysis":
                process_sandbox_job(session, job, keys, settings, worker)
            elif job.kind == "url_acquisition":
                process_url_job(session, job, keys, settings, worker)
            elif job.kind in {"url_fetch", "external_download"}:
                try:
                    reject_external_url(str((job.payload or {}).get("url", "")), settings)
                except SampleRejected as exc:
                    job.status = "failed"
                    job.error = str(exc)
                    job.finished_at = utcnow()
                if job.status != "failed":
                    job.status = "failed"
                    job.error = "External URL intake is not available"
                    job.finished_at = utcnow()
            else:
                job.status = "failed"
                job.error = "Unknown job type"
            session.commit()
        except Exception:
            session.rollback()
            log.exception("job failed")


def _reconcile() -> None:
    settings = get_settings()
    keys = keyring(settings)
    with session_factory()() as session:
        directories = session.scalars(select(MonitoredDirectory).where(MonitoredDirectory.paused.is_(False))).all()
        for directory in directories:
            try:
                scan_monitored(session, None, keys, directory)
            except ValueError:
                continue
        session.commit()
