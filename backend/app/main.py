from __future__ import annotations

import logging
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, Response
from prometheus_client import CONTENT_TYPE_LATEST, Gauge, generate_latest
from starlette.middleware.base import BaseHTTPMiddleware

from app.acquisition.fixture_server import start_fixture_server, stop_fixture_server
from app.api.routes import router
from app.core.config import get_settings
from app.core.database import database_backend, ensure_schema, get_engine, reset_engine
from app.core.readiness import assert_safe_startup
from app.core.logging import configure_logging
from app.core.redact import redact_text
from app.jobs.worker import worker_loop
from app.models.entities import Base
from app.sandbox.recovery import write_recovery_state
from app.services.platform import ensure_admin, keyring, record_audit
from app.worker.registry import get_worker

UP = Gauge("sentinel_up", "Aegis Security API process is running")


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Cache-Control"] = "no-store"
        response.headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'"
        return response


def create_app() -> FastAPI:
    configure_logging()
    settings = get_settings()
    assert_safe_startup(settings)
    settings.data_dir.mkdir(parents=True, exist_ok=True)
    reset_engine()
    engine = get_engine()
    Base.metadata.create_all(engine)
    ensure_schema()
    if settings.environment != "test" and database_backend == "postgresql":
        _migrate_or_create(settings)
        ensure_schema()
    with __import__("app.core.database", fromlist=["session_factory"]).session_factory()() as session:
        ensure_admin(session, settings)
        session.commit()
    keyring(settings)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        import threading

        stop = threading.Event()
        thread = None
        if settings.environment != "test":
            write_recovery_state(
                settings.data_dir,
                {
                    "blocked": True,
                    "infrastructure_status": "critical",
                    "reason": "Startup recovery is verifying cleanup and isolation",
                    "preflight_passed": False,
                },
            )
            try:
                recovery = get_worker(settings).recover()
            except Exception as exc:
                recovery = write_recovery_state(
                    settings.data_dir,
                    {
                        "blocked": True,
                        "infrastructure_status": "critical",
                        "reason": f"Startup recovery failed: {exc.__class__.__name__}",
                        "preflight_passed": False,
                    },
                )
            with __import__("app.core.database", fromlist=["session_factory"]).session_factory()() as session:
                record_audit(
                    session,
                    keyring(settings),
                    "system",
                    "sandbox.recover",
                    settings.sandbox_vm,
                    "passed" if not recovery.get("blocked") else "blocked",
                    {
                        "blocked": recovery.get("blocked"),
                        "reason": recovery.get("reason"),
                        "cleaned": recovery.get("cleaned"),
                        "preserved": recovery.get("preserved"),
                    },
                )
                session.commit()
            thread = threading.Thread(target=worker_loop, args=(stop,), name="sentinel-worker", daemon=True)
            thread.start()
            start_fixture_server(settings)
        UP.set(1)
        yield
        stop.set()
        stop_fixture_server()
        UP.set(0)

    app = FastAPI(title="Aegis Security", version="0.1.0", lifespan=lifespan)
    app.add_middleware(SecurityHeadersMiddleware)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origin_list,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE"],
        allow_headers=["Content-Type", "X-CSRF-Token"],
    )

    @app.exception_handler(Exception)
    async def unhandled(request: Request, exc: Exception):
        if isinstance(exc, HTTPException):
            return JSONResponse(status_code=exc.status_code, content={"detail": exc.detail})
        logging.getLogger("sentinel").exception("unhandled error: %s", redact_text(str(exc)))
        return JSONResponse(status_code=500, content={"detail": "An internal error occurred."})

    @app.get("/metrics")
    def metrics(request: Request):
        host = request.client.host if request.client else ""
        if host not in {"127.0.0.1", "::1"}:
            raise HTTPException(status_code=403, detail="Forbidden")
        return Response(generate_latest(), media_type=CONTENT_TYPE_LATEST)

    app.include_router(router)
    return app


def _migrate_or_create(settings) -> None:
    versions = Path(settings.data_dir.parents[0] / "backend" / "alembic" / "versions").glob("*.py")
    if not any(versions):
        return
    try:
        from alembic import command
        from alembic.config import Config

        root = settings.data_dir.parents[0] / "backend"
        config = Config(str(root / "alembic.ini"))
        config.set_main_option("script_location", str(root / "alembic"))
        config.set_main_option("sqlalchemy.url", settings.database_url)
        command.upgrade(config, "head")
    except Exception:
        logging.getLogger("sentinel").warning("Alembic upgrade did not complete. Tables were created from the application models.")


app = create_app()
