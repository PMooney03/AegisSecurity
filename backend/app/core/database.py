from __future__ import annotations

from collections.abc import Iterator

from sqlalchemy import create_engine, text
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import get_settings

_engine: Engine | None = None
_session_factory: sessionmaker[Session] | None = None
database_backend = "unconfigured"


def reset_engine() -> None:
    global _engine, _session_factory, database_backend
    if _engine is not None:
        _engine.dispose()
    _engine = None
    _session_factory = None
    database_backend = "unconfigured"


def _make_engine(url: str) -> Engine:
    connect_args = {"check_same_thread": False} if url.startswith("sqlite") else {}
    return create_engine(url, pool_pre_ping=True, connect_args=connect_args, future=True)


def get_engine() -> Engine:
    global _engine, _session_factory, database_backend
    if _engine is not None:
        return _engine
    settings = get_settings()
    url = settings.database_url
    if settings.environment == "test":
        _engine = _make_engine(url)
        database_backend = "sqlite" if url.startswith("sqlite") else "postgresql"
    else:
        try:
            candidate = _make_engine(url)
            with candidate.connect() as connection:
                connection.execute(text("SELECT 1"))
            _engine = candidate
            database_backend = "postgresql"
        except Exception:
            if settings.environment == "production":
                raise
            fallback = f"sqlite+pysqlite:///{(settings.data_dir / 'sentinel.db').as_posix()}"
            settings.data_dir.mkdir(parents=True, exist_ok=True)
            _engine = _make_engine(fallback)
            database_backend = "sqlite-fallback"
    _session_factory = sessionmaker(bind=_engine, autoflush=False, autocommit=False, future=True)
    return _engine


def session_factory() -> sessionmaker[Session]:
    get_engine()
    assert _session_factory is not None
    return _session_factory


def session_scope() -> Iterator[Session]:
    db = session_factory()()
    try:
        yield db
    finally:
        db.close()
