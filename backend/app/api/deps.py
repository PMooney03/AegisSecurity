from __future__ import annotations

from datetime import datetime, timezone

from fastapi import Depends, HTTPException, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.database import session_factory
from app.core.security import hash_token
from app.models.entities import Session as UserSession
from app.models.entities import User
from app.services.platform import refresh_checkpoint


def get_db():
    db = session_factory()()
    try:
        yield db
        db.commit()
        refresh_checkpoint(db)
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()


def current_user(request: Request, db: Session = Depends(get_db)) -> User:
    token = request.cookies.get("sentinel_session")
    if not token:
        raise HTTPException(status_code=401, detail="Authentication required")
    row = db.scalar(select(UserSession).where(UserSession.token_hash == hash_token(token)))
    expires = row.expires_at if row is not None else None
    if expires is not None and expires.tzinfo is None:
        expires = expires.replace(tzinfo=timezone.utc)
    if row is None or expires is None or expires < datetime.now(timezone.utc):
        raise HTTPException(status_code=401, detail="Authentication required")
    user = db.get(User, row.user_id)
    if user is None or not user.is_active:
        raise HTTPException(status_code=401, detail="Authentication required")
    request.state.session_row = row
    request.state.user = user
    return user


def require_writer(user: User = Depends(current_user)) -> User:
    if user.role not in {"administrator", "analyst"}:
        raise HTTPException(status_code=403, detail="Forbidden")
    return user


def require_admin(user: User = Depends(current_user)) -> User:
    if user.role != "administrator":
        raise HTTPException(status_code=403, detail="Forbidden")
    return user


def require_csrf(request: Request, user: User = Depends(current_user)) -> User:
    if request.method in {"GET", "HEAD", "OPTIONS"}:
        return user
    sent = request.headers.get("x-csrf-token", "")
    row = getattr(request.state, "session_row", None)
    if row is None or not sent or sent != row.csrf_token:
        raise HTTPException(status_code=403, detail="CSRF validation failed")
    return user
