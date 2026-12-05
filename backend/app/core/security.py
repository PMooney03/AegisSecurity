from __future__ import annotations

import hashlib
import secrets
from datetime import datetime, timedelta, timezone

from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from argon2.low_level import Type

from app.core.config import Settings

_hasher = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=2, hash_len=32, salt_len=16, type=Type.ID)


def hash_password(password: str) -> str:
    return _hasher.hash(password)


def verify_password(password: str, encoded: str) -> bool:
    try:
        return _hasher.verify(encoded, password)
    except VerifyMismatchError:
        return False
    except Exception:
        return False


def new_token() -> str:
    return secrets.token_urlsafe(32)


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def session_expiry(settings: Settings) -> datetime:
    return datetime.now(timezone.utc) + timedelta(hours=settings.session_hours)


def load_or_create_key(settings: Settings, field: str, filename: str) -> bytes:
    raw = getattr(settings, field, "") or ""
    if raw:
        return raw.encode("utf-8")
    path = settings.data_dir / "keys" / filename
    path.parent.mkdir(parents=True, exist_ok=True)
    if settings.environment == "production" and not path.exists():
        raise RuntimeError(f"Missing required secret {field}. Refusing to generate keys in production.")
    if not path.exists():
        path.write_text(secrets.token_hex(32), encoding="utf-8")
    return path.read_text(encoding="utf-8").strip().encode("utf-8")
