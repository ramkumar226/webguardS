"""Opaque server-side sessions with SHA-256 hashed storage and secure cookie defaults."""

from __future__ import annotations

import hashlib
import hmac
import secrets
from datetime import datetime, timedelta, timezone

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.config import Settings
from app.models import UserSession

SESSION_COOKIE_NAME = "webguard_session"
DEFAULT_SESSION_TTL_SECONDS = 8 * 60 * 60  # 8 hours
_TOKEN_BYTES = 32  # 256 bits of cryptographic entropy


def _as_utc(value: datetime) -> datetime:
    """Normalize SQLite naive/aware timestamps to timezone-aware UTC."""
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _now_utc(now: datetime | None = None) -> datetime:
    return _as_utc(now) if now is not None else datetime.now(timezone.utc)


def generate_session_token() -> str:
    """Generate a high-entropy opaque session token."""
    return secrets.token_urlsafe(_TOKEN_BYTES)


def hash_session_token(raw_token: str) -> str:
    """Return the SHA-256 hex digest of a raw session token."""
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def create_session(
    db: Session,
    user_id: int,
    *,
    ttl_seconds: int = DEFAULT_SESSION_TTL_SECONDS,
    now: datetime | None = None,
) -> tuple[str, UserSession]:
    """Create a new server-side session and return (raw_token, session_row).

    Only the SHA-256 hash of raw_token is persisted in SQLite.
    """
    if ttl_seconds <= 0:
        raise ValueError("ttl_seconds must be positive.")

    current = _now_utc(now)
    raw_token = generate_session_token()
    session_row = UserSession(
        user_id=user_id,
        token_hash=hash_session_token(raw_token),
        csrf_token=secrets.token_urlsafe(_TOKEN_BYTES),
        created_at=current,
        expires_at=current + timedelta(seconds=ttl_seconds),
        revoked=False,
    )
    db.add(session_row)
    db.commit()
    db.refresh(session_row)
    return raw_token, session_row


def get_valid_session(
    db: Session,
    raw_token: str | None,
    *,
    now: datetime | None = None,
) -> UserSession | None:
    """Look up an active, non-expired session by its raw cookie token."""
    if not raw_token or not isinstance(raw_token, str):
        return None
    if len(raw_token) < 20 or len(raw_token) > 256:
        return None

    candidate_hash = hash_session_token(raw_token)
    stmt = select(UserSession).where(UserSession.token_hash == candidate_hash)
    session_row = db.execute(stmt).scalar_one_or_none()
    if session_row is None:
        return None
    if not hmac.compare_digest(session_row.token_hash, candidate_hash):
        return None
    if session_row.revoked:
        return None
    if _as_utc(session_row.expires_at) <= _now_utc(now):
        return None
    return session_row


def revoke_session(db: Session, raw_token: str | None) -> bool:
    """Mark a session as revoked. Returns True if an active session was revoked."""
    if not raw_token or not isinstance(raw_token, str):
        return False
    candidate_hash = hash_session_token(raw_token)
    stmt = (
        update(UserSession)
        .where(UserSession.token_hash == candidate_hash, UserSession.revoked.is_(False))
        .values(revoked=True)
    )
    result = db.execute(stmt)
    db.commit()
    return (result.rowcount or 0) > 0


def revoke_all_user_sessions(db: Session, user_id: int) -> int:
    """Revoke all active sessions belonging to user_id."""
    stmt = (
        update(UserSession)
        .where(UserSession.user_id == user_id, UserSession.revoked.is_(False))
        .values(revoked=True)
    )
    result = db.execute(stmt)
    db.commit()
    return int(result.rowcount or 0)


def rotate_session(
    db: Session,
    user_id: int,
    *,
    old_raw_token: str | None = None,
    ttl_seconds: int = DEFAULT_SESSION_TTL_SECONDS,
    now: datetime | None = None,
) -> tuple[str, UserSession]:
    """Revoke any existing session and issue a brand-new token (prevents session fixation)."""
    if old_raw_token:
        revoke_session(db, old_raw_token)
    return create_session(db, user_id, ttl_seconds=ttl_seconds, now=now)


def cookie_kwargs(
    settings: Settings,
    *,
    max_age: int = DEFAULT_SESSION_TTL_SECONDS,
) -> dict[str, object]:
    """Return hardened Set-Cookie options matching the app configuration."""
    return {
        "key": SESSION_COOKIE_NAME,
        "httponly": True,
        "secure": settings.session_cookie_secure,
        "samesite": "lax",
        "path": "/",
        "max_age": max_age,
    }
