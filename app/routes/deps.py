"""Shared FastAPI dependencies for DB access, auth sessions, client IP, and origins."""

from __future__ import annotations

from collections.abc import Generator
from urllib.parse import urlsplit

from fastapi import Depends, Request
from sqlalchemy.orm import Session

from app.models import User, UserSession
from app.security.sessions import SESSION_COOKIE_NAME, get_valid_session


def get_db(request: Request) -> Generator[Session, None, None]:
    """Yield one SQLAlchemy session per request, rolling back on unhandled errors."""
    session_factory = request.app.state.session_factory
    db = session_factory()
    try:
        yield db
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()


def get_client_ip(request: Request) -> str:
    """Return the connecting client IP without trusting spoofable forwarding headers."""
    if request.client is None or not request.client.host:
        return "unknown"
    return request.client.host


def get_allowed_origins(request: Request) -> set[str]:
    """Return allowed Origin values for CSRF checking on the current request."""
    configured: set[str] = set(request.app.state.allowed_origins)
    if configured:
        return configured
    # Fallback to the request's own scheme://host:port when no explicit list is set.
    parsed = urlsplit(str(request.base_url))
    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"} or not parsed.hostname:
        return set()
    port = parsed.port or (443 if scheme == "https" else 80)
    host = parsed.hostname.lower()
    if ":" in host:
        host = f"[{host}]"
    return {f"{scheme}://{host}:{port}"}


def get_current_auth(
    request: Request,
    db: Session = Depends(get_db),
) -> tuple[UserSession, User] | tuple[None, None]:
    """Resolve the active UserSession and active User from the session cookie."""
    raw_token = request.cookies.get(SESSION_COOKIE_NAME)
    session_row = get_valid_session(db, raw_token)
    if session_row is None:
        return None, None
    user = db.get(User, session_row.user_id)
    if user is None or not user.is_active:
        return None, None
    return session_row, user
