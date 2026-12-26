"""CSRF synchronizer-token verification and Origin/Referer validation."""

from __future__ import annotations

import hmac
import secrets
from collections.abc import Collection
from urllib.parse import urlsplit

CSRF_FORM_FIELD = "csrf_token"
CSRF_HEADER_NAME = "X-CSRF-Token"
_TOKEN_BYTES = 32


def generate_csrf_token() -> str:
    """Generate a cryptographically random per-session CSRF token."""
    return secrets.token_urlsafe(_TOKEN_BYTES)


def _normalize_origin(raw_url: str) -> str | None:
    """Extract canonical 'scheme://host:port' origin or return None if invalid."""
    if not raw_url or not isinstance(raw_url, str):
        return None
    stripped = raw_url.strip()
    if not stripped or stripped.lower() == "null":
        return None

    parsed = urlsplit(stripped)
    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"} or not parsed.hostname:
        return None
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        return None

    try:
        port = parsed.port
    except ValueError:
        return None

    if port is None:
        port = 443 if scheme == "https" else 80

    host = parsed.hostname.lower()
    if ":" in host:
        host = f"[{host}]"
    return f"{scheme}://{host}:{port}"


def verify_csrf_token(expected_token: str | None, submitted_token: str | None) -> bool:
    """Compare expected and submitted CSRF tokens in constant time."""
    if not expected_token or not submitted_token:
        return False
    if not isinstance(expected_token, str) or not isinstance(submitted_token, str):
        return False
    if len(expected_token) < 32:
        return False
    return hmac.compare_digest(expected_token.encode("utf-8"), submitted_token.encode("utf-8"))


def verify_origin(
    origin: str | None,
    referer: str | None,
    allowed_origins: Collection[str],
    *,
    require_header: bool = False,
) -> bool:
    """Validate Origin (preferred) or Referer against an explicit allowed-origin set.

    Rejects 'null' origins, scheme downgrades, port mismatches, and subdomain prefix tricks.
    """
    normalized_allowed = {
        norm for item in allowed_origins if (norm := _normalize_origin(item)) is not None
    }
    if not normalized_allowed:
        return False

    if origin is not None:
        candidate = _normalize_origin(origin)
        return candidate is not None and candidate in normalized_allowed

    if referer is not None:
        candidate = _normalize_origin(referer)
        return candidate is not None and candidate in normalized_allowed

    return not require_header


def validate_csrf_request(
    *,
    expected_token: str | None,
    submitted_token: str | None,
    origin: str | None,
    referer: str | None,
    allowed_origins: Collection[str],
    require_origin_header: bool = False,
) -> bool:
    """Require both a valid CSRF token and a matching Origin/Referer (when present)."""
    if not verify_csrf_token(expected_token, submitted_token):
        return False
    return verify_origin(
        origin,
        referer,
        allowed_origins,
        require_header=require_origin_header,
    )
