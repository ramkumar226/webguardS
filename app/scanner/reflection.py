"""Benign alphanumeric reflection indicator (non-offensive, zero attack payloads).

Sends a harmless random alphanumeric token in a query parameter via the Module 5
SafeHttpClient and reports whether it appears verbatim in an HTML response body
alongside missing output-defense headers (CSP / X-Content-Type-Options).
This is strictly a defensive signal and does NOT prove XSS exploitability.
"""

from __future__ import annotations

import re
import secrets
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from app.scanner.safe_http import SafeHttpClient
from app.scanner.types import ScanFinding, clean_untrusted

_SAFE_CANARY_RE = re.compile(r"^[A-Za-z0-9]{12,48}$")
_DEFAULT_PARAM_NAME = "wg_check"


def generate_benign_canary() -> str:
    """Return a purely alphanumeric token with zero HTML, JS, or SQL metacharacters."""
    return f"webguard{secrets.token_hex(8)}"


def _attach_query_param(url: str, param_name: str, value: str) -> str:
    parts = urlsplit(url)
    params = [(k, v) for k, v in parse_qsl(parts.query, keep_blank_values=True) if k != param_name]
    params.append((param_name, value))
    return urlunsplit((parts.scheme, parts.netloc, parts.path or "/", urlencode(params), ""))


def check_benign_reflection(
    client: SafeHttpClient,
    target_url: str,
    *,
    param_name: str = _DEFAULT_PARAM_NAME,
    canary: str | None = None,
) -> list[ScanFinding]:
    """Fetch target_url through SafeHttpClient with a harmless alphanumeric marker."""
    if not re.fullmatch(r"[A-Za-z0-9_]{1,32}", param_name):
        raise ValueError("param_name must be a simple alphanumeric identifier.")

    token = canary if canary is not None else generate_benign_canary()
    if not _SAFE_CANARY_RE.fullmatch(token):
        raise ValueError("canary must be purely alphanumeric (12-48 chars).")

    probe_url = _attach_query_param(target_url, param_name, token)
    response = client.get(probe_url)

    content_type = (response.get_header("Content-Type") or "").lower()
    if "html" not in content_type:
        return []

    body_text = response.body.decode("utf-8", errors="replace")
    if token not in body_text:
        return []

    missing_defenses: list[str] = []
    if not response.get_header("Content-Security-Policy"):
        missing_defenses.append("Content-Security-Policy")
    xcto = (response.get_header("X-Content-Type-Options") or "").strip().lower()
    if xcto != "nosniff":
        missing_defenses.append("X-Content-Type-Options: nosniff")

    severity = "low" if missing_defenses else "info"
    defense_note = (
        f" Missing defense headers: {', '.join(missing_defenses)}."
        if missing_defenses
        else " Standard protective headers (CSP and nosniff) were present."
    )
    return [
        ScanFinding(
            category="reflection",
            title="Potential reflected input indicator (benign marker echoed)",
            severity=severity,
            evidence=(
                f"Alphanumeric marker '{clean_untrusted(token, 48)}' sent via '{param_name}' "
                f"appeared in the HTML response from {clean_untrusted(response.final_url, 140)}."
                f"{defense_note} This is a passive indicator only, not a confirmed vulnerability."
            ),
            remediation=(
                "Apply contextual output auto-escaping to all user-controlled data rendered in "
                "HTML, attributes, scripts, or URLs, and enforce a strict Content-Security-Policy "
                "plus X-Content-Type-Options: nosniff."
            ),
            reference="OWASP A03:2021 - Injection (Output Encoding Check)",
        )
    ]
