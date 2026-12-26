"""Passive HTTP response analyzer: security headers, cookies, banners, and form hygiene."""

from __future__ import annotations

import re
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit

from app.scanner.safe_http import SafeHttpResponse
from app.scanner.types import ProductVersion, ScanFinding, clean_untrusted

_MAX_HTML_BYTES = 512_000
_MAX_FORMS_REPORTED = 20
_BANNER_RE = re.compile(r"([A-Za-z][A-Za-z0-9._-]{1,39})/(\d+(?:\.\d+){0,3})")
_CSRF_NAME_HINT_RE = re.compile(r"(csrf|xsrf|authenticity_token|_token|user_token)", re.I)


class _FormInspector(HTMLParser):
    """Lightweight passive HTML form parser (never executes scripts or fetches URLs)."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.forms: list[dict[str, object]] = []
        self._current: dict[str, object] | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        lower = tag.lower()
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        if lower == "form":
            if len(self.forms) >= _MAX_FORMS_REPORTED:
                self._current = None
                return
            self._current = {
                "method": attr_map.get("method", "get").strip().lower(),
                "action": attr_map.get("action", "").strip(),
                "has_csrf_hint": False,
                "has_password": False,
            }
            self.forms.append(self._current)
        elif lower == "input" and self._current is not None:
            input_type = attr_map.get("type", "text").strip().lower()
            input_name = attr_map.get("name", "").strip()
            if input_type == "password":
                self._current["has_password"] = True
            if input_type == "hidden" and _CSRF_NAME_HINT_RE.search(input_name):
                self._current["has_csrf_hint"] = True

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "form":
            self._current = None


def _origin_tuple(url: str) -> tuple[str, str, int] | None:
    parsed = urlsplit(url)
    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"} or not parsed.hostname:
        return None
    try:
        port = parsed.port
    except ValueError:
        return None
    return (scheme, parsed.hostname.lower(), port or (443 if scheme == "https" else 80))


def _check_security_headers(response: SafeHttpResponse) -> list[ScanFinding]:
    findings: list[ScanFinding] = []
    is_https = urlsplit(response.final_url).scheme.lower() == "https"

    csp = response.get_header("Content-Security-Policy")
    if not csp:
        findings.append(
            ScanFinding(
                category="headers",
                title="Missing Content-Security-Policy header",
                severity="medium",
                evidence="No Content-Security-Policy header was present on the response.",
                remediation=(
                    "Configure a strict Content-Security-Policy (e.g. default-src 'self'; "
                    "frame-ancestors 'none'; object-src 'none') to limit XSS and framing risks."
                ),
                reference="OWASP A05:2021 - Security Misconfiguration",
            )
        )
    else:
        lowered_csp = csp.lower()
        if "unsafe-inline" in lowered_csp or "unsafe-eval" in lowered_csp:
            findings.append(
                ScanFinding(
                    category="headers",
                    title="Permissive Content-Security-Policy directives",
                    severity="low",
                    evidence=f"CSP contains unsafe directive: {clean_untrusted(csp, 240)}",
                    remediation=(
                        "Avoid 'unsafe-inline' and 'unsafe-eval' in CSP; move scripts to external "
                        "files or use cryptographic nonces/hashes."
                    ),
                    reference="OWASP A05:2021 - Security Misconfiguration",
                )
            )

    if is_https and not response.get_header("Strict-Transport-Security"):
        findings.append(
            ScanFinding(
                category="headers",
                title="Missing Strict-Transport-Security (HSTS) header",
                severity="medium",
                evidence="HTTPS response did not include Strict-Transport-Security.",
                remediation=(
                    "Add 'Strict-Transport-Security: max-age=31536000; includeSubDomains' "
                    "on HTTPS responses."
                ),
                reference="OWASP A05:2021 - Security Misconfiguration",
            )
        )

    xcto = response.get_header("X-Content-Type-Options")
    if not xcto or xcto.strip().lower() != "nosniff":
        findings.append(
            ScanFinding(
                category="headers",
                title="Missing or invalid X-Content-Type-Options header",
                severity="low",
                evidence=f"Observed header value: {clean_untrusted(xcto or '<missing>', 120)}",
                remediation="Send 'X-Content-Type-Options: nosniff' on all responses.",
                reference="OWASP A05:2021 - Security Misconfiguration",
            )
        )

    has_frame_ancestors = bool(csp and "frame-ancestors" in csp.lower())
    if not response.get_header("X-Frame-Options") and not has_frame_ancestors:
        findings.append(
            ScanFinding(
                category="headers",
                title="Missing clickjacking protection header",
                severity="low",
                evidence="Neither X-Frame-Options nor CSP frame-ancestors was set.",
                remediation="Set CSP 'frame-ancestors \\'none\\'' (or 'X-Frame-Options: DENY').",
                reference="OWASP A05:2021 - Security Misconfiguration",
            )
        )

    if not response.get_header("Referrer-Policy"):
        findings.append(
            ScanFinding(
                category="headers",
                title="Missing Referrer-Policy header",
                severity="info",
                evidence="No Referrer-Policy header was present.",
                remediation="Set 'Referrer-Policy: same-origin' or 'strict-origin-when-cross-origin'.",
                reference="OWASP A05:2021 - Security Misconfiguration",
            )
        )

    if not response.get_header("Permissions-Policy"):
        findings.append(
            ScanFinding(
                category="headers",
                title="Missing Permissions-Policy header",
                severity="info",
                evidence="No Permissions-Policy header was present.",
                remediation="Restrict unused browser features via Permissions-Policy.",
                reference="OWASP A05:2021 - Security Misconfiguration",
            )
        )

    return findings


def _check_cookies(response: SafeHttpResponse) -> list[ScanFinding]:
    findings: list[ScanFinding] = []
    is_https = urlsplit(response.final_url).scheme.lower() == "https"

    for raw_cookie in response.get_headers("Set-Cookie"):
        name_part = raw_cookie.split("=", 1)[0].strip() if "=" in raw_cookie else "<unnamed>"
        safe_name = clean_untrusted(name_part, 64)
        parts = {seg.strip().lower() for seg in raw_cookie.split(";")[1:]}
        has_httponly = "httponly" in parts
        has_secure = "secure" in parts
        has_samesite = any(seg.startswith("samesite=") for seg in parts)

        missing: list[str] = []
        if not has_httponly:
            missing.append("HttpOnly")
        if is_https and not has_secure:
            missing.append("Secure")
        if not has_samesite:
            missing.append("SameSite")

        if missing:
            severity = "medium" if ("HttpOnly" in missing or (is_https and "Secure" in missing)) else "low"
            findings.append(
                ScanFinding(
                    category="cookies",
                    title=f"Cookie '{safe_name}' missing security attributes",
                    severity=severity,
                    evidence=f"Cookie '{safe_name}' is missing: {', '.join(missing)}.",
                    remediation=(
                        "Set HttpOnly, Secure (over HTTPS), and SameSite=Lax (or Strict) on "
                        "session and sensitive cookies."
                    ),
                    reference="OWASP A07:2021 - Identification and Authentication Failures",
                )
            )
    return findings


def _extract_banners(response: SafeHttpResponse) -> tuple[list[ScanFinding], list[ProductVersion]]:
    findings: list[ScanFinding] = []
    products: list[ProductVersion] = []
    seen_products: set[tuple[str, str]] = set()

    for header_name in ("Server", "X-Powered-By", "X-AspNet-Version"):
        value = response.get_header(header_name)
        if not value:
            continue
        safe_val = clean_untrusted(value, 160)
        findings.append(
            ScanFinding(
                category="headers",
                title=f"Technology disclosure via {header_name} header",
                severity="info",
                evidence=f"{header_name}: {safe_val}",
                remediation=(
                    f"Suppress or minimize version details in the {header_name} response header."
                ),
                reference="OWASP A05:2021 - Security Misconfiguration",
            )
        )
        for match in _BANNER_RE.finditer(value):
            prod = match.group(1).lower()
            ver = match.group(2)
            key = (prod, ver)
            if key not in seen_products:
                seen_products.add(key)
                products.append(ProductVersion(product=prod, version=ver, source=header_name))
    return findings, products


def _check_forms(response: SafeHttpResponse) -> list[ScanFinding]:
    content_type = (response.get_header("Content-Type") or "").lower()
    if "html" not in content_type or not response.body:
        return []

    html_text = response.body[:_MAX_HTML_BYTES].decode("utf-8", errors="replace")
    parser = _FormInspector()
    try:
        parser.feed(html_text)
        parser.close()
    except Exception:
        # Treat malformed HTML defensively; never abort the whole scan.
        return []

    findings: list[ScanFinding] = []
    base_origin = _origin_tuple(response.final_url)

    for idx, form in enumerate(parser.forms, start=1):
        method = str(form["method"])
        raw_action = str(form["action"])
        action_url = urljoin(response.final_url, raw_action) if raw_action else response.final_url
        safe_action = clean_untrusted(action_url, 160)
        action_origin = _origin_tuple(action_url)

        if form["has_password"] and action_origin is not None and action_origin[0] == "http":
            findings.append(
                ScanFinding(
                    category="forms",
                    title=f"Password form #{idx} submits over plaintext HTTP",
                    severity="high",
                    evidence=f"Form action '{safe_action}' uses http:// and contains a password field.",
                    remediation="Serve login and password forms exclusively over HTTPS.",
                    reference="OWASP A02:2021 - Cryptographic Failures",
                )
            )
        if method == "post" and not form["has_csrf_hint"]:
            findings.append(
                ScanFinding(
                    category="forms",
                    title=f"POST form #{idx} has no apparent anti-CSRF hidden field",
                    severity="low",
                    evidence=f"POST form targeting '{safe_action}' lacked a recognizable CSRF token input.",
                    remediation=(
                        "Verify the form enforces anti-CSRF protection (synchronizer token, "
                        "SameSite cookies, and Origin validation)."
                    ),
                    reference="OWASP A01:2021 - Broken Access Control",
                )
            )
        if base_origin is not None and action_origin is not None and action_origin != base_origin:
            findings.append(
                ScanFinding(
                    category="forms",
                    title=f"Form #{idx} submits to a different origin",
                    severity="info",
                    evidence=f"Form submits from page origin to '{safe_action}'.",
                    remediation="Confirm cross-origin form submissions are intentional and trusted.",
                    reference="OWASP A05:2021 - Security Misconfiguration",
                )
            )
    return findings


def analyze_http_response(
    response: SafeHttpResponse,
) -> tuple[list[ScanFinding], list[ProductVersion]]:
    """Run all passive checks against a SafeHttpResponse (zero extra network calls)."""
    findings: list[ScanFinding] = []
    findings.extend(_check_security_headers(response))
    findings.extend(_check_cookies(response))
    banner_findings, products = _extract_banners(response)
    findings.extend(banner_findings)
    findings.extend(_check_forms(response))
    return findings, products
