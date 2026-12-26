"""SSRF-safe HTTP client with single-resolve DNS pinning and strict redirect validation.

Why custom pinned-IP connections?
Calling socket.getaddrinfo() and then handing the hostname to a regular HTTP client
creates a DNS-rebinding race (TOCTOU): the client resolves DNS a second time and may
connect to an internal address. Here we resolve once, validate EVERY returned IP, and
open the TCP socket directly to the validated IP while preserving Host header and TLS SNI.
"""

from __future__ import annotations

import http.client
import socket
import ssl
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any
from urllib.parse import urldefrag, urljoin

from app.scanner.allowlist import (
    AllowedTarget,
    SSRFBlockedError,
    TargetAllowlist,
    TargetNotAllowedError,
    validate_ip_address,
)

REDIRECT_STATUS_CODES = frozenset({301, 302, 303, 307, 308})
_CHUNK_SIZE = 8192
_DEFAULT_USER_AGENT = "WebGuard/0.1 (Authorized Lab Scanner)"

ResolverFunc = Callable[..., list[tuple[Any, ...]]]
ConnectionFactory = Callable[[AllowedTarget, str, float], Any]


class SafeHttpError(RuntimeError):
    """Base error for SSRF-safe HTTP client failures."""


class DNSResolutionError(SafeHttpError):
    """Raised when hostname resolution fails or returns no addresses."""


class TooManyRedirectsError(SafeHttpError):
    """Raised when redirect hops exceed max_redirects."""


class ResponseTooLargeError(SafeHttpError):
    """Raised when a response body exceeds max_response_bytes."""


class SafeHttpTimeoutError(SafeHttpError):
    """Raised when connecting to or reading from a target times out."""


@dataclass(frozen=True)
class SafeHttpResponse:
    """Bounded HTTP response preserving raw header pairs (e.g. multiple Set-Cookie headers)."""

    url: str
    final_url: str
    status_code: int
    headers: tuple[tuple[str, str], ...]
    body: bytes
    pinned_ip: str
    redirect_chain: tuple[str, ...]

    def get_header(self, name: str, default: str | None = None) -> str | None:
        target = name.lower()
        for key, value in self.headers:
            if key.lower() == target:
                return value
        return default

    def get_headers(self, name: str) -> list[str]:
        target = name.lower()
        return [value for key, value in self.headers if key.lower() == target]


class _PinnedHTTPConnection(http.client.HTTPConnection):
    """HTTPConnection that connects directly to a pre-validated IP address."""

    def __init__(self, pinned_ip: str, port: int, timeout: float) -> None:
        super().__init__(host=pinned_ip, port=port, timeout=timeout)
        self._pinned_ip = pinned_ip

    def connect(self) -> None:
        self.sock = socket.create_connection((self._pinned_ip, self.port), self.timeout)


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection that connects directly to a validated IP while verifying TLS SNI."""

    def __init__(
        self,
        pinned_ip: str,
        port: int,
        timeout: float,
        *,
        sni_hostname: str,
        context: ssl.SSLContext | None = None,
    ) -> None:
        super().__init__(
            host=sni_hostname,
            port=port,
            timeout=timeout,
            context=context or ssl.create_default_context(),
        )
        self._pinned_ip = pinned_ip
        self._sni_hostname = sni_hostname

    def connect(self) -> None:
        raw_sock = socket.create_connection((self._pinned_ip, self.port), self.timeout)
        self.sock = self._context.wrap_socket(raw_sock, server_hostname=self._sni_hostname)


def _default_connection_factory(
    target: AllowedTarget,
    pinned_ip: str,
    timeout: float,
) -> http.client.HTTPConnection:
    if target.scheme == "https":
        return _PinnedHTTPSConnection(
            pinned_ip=pinned_ip,
            port=target.port,
            timeout=timeout,
            sni_hostname=target.host,
        )
    return _PinnedHTTPConnection(pinned_ip=pinned_ip, port=target.port, timeout=timeout)


def _validate_request_headers(headers: Mapping[str, str] | None) -> dict[str, str]:
    clean: dict[str, str] = {}
    if not headers:
        return clean
    for key, value in headers.items():
        if "\r" in key or "\n" in key or "\x00" in key:
            raise SafeHttpError(f"Invalid header name: {key!r}.")
        if "\r" in value or "\n" in value or "\x00" in value:
            raise SafeHttpError(f"Invalid header value for {key!r}.")
        clean[key] = value
    return clean


def resolve_and_validate(
    target: AllowedTarget,
    *,
    resolver: ResolverFunc = socket.getaddrinfo,
    allow_private_lab: bool = False,
) -> str:
    """Resolve target.host ONCE, validate every returned IP, and return the pinned IP."""
    try:
        results = resolver(target.host, target.port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise DNSResolutionError(f"Could not resolve target host {target.host!r}.") from exc

    if not results:
        raise DNSResolutionError(f"DNS returned no addresses for {target.host!r}.")

    validated_ips: list[str] = []
    seen: set[str] = set()
    for entry in results:
        sockaddr = entry[4]
        raw_ip = sockaddr[0]
        if raw_ip in seen:
            continue
        seen.add(raw_ip)
        validated = validate_ip_address(raw_ip, allow_private_lab=allow_private_lab)
        validated_ips.append(str(validated))

    return validated_ips[0]


def _read_bounded_body(response: Any, max_bytes: int) -> bytes:
    """Read response body strictly capped at max_bytes."""
    content_length = response.getheader("Content-Length")
    if content_length is not None:
        try:
            declared = int(content_length.strip())
        except ValueError:
            declared = None
        if declared is not None and declared > max_bytes:
            raise ResponseTooLargeError(
                f"Declared Content-Length ({declared}) exceeds limit ({max_bytes})."
            )

    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = response.read(_CHUNK_SIZE)
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise ResponseTooLargeError(f"Response body exceeds limit ({max_bytes} bytes).")
        chunks.append(chunk)
    return b"".join(chunks)


class SafeHttpClient:
    """Allowlist-enforced, SSRF-resistant HTTP/HTTPS GET client."""

    def __init__(
        self,
        allowlist: TargetAllowlist,
        *,
        timeout_seconds: float = 10.0,
        max_response_bytes: int = 1_048_576,
        max_redirects: int = 3,
        allow_private_lab: bool = True,
        resolver: ResolverFunc = socket.getaddrinfo,
        connection_factory: ConnectionFactory = _default_connection_factory,
    ) -> None:
        if timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be positive.")
        if max_response_bytes <= 0:
            raise ValueError("max_response_bytes must be positive.")
        if max_redirects < 0:
            raise ValueError("max_redirects cannot be negative.")

        self._allowlist = allowlist
        self._timeout = float(timeout_seconds)
        self._max_bytes = max_response_bytes
        self._max_redirects = max_redirects
        self._allow_private_lab = allow_private_lab
        self._resolver = resolver
        self._connection_factory = connection_factory

    def get(
        self,
        url: str,
        *,
        headers: Mapping[str, str] | None = None,
    ) -> SafeHttpResponse:
        """Perform a bounded, DNS-pinned GET request, re-validating every redirect hop."""
        extra_headers = _validate_request_headers(headers)
        initial_validated = self._allowlist.validate_url(url)
        current_url = initial_validated.url
        redirect_chain: list[str] = []

        for hop in range(self._max_redirects + 1):
            validated = self._allowlist.validate_url(current_url)
            pinned_ip = resolve_and_validate(
                validated.origin,
                resolver=self._resolver,
                allow_private_lab=self._allow_private_lab,
            )

            req_headers = {
                "Host": validated.origin.host_header,
                "User-Agent": _DEFAULT_USER_AGENT,
                "Accept-Encoding": "identity",
                "Connection": "close",
            }
            req_headers.update(extra_headers)
            # Ensure Host header always stays pinned to the validated allowlisted origin.
            req_headers["Host"] = validated.origin.host_header

            conn = self._connection_factory(validated.origin, pinned_ip, self._timeout)
            try:
                conn.request("GET", validated.request_target, headers=req_headers)
                raw_resp = conn.getresponse()
                status_code = int(raw_resp.status)
                raw_headers = tuple((str(k), str(v)) for k, v in raw_resp.getheaders())

                if status_code in REDIRECT_STATUS_CODES:
                    location = raw_resp.getheader("Location")
                    if not location:
                        raise SafeHttpError(f"Redirect ({status_code}) missing Location header.")
                    if hop >= self._max_redirects:
                        raise TooManyRedirectsError(
                            f"Exceeded maximum redirects ({self._max_redirects})."
                        )
                    next_url, _ = urldefrag(urljoin(validated.url, location.strip()))
                    # Re-validate immediately before following any redirect.
                    self._allowlist.validate_url(next_url)
                    redirect_chain.append(validated.url)
                    current_url = next_url
                    continue

                body = _read_bounded_body(raw_resp, self._max_bytes)
                return SafeHttpResponse(
                    url=initial_validated.url,
                    final_url=validated.url,
                    status_code=status_code,
                    headers=raw_headers,
                    body=body,
                    pinned_ip=pinned_ip,
                    redirect_chain=tuple(redirect_chain),
                )
            except (socket.timeout, TimeoutError) as exc:
                raise SafeHttpTimeoutError(
                    f"Timed out connecting to or reading from {validated.origin.canonical_origin}."
                ) from exc
            finally:
                conn.close()

        raise TooManyRedirectsError(f"Exceeded maximum redirects ({self._max_redirects}).")
