"""Server-side target allowlist and strict IP address validation (SSRF defense)."""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterable
from dataclasses import dataclass
from urllib.parse import urlsplit

ALLOWED_SCHEMES = frozenset({"http", "https"})

# Hostname validation rejects whitespace, option-like leading '-', wildcards, and control chars.
_HOSTNAME_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$")

# Unconditionally blocked ranges even when scanning allowlisted private lab containers.
_ALWAYS_BLOCKED_NETWORKS = (
    # Cloud metadata services (AWS/GCP/Azure/Alibaba IMDS)
    ipaddress.ip_network("169.254.169.254/32"),
    ipaddress.ip_network("169.254.170.2/32"),
    ipaddress.ip_network("100.100.100.200/32"),
    ipaddress.ip_network("fd00:ec2::254/128"),
    # Link-local
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("fe80::/10"),
    # Loopback
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("::1/128"),
    # Unspecified / "this network"
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("::/128"),
    # Carrier-grade NAT (RFC 6598)
    ipaddress.ip_network("100.64.0.0/10"),
    # Legacy IPv6 transition & site-local spaces
    ipaddress.ip_network("fec0::/10"),
    ipaddress.ip_network("64:ff9b::/96"),
    ipaddress.ip_network("2002::/16"),
    ipaddress.ip_network("2001::/32"),
)

_IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address


class TargetNotAllowedError(ValueError):
    """Raised when a URL is malformed or not on the server-side target allowlist."""


class SSRFBlockedError(ValueError):
    """Raised when a resolved IP address violates SSRF safety rules."""


def _default_port(scheme: str) -> int:
    return 443 if scheme == "https" else 80


def _validate_hostname(raw_host: str) -> str:
    host = raw_host.strip().lower()
    if not host:
        raise TargetNotAllowedError("Target URL is missing a hostname.")
    if host.startswith("-") or "*" in host:
        raise TargetNotAllowedError(f"Invalid hostname: {raw_host!r}.")
    if "%" in host:
        raise TargetNotAllowedError("IPv6 zone identifiers are not allowed.")
    # Accept literal IPv4/IPv6 addresses or strict RFC-style hostnames.
    try:
        parsed_ip = ipaddress.ip_address(host)
        return str(parsed_ip)
    except ValueError:
        pass
    if len(host) > 253 or not _HOSTNAME_RE.fullmatch(host):
        raise TargetNotAllowedError(f"Invalid hostname: {raw_host!r}.")
    return host


def _parse_url_parts(raw_url: str) -> tuple[str, str, int, str]:
    """Parse and strictly validate scheme, host, port, and path+query."""
    if not raw_url or not isinstance(raw_url, str):
        raise TargetNotAllowedError("Target URL must be a non-empty string.")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw_url):
        raise TargetNotAllowedError("Target URL must not contain control characters.")
    stripped = raw_url.strip()
    if stripped != raw_url:
        raise TargetNotAllowedError("Target URL must not have leading or trailing whitespace.")

    parsed = urlsplit(stripped)
    scheme = parsed.scheme.lower()
    if scheme not in ALLOWED_SCHEMES:
        raise TargetNotAllowedError(f"Unsupported URL scheme: {parsed.scheme!r}.")
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise TargetNotAllowedError("Target URL must not contain embedded credentials.")
    if not parsed.hostname:
        raise TargetNotAllowedError("Target URL is missing a hostname.")

    host = _validate_hostname(parsed.hostname)
    try:
        port = parsed.port
    except ValueError as exc:
        raise TargetNotAllowedError("Target URL contains an invalid port.") from exc
    if port is None:
        port = _default_port(scheme)
    elif not (1 <= port <= 65535):
        raise TargetNotAllowedError(f"Target URL port out of range: {port}.")

    path = parsed.path or "/"
    if not path.startswith("/"):
        path = "/" + path
    request_target = f"{path}?{parsed.query}" if parsed.query else path
    return scheme, host, port, request_target


@dataclass(frozen=True)
class AllowedTarget:
    """Canonical representation of an authorized scan target origin."""

    scheme: str
    host: str
    port: int

    @property
    def host_header(self) -> str:
        formatted_host = f"[{self.host}]" if ":" in self.host else self.host
        if self.port == _default_port(self.scheme):
            return formatted_host
        return f"{formatted_host}:{self.port}"

    @property
    def canonical_origin(self) -> str:
        return f"{self.scheme}://{self.host_header}"

    @property
    def key(self) -> tuple[str, str, int]:
        return (self.scheme, self.host, self.port)


@dataclass(frozen=True)
class ValidatedRequestTarget:
    """A full HTTP request URL that matched the server-side allowlist."""

    origin: AllowedTarget
    url: str
    request_target: str


class TargetAllowlist:
    """Immutable server-side allowlist matched strictly on (scheme, host, port)."""

    def __init__(self, targets: Iterable[AllowedTarget]) -> None:
        unique: dict[tuple[str, str, int], AllowedTarget] = {}
        for target in targets:
            unique[target.key] = target
        if not unique:
            raise TargetNotAllowedError("Target allowlist cannot be empty.")
        self._targets = unique

    @classmethod
    def from_urls(cls, urls: Iterable[str]) -> TargetAllowlist:
        parsed_targets: list[AllowedTarget] = []
        for raw in urls:
            if "*" in raw:
                raise TargetNotAllowedError("Allowlist entries must not contain wildcards.")
            parsed = urlsplit(raw)
            if parsed.query or parsed.fragment:
                raise TargetNotAllowedError(
                    f"Allowlist entry must not contain query or fragment: {raw!r}."
                )
            scheme, host, port, _ = _parse_url_parts(raw)
            parsed_targets.append(AllowedTarget(scheme=scheme, host=host, port=port))
        return cls(parsed_targets)

    def list_targets(self) -> tuple[AllowedTarget, ...]:
        return tuple(self._targets.values())

    def validate_url(self, raw_url: str) -> ValidatedRequestTarget:
        """Validate a URL against the allowlist and return its normalized components."""
        scheme, host, port, request_target = _parse_url_parts(raw_url)
        key = (scheme, host, port)
        origin = self._targets.get(key)
        if origin is None:
            raise TargetNotAllowedError(f"Target is not on the server allowlist: {scheme}://{host}:{port}")
        canonical_url = f"{origin.canonical_origin}{request_target}"
        return ValidatedRequestTarget(
            origin=origin,
            url=canonical_url,
            request_target=request_target,
        )

    def is_allowed(self, raw_url: str) -> bool:
        try:
            self.validate_url(raw_url)
            return True
        except TargetNotAllowedError:
            return False


def validate_ip_address(ip_str: str, *, allow_private_lab: bool = False) -> _IPAddress:
    """Strictly parse and validate an IP address against SSRF blocklists.

    - Rejects non-canonical numeric/octal/hex/shorthand encodings (via ipaddress).
    - Rejects IPv6 scope/zone identifiers ('%').
    - Unwraps IPv4-mapped IPv6 addresses (e.g. ::ffff:127.0.0.1) before checking.
    - Unconditionally blocks cloud metadata, link-local, loopback, unspecified,
      multicast, reserved, CGNAT, and legacy transition ranges.
    - Blocks RFC1918/ULA private addresses unless allow_private_lab=True.
    """
    if not ip_str or not isinstance(ip_str, str):
        raise SSRFBlockedError("Empty IP address.")
    if "%" in ip_str:
        raise SSRFBlockedError("IPv6 zone identifiers are blocked.")

    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError as exc:
        raise SSRFBlockedError(f"Invalid or non-canonical IP address: {ip_str!r}.") from exc

    # Unwrap IPv4-mapped IPv6 addresses so ::ffff:169.254.169.254 cannot evade IPv4 checks.
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped

    if ip.is_unspecified or ip.is_multicast or ip.is_reserved or ip.is_loopback or ip.is_link_local:
        raise SSRFBlockedError(f"Blocked non-routable IP address: {ip}.")

    for network in _ALWAYS_BLOCKED_NETWORKS:
        if ip in network:
            raise SSRFBlockedError(f"Blocked restricted IP range ({network}): {ip}.")

    if ip.is_private:
        if not allow_private_lab:
            raise SSRFBlockedError(f"Blocked private IP address: {ip}.")
        return ip

    if not ip.is_global:
        raise SSRFBlockedError(f"Blocked non-global IP address: {ip}.")

    return ip
