"""Shared immutable data types and sanitization helpers for scanner modules."""

from __future__ import annotations

from dataclasses import dataclass

from app.audit import sanitize_text

SEVERITY_ORDER = {
    "info": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}


def clean_untrusted(value: str, max_length: int = 300) -> str:
    """Strip/escape control chars and truncate untrusted target or API text."""
    return sanitize_text(str(value), max_length=max_length)


@dataclass(frozen=True)
class ScanFinding:
    """Normalized finding ready to persist into the Finding ORM table."""

    category: str
    title: str
    severity: str
    evidence: str
    remediation: str
    reference: str | None = None
    cvss_score: float | None = None

    def __post_init__(self) -> None:
        if self.severity not in SEVERITY_ORDER:
            raise ValueError(f"Invalid finding severity: {self.severity!r}")


@dataclass(frozen=True)
class ServiceInfo:
    """Parsed open port and service banner discovered via restricted Nmap."""

    port: int
    protocol: str
    state: str
    service: str
    product: str
    version: str
    cpe: str | None = None


@dataclass(frozen=True)
class ProductVersion:
    """Normalized product + version pair extracted from a banner or service probe."""

    product: str
    version: str
    source: str
