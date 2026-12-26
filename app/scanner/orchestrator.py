"""Scan orchestrator coordinating all checks, limits, status tracking, and persistence.

Key guarantees:
- Re-checks the server-side TargetAllowlist on every scan start (never trusts caller/DB).
- Enforces per-user concurrency cap AND per-user rate limit atomically via ScanRateLimiter.
- Routes all HTTP requests through Module 5 SafeHttpClient.
- Marks a scan 'partial' if any check fails, 'failed' if all attempted checks fail.
- Records an explicit 'CVE lookup unavailable' finding whenever NVD fails — never '0 CVEs'.
- Persists Finding rows with both scan_id and user_id, and emits redacted audit logs.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

from sqlalchemy.orm import Session, sessionmaker

from app.audit import AuditLogger
from app.config import Settings
from app.db import db_session_scope
from app.models import Finding, Scan, utcnow
from app.scanner.allowlist import SSRFBlockedError, TargetAllowlist, TargetNotAllowedError
from app.scanner.headers import analyze_http_response
from app.scanner.nvd import NvdClient
from app.scanner.ports import PortScanError, scan_allowlisted_ports
from app.scanner.reflection import check_benign_reflection
from app.scanner.safe_http import SafeHttpClient, SafeHttpError
from app.scanner.types import (
    SEVERITY_ORDER,
    ProductVersion,
    ScanFinding,
    ServiceInfo,
    clean_untrusted,
)
from app.security.ratelimit import ScanRateLimiter

MAX_CVE_LOOKUPS_PER_SCAN = 5
CVE_UNAVAILABLE_TITLE = "CVE lookup unavailable"

PortScannerFunc = Callable[..., tuple[list[ServiceInfo], list[ScanFinding]]]


class ScanRateLimitExceeded(RuntimeError):
    """Raised when a user exceeds their per-minute scan quota."""

    def __init__(self, message: str, retry_after_seconds: float) -> None:
        super().__init__(message)
        self.retry_after_seconds = retry_after_seconds


@dataclass(frozen=True)
class ScanResult:
    """Summary returned after a scan finishes."""

    scan_id: int
    target_url: str
    status: str  # "completed", "partial", or "failed"
    overall_severity: str
    findings_count: int
    cve_status: str  # "ok", "cached", "unavailable", "skipped", or "not_run"
    warnings: tuple[str, ...]
    error_message: str | None


def compute_overall_severity(findings: list[ScanFinding]) -> str:
    """Return the highest severity across findings, defaulting to 'info'."""
    if not findings:
        return "info"
    return max(findings, key=lambda f: SEVERITY_ORDER.get(f.severity, 0)).severity


def _dedupe_products(products: list[ProductVersion]) -> list[ProductVersion]:
    seen: set[tuple[str, str]] = set()
    unique: list[ProductVersion] = []
    for item in products:
        key = (item.product.strip().lower(), item.version.strip().lower())
        if not key[0] or not key[1] or key in seen:
            continue
        seen.add(key)
        unique.append(ProductVersion(product=key[0], version=key[1], source=item.source))
        if len(unique) >= MAX_CVE_LOOKUPS_PER_SCAN:
            break
    return unique


class ScanOrchestrator:
    """Runs authorized, rate-limited, allowlist-enforced scans and persists results."""

    def __init__(
        self,
        settings: Settings,
        session_factory: sessionmaker[Session],
        audit_logger: AuditLogger,
        *,
        allowlist: TargetAllowlist | None = None,
        scan_limiter: ScanRateLimiter | None = None,
        http_client: SafeHttpClient | None = None,
        nvd_client: NvdClient | None = None,
        port_scanner: PortScannerFunc = scan_allowlisted_ports,
    ) -> None:
        self._settings = settings
        self._session_factory = session_factory
        self._audit = audit_logger
        self._allowlist = allowlist or TargetAllowlist.from_urls(settings.allowed_targets)
        self._limiter = scan_limiter or ScanRateLimiter(
            per_minute=settings.scan_rate_limit_per_minute,
            max_concurrent_per_user=1,
            max_concurrent_global=4,
        )
        self._http_client = http_client or SafeHttpClient(
            self._allowlist,
            timeout_seconds=settings.http_timeout_seconds,
            max_response_bytes=settings.scan_max_response_bytes,
            allow_private_lab=True,
        )
        self._nvd_client = nvd_client or NvdClient(
            base_url=settings.nvd_api_base_url,
            api_key=settings.nvd_api_key,
            timeout_seconds=settings.http_timeout_seconds,
            max_response_bytes=settings.scan_max_response_bytes,
        )
        self._port_scanner = port_scanner

    @property
    def allowlist(self) -> TargetAllowlist:
        return self._allowlist

    def _fail_scan_record(self, scan_id: int, message: str) -> None:
        with db_session_scope(self._session_factory) as db:
            scan = db.get(Scan, scan_id)
            if scan is not None:
                scan.status = "failed"
                scan.finished_at = utcnow()
                scan.error_message = clean_untrusted(message, 480)
                db.commit()

    def run_scan(
        self,
        user_id: int,
        target_url: str,
        *,
        client_ip: str | None = None,
        run_ports: bool = True,
        run_reflection: bool | None = None,
        run_cve_lookup: bool = True,
    ) -> ScanResult:
        """Execute a full posture scan under allowlist, rate, and concurrency controls."""
        # 1. Always re-check the server-side allowlist right when a scan starts.
        try:
            validated = self._allowlist.validate_url(target_url)
        except TargetNotAllowedError:
            self._audit.record(
                "scan.denied",
                "denied",
                actor_id=user_id,
                client_ip=client_ip,
                target=str(target_url),
                details={"reason": "not_allowlisted"},
            )
            raise

        canonical_target = validated.url
        do_reflection = (
            self._settings.enable_reflection_check if run_reflection is None else run_reflection
        )

        # 2. Enforce per-user concurrency cap FIRST, then per-minute rate limit inside it.
        with self._limiter.reserve_slot(user_id):
            rate = self._limiter.check_rate(user_id)
            if not rate.allowed:
                self._audit.record(
                    "scan.denied",
                    "denied",
                    actor_id=user_id,
                    client_ip=client_ip,
                    target=canonical_target,
                    details={"reason": "rate_limited"},
                )
                raise ScanRateLimitExceeded(
                    "Scan rate limit exceeded. Please wait before starting another scan.",
                    retry_after_seconds=rate.retry_after_seconds,
                )

            # 3. Create 'running' scan record.
            with db_session_scope(self._session_factory) as db:
                scan = Scan(
                    user_id=user_id,
                    target_url=canonical_target,
                    status="running",
                    overall_severity="info",
                    started_at=utcnow(),
                )
                db.add(scan)
                db.commit()
                scan_id = scan.id

            self._audit.record(
                "scan.start",
                "info",
                actor_id=user_id,
                client_ip=client_ip,
                target=canonical_target,
                details={"scan_id": scan_id},
            )

            findings: list[ScanFinding] = []
            products: list[ProductVersion] = []
            warnings: list[str] = []
            checks_attempted = 0
            checks_failed = 0
            cve_status = "not_run"

            try:
                # 4. Passive HTTP headers, cookies, banners, and form hygiene (via SafeHttpClient).
                checks_attempted += 1
                try:
                    response = self._http_client.get(canonical_target)
                    header_findings, header_products = analyze_http_response(response)
                    findings.extend(header_findings)
                    products.extend(header_products)
                except (SafeHttpError, TargetNotAllowedError, SSRFBlockedError):
                    checks_failed += 1
                    warnings.append("HTTP security header check unavailable.")

                # 5. Optional benign alphanumeric reflection indicator (via SafeHttpClient).
                if do_reflection:
                    checks_attempted += 1
                    try:
                        refl_findings = check_benign_reflection(self._http_client, canonical_target)
                        findings.extend(refl_findings)
                    except (SafeHttpError, TargetNotAllowedError, SSRFBlockedError, ValueError):
                        checks_failed += 1
                        warnings.append("Benign reflection indicator check unavailable.")

                # 6. Restricted non-root Nmap port/service inventory (validated IP only).
                if run_ports:
                    checks_attempted += 1
                    try:
                        services, port_findings = self._port_scanner(
                            self._allowlist,
                            canonical_target,
                            timeout_seconds=self._settings.nmap_timeout_seconds,
                            allow_private_lab=True,
                        )
                        findings.extend(port_findings)
                        for svc in services:
                            if svc.product and svc.version:
                                products.append(
                                    ProductVersion(
                                        product=svc.product,
                                        version=svc.version,
                                        source="nmap",
                                    )
                                )
                    except (PortScanError, TargetNotAllowedError, SSRFBlockedError):
                        checks_failed += 1
                        warnings.append("Port/service inventory check unavailable.")

                # 7. NVD potential CVE lookup (never reports '0 CVEs' when lookup fails).
                if run_cve_lookup:
                    unique_products = _dedupe_products(products)
                    if not unique_products:
                        cve_status = "skipped"
                    else:
                        checks_attempted += 1
                        any_unavailable = False
                        all_cached = True
                        unavailable_msgs: list[str] = []

                        with db_session_scope(self._session_factory) as db:
                            for prod in unique_products:
                                result = self._nvd_client.lookup_potential_cves_with_status(
                                    prod.product, prod.version, db=db
                                )
                                if result.status == "unavailable":
                                    any_unavailable = True
                                    all_cached = False
                                    if result.message:
                                        unavailable_msgs.append(result.message)
                                elif result.status == "ok":
                                    all_cached = False
                                    findings.extend(result.findings)
                                elif result.status == "cached":
                                    findings.extend(result.findings)
                                else:
                                    all_cached = False

                        if any_unavailable:
                            checks_failed += 1
                            cve_status = "unavailable"
                            detail_msg = unavailable_msgs[0] if unavailable_msgs else CVE_UNAVAILABLE_TITLE
                            warnings.append(CVE_UNAVAILABLE_TITLE)
                            findings.append(
                                ScanFinding(
                                    category="cve",
                                    title=CVE_UNAVAILABLE_TITLE,
                                    severity="info",
                                    evidence=(
                                        f"{detail_msg} No claim is made that the target has 0 CVEs."
                                    ),
                                    remediation=(
                                        "Check NVD API connectivity, API key rate limits, or retry "
                                        "the scan later to complete potential CVE correlation."
                                    ),
                                    reference="NVD API v2.0",
                                )
                            )
                        else:
                            cve_status = "cached" if all_cached else "ok"

                # 8. Determine overall scan status & severity.
                if checks_attempted > 0 and checks_failed == checks_attempted:
                    status = "failed"
                elif checks_failed > 0:
                    status = "partial"
                else:
                    status = "completed"

                overall_severity = compute_overall_severity(findings)
                error_summary = clean_untrusted(" | ".join(warnings), 480) if warnings else None

                # 9. Persist findings and finalize scan record atomically.
                with db_session_scope(self._session_factory) as db:
                    scan = db.get(Scan, scan_id)
                    assert scan is not None
                    for item in findings:
                        db.add(
                            Finding(
                                scan_id=scan_id,
                                user_id=user_id,
                                category=clean_untrusted(item.category, 64),
                                title=clean_untrusted(item.title, 200),
                                severity=item.severity,
                                evidence=clean_untrusted(item.evidence, 2000),
                                remediation=clean_untrusted(item.remediation, 2000),
                                reference=(
                                    clean_untrusted(item.reference, 255)
                                    if item.reference is not None
                                    else None
                                ),
                                cvss_score=item.cvss_score,
                            )
                        )
                    scan.status = status
                    scan.overall_severity = overall_severity
                    scan.finished_at = utcnow()
                    scan.error_message = error_summary
                    db.commit()

                audit_outcome = "success" if status == "completed" else ("error" if status == "failed" else "info")
                self._audit.record(
                    "scan.complete",
                    audit_outcome,
                    actor_id=user_id,
                    client_ip=client_ip,
                    target=canonical_target,
                    details={
                        "scan_id": scan_id,
                        "status": status,
                        "severity": overall_severity,
                        "findings_count": len(findings),
                        "cve_status": cve_status,
                    },
                )
                return ScanResult(
                    scan_id=scan_id,
                    target_url=canonical_target,
                    status=status,
                    overall_severity=overall_severity,
                    findings_count=len(findings),
                    cve_status=cve_status,
                    warnings=tuple(warnings),
                    error_message=error_summary,
                )
            except Exception:
                self._fail_scan_record(scan_id, "Scan failed due to an unexpected internal error.")
                self._audit.record(
                    "scan.complete",
                    "error",
                    actor_id=user_id,
                    client_ip=client_ip,
                    target=canonical_target,
                    details={"scan_id": scan_id, "status": "failed"},
                )
                raise
