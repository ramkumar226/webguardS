"""NVD API v2.0 CVE lookup client routed through the Module 5 SSRF-safe HTTP client.

Design notes:
- Uses SafeHttpClient with allow_private_lab=False and an allowlist containing ONLY
  the configured NVD API origin (cannot hit internal/lab/metadata hosts).
- Treats ALL NVD JSON responses as untrusted input (type, regex, bounds, size checks).
- Matching a product/version banner produces a "POTENTIAL" CVE finding only; it never
  claims the vulnerability is confirmed (backported patches or configs may apply).
- Supports optional SQLite CveCache to stay well within NVD rate limits.
"""

from __future__ import annotations

import json
import math
import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any
from urllib.parse import urlencode, urlsplit

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import CveCache
from app.scanner.allowlist import TargetAllowlist
from app.scanner.safe_http import SafeHttpClient, SafeHttpError
from app.scanner.types import ScanFinding, clean_untrusted

_PRODUCT_RE = re.compile(r"^[a-z0-9][a-z0-9._ -]{1,48}$")
_VERSION_RE = re.compile(r"^\d+(?:\.\d+){0,4}[a-z0-9._-]{0,12}$")
_CVE_ID_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")
_MAX_RESULTS_PER_QUERY = 10
_DEFAULT_CACHE_TTL_HOURS = 24


def _as_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _severity_from_cvss(score: float | None) -> str:
    if score is None:
        return "info"
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0.0:
        return "low"
    return "info"


def _extract_cvss_score(metrics: Any) -> float | None:
    if not isinstance(metrics, dict):
        return None
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(key)
        if not isinstance(entries, list) or not entries:
            continue
        first = entries[0]
        if not isinstance(first, dict):
            continue
        cvss_data = first.get("cvssData")
        if not isinstance(cvss_data, dict):
            continue
        raw_score = cvss_data.get("baseScore")
        if isinstance(raw_score, bool) or not isinstance(raw_score, (int, float)):
            continue
        score = float(raw_score)
        if math.isfinite(score) and 0.0 <= score <= 10.0:
            return score
    return None


def _extract_english_description(descriptions: Any) -> str:
    if not isinstance(descriptions, list):
        return "No description provided by NVD."
    for item in descriptions:
        if not isinstance(item, dict):
            continue
        if item.get("lang") == "en" and isinstance(item.get("value"), str):
            return clean_untrusted(item["value"].strip(), 350)
    return "No English description provided by NVD."


def parse_nvd_response_strict(
    raw_json: str, *, max_results: int = _MAX_RESULTS_PER_QUERY
) -> tuple[list[dict[str, Any]], bool]:
    """Parse untrusted NVD v2.0 JSON and return (records, is_valid_payload).

    Distinguishes a valid empty result ('0 CVEs') from malformed/unexpected JSON.
    """
    try:
        payload = json.loads(raw_json)
    except json.JSONDecodeError:
        return [], False

    if not isinstance(payload, dict):
        return [], False
    vulns = payload.get("vulnerabilities")
    if not isinstance(vulns, list):
        return [], False

    parsed: list[dict[str, Any]] = []
    for entry in vulns:
        if len(parsed) >= max_results:
            break
        if not isinstance(entry, dict):
            continue
        cve = entry.get("cve")
        if not isinstance(cve, dict):
            continue
        cve_id = cve.get("id")
        if not isinstance(cve_id, str) or not _CVE_ID_RE.fullmatch(cve_id):
            continue
        score = _extract_cvss_score(cve.get("metrics"))
        desc = _extract_english_description(cve.get("descriptions"))
        parsed.append({"id": cve_id, "cvss_score": score, "description": desc})
    return parsed, True


def parse_nvd_response(raw_json: str, *, max_results: int = _MAX_RESULTS_PER_QUERY) -> list[dict[str, Any]]:
    """Defensively parse untrusted NVD v2.0 JSON into a bounded list of clean records."""
    records, _ = parse_nvd_response_strict(raw_json, max_results=max_results)
    return records


@dataclass(frozen=True)
class NvdLookupResult:
    """Explicit lookup outcome so failures are never reported as '0 CVEs'."""

    status: str  # "ok", "cached", "unavailable", or "skipped"
    findings: list[ScanFinding]
    message: str | None = None


def _origin_from_base_url(base_url: str) -> str:
    parts = urlsplit(base_url.strip())
    if parts.scheme.lower() != "https" or not parts.hostname:
        raise ValueError("NVD base URL must be a valid https:// URL.")
    port = parts.port or 443
    host = parts.hostname.lower()
    if ":" in host:
        host = f"[{host}]"
    return f"https://{host}:{port}"


class NvdClient:
    """SSRF-safe, cached NVD API v2.0 client producing 'potential' CVE findings."""

    def __init__(
        self,
        base_url: str = "https://services.nvd.nist.gov/rest/json/cves/2.0",
        *,
        api_key: str | None = None,
        timeout_seconds: float = 10.0,
        max_response_bytes: int = 1_048_576,
        cache_ttl_hours: int = _DEFAULT_CACHE_TTL_HOURS,
        http_client: SafeHttpClient | None = None,
    ) -> None:
        self._base_url = base_url.strip().rstrip("?")
        self._api_key = api_key.strip() if api_key else None
        self._cache_ttl = timedelta(hours=max(1, cache_ttl_hours))

        if http_client is not None:
            self._client = http_client
        else:
            nvd_origin = _origin_from_base_url(self._base_url)
            allowlist = TargetAllowlist.from_urls([nvd_origin])
            self._client = SafeHttpClient(
                allowlist,
                timeout_seconds=timeout_seconds,
                max_response_bytes=max_response_bytes,
                max_redirects=2,
                allow_private_lab=False,  # Public NVD API only; never hit internal/lab IPs.
            )

    def _read_cache(self, db: Session, query_key: str, now: datetime) -> list[dict[str, Any]] | None:
        row = db.execute(select(CveCache).where(CveCache.query_key == query_key)).scalar_one_or_none()
        if row is None:
            return None
        if _as_utc(row.expires_at) <= now:
            return None
        return parse_nvd_response(row.response_json)

    def _write_cache(
        self, db: Session, query_key: str, raw_json: str, now: datetime
    ) -> None:
        expires = now + self._cache_ttl
        row = db.execute(select(CveCache).where(CveCache.query_key == query_key)).scalar_one_or_none()
        if row is None:
            db.add(CveCache(query_key=query_key, response_json=raw_json, fetched_at=now, expires_at=expires))
        else:
            row.response_json = raw_json
            row.fetched_at = now
            row.expires_at = expires
        db.commit()

    def _build_findings(
        self, norm_product: str, norm_version: str, records: list[dict[str, Any]]
    ) -> list[ScanFinding]:
        findings: list[ScanFinding] = []
        for item in records:
            cve_id = item["id"]
            score = item["cvss_score"]
            severity = _severity_from_cvss(score)
            desc = item["description"]
            findings.append(
                ScanFinding(
                    category="cve",
                    title=f"Potential CVE: {cve_id} ({norm_product} {norm_version})",
                    severity=severity,
                    evidence=(
                        f"Version banner match only — NOT confirmed exploitable. "
                        f"Detected '{norm_product} {norm_version}' matched NVD keyword search for "
                        f"{cve_id}. Summary: {desc}"
                    ),
                    remediation=(
                        f"Verify whether the installed '{norm_product} {norm_version}' package is "
                        "affected (vendor backports or configuration mitigations may apply), and "
                        f"upgrade to a patched release if impacted. Review {cve_id} on nvd.nist.gov."
                    ),
                    reference=cve_id,
                    cvss_score=score,
                )
            )
        return findings

    def lookup_potential_cves_with_status(
        self,
        product: str,
        version: str,
        *,
        db: Session | None = None,
        now: datetime | None = None,
    ) -> NvdLookupResult:
        """Look up potential CVEs and explicitly distinguish errors from 0 results."""
        norm_product = (product or "").strip().lower()
        norm_version = (version or "").strip().lower()
        if not _PRODUCT_RE.fullmatch(norm_product) or not _VERSION_RE.fullmatch(norm_version):
            return NvdLookupResult(
                status="skipped",
                findings=[],
                message="Invalid or incomplete product/version banner.",
            )

        current = _as_utc(now) if now is not None else datetime.now(timezone.utc)
        query_key = f"{norm_product}:{norm_version}"

        if db is not None:
            cached = self._read_cache(db, query_key, current)
            if cached is not None:
                return NvdLookupResult(
                    status="cached",
                    findings=self._build_findings(norm_product, norm_version, cached),
                )

        params = urlencode(
            {
                "keywordSearch": f"{norm_product} {norm_version}",
                "resultsPerPage": str(_MAX_RESULTS_PER_QUERY),
            }
        )
        url = f"{self._base_url}?{params}"
        headers = {"Accept": "application/json"}
        if self._api_key:
            headers["apiKey"] = self._api_key

        try:
            response = self._client.get(url, headers=headers)
        except SafeHttpError:
            return NvdLookupResult(
                status="unavailable",
                findings=[],
                message="CVE lookup unavailable (NVD request failed or timed out).",
            )

        if response.status_code != 200:
            return NvdLookupResult(
                status="unavailable",
                findings=[],
                message=f"CVE lookup unavailable (NVD returned HTTP {response.status_code}).",
            )

        raw_json = response.body.decode("utf-8", errors="replace")
        records, is_valid = parse_nvd_response_strict(raw_json)
        if not is_valid:
            return NvdLookupResult(
                status="unavailable",
                findings=[],
                message="CVE lookup unavailable (invalid NVD response format).",
            )

        if db is not None:
            # Store only the sanitized bounded subset rather than arbitrary raw payloads.
            safe_cache_payload = json.dumps(
                {
                    "vulnerabilities": [
                        {
                            "cve": {
                                "id": r["id"],
                                "descriptions": [{"lang": "en", "value": r["description"]}],
                                "metrics": (
                                    {
                                        "cvssMetricV31": [
                                            {"cvssData": {"baseScore": r["cvss_score"]}}
                                        ]
                                    }
                                    if r["cvss_score"] is not None
                                    else {}
                                ),
                            }
                        }
                        for r in records
                    ]
                }
            )
            self._write_cache(db, query_key, safe_cache_payload, current)

        return NvdLookupResult(
            status="ok",
            findings=self._build_findings(norm_product, norm_version, records),
        )

    def lookup_potential_cves(
        self,
        product: str,
        version: str,
        *,
        db: Session | None = None,
        now: datetime | None = None,
    ) -> list[ScanFinding]:
        """Look up potential CVEs for a product+version banner using SafeHttpClient."""
        return self.lookup_potential_cves_with_status(
            product, version, db=db, now=now
        ).findings
