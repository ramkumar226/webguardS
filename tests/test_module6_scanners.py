"""Tests for Module 6: passive checks, reflection indicator, restricted Nmap, and NVD client."""

from __future__ import annotations

import json
import socket
import subprocess
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock

from app.db import create_db_engine, create_session_factory, db_session_scope, init_db
from app.scanner.allowlist import SSRFBlockedError, TargetAllowlist, TargetNotAllowedError
from app.scanner.headers import analyze_http_response
from app.scanner.nvd import NvdClient, parse_nvd_response
from app.scanner.ports import PortScanError, parse_nmap_xml, scan_allowlisted_ports
from app.scanner.reflection import check_benign_reflection, generate_benign_canary
from app.scanner.safe_http import SafeHttpClient, SafeHttpResponse


def _make_response(
    url: str = "https://dvwa/",
    status: int = 200,
    headers: list[tuple[str, str]] | None = None,
    body: bytes = b"<html><body>ok</body></html>",
    pinned_ip: str = "172.20.0.5",
) -> SafeHttpResponse:
    return SafeHttpResponse(
        url=url,
        final_url=url,
        status_code=status,
        headers=tuple(headers or []),
        body=body,
        pinned_ip=pinned_ip,
        redirect_chain=(),
    )


def _dns_entries(*ips: str) -> list[tuple]:
    return [
        (socket.AF_INET6 if ":" in ip else socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, 80))
        for ip in ips
    ]


class PassiveHeadersAndFormsTests(unittest.TestCase):
    def test_detects_missing_headers_cookies_banners_and_forms(self) -> None:
        html = (
            b'<html><body>'
            b'<form method="post" action="http://dvwa/login.php">'
            b'<input type="password" name="pw">'
            b'</form>'
            b'</body></html>'
        )
        resp = _make_response(
            url="https://dvwa/login",
            headers=[
                ("Content-Type", "text/html; charset=utf-8"),
                ("Server", "Apache/2.4.49 (Unix)"),
                ("X-Powered-By", "PHP/7.4.3"),
                ("Set-Cookie", "PHPSESSID=abc123; Path=/"),
            ],
            body=html,
        )
        findings, products = analyze_http_response(resp)
        titles = [f.title for f in findings]

        self.assertIn("Missing Content-Security-Policy header", titles)
        self.assertIn("Missing Strict-Transport-Security (HSTS) header", titles)
        self.assertIn("Missing or invalid X-Content-Type-Options header", titles)
        self.assertIn("Missing clickjacking protection header", titles)
        self.assertIn("Cookie 'PHPSESSID' missing security attributes", titles)
        self.assertIn("Password form #1 submits over plaintext HTTP", titles)
        self.assertIn("POST form #1 has no apparent anti-CSRF hidden field", titles)
        self.assertEqual([(p.product, p.version) for p in products], [("apache", "2.4.49"), ("php", "7.4.3")])

    def test_strong_headers_and_csrf_form_stay_clean(self) -> None:
        html = (
            b'<form method="post" action="/save">'
            b'<input type="hidden" name="csrf_token" value="abc">'
            b'<input type="password" name="pw">'
            b'</form>'
        )
        resp = _make_response(
            url="https://dvwa/account",
            headers=[
                ("Content-Type", "text/html"),
                ("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'"),
                ("Strict-Transport-Security", "max-age=31536000"),
                ("X-Content-Type-Options", "nosniff"),
                ("Referrer-Policy", "same-origin"),
                ("Permissions-Policy", "geolocation=()"),
                ("Set-Cookie", "sid=xyz; HttpOnly; Secure; SameSite=Lax"),
            ],
            body=html,
        )
        findings, products = analyze_http_response(resp)
        self.assertEqual(findings, [])
        self.assertEqual(products, [])

    def test_unsafe_csp_and_control_char_banner_sanitized(self) -> None:
        resp = _make_response(
            url="http://dvwa/",
            headers=[
                ("Content-Security-Policy", "default-src 'self' 'unsafe-inline'"),
                ("X-Content-Type-Options", "nosniff"),
                ("Server", "DemoSrv/1.0\r\nFakeHeader: 1" + "X" * 400),
            ],
        )
        findings, _ = analyze_http_response(resp)
        titles = [f.title for f in findings]
        self.assertIn("Permissive Content-Security-Policy directives", titles)
        banner = next(f for f in findings if "Server header" in f.title)
        self.assertNotIn("\r", banner.evidence)
        self.assertNotIn("\n", banner.evidence)


class BenignReflectionTests(unittest.TestCase):
    def test_canary_is_purely_alphanumeric(self) -> None:
        canary = generate_benign_canary()
        self.assertTrue(canary.isalnum())
        self.assertGreaterEqual(len(canary), 12)

    def test_detects_reflected_benign_marker_and_rejects_metachars(self) -> None:
        mock_client = MagicMock(spec=SafeHttpClient)
        marker = "webguard0123456789ab"
        mock_client.get.return_value = _make_response(
            url=f"http://dvwa/search?wg_check={marker}",
            headers=[("Content-Type", "text/html")],
            body=f"<html><body>You searched for {marker}</body></html>".encode(),
        )
        findings = check_benign_reflection(mock_client, "http://dvwa/search", canary=marker)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, "low")
        self.assertIn("not a confirmed vulnerability", findings[0].evidence)
        mock_client.get.assert_called_once()

        # Non-alphanumeric canary MUST be refused
        with self.assertRaises(ValueError):
            check_benign_reflection(mock_client, "http://dvwa/search", canary="bad<marker>!")

    def test_no_finding_for_non_html_or_non_reflected(self) -> None:
        mock_client = MagicMock(spec=SafeHttpClient)
        mock_client.get.return_value = _make_response(
            headers=[("Content-Type", "application/json")],
            body=b'{"q":"webguard0123456789ab"}',
        )
        self.assertEqual(
            check_benign_reflection(mock_client, "http://dvwa/api", canary="webguard0123456789ab"),
            [],
        )


class RestrictedNmapTests(unittest.TestCase):
    def setUp(self) -> None:
        self.allowlist = TargetAllowlist.from_urls(["http://dvwa:80", "http://juice-shop:3000"])

    def test_runs_nmap_non_root_pinned_ip_without_shell(self) -> None:
        captured: dict[str, object] = {}
        sample_xml = """<?xml version="1.0"?>
        <nmaprun>
          <host>
            <ports>
              <port protocol="tcp" portid="80">
                <state state="open"/>
                <service name="http" product="Apache httpd" version="2.4.49">
                  <cpe>cpe:/a:apache:http_server:2.4.49</cpe>
                </service>
              </port>
              <port protocol="tcp" portid="22">
                <state state="closed"/>
                <service name="ssh"/>
              </port>
            </ports>
          </host>
        </nmaprun>"""

        def fake_runner(cmd, **kwargs):
            captured["cmd"] = cmd
            captured["kwargs"] = kwargs
            return subprocess.CompletedProcess(cmd, 0, stdout=sample_xml, stderr="")

        services, findings = scan_allowlisted_ports(
            self.allowlist,
            "http://dvwa:80",
            ports=(80, 22),
            resolver=lambda *a, **k: _dns_entries("172.20.0.5"),
            runner=fake_runner,
        )
        cmd = captured["cmd"]
        kwargs = captured["kwargs"]
        self.assertIsInstance(cmd, list)
        self.assertFalse(kwargs["shell"])
        self.assertIn("-sT", cmd)
        self.assertIn("-sV", cmd)
        self.assertIn("-n", cmd)
        self.assertIn("-Pn", cmd)
        # Must pass validated IP after '--', NEVER hostname
        self.assertEqual(cmd[-2:], ["--", "172.20.0.5"])
        self.assertNotIn("dvwa", cmd)

        self.assertEqual(len(services), 1)
        self.assertEqual(services[0].port, 80)
        self.assertEqual(services[0].product, "Apache httpd")
        self.assertEqual(services[0].version, "2.4.49")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].category, "ports")

    def test_blocks_unlisted_target_metadata_and_bad_ports_before_exec(self) -> None:
        runner = MagicMock()
        with self.assertRaises(TargetNotAllowedError):
            scan_allowlisted_ports(self.allowlist, "http://evil.example/", runner=runner)
        with self.assertRaises(SSRFBlockedError):
            scan_allowlisted_ports(
                self.allowlist,
                "http://dvwa:80",
                resolver=lambda *a, **k: _dns_entries("169.254.169.254"),
                runner=runner,
            )
        with self.assertRaises(PortScanError):
            scan_allowlisted_ports(
                self.allowlist,
                "http://dvwa:80",
                ports=(99999,),
                resolver=lambda *a, **k: _dns_entries("172.20.0.5"),
                runner=runner,
            )
        runner.assert_not_called()

    def test_xxe_dtd_blocked_and_timeout_handled(self) -> None:
        xxe_xml = """<?xml version="1.0"?>
        <!DOCTYPE foo [ <!ENTITY xxe SYSTEM "file:///etc/passwd"> ]>
        <nmaprun><host><ports><port protocol="tcp" portid="80">
        <state state="open"/><service name="&xxe;"/></port></ports></host></nmaprun>"""
        with self.assertRaises(PortScanError):
            parse_nmap_xml(xxe_xml)

        def timeout_runner(cmd, **kwargs):
            raise subprocess.TimeoutExpired(cmd, timeout=5)

        with self.assertRaises(PortScanError):
            scan_allowlisted_ports(
                self.allowlist,
                "http://dvwa:80",
                timeout_seconds=5,
                resolver=lambda *a, **k: _dns_entries("172.20.0.5"),
                runner=timeout_runner,
            )


class NvdClientTests(unittest.TestCase):
    def setUp(self) -> None:
        self.engine = create_db_engine("sqlite:///:memory:")
        init_db(self.engine)
        self.SessionLocal = create_session_factory(self.engine)

    def tearDown(self) -> None:
        self.engine.dispose()

    def test_lookup_uses_safe_client_marks_potential_and_caches(self) -> None:
        payload = {
            "vulnerabilities": [
                {
                    "cve": {
                        "id": "CVE-2021-41773",
                        "descriptions": [{"lang": "en", "value": "Path flaw summary."}],
                        "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 7.5}}]},
                    }
                }
            ]
        }
        mock_http = MagicMock(spec=SafeHttpClient)
        mock_http.get.return_value = _make_response(
            url="https://services.nvd.nist.gov/rest/json/cves/2.0",
            headers=[("Content-Type", "application/json")],
            body=json.dumps(payload).encode(),
            pinned_ip="203.0.113.10",
        )
        client = NvdClient(http_client=mock_http, cache_ttl_hours=24)
        t0 = datetime(2026, 1, 1, 12, 0, tzinfo=timezone.utc)

        with db_session_scope(self.SessionLocal) as db:
            first = client.lookup_potential_cves("Apache", "2.4.49", db=db, now=t0)
            self.assertEqual(len(first), 1)
            self.assertIn("Potential CVE: CVE-2021-41773", first[0].title)
            self.assertIn("NOT confirmed", first[0].evidence)
            self.assertEqual(first[0].severity, "high")
            self.assertEqual(first[0].cvss_score, 7.5)
            self.assertEqual(mock_http.get.call_count, 1)

            # Second call within TTL hits SQLite cache (no extra HTTP call)
            second = client.lookup_potential_cves("apache", "2.4.49", db=db, now=t0 + timedelta(hours=1))
            self.assertEqual(len(second), 1)
            self.assertEqual(mock_http.get.call_count, 1)

            # After TTL expires, refreshes from SafeHttpClient
            client.lookup_potential_cves("apache", "2.4.49", db=db, now=t0 + timedelta(hours=25))
            self.assertEqual(mock_http.get.call_count, 2)

    def test_default_nvd_client_blocks_private_lab_ips(self) -> None:
        client = NvdClient(base_url="https://services.nvd.nist.gov/rest/json/cves/2.0")
        self.assertFalse(client._client._allow_private_lab)
        self.assertEqual(
            [t.canonical_origin for t in client._client._allowlist.list_targets()],
            ["https://services.nvd.nist.gov"],
        )

    def test_untrusted_nvd_json_safely_filtered(self) -> None:
        bad_payload = {
            "vulnerabilities": [
                {"cve": {"id": "NOT-A-CVE", "descriptions": []}},
                {
                    "cve": {
                        "id": "CVE-2024-12345",
                        "descriptions": [{"lang": "en", "value": "line1\nline2\x1b[31m"}],
                        "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 99.9}}]},
                    }
                },
                "not-a-dict",
            ]
        }
        items = parse_nvd_response(json.dumps(bad_payload))
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["id"], "CVE-2024-12345")
        self.assertIsNone(items[0]["cvss_score"])  # Out-of-bounds score rejected
        self.assertNotIn("\n", items[0]["description"])
        self.assertNotIn("\x1b", items[0]["description"])

        self.assertEqual(parse_nvd_response("{not-json"), [])
        self.assertEqual(parse_nvd_response("[]"), [])

    def test_invalid_product_or_version_skips_http_call(self) -> None:
        mock_http = MagicMock(spec=SafeHttpClient)
        client = NvdClient(http_client=mock_http)
        self.assertEqual(client.lookup_potential_cves("bad;product", "1.0"), [])
        self.assertEqual(client.lookup_potential_cves("apache", "../../etc"), [])
        mock_http.get.assert_not_called()


if __name__ == "__main__":
    unittest.main()
