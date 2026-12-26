"""Tests for Module 7: scan orchestrator, streaming Nmap cap, partial status, and concurrency."""

from __future__ import annotations

import io
import json
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import MagicMock

from app.audit import AuditLogger
from app.config import Settings
from app.db import (
    create_db_engine,
    create_session_factory,
    db_session_scope,
    get_user_scan,
    init_db,
)
from app.models import Finding, Scan, User
from app.scanner.allowlist import TargetAllowlist, TargetNotAllowedError
from app.scanner.nvd import NvdClient, NvdLookupResult
from app.scanner.orchestrator import (
    CVE_UNAVAILABLE_TITLE,
    ScanOrchestrator,
    ScanRateLimitExceeded,
)
from app.scanner.ports import PortScanError, run_command_bounded
from app.scanner.safe_http import SafeHttpClient, SafeHttpResponse, SafeHttpTimeoutError
from app.scanner.types import ScanFinding, ServiceInfo
from app.security.ratelimit import ConcurrencyLimitError, ScanRateLimiter

STRONG_SECRET = "K9mQ2xP7vL4nR8tW1yZ6bC3fH5jD0sA2eG4u"
FAKE_HASH = "$argon2id$v=19$m=65536,t=3,p=4$dummysalt$dummyhashvalue"


def _make_response(url: str = "http://dvwa/", headers=None, body: bytes = b"<html>ok</html>"):
    return SafeHttpResponse(
        url=url,
        final_url=url,
        status_code=200,
        headers=tuple(headers or [("Content-Type", "text/html")]),
        body=body,
        pinned_ip="172.20.0.5",
        redirect_chain=(),
    )


class FakeClock:
    def __init__(self, start: float = 100.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now


class OrchestratorTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        db_path = Path(self.tmp.name) / "webguard.db"
        self.settings = Settings.from_env(
            {
                "APP_ENV": "production",
                "SECRET_KEY": STRONG_SECRET,
                "DATABASE_URL": f"sqlite:///{db_path.as_posix()}",
                "ALLOWED_TARGETS": "http://dvwa:80,http://juice-shop:3000",
                "SCAN_RATE_LIMIT_PER_MINUTE": "5",
                "ENABLE_REFLECTION_CHECK": "true",
            }
        )
        self.engine = create_db_engine(self.settings.database_url)
        init_db(self.engine)
        self.SessionLocal = create_session_factory(self.engine)
        self.audit_stream = io.StringIO()
        self.audit = AuditLogger(stream=self.audit_stream)
        self.allowlist = TargetAllowlist.from_urls(self.settings.allowed_targets)

        with db_session_scope(self.SessionLocal) as db:
            alice = User(username="alice", email="alice@example.com", password_hash=FAKE_HASH)
            bob = User(username="bob", email="bob@example.com", password_hash=FAKE_HASH)
            db.add_all([alice, bob])
            db.commit()
            self.alice_id = alice.id
            self.bob_id = bob.id

    def tearDown(self) -> None:
        self.engine.dispose()
        self.tmp.cleanup()

    def _build_orchestrator(
        self,
        *,
        http_client=None,
        nvd_client=None,
        port_scanner=None,
        scan_limiter=None,
    ) -> ScanOrchestrator:
        if http_client is None:
            http_client = MagicMock(spec=SafeHttpClient)
            http_client.get.return_value = _make_response(
                headers=[
                    ("Content-Type", "text/html"),
                    ("Server", "Apache/2.4.49"),
                ]
            )
        if nvd_client is None:
            nvd_client = MagicMock(spec=NvdClient)
            nvd_client.lookup_potential_cves_with_status.return_value = NvdLookupResult(
                status="ok",
                findings=[
                    ScanFinding(
                        category="cve",
                        title="Potential CVE: CVE-2021-41773 (apache 2.4.49)",
                        severity="high",
                        evidence="Version banner match only — NOT confirmed.",
                        remediation="Verify and patch.",
                        reference="CVE-2021-41773",
                        cvss_score=7.5,
                    )
                ],
            )
        if port_scanner is None:
            def port_scanner(allowlist, target_url, **kwargs):
                return (
                    [ServiceInfo(80, "tcp", "open", "http", "Apache", "2.4.49")],
                    [ScanFinding("ports", "Open port 80/tcp: http", "info", "ev", "rem")],
                )
        return ScanOrchestrator(
            self.settings,
            self.SessionLocal,
            self.audit,
            allowlist=self.allowlist,
            scan_limiter=scan_limiter,
            http_client=http_client,
            nvd_client=nvd_client,
            port_scanner=port_scanner,
        )

    def test_full_scan_completes_and_persists_owner_scoped_findings(self) -> None:
        orch = self._build_orchestrator()
        result = orch.run_scan(self.alice_id, "http://dvwa:80/", client_ip="127.0.0.1")

        self.assertEqual(result.status, "completed")
        self.assertEqual(result.overall_severity, "high")
        self.assertEqual(result.cve_status, "ok")
        self.assertEqual(result.warnings, ())

        with db_session_scope(self.SessionLocal) as db:
            # Alice sees her scan; Bob cannot (IDOR safe)
            self.assertIsNotNone(get_user_scan(db, self.alice_id, result.scan_id))
            self.assertIsNone(get_user_scan(db, self.bob_id, result.scan_id))
            findings = db.query(Finding).filter(Finding.scan_id == result.scan_id).all()
            self.assertTrue(all(f.user_id == self.alice_id for f in findings))
            self.assertEqual(len(findings), result.findings_count)

    def test_nvd_failure_marks_partial_and_never_says_zero_cves(self) -> None:
        nvd = MagicMock(spec=NvdClient)
        nvd.lookup_potential_cves_with_status.return_value = NvdLookupResult(
            status="unavailable",
            findings=[],
            message="CVE lookup unavailable (NVD returned HTTP 503).",
        )
        orch = self._build_orchestrator(nvd_client=nvd)
        result = orch.run_scan(self.alice_id, "http://dvwa:80/")

        self.assertEqual(result.status, "partial")
        self.assertEqual(result.cve_status, "unavailable")
        self.assertIn(CVE_UNAVAILABLE_TITLE, result.warnings)

        with db_session_scope(self.SessionLocal) as db:
            scan = db.get(Scan, result.scan_id)
            assert scan is not None
            self.assertEqual(scan.status, "partial")
            titles = [f.title for f in db.query(Finding).filter(Finding.scan_id == scan.id).all()]
            self.assertIn(CVE_UNAVAILABLE_TITLE, titles)

    def test_nvd_client_503_and_bad_json_return_unavailable(self) -> None:
        mock_http = MagicMock(spec=SafeHttpClient)
        mock_http.get.return_value = SafeHttpResponse(
            url="https://services.nvd.nist.gov/rest/json/cves/2.0",
            final_url="https://services.nvd.nist.gov/rest/json/cves/2.0",
            status_code=503,
            headers=(),
            body=b"",
            pinned_ip="203.0.113.1",
            redirect_chain=(),
        )
        client = NvdClient(http_client=mock_http)
        res_503 = client.lookup_potential_cves_with_status("apache", "2.4.49")
        self.assertEqual(res_503.status, "unavailable")
        self.assertIn("CVE lookup unavailable", res_503.message or "")

        mock_http.get.return_value = SafeHttpResponse(
            url="https://services.nvd.nist.gov/rest/json/cves/2.0",
            final_url="https://services.nvd.nist.gov/rest/json/cves/2.0",
            status_code=200,
            headers=(),
            body=b"{broken-json",
            pinned_ip="203.0.113.1",
            redirect_chain=(),
        )
        res_bad = client.lookup_potential_cves_with_status("apache", "2.4.49")
        self.assertEqual(res_bad.status, "unavailable")

    def test_all_checks_fail_marks_scan_failed(self) -> None:
        bad_http = MagicMock(spec=SafeHttpClient)
        bad_http.get.side_effect = SafeHttpTimeoutError("timeout")

        def bad_ports(*a, **k):
            raise PortScanError("nmap failed")

        orch = self._build_orchestrator(http_client=bad_http, port_scanner=bad_ports)
        result = orch.run_scan(self.alice_id, "http://dvwa:80/")
        self.assertEqual(result.status, "failed")
        self.assertEqual(len(result.warnings), 3)

    def test_rechecks_allowlist_at_scan_start(self) -> None:
        orch = self._build_orchestrator()
        with self.assertRaises(TargetNotAllowedError):
            orch.run_scan(self.alice_id, "http://169.254.169.254/latest/meta-data/")
        with db_session_scope(self.SessionLocal) as db:
            self.assertEqual(db.query(Scan).count(), 0)
        events = [json.loads(line) for line in self.audit_stream.getvalue().splitlines()]
        self.assertTrue(any(e["event"] == "scan.denied" and e["outcome"] == "denied" for e in events))

    def test_per_user_rate_limit_and_concurrent_scan_guard(self) -> None:
        entered = threading.Event()
        release = threading.Event()

        def slow_ports(allowlist, target_url, **kwargs):
            if target_url.startswith("http://dvwa"):
                entered.set()
                release.wait(timeout=5)
            return ([], [])

        limiter = ScanRateLimiter(
            per_minute=2, max_concurrent_per_user=1, max_concurrent_global=2, clock=FakeClock()
        )
        orch = self._build_orchestrator(port_scanner=slow_ports, scan_limiter=limiter)

        errors: list[Exception] = []
        results: list = []

        def run_alice() -> None:
            try:
                results.append(orch.run_scan(self.alice_id, "http://dvwa:80/"))
            except Exception as exc:
                errors.append(exc)

        t1 = threading.Thread(target=run_alice)
        t1.start()
        self.assertTrue(entered.wait(timeout=3))

        # Second concurrent scan by Alice is BLOCKED
        with self.assertRaises(ConcurrencyLimitError):
            orch.run_scan(self.alice_id, "http://juice-shop:3000/")

        # Bob is NOT blocked by Alice's active scan
        bob_res = orch.run_scan(self.bob_id, "http://juice-shop:3000/")
        self.assertEqual(bob_res.status, "completed")

        release.set()
        t1.join(timeout=5)
        self.assertEqual(errors, [])
        self.assertEqual(len(results), 1)

        # Alice now has 1/2 quota used -> 2nd succeeds, 3rd hits rate limit
        self.assertEqual(orch.run_scan(self.alice_id, "http://juice-shop:3000/").status, "completed")
        with self.assertRaises(ScanRateLimitExceeded):
            orch.run_scan(self.alice_id, "http://juice-shop:3000/")


class StreamingSubprocessCapTests(unittest.TestCase):
    def test_caps_stdout_while_reading_and_kills_process(self) -> None:
        # Real child process emitting 256 KiB; cap is 4 KiB -> killed immediately.
        cmd = [sys.executable, "-c", "import sys; sys.stdout.buffer.write(b'X' * 262144); sys.stdout.buffer.flush()"]
        with self.assertRaises(PortScanError) as ctx:
            run_command_bounded(cmd, timeout_seconds=5, max_stdout_bytes=4096)
        self.assertIn("maximum allowed size", str(ctx.exception))

    def test_timeout_kills_slow_process(self) -> None:
        cmd = [sys.executable, "-c", "import time; time.sleep(10)"]
        with self.assertRaises(PortScanError) as ctx:
            run_command_bounded(cmd, timeout_seconds=1, max_stdout_bytes=65536)
        self.assertIn("timed out", str(ctx.exception))

    def test_small_output_succeeds(self) -> None:
        cmd = [sys.executable, "-c", "print('<nmaprun/>')"]
        rc, out = run_command_bounded(cmd, timeout_seconds=5, max_stdout_bytes=4096)
        self.assertEqual(rc, 0)
        self.assertIn("<nmaprun/>", out)


if __name__ == "__main__":
    unittest.main()
