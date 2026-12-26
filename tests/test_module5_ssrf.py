"""Tests for Module 5: target allowlist and SSRF-safe HTTP client (100% mocked)."""

from __future__ import annotations

import io
import socket
import unittest
from unittest.mock import MagicMock, patch

from app.scanner.allowlist import (
    SSRFBlockedError,
    TargetAllowlist,
    TargetNotAllowedError,
    validate_ip_address,
)
from app.scanner.safe_http import (
    DNSResolutionError,
    ResponseTooLargeError,
    SafeHttpClient,
    SafeHttpError,
    SafeHttpTimeoutError,
    TooManyRedirectsError,
    _PinnedHTTPConnection,
    _PinnedHTTPSConnection,
    resolve_and_validate,
)


def _dns_entries(*ips: str) -> list[tuple]:
    return [(socket.AF_INET6 if ":" in ip else socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, 80)) for ip in ips]


class FakeResponse:
    def __init__(
        self,
        status: int = 200,
        headers: list[tuple[str, str]] | None = None,
        body: bytes = b"ok",
        *,
        chunk_delay_error: Exception | None = None,
    ) -> None:
        self.status = status
        self._headers = list(headers or [])
        self._stream = io.BytesIO(body)
        self._error = chunk_delay_error

    def getheaders(self) -> list[tuple[str, str]]:
        return list(self._headers)

    def getheader(self, name: str, default: str | None = None) -> str | None:
        target = name.lower()
        for k, v in self._headers:
            if k.lower() == target:
                return v
        return default

    def read(self, size: int = -1) -> bytes:
        if self._error is not None:
            raise self._error
        return self._stream.read(size)


class FakeConnection:
    def __init__(self, response: FakeResponse | Exception) -> None:
        self._response = response
        self.requests: list[tuple[str, str, dict[str, str]]] = []
        self.closed = False

    def request(self, method: str, target: str, headers: dict[str, str] | None = None) -> None:
        self.requests.append((method, target, dict(headers or {})))
        if isinstance(self._response, Exception):
            raise self._response

    def getresponse(self) -> FakeResponse:
        assert isinstance(self._response, FakeResponse)
        return self._response

    def close(self) -> None:
        self.closed = True


class AllowlistAndIpTests(unittest.TestCase):
    def test_allowlist_matching_and_rejections(self) -> None:
        allowlist = TargetAllowlist.from_urls(["http://dvwa:80", "https://juice-shop:3000"])
        self.assertTrue(allowlist.is_allowed("http://dvwa/login.php"))
        self.assertTrue(allowlist.is_allowed("HTTP://DVWA:80/index.php"))
        self.assertTrue(allowlist.is_allowed("https://juice-shop:3000/#/score-board"))

        for bad in (
            "http://dvwa:8080/",  # wrong port
            "https://dvwa/",  # wrong scheme
            "http://evil.example/",  # unlisted host
            "http://169.254.169.254/latest/meta-data/",
            "http://user:pass@dvwa/",
            "file:///etc/passwd",
            "gopher://dvwa:80/",
            "http://-option/",
            "http://dvwa\r\n/",
        ):
            with self.subTest(url=bad):
                with self.assertRaises(TargetNotAllowedError):
                    allowlist.validate_url(bad)

    def test_allowlist_rejects_wildcards_and_query_fragments(self) -> None:
        for bad in ("http://*", "http://dvwa/?a=1", "http://dvwa/#x"):
            with self.subTest(entry=bad):
                with self.assertRaises(TargetNotAllowedError):
                    TargetAllowlist.from_urls([bad])

    def test_blocks_loopback_link_local_metadata_and_non_global(self) -> None:
        always_blocked = [
            "127.0.0.1",
            "127.255.255.1",
            "::1",
            "169.254.0.1",
            "169.254.169.254",
            "169.254.170.2",
            "100.100.100.200",
            "fd00:ec2::254",
            "fe80::1",
            "fe80::1%eth0",
            "0.0.0.0",
            "::",
            "100.64.0.1",
            "224.0.0.1",
            "240.0.0.1",
            "255.255.255.255",
            "2002:7f00:0001::",
            "64:ff9b::127.0.0.1",
        ]
        for ip in always_blocked:
            with self.subTest(ip=ip):
                with self.assertRaises(SSRFBlockedError):
                    validate_ip_address(ip, allow_private_lab=False)
                with self.assertRaises(SSRFBlockedError):
                    validate_ip_address(ip, allow_private_lab=True)

    def test_ipv4_mapped_ipv6_unwrapped_and_blocked(self) -> None:
        for ip in ("::ffff:127.0.0.1", "::ffff:169.254.169.254", "::ffff:169.254.1.1"):
            with self.subTest(ip=ip):
                with self.assertRaises(SSRFBlockedError):
                    validate_ip_address(ip, allow_private_lab=True)

        # Private IPv4-mapped IPv6 follows allow_private_lab rule
        with self.assertRaises(SSRFBlockedError):
            validate_ip_address("::ffff:10.0.0.5", allow_private_lab=False)
        self.assertEqual(str(validate_ip_address("::ffff:10.0.0.5", allow_private_lab=True)), "10.0.0.5")

    def test_private_rfc1918_and_non_canonical_encodings(self) -> None:
        for private_ip in ("10.0.0.1", "172.20.0.5", "192.168.1.10"):
            with self.assertRaises(SSRFBlockedError):
                validate_ip_address(private_ip, allow_private_lab=False)
            self.assertEqual(str(validate_ip_address(private_ip, allow_private_lab=True)), private_ip)

        # Decimal, hex, octal, and shorthand notations rejected
        for encoding in ("2130706433", "0x7f000001", "0177.0.0.1", "127.1"):
            with self.subTest(encoding=encoding):
                with self.assertRaises(SSRFBlockedError):
                    validate_ip_address(encoding, allow_private_lab=True)


class SafeHttpClientTests(unittest.TestCase):
    def setUp(self) -> None:
        self.allowlist = TargetAllowlist.from_urls(["http://dvwa:80", "https://juice-shop:3000"])

    def test_dns_rebinding_single_resolve_and_pinning(self) -> None:
        calls = 0
        connected_ips: list[str] = []
        conns: list[FakeConnection] = []

        def flipping_resolver(host: str, port: int, type: int = 0):
            nonlocal calls
            calls += 1
            if calls == 1:
                return _dns_entries("172.20.0.5")
            # Second lookup attempts to rebind to cloud metadata!
            return _dns_entries("169.254.169.254")

        def factory(target, pinned_ip, timeout):
            connected_ips.append(pinned_ip)
            conn = FakeConnection(
                FakeResponse(
                    200,
                    [("Set-Cookie", "a=1; HttpOnly"), ("Set-Cookie", "b=2; Secure")],
                    b"hello",
                )
            )
            conns.append(conn)
            return conn

        client = SafeHttpClient(
            self.allowlist,
            allow_private_lab=True,
            resolver=flipping_resolver,
            connection_factory=factory,
        )
        resp = client.get("http://dvwa/index.php", headers={"Host": "evil.example"})
        self.assertEqual(calls, 1)  # Resolved ONCE only
        self.assertEqual(connected_ips, ["172.20.0.5"])
        self.assertEqual(resp.pinned_ip, "172.20.0.5")
        self.assertEqual(resp.body, b"hello")
        self.assertEqual(resp.get_headers("Set-Cookie"), ["a=1; HttpOnly", "b=2; Secure"])
        # Host header stays pinned to allowlisted host; Accept-Encoding disables gzip bombs
        sent_headers = conns[0].requests[0][2]
        self.assertEqual(sent_headers["Host"], "dvwa")
        self.assertEqual(sent_headers["Accept-Encoding"], "identity")
        self.assertTrue(conns[0].closed)

    def test_mixed_dns_answer_rejected_before_connect(self) -> None:
        connected = False

        def mixed_resolver(host, port, type=0):
            return _dns_entries("93.184.216.34", "169.254.169.254")

        def factory(target, pinned_ip, timeout):
            nonlocal connected
            connected = True
            return FakeConnection(FakeResponse())

        client = SafeHttpClient(
            self.allowlist,
            allow_private_lab=False,
            resolver=mixed_resolver,
            connection_factory=factory,
        )
        with self.assertRaises(SSRFBlockedError):
            client.get("http://dvwa/")
        self.assertFalse(connected)

    def test_empty_dns_raises_error(self) -> None:
        target = self.allowlist.list_targets()[0]
        with self.assertRaises(DNSResolutionError):
            resolve_and_validate(target, resolver=lambda *a, **k: [])

    def test_redirect_to_internal_or_unlisted_host_blocked(self) -> None:
        for location in (
            "http://169.254.169.254/latest/meta-data/",
            "http://127.0.0.1:8080/admin",
            "http://internal-db:5432/",
            "file:///etc/passwd",
        ):
            with self.subTest(location=location):
                connect_count = 0

                def factory(target, pinned_ip, timeout):
                    nonlocal connect_count
                    connect_count += 1
                    return FakeConnection(FakeResponse(302, [("Location", location)], b""))

                client = SafeHttpClient(
                    self.allowlist,
                    resolver=lambda *a, **k: _dns_entries("172.20.0.5"),
                    connection_factory=factory,
                )
                with self.assertRaises(TargetNotAllowedError):
                    client.get("http://dvwa/start")
                self.assertEqual(connect_count, 1)  # Stopped BEFORE second request

    def test_allowed_relative_redirect_and_max_redirect_limit(self) -> None:
        seq = [
            FakeResponse(302, [("Location", "/step2")], b""),
            FakeResponse(200, [("Content-Type", "text/plain")], b"done"),
        ]
        idx = 0

        def factory(target, pinned_ip, timeout):
            nonlocal idx
            resp = seq[idx]
            idx += 1
            return FakeConnection(resp)

        client = SafeHttpClient(
            self.allowlist,
            max_redirects=2,
            resolver=lambda *a, **k: _dns_entries("172.20.0.5"),
            connection_factory=factory,
        )
        resp = client.get("http://dvwa/step1")
        self.assertEqual(resp.final_url, "http://dvwa/step2")
        self.assertEqual(resp.redirect_chain, ("http://dvwa/step1",))
        self.assertEqual(resp.body, b"done")

        # Redirect loop capped
        loop_client = SafeHttpClient(
            self.allowlist,
            max_redirects=2,
            resolver=lambda *a, **k: _dns_entries("172.20.0.5"),
            connection_factory=lambda *a: FakeConnection(
                FakeResponse(302, [("Location", "/loop")], b"")
            ),
        )
        with self.assertRaises(TooManyRedirectsError):
            loop_client.get("http://dvwa/loop")

    def test_oversized_response_rejected(self) -> None:
        # Declared Content-Length over cap
        client_cl = SafeHttpClient(
            self.allowlist,
            max_response_bytes=1024,
            resolver=lambda *a, **k: _dns_entries("172.20.0.5"),
            connection_factory=lambda *a: FakeConnection(
                FakeResponse(200, [("Content-Length", "50000")], b"")
            ),
        )
        with self.assertRaises(ResponseTooLargeError):
            client_cl.get("http://dvwa/")

        # Streaming body without Content-Length over cap
        client_stream = SafeHttpClient(
            self.allowlist,
            max_response_bytes=100,
            resolver=lambda *a, **k: _dns_entries("172.20.0.5"),
            connection_factory=lambda *a: FakeConnection(FakeResponse(200, [], b"A" * 1024)),
        )
        with self.assertRaises(ResponseTooLargeError):
            client_stream.get("http://dvwa/")

    def test_timeout_and_crlf_header_rejection(self) -> None:
        timeout_client = SafeHttpClient(
            self.allowlist,
            timeout_seconds=1.5,
            resolver=lambda *a, **k: _dns_entries("172.20.0.5"),
            connection_factory=lambda *a: FakeConnection(TimeoutError("slow")),
        )
        with self.assertRaises(SafeHttpTimeoutError):
            timeout_client.get("http://dvwa/")

        ok_client = SafeHttpClient(
            self.allowlist,
            resolver=lambda *a, **k: _dns_entries("172.20.0.5"),
            connection_factory=lambda *a: FakeConnection(FakeResponse()),
        )
        with self.assertRaises(SafeHttpError):
            ok_client.get("http://dvwa/", headers={"X-Test": "bad\r\nInjected: 1"})

    def test_pinned_connections_connect_directly_to_ip_with_sni(self) -> None:
        with patch("app.scanner.safe_http.socket.create_connection") as mock_conn:
            http_conn = _PinnedHTTPConnection("172.20.0.5", 80, 5.0)
            http_conn.connect()
            mock_conn.assert_called_once_with(("172.20.0.5", 80), 5.0)

        with patch("app.scanner.safe_http.socket.create_connection") as mock_conn:
            fake_ctx = MagicMock()
            https_conn = _PinnedHTTPSConnection(
                "172.20.0.6",
                3000,
                5.0,
                sni_hostname="juice-shop",
                context=fake_ctx,
            )
            https_conn.connect()
            mock_conn.assert_called_once_with(("172.20.0.6", 3000), 5.0)
            fake_ctx.wrap_socket.assert_called_once_with(
                mock_conn.return_value, server_hostname="juice-shop"
            )


if __name__ == "__main__":
    unittest.main()
