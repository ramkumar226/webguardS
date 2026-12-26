"""Tests for Module 1: configuration validation and structured audit logging."""

from __future__ import annotations

import io
import json
import tempfile
import threading
import unittest
from pathlib import Path

from app.audit import REDACTED, AuditLogger, sanitize_text, sanitize_value
from app.config import ConfigError, Settings, load_env_file

STRONG_SECRET = "K9mQ2xP7vL4nR8tW1yZ6bC3fH5jD0sA2eG4u"


def _base_env(**overrides: str) -> dict[str, str]:
    env = {
        "APP_ENV": "production",
        "SECRET_KEY": STRONG_SECRET,
        "SESSION_COOKIE_SECURE": "true",
        "DATABASE_URL": "sqlite:///./data/webguard.db",
        "ALLOWED_TARGETS": "http://dvwa:80,http://juice-shop:3000",
        "NVD_API_KEY": "",
        "NVD_API_BASE_URL": "https://services.nvd.nist.gov/rest/json/cves/2.0",
        "HTTP_TIMEOUT_SECONDS": "10",
        "NMAP_TIMEOUT_SECONDS": "60",
        "SCAN_MAX_RESPONSE_BYTES": "1048576",
        "SCAN_RATE_LIMIT_PER_MINUTE": "5",
        "LOGIN_RATE_LIMIT_PER_MINUTE": "10",
        "ENABLE_REFLECTION_CHECK": "true",
        "AUDIT_LOG_PATH": "./logs/audit.jsonl",
    }
    env.update(overrides)
    return env


class ConfigTests(unittest.TestCase):
    def test_valid_production_defaults(self) -> None:
        settings = Settings.from_env({"SECRET_KEY": STRONG_SECRET})
        self.assertEqual(settings.app_env, "production")
        self.assertTrue(settings.session_cookie_secure)
        self.assertEqual(settings.allowed_targets, ("http://dvwa:80", "http://juice-shop:3000"))
        self.assertIsNone(settings.nvd_api_key)

    def test_repr_redacts_secrets(self) -> None:
        api_key = "nvd-super-private-key-987654"
        settings = Settings.from_env(_base_env(NVD_API_KEY=api_key))
        text = repr(settings)
        self.assertNotIn(STRONG_SECRET, text)
        self.assertNotIn(api_key, text)
        self.assertIn("[REDACTED]", text)

    def test_missing_or_short_secret_rejected(self) -> None:
        with self.assertRaises(ConfigError):
            Settings.from_env(_base_env(SECRET_KEY=""))
        with self.assertRaises(ConfigError):
            Settings.from_env(_base_env(SECRET_KEY="too-short-key"))

    def test_placeholder_and_low_diversity_secret_rejected(self) -> None:
        with self.assertRaises(ConfigError):
            Settings.from_env(_base_env(SECRET_KEY="changeme-" + "X9" * 16))
        with self.assertRaises(ConfigError):
            Settings.from_env(_base_env(SECRET_KEY="a" * 40))

    def test_boolean_parsing_strictness(self) -> None:
        settings = Settings.from_env(
            _base_env(APP_ENV="development", SESSION_COOKIE_SECURE="false")
        )
        self.assertFalse(settings.session_cookie_secure)

        with self.assertRaises(ConfigError):
            Settings.from_env(_base_env(SESSION_COOKIE_SECURE="maybe"))

    def test_insecure_cookie_rejected_in_production(self) -> None:
        with self.assertRaises(ConfigError):
            Settings.from_env(_base_env(APP_ENV="production", SESSION_COOKIE_SECURE="false"))

    def test_invalid_allowlist_entries_rejected(self) -> None:
        bad_values = [
            "",
            "   ,  ",
            "http://*",
            "https://*.example.com",
            "file:///etc/passwd",
            "ftp://dvwa:21",
            "http://user:pass@dvwa:80",
            "http://dvwa:80?x=1",
            "http://dvwa:80#frag",
            "http://dvwa:0",
            "http://dvwa:abc",
            "http://dvwa:99999",
        ]
        for bad in bad_values:
            with self.subTest(allowed_targets=bad):
                with self.assertRaises(ConfigError):
                    Settings.from_env(_base_env(ALLOWED_TARGETS=bad))

    def test_nvd_url_must_be_https_without_creds(self) -> None:
        with self.assertRaises(ConfigError):
            Settings.from_env(_base_env(NVD_API_BASE_URL="http://services.nvd.nist.gov/api"))
        with self.assertRaises(ConfigError):
            Settings.from_env(_base_env(NVD_API_BASE_URL="https://user:pass@example.com/api"))

    def test_bounds_enforced(self) -> None:
        for key, value in (
            ("HTTP_TIMEOUT_SECONDS", "0"),
            ("HTTP_TIMEOUT_SECONDS", "999"),
            ("NMAP_TIMEOUT_SECONDS", "2"),
            ("SCAN_MAX_RESPONSE_BYTES", "10"),
            ("SCAN_RATE_LIMIT_PER_MINUTE", "0"),
            ("LOGIN_RATE_LIMIT_PER_MINUTE", "-1"),
            ("APP_ENV", "staging"),
            ("DATABASE_URL", "postgresql://db/webguard"),
        ):
            with self.subTest(key=key, value=value):
                with self.assertRaises(ConfigError):
                    Settings.from_env(_base_env(**{key: value}))

    def test_env_file_loading_and_env_precedence(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            env_file = Path(tmp) / ".env"
            env_file.write_text(
                "\n".join(
                    [
                        "# Comment line",
                        "",
                        "export APP_ENV=development",
                        f'SECRET_KEY="{STRONG_SECRET}"',
                        "SESSION_COOKIE_SECURE=false # local only",
                        "NVD_API_KEY='$(not_executed)'",
                    ]
                ),
                encoding="utf-8",
            )
            parsed = load_env_file(env_file)
            self.assertEqual(parsed["NVD_API_KEY"], "$(not_executed)")

            settings = Settings.from_env({"APP_ENV": "development", "HTTP_TIMEOUT_SECONDS": "15"}, env_file)
            self.assertEqual(settings.http_timeout_seconds, 15)
            self.assertFalse(settings.session_cookie_secure)


class AuditLoggerTests(unittest.TestCase):
    def test_records_valid_jsonl_entry(self) -> None:
        buf = io.StringIO()
        logger = AuditLogger(stream=buf)
        logger.record(
            "auth.login",
            "success",
            actor_id=42,
            client_ip="127.0.0.1",
            target="webguard",
            request_id="req-123",
            details={"method": "password"},
        )
        lines = buf.getvalue().splitlines()
        self.assertEqual(len(lines), 1)
        data = json.loads(lines[0])
        self.assertTrue(data["timestamp"].endswith("Z"))
        self.assertEqual(data["event"], "auth.login")
        self.assertEqual(data["outcome"], "success")
        self.assertEqual(data["actor_id"], 42)
        self.assertEqual(data["details"], {"method": "password"})

    def test_redacts_sensitive_keys_recursively(self) -> None:
        payload = {
            "username": "alice",
            "password": "my-secret-password",
            "Authorization": "Bearer abc.def.ghi",
            "X-CSRF-Token": "tok-123",
            "nested": {
                "NVD_API_KEY": "key-456",
                "session_id": "sess-789",
                "items": [{"client_secret": "s3cr3t", "ok": "visible"}],
            },
        }
        cleaned = sanitize_value(payload)
        self.assertEqual(cleaned["username"], "alice")
        self.assertEqual(cleaned["password"], REDACTED)
        self.assertEqual(cleaned["Authorization"], REDACTED)
        self.assertEqual(cleaned["X-CSRF-Token"], REDACTED)
        self.assertEqual(cleaned["nested"]["NVD_API_KEY"], REDACTED)
        self.assertEqual(cleaned["nested"]["session_id"], REDACTED)
        self.assertEqual(cleaned["nested"]["items"][0]["client_secret"], REDACTED)
        self.assertEqual(cleaned["nested"]["items"][0]["ok"], "visible")

    def test_blocks_log_injection_control_chars(self) -> None:
        buf = io.StringIO()
        logger = AuditLogger(stream=buf)
        forged = 'alice\n{"event":"auth.login","outcome":"success","actor_id":1}\r\x1b[31m\x00'
        logger.record("auth.login", "failure", target=forged, details={"note": forged})

        raw = buf.getvalue()
        self.assertEqual(len(raw.splitlines()), 1)
        parsed = json.loads(raw)
        self.assertIn("\\n", parsed["target"])
        self.assertIn("\\r", parsed["target"])
        self.assertIn("\\x1b", parsed["target"])
        self.assertIn("\\x00", parsed["target"])
        self.assertNotIn("\n", parsed["target"])
        self.assertNotIn("\x1b", parsed["details"]["note"])

    def test_truncates_oversized_strings_and_limits_depth(self) -> None:
        long_text = sanitize_text("x" * 2000)
        self.assertTrue(long_text.endswith("...[TRUNCATED]"))
        self.assertLess(len(long_text), 550)

        deep: dict[str, object] = {}
        cur = deep
        for _ in range(10):
            nxt: dict[str, object] = {}
            cur["child"] = nxt
            cur = nxt
        cleaned = sanitize_value(deep)
        self.assertIn("[MAX_DEPTH]", json.dumps(cleaned))

    def test_rejects_invalid_event_name_and_outcome(self) -> None:
        logger = AuditLogger(stream=io.StringIO())
        with self.assertRaises(ValueError):
            logger.record("bad event\nname", "info")
        with self.assertRaises(ValueError):
            logger.record("scan.start", "unknown")

    def test_file_persistence_and_thread_safety(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "logs" / "audit.jsonl"
            logger = AuditLogger(log_path=path)

            def worker(idx: int) -> None:
                for n in range(20):
                    logger.record("scan.start", "info", actor_id=idx, details={"n": n})

            threads = [threading.Thread(target=worker, args=(i,)) for i in range(5)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()

            lines = path.read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(lines), 100)
            for line in lines:
                obj = json.loads(line)
                self.assertEqual(obj["event"], "scan.start")


if __name__ == "__main__":
    unittest.main()
