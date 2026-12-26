"""Tests for Module 4: FastAPI auth routes, CSRF, session rotation, logout, and headers."""

from __future__ import annotations

import io
import json
import re
import tempfile
import unittest
from pathlib import Path

from fastapi.testclient import TestClient

from app.audit import AuditLogger
from app.config import Settings
from app.db import db_session_scope
from app.main import create_app
from app.models import User, UserSession
from app.routes.auth import INVALID_CREDENTIALS_MSG, PRE_AUTH_CSRF_COOKIE
from app.security.passwords import hash_password
from app.security.ratelimit import LoginRateLimiter, SlidingWindowRateLimiter
from app.security.sessions import SESSION_COOKIE_NAME, get_valid_session

STRONG_SECRET = "K9mQ2xP7vL4nR8tW1yZ6bC3fH5jD0sA2eG4u"
BASE_URL = "https://testserver"
_CSRF_INPUT_RE = re.compile(r'name="csrf_token"\s+value="([^"]+)"')
_ALERT_RE = re.compile(r'role="alert">([^<]*)</div>')


def _extract_csrf(html: str) -> str:
    match = _CSRF_INPUT_RE.search(html)
    assert match is not None, f"CSRF token input not found in HTML:\n{html}"
    return match.group(1)


def _extract_alert(html: str) -> str:
    match = _ALERT_RE.search(html)
    assert match is not None, f"Alert message not found in HTML:\n{html}"
    return match.group(1)


class FakeClock:
    def __init__(self, start: float = 100.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now


class AuthRoutesTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        db_path = Path(self.tmp.name) / "webguard.db"
        self.audit_stream = io.StringIO()
        self.clock = FakeClock()
        self.settings = Settings.from_env(
            {
                "APP_ENV": "production",
                "SECRET_KEY": STRONG_SECRET,
                "SESSION_COOKIE_SECURE": "true",
                "DATABASE_URL": f"sqlite:///{db_path.as_posix()}",
                "LOGIN_RATE_LIMIT_PER_MINUTE": "4",
                "AUDIT_LOG_PATH": str(Path(self.tmp.name) / "audit.jsonl"),
            }
        )
        self.app = create_app(
            self.settings,
            allowed_origins=[BASE_URL],
            audit_logger=AuditLogger(stream=self.audit_stream),
            login_limiter=LoginRateLimiter(
                per_ip_limit=4, per_username_limit=3, window_seconds=60.0, clock=self.clock
            ),
            register_limiter=SlidingWindowRateLimiter(
                max_requests=10, window_seconds=60.0, clock=self.clock
            ),
            clock=self.clock,
        )
        self.client = TestClient(self.app, base_url=BASE_URL)

    def tearDown(self) -> None:
        self.client.close()
        self.app.state.engine.dispose()
        self.tmp.cleanup()

    def _seed_user(
        self,
        username: str = "alice",
        email: str = "alice@example.com",
        password: str = "StrongPassphrase!2026",
        *,
        is_active: bool = True,
    ) -> int:
        with db_session_scope(self.app.state.session_factory) as db:
            user = User(
                username=username,
                email=email,
                password_hash=hash_password(password),
                is_active=is_active,
            )
            db.add(user)
            db.commit()
            return user.id

    def _register(
        self,
        client: TestClient,
        username: str,
        email: str,
        password: str,
        password_confirm: str | None = None,
        *,
        csrf_override: str | None = None,
        headers: dict[str, str] | None = None,
    ):
        page = client.get("/register")
        csrf = _extract_csrf(page.text) if csrf_override is None else csrf_override
        return client.post(
            "/register",
            data={
                "username": username,
                "email": email,
                "password": password,
                "password_confirm": password if password_confirm is None else password_confirm,
                "csrf_token": csrf,
            },
            headers=headers,
            follow_redirects=False,
        )

    def _login(
        self,
        client: TestClient,
        username: str,
        password: str,
        *,
        csrf_override: str | None = None,
        headers: dict[str, str] | None = None,
    ):
        page = client.get("/login")
        csrf = _extract_csrf(page.text) if csrf_override is None else csrf_override
        return client.post(
            "/login",
            data={"username": username, "password": password, "csrf_token": csrf},
            headers=headers,
            follow_redirects=False,
        )

    def test_security_headers_local_css_and_docs_disabled(self) -> None:
        resp = self.client.get("/login")
        self.assertEqual(resp.status_code, 200)
        self.assertIn("script-src 'none'", resp.headers["Content-Security-Policy"])
        self.assertIn("style-src 'self'", resp.headers["Content-Security-Policy"])
        self.assertIn("frame-ancestors 'none'", resp.headers["Content-Security-Policy"])
        self.assertEqual(resp.headers["X-Content-Type-Options"], "nosniff")
        self.assertEqual(resp.headers["X-Frame-Options"], "DENY")
        self.assertEqual(resp.headers["Referrer-Policy"], "same-origin")
        self.assertEqual(resp.headers["Cache-Control"], "no-store")
        self.assertIn("max-age=", resp.headers["Strict-Transport-Security"])
        # No external CDN links
        self.assertNotIn("cdn.", resp.text.lower())
        self.assertNotIn("tailwindcss.com", resp.text.lower())

        css = self.client.get("/static/styles.css")
        self.assertEqual(css.status_code, 200)

        self.assertEqual(self.client.get("/docs").status_code, 404)
        self.assertEqual(self.client.get("/openapi.json").status_code, 404)

    def test_register_happy_path_cookie_flags_and_duplicate_block(self) -> None:
        resp = self._register(self.client, "Alice_01", "Alice@Example.com", "MyStrongPass!2026")
        self.assertEqual(resp.status_code, 303)
        self.assertEqual(resp.headers["location"], "/")

        set_cookie = resp.headers["set-cookie"].lower()
        self.assertIn("httponly", set_cookie)
        self.assertIn("secure", set_cookie)
        self.assertIn("samesite=lax", set_cookie)

        home = self.client.get("/")
        self.assertEqual(home.status_code, 200)
        self.assertIn("alice_01", home.text)

        # Verify password was never logged in audit JSONL
        self.assertNotIn("MyStrongPass!2026", self.audit_stream.getvalue())

        # Duplicate registration rejected in a fresh client
        other = TestClient(self.app, base_url=BASE_URL)
        try:
            dup = self._register(other, "alice_01", "other@example.com", "AnotherStrong!2026")
            self.assertEqual(dup.status_code, 409)
        finally:
            other.close()

    def test_register_validation_and_autoescaping(self) -> None:
        # Weak password & mismatch
        bad_pw = self._register(self.client, "validuser", "v@example.com", "short")
        self.assertEqual(bad_pw.status_code, 400)
        mismatch = self._register(
            self.client, "validuser", "v@example.com", "StrongPass!2026", "DifferentPass!2026"
        )
        self.assertEqual(mismatch.status_code, 400)

        # HTML special characters in echoed invalid username must be escaped
        marker = '<b id="x">'
        escaped_resp = self._register(self.client, marker, "v@example.com", "StrongPass!2026")
        self.assertEqual(escaped_resp.status_code, 400)
        self.assertNotIn(marker, escaped_resp.text)
        self.assertIn("&lt;b id=&#34;x&#34;&gt;", escaped_resp.text)

    def test_identical_error_messages_for_wrong_user_password_or_inactive(self) -> None:
        self._seed_user("alice", "alice@example.com", "CorrectPass!2026")
        self._seed_user("inactive_user", "i@example.com", "CorrectPass!2026", is_active=False)

        wrong_user = self._login(self.client, "nonexistent", "WrongPass!2026")
        wrong_pw = self._login(self.client, "alice", "WrongPass!2026")
        inactive = self._login(self.client, "inactive_user", "CorrectPass!2026")

        self.assertEqual(wrong_user.status_code, 401)
        self.assertEqual(wrong_pw.status_code, 401)
        self.assertEqual(inactive.status_code, 401)

        msg_user = _extract_alert(wrong_user.text)
        msg_pw = _extract_alert(wrong_pw.text)
        msg_inactive = _extract_alert(inactive.text)

        self.assertEqual(msg_user, INVALID_CREDENTIALS_MSG)
        self.assertEqual(msg_pw, INVALID_CREDENTIALS_MSG)
        self.assertEqual(msg_inactive, INVALID_CREDENTIALS_MSG)

    def test_csrf_protects_login_register_and_logout(self) -> None:
        self._seed_user("alice", "alice@example.com", "CorrectPass!2026")

        # Missing & wrong CSRF on login
        self.assertEqual(self._login(self.client, "alice", "CorrectPass!2026", csrf_override="").status_code, 403)
        self.assertEqual(
            self._login(self.client, "alice", "CorrectPass!2026", csrf_override="wrong-token").status_code,
            403,
        )
        # Cross-origin Origin header rejected even with valid CSRF token
        self.assertEqual(
            self._login(
                self.client,
                "alice",
                "CorrectPass!2026",
                headers={"Origin": "https://attacker.example"},
            ).status_code,
            403,
        )
        self.assertEqual(
            self._register(
                self.client,
                "bobuser",
                "bob@example.com",
                "StrongPass!2026",
                headers={"Origin": "null"},
            ).status_code,
            403,
        )

    def test_session_rotation_on_login(self) -> None:
        self._seed_user("alice", "alice@example.com", "CorrectPass!2026")

        # Initial login creates session 1
        r1 = self._login(self.client, "alice", "CorrectPass!2026")
        self.assertEqual(r1.status_code, 303)
        token_1 = self.client.cookies.get(SESSION_COOKIE_NAME)
        self.assertIsNotNone(token_1)

        # Fetch pre-auth CSRF token manually while holding session_1 cookie, then POST /login
        with db_session_scope(self.app.state.session_factory) as db:
            self.assertIsNotNone(get_valid_session(db, token_1))

        csrf = "a" * 43
        self.client.cookies.set(PRE_AUTH_CSRF_COOKIE, csrf)
        r2 = self.client.post(
            "/login",
            data={"username": "alice", "password": "CorrectPass!2026", "csrf_token": csrf},
            follow_redirects=False,
        )
        self.assertEqual(r2.status_code, 303)
        token_2 = self.client.cookies.get(SESSION_COOKIE_NAME)
        self.assertIsNotNone(token_2)
        self.assertNotEqual(token_1, token_2)

        # Old session 1 MUST be revoked immediately
        with db_session_scope(self.app.state.session_factory) as db:
            self.assertIsNone(get_valid_session(db, token_1))
            self.assertIsNotNone(get_valid_session(db, token_2))

    def test_logout_requires_post_and_csrf_then_revokes_session(self) -> None:
        self._seed_user("alice", "alice@example.com", "CorrectPass!2026")
        login = self._login(self.client, "alice", "CorrectPass!2026")
        self.assertEqual(login.status_code, 303)
        old_token = self.client.cookies.get(SESSION_COOKIE_NAME)

        # GET /logout is disallowed
        self.assertEqual(self.client.get("/logout", follow_redirects=False).status_code, 405)

        # POST /logout without valid CSRF fails and keeps session valid
        bad_logout = self.client.post("/logout", data={"csrf_token": "bad"}, follow_redirects=False)
        self.assertEqual(bad_logout.status_code, 403)
        self.assertEqual(self.client.get("/", follow_redirects=False).status_code, 200)

        # Valid POST /logout with session CSRF token revokes session and clears cookie
        home = self.client.get("/")
        logout_csrf = _extract_csrf(home.text)
        ok_logout = self.client.post(
            "/logout", data={"csrf_token": logout_csrf}, follow_redirects=False
        )
        self.assertEqual(ok_logout.status_code, 303)
        self.assertEqual(ok_logout.headers["location"], "/login")

        with db_session_scope(self.app.state.session_factory) as db:
            self.assertIsNone(get_valid_session(db, old_token))

        # Replaying the revoked cookie redirects to /login
        replay = TestClient(self.app, base_url=BASE_URL)
        try:
            replay.cookies.set(SESSION_COOKIE_NAME, old_token)
            res = replay.get("/", follow_redirects=False)
            self.assertEqual(res.status_code, 303)
            self.assertEqual(res.headers["location"], "/login")
        finally:
            replay.close()

    def test_login_rate_limiting_returns_429_and_audits(self) -> None:
        self._seed_user("alice", "alice@example.com", "CorrectPass!2026")

        for _ in range(3):
            r = self._login(self.client, "alice", "WrongPass!2026")
            self.assertEqual(r.status_code, 401)

        blocked = self._login(self.client, "alice", "CorrectPass!2026")
        self.assertEqual(blocked.status_code, 429)
        self.assertIn("Retry-After", blocked.headers)

        events = [json.loads(line) for line in self.audit_stream.getvalue().splitlines()]
        self.assertTrue(
            any(
                e["event"] == "auth.login"
                and e["outcome"] == "denied"
                and e["details"].get("reason") == "rate_limited"
                for e in events
            )
        )
        self.assertNotIn("CorrectPass!2026", self.audit_stream.getvalue())


if __name__ == "__main__":
    unittest.main()
