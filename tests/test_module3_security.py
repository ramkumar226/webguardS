"""Tests for Module 3: Argon2id passwords, sessions, CSRF, and rate limiting."""

from __future__ import annotations

import threading
import unittest
from datetime import datetime, timedelta, timezone

from app.config import Settings
from app.db import create_db_engine, create_session_factory, db_session_scope, init_db
from app.models import User, UserSession
from app.security.csrf import (
    generate_csrf_token,
    validate_csrf_request,
    verify_csrf_token,
    verify_origin,
)
from app.security.passwords import (
    PasswordPolicyError,
    dummy_verify,
    hash_password,
    needs_rehash,
    validate_password_strength,
    verify_password,
)
from app.security.ratelimit import (
    ConcurrencyLimitError,
    LoginRateLimiter,
    ScanRateLimiter,
    SlidingWindowRateLimiter,
)
from app.security.sessions import (
    SESSION_COOKIE_NAME,
    cookie_kwargs,
    create_session,
    get_valid_session,
    hash_session_token,
    revoke_all_user_sessions,
    revoke_session,
    rotate_session,
)

STRONG_SECRET = "K9mQ2xP7vL4nR8tW1yZ6bC3fH5jD0sA2eG4u"


class FakeClock:
    def __init__(self, start: float = 1000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


class PasswordSecurityTests(unittest.TestCase):
    def test_argon2id_hash_and_verify(self) -> None:
        pw = "CorrectHorse!BatteryStaple99"
        h1 = hash_password(pw)
        h2 = hash_password(pw)

        self.assertTrue(h1.startswith("$argon2id$"))
        self.assertNotEqual(h1, h2)  # Random salt
        self.assertTrue(verify_password(h1, pw))
        self.assertFalse(verify_password(h1, pw + "x"))
        self.assertFalse(needs_rehash(h1))

    def test_verify_handles_malformed_and_oversized_inputs(self) -> None:
        self.assertFalse(verify_password("not-a-valid-hash", "SomeLongPassword!1"))
        self.assertFalse(verify_password("", "SomeLongPassword!1"))
        h = hash_password("ValidPassphrase!2026")
        self.assertFalse(verify_password(h, "A" * 5000))
        self.assertTrue(needs_rehash("legacy-hash"))

    def test_password_policy_rejects_weak_inputs(self) -> None:
        for bad in ("short", " " * 14, "password1234", "A" * 200):
            with self.subTest(bad_len=len(bad)):
                with self.assertRaises(PasswordPolicyError):
                    validate_password_strength(bad)

    def test_dummy_verify_runs_safely(self) -> None:
        self.assertIsNone(dummy_verify("wrong-password-123"))
        self.assertIsNone(dummy_verify("X" * 1000))


class SessionSecurityTests(unittest.TestCase):
    def setUp(self) -> None:
        self.engine = create_db_engine("sqlite:///:memory:")
        init_db(self.engine)
        self.SessionLocal = create_session_factory(self.engine)
        self.pw_hash = hash_password("UnitTestPassphrase!42")
        with db_session_scope(self.SessionLocal) as db:
            alice = User(username="alice", email="alice@example.com", password_hash=self.pw_hash)
            bob = User(username="bob", email="bob@example.com", password_hash=self.pw_hash)
            db.add_all([alice, bob])
            db.commit()
            self.alice_id = alice.id
            self.bob_id = bob.id

    def tearDown(self) -> None:
        self.engine.dispose()

    def test_token_stored_only_as_sha256_hash(self) -> None:
        with db_session_scope(self.SessionLocal) as db:
            raw, row = create_session(db, self.alice_id)
            self.assertNotEqual(raw, row.token_hash)
            self.assertEqual(row.token_hash, hash_session_token(raw))
            self.assertEqual(len(row.token_hash), 64)
            self.assertIsNotNone(get_valid_session(db, raw))
            # Passing the DB hash directly as a cookie MUST fail
            self.assertIsNone(get_valid_session(db, row.token_hash))

    def test_expired_revoked_and_tampered_tokens_rejected(self) -> None:
        start = datetime(2026, 1, 1, 12, 0, tzinfo=timezone.utc)
        with db_session_scope(self.SessionLocal) as db:
            raw, _ = create_session(db, self.alice_id, ttl_seconds=60, now=start)
            self.assertIsNotNone(get_valid_session(db, raw, now=start + timedelta(seconds=30)))
            self.assertIsNone(get_valid_session(db, raw, now=start + timedelta(seconds=61)))
            self.assertIsNone(get_valid_session(db, raw + "tamper", now=start))
            self.assertIsNone(get_valid_session(db, "", now=start))

            self.assertTrue(revoke_session(db, raw))
            self.assertFalse(revoke_session(db, raw))
            self.assertIsNone(get_valid_session(db, raw, now=start))

    def test_rotation_prevents_session_fixation(self) -> None:
        with db_session_scope(self.SessionLocal) as db:
            old_raw, old_row = create_session(db, self.alice_id)
            new_raw, new_row = rotate_session(db, self.alice_id, old_raw_token=old_raw)
            self.assertNotEqual(old_raw, new_raw)
            self.assertNotEqual(old_row.csrf_token, new_row.csrf_token)
            self.assertIsNone(get_valid_session(db, old_raw))
            self.assertIsNotNone(get_valid_session(db, new_raw))

    def test_revoke_all_user_sessions_isolated_per_user(self) -> None:
        with db_session_scope(self.SessionLocal) as db:
            a1, _ = create_session(db, self.alice_id)
            a2, _ = create_session(db, self.alice_id)
            b1, _ = create_session(db, self.bob_id)

            revoked_count = revoke_all_user_sessions(db, self.alice_id)
            self.assertEqual(revoked_count, 2)
            self.assertIsNone(get_valid_session(db, a1))
            self.assertIsNone(get_valid_session(db, a2))
            self.assertIsNotNone(get_valid_session(db, b1))

    def test_cookie_kwargs_match_security_settings(self) -> None:
        prod = Settings.from_env({"SECRET_KEY": STRONG_SECRET, "APP_ENV": "production"})
        opts = cookie_kwargs(prod)
        self.assertEqual(opts["key"], SESSION_COOKIE_NAME)
        self.assertTrue(opts["httponly"])
        self.assertTrue(opts["secure"])
        self.assertEqual(opts["samesite"], "lax")
        self.assertEqual(opts["path"], "/")

        dev = Settings.from_env(
            {"SECRET_KEY": STRONG_SECRET, "APP_ENV": "development", "SESSION_COOKIE_SECURE": "false"}
        )
        self.assertFalse(cookie_kwargs(dev)["secure"])


class CsrfSecurityTests(unittest.TestCase):
    def test_token_comparison(self) -> None:
        token = generate_csrf_token()
        self.assertTrue(verify_csrf_token(token, token))
        self.assertFalse(verify_csrf_token(token, token[:-1] + "X"))
        self.assertFalse(verify_csrf_token(token, None))
        self.assertFalse(verify_csrf_token(token, ""))
        self.assertFalse(verify_csrf_token("too-short", "too-short"))

    def test_origin_and_referer_checks_block_bypasses(self) -> None:
        allowed = ["https://webguard.local", "http://localhost:8000"]

        self.assertTrue(verify_origin("https://webguard.local", None, allowed))
        self.assertTrue(verify_origin("HTTPS://WEBGUARD.LOCAL:443", None, allowed))
        self.assertTrue(verify_origin(None, "http://localhost:8000/dashboard?scan=1", allowed))
        self.assertTrue(verify_origin(None, None, allowed, require_header=False))
        self.assertFalse(verify_origin(None, None, allowed, require_header=True))

        # Bypass attempts
        for bad_origin in (
            "null",
            "https://evil.example",
            "https://webguard.local.evil.example",
            "http://webguard.local",  # scheme downgrade
            "https://webguard.local:8443",  # port mismatch
            "https://user:pass@webguard.local",
        ):
            with self.subTest(origin=bad_origin):
                self.assertFalse(verify_origin(bad_origin, None, allowed))

        self.assertFalse(verify_origin(None, "https://evil.example/form", allowed))

    def test_combined_validate_csrf_request(self) -> None:
        token = generate_csrf_token()
        allowed = ["https://webguard.local"]
        self.assertTrue(
            validate_csrf_request(
                expected_token=token,
                submitted_token=token,
                origin="https://webguard.local",
                referer=None,
                allowed_origins=allowed,
            )
        )
        # Valid token with bad origin still fails
        self.assertFalse(
            validate_csrf_request(
                expected_token=token,
                submitted_token=token,
                origin="https://attacker.example",
                referer=None,
                allowed_origins=allowed,
            )
        )
        # Valid origin with wrong token still fails
        self.assertFalse(
            validate_csrf_request(
                expected_token=token,
                submitted_token=generate_csrf_token(),
                origin="https://webguard.local",
                referer=None,
                allowed_origins=allowed,
            )
        )


class RateLimiterTests(unittest.TestCase):
    def test_sliding_window_blocks_and_recovers(self) -> None:
        clock = FakeClock()
        limiter = SlidingWindowRateLimiter(max_requests=3, window_seconds=60, clock=clock)

        self.assertTrue(limiter.check("k").allowed)
        clock.advance(10)
        self.assertTrue(limiter.check("k").allowed)
        clock.advance(10)
        self.assertTrue(limiter.check("k").allowed)

        blocked = limiter.check("k")
        self.assertFalse(blocked.allowed)
        self.assertEqual(blocked.remaining, 0)
        self.assertAlmostEqual(blocked.retry_after_seconds, 40.0)

        clock.advance(41)
        self.assertTrue(limiter.check("k").allowed)

    def test_login_limiter_blocks_ip_and_distributed_username_attacks(self) -> None:
        clock = FakeClock()
        limiter = LoginRateLimiter(
            per_ip_limit=3, per_username_limit=2, window_seconds=60, clock=clock
        )

        # Distributed attack on same username (different casing / whitespace / IPs)
        self.assertTrue(limiter.check("10.0.0.1", "Alice").allowed)
        self.assertTrue(limiter.check("10.0.0.2", "  alice ").allowed)
        self.assertFalse(limiter.check("10.0.0.3", "ALICE").allowed)

        # Successful login resets username bucket
        limiter.reset_username("alice")
        self.assertTrue(limiter.check("10.0.0.3", "alice").allowed)

        # Same IP spraying different usernames still hits IP limit
        self.assertTrue(limiter.check("10.0.0.9", "u1").allowed)
        self.assertTrue(limiter.check("10.0.0.9", "u2").allowed)
        self.assertTrue(limiter.check("10.0.0.9", "u3").allowed)
        self.assertFalse(limiter.check("10.0.0.9", "u4").allowed)

    def test_scan_limiter_enforces_rate_and_concurrency(self) -> None:
        clock = FakeClock()
        limiter = ScanRateLimiter(
            per_minute=2, max_concurrent_per_user=1, max_concurrent_global=2, clock=clock
        )

        self.assertTrue(limiter.check_rate(1).allowed)
        self.assertTrue(limiter.check_rate(1).allowed)
        self.assertFalse(limiter.check_rate(1).allowed)

        with limiter.reserve_slot(1):
            with self.assertRaises(ConcurrencyLimitError):
                with limiter.reserve_slot(1):
                    pass
            with limiter.reserve_slot(2):
                with self.assertRaises(ConcurrencyLimitError):
                    with limiter.reserve_slot(3):
                        pass

        # Slot released even after exception
        with self.assertRaises(RuntimeError):
            with limiter.reserve_slot(1):
                raise RuntimeError("scan failed")
        with limiter.reserve_slot(1):
            pass

    def test_bounded_eviction_and_thread_safety(self) -> None:
        clock = FakeClock()
        limiter = SlidingWindowRateLimiter(max_requests=5, window_seconds=60, max_keys=10, clock=clock)
        for i in range(50):
            limiter.check(f"key-{i}")
        self.assertLessEqual(len(limiter._buckets), 10)

        race_limiter = SlidingWindowRateLimiter(max_requests=5, window_seconds=60, clock=clock)
        allowed_count = 0
        count_lock = threading.Lock()

        def hit() -> None:
            nonlocal allowed_count
            if race_limiter.check("shared").allowed:
                with count_lock:
                    allowed_count += 1

        threads = [threading.Thread(target=hit) for _ in range(20)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(allowed_count, 5)


if __name__ == "__main__":
    unittest.main()
