"""Tests for Module 2: SQLAlchemy models, SQLite hardening, constraints, and IDOR isolation."""

from __future__ import annotations

import hashlib
import tempfile
import unittest
from datetime import timedelta
from pathlib import Path

from sqlalchemy import text
from sqlalchemy.exc import IntegrityError

from app.db import (
    create_db_engine,
    create_session_factory,
    db_session_scope,
    get_user_finding,
    get_user_scan,
    init_db,
    list_user_scans,
)
from app.models import AuditEvent, CveCache, Finding, Scan, User, UserSession, utcnow

FAKE_ARGON2_HASH = "$argon2id$v=19$m=65536,t=3,p=4$dummysalt$dummyhashvalue"
VALID_TOKEN_HASH = hashlib.sha256(b"session-token-1").hexdigest()
VALID_CSRF = "c" * 43


class DatabaseLayerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.engine = create_db_engine("sqlite:///:memory:")
        init_db(self.engine)
        self.SessionLocal = create_session_factory(self.engine)

    def tearDown(self) -> None:
        self.engine.dispose()

    def _create_user(self, db, username: str = "alice", email: str = "alice@example.com") -> User:
        user = User(username=username, email=email, password_hash=FAKE_ARGON2_HASH)
        db.add(user)
        db.commit()
        db.refresh(user)
        return user

    def test_rejects_non_sqlite_urls(self) -> None:
        with self.assertRaises(ValueError):
            create_db_engine("postgresql://user:pass@localhost/webguard")

    def test_sqlite_hardening_pragmas_on_file_db(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "nested" / "webguard.db"
            engine = create_db_engine(f"sqlite:///{db_path.as_posix()}")
            try:
                init_db(engine)
                init_db(engine)  # Idempotent
                with engine.connect() as conn:
                    fk = conn.execute(text("PRAGMA foreign_keys")).scalar_one()
                    jm = conn.execute(text("PRAGMA journal_mode")).scalar_one()
                    bt = conn.execute(text("PRAGMA busy_timeout")).scalar_one()
                self.assertEqual(fk, 1)
                self.assertEqual(str(jm).lower(), "wal")
                self.assertGreaterEqual(int(bt), 5000)
            finally:
                engine.dispose()

    def test_unique_constraints_enforced(self) -> None:
        with db_session_scope(self.SessionLocal) as db:
            user = self._create_user(db)
            dup_user = User(username="alice", email="other@example.com", password_hash=FAKE_ARGON2_HASH)
            db.add(dup_user)
            with self.assertRaises(IntegrityError):
                db.commit()
            db.rollback()

            sess1 = UserSession(
                user_id=user.id,
                token_hash=VALID_TOKEN_HASH,
                csrf_token=VALID_CSRF,
                expires_at=utcnow() + timedelta(hours=1),
            )
            sess2 = UserSession(
                user_id=user.id,
                token_hash=VALID_TOKEN_HASH,
                csrf_token=VALID_CSRF,
                expires_at=utcnow() + timedelta(hours=1),
            )
            db.add(sess1)
            db.commit()
            db.add(sess2)
            with self.assertRaises(IntegrityError):
                db.commit()
            db.rollback()

            cache1 = CveCache(query_key="apache:2.4.49", response_json="[]", expires_at=utcnow())
            cache2 = CveCache(query_key="apache:2.4.49", response_json="[]", expires_at=utcnow())
            db.add(cache1)
            db.commit()
            db.add(cache2)
            with self.assertRaises(IntegrityError):
                db.commit()

    def test_check_constraints_reject_invalid_values(self) -> None:
        with db_session_scope(self.SessionLocal) as db:
            user = self._create_user(db)

            # Invalid scan status
            db.add(Scan(user_id=user.id, target_url="http://dvwa:80", status="hacked"))
            with self.assertRaises(IntegrityError):
                db.commit()
            db.rollback()

            # Invalid overall severity
            db.add(Scan(user_id=user.id, target_url="http://dvwa:80", overall_severity="apocalyptic"))
            with self.assertRaises(IntegrityError):
                db.commit()
            db.rollback()

            # Valid scan for finding checks
            scan = Scan(user_id=user.id, target_url="http://dvwa:80")
            db.add(scan)
            db.commit()

            # Out-of-bounds CVSS score
            db.add(
                Finding(
                    scan_id=scan.id,
                    user_id=user.id,
                    category="cve",
                    title="Bad CVSS",
                    severity="high",
                    cvss_score=11.5,
                )
            )
            with self.assertRaises(IntegrityError):
                db.commit()
            db.rollback()

            # Too-short session token hash
            db.add(
                UserSession(
                    user_id=user.id,
                    token_hash="not-a-sha256",
                    csrf_token=VALID_CSRF,
                    expires_at=utcnow() + timedelta(hours=1),
                )
            )
            with self.assertRaises(IntegrityError):
                db.commit()
            db.rollback()

            # Invalid audit outcome
            db.add(AuditEvent(event="auth.login", outcome="maybe"))
            with self.assertRaises(IntegrityError):
                db.commit()

    def test_foreign_key_and_cascade_rules(self) -> None:
        with db_session_scope(self.SessionLocal) as db:
            # Non-existent user_id rejected because PRAGMA foreign_keys = ON
            db.add(Scan(user_id=9999, target_url="http://dvwa:80"))
            with self.assertRaises(IntegrityError):
                db.commit()
            db.rollback()

            user = self._create_user(db)
            scan = Scan(user_id=user.id, target_url="http://dvwa:80")
            db.add(scan)
            db.commit()
            db.add(
                Finding(
                    scan_id=scan.id,
                    user_id=user.id,
                    category="headers",
                    title="Missing CSP",
                    severity="medium",
                )
            )
            db.add(
                UserSession(
                    user_id=user.id,
                    token_hash=VALID_TOKEN_HASH,
                    csrf_token=VALID_CSRF,
                    expires_at=utcnow() + timedelta(hours=1),
                )
            )
            audit = AuditEvent(event="scan.start", outcome="info", actor_id=user.id)
            db.add(audit)
            db.commit()
            audit_id = audit.id

            # Delete user -> cascades sessions/scans/findings, preserves audit row with actor_id=None
            db.delete(user)
            db.commit()

        # Verify actual persisted database state in a fresh session
        with db_session_scope(self.SessionLocal) as check_db:
            self.assertEqual(check_db.query(Scan).count(), 0)
            self.assertEqual(check_db.query(Finding).count(), 0)
            self.assertEqual(check_db.query(UserSession).count(), 0)
            kept_audit = check_db.get(AuditEvent, audit_id)
            self.assertIsNotNone(kept_audit)
            self.assertIsNone(kept_audit.actor_id)

    def test_owner_scoped_queries_block_idor(self) -> None:
        with db_session_scope(self.SessionLocal) as db:
            alice = self._create_user(db, username="alice", email="alice@example.com")
            bob = self._create_user(db, username="bob", email="bob@example.com")

            alice_scan = Scan(user_id=alice.id, target_url="http://dvwa:80")
            bob_scan = Scan(user_id=bob.id, target_url="http://juice-shop:3000")
            db.add_all([alice_scan, bob_scan])
            db.commit()

            bob_finding = Finding(
                scan_id=bob_scan.id,
                user_id=bob.id,
                category="headers",
                title="Missing HSTS",
                severity="low",
            )
            db.add(bob_finding)
            db.commit()

            # Alice can view her own scan, never Bob's
            self.assertIsNotNone(get_user_scan(db, alice.id, alice_scan.id))
            self.assertIsNone(get_user_scan(db, alice.id, bob_scan.id))
            self.assertIsNone(get_user_finding(db, alice.id, bob_finding.id))
            self.assertIsNotNone(get_user_finding(db, bob.id, bob_finding.id))

            alice_list = list_user_scans(db, alice.id)
            self.assertEqual([s.id for s in alice_list], [alice_scan.id])

    def test_parameterized_queries_treat_sql_meta_as_literal(self) -> None:
        tricky_name = "o'brien \"quoted\" ; -- literal"
        with db_session_scope(self.SessionLocal) as db:
            user = self._create_user(db, username=tricky_name, email="literal@example.com")
            scan = Scan(user_id=user.id, target_url="http://dvwa:80")
            db.add(scan)
            db.commit()
            self.assertEqual(db.query(User).count(), 1)
            self.assertEqual(db.query(User).filter(User.username == tricky_name).one().id, user.id)

    def test_repr_redacts_sensitive_columns(self) -> None:
        with db_session_scope(self.SessionLocal) as db:
            user = self._create_user(db)
            sess = UserSession(
                user_id=user.id,
                token_hash=VALID_TOKEN_HASH,
                csrf_token=VALID_CSRF,
                expires_at=utcnow() + timedelta(hours=1),
            )
            self.assertNotIn(FAKE_ARGON2_HASH, repr(user))
            self.assertNotIn(VALID_TOKEN_HASH, repr(sess))
            self.assertNotIn(VALID_CSRF, repr(sess))

    def test_session_scope_rolls_back_on_error(self) -> None:
        with self.assertRaises(RuntimeError):
            with db_session_scope(self.SessionLocal) as db:
                db.add(User(username="ghost", email="ghost@example.com", password_hash=FAKE_ARGON2_HASH))
                db.flush()
                raise RuntimeError("boom")

        with db_session_scope(self.SessionLocal) as db:
            self.assertEqual(db.query(User).count(), 0)


if __name__ == "__main__":
    unittest.main()
