"""SQLite engine setup, session lifecycle, and owner-scoped query helpers."""

from __future__ import annotations

from collections.abc import Generator, Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from sqlalchemy import Engine, create_engine, event, select
from sqlalchemy.orm import Session, sessionmaker

from app.models import Base, Finding, Scan


def _ensure_sqlite_parent_dir(database_url: str) -> bool:
    """Validate SQLite URL, create parent directory if file-based, and return is_memory."""
    if not database_url.startswith("sqlite:///"):
        raise ValueError("Only sqlite:/// database URLs are supported.")

    path_part = database_url[len("sqlite:///") :]
    if path_part in {"", ":memory:"}:
        return True

    db_path = Path(path_part)
    if db_path.parent != Path("."):
        db_path.parent.mkdir(parents=True, exist_ok=True)
    return False


def create_db_engine(database_url: str, *, echo: bool = False) -> Engine:
    """Create a hardened SQLite SQLAlchemy engine.

    Enables foreign key enforcement (OFF by default in SQLite), WAL journaling
    for file-backed databases, and a busy timeout on every connection.
    """
    is_memory = _ensure_sqlite_parent_dir(database_url)
    engine = create_engine(
        database_url,
        echo=echo,
        future=True,
        connect_args={"check_same_thread": False, "timeout": 10},
    )

    @event.listens_for(engine, "connect")
    def _configure_sqlite_connection(dbapi_connection: Any, _connection_record: Any) -> None:
        cursor = dbapi_connection.cursor()
        try:
            cursor.execute("PRAGMA foreign_keys = ON")
            cursor.execute("PRAGMA busy_timeout = 5000")
            cursor.execute("PRAGMA temp_store = MEMORY")
            if not is_memory:
                cursor.execute("PRAGMA journal_mode = WAL")
                cursor.execute("PRAGMA synchronous = NORMAL")
        finally:
            cursor.close()

    return engine


def create_session_factory(engine: Engine) -> sessionmaker[Session]:
    """Create a configured SQLAlchemy session factory."""
    return sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)


def init_db(engine: Engine) -> None:
    """Create database tables if they do not already exist."""
    Base.metadata.create_all(bind=engine)


@contextmanager
def db_session_scope(session_factory: sessionmaker[Session]) -> Iterator[Session]:
    """Context manager that rolls back on error and always closes the session."""
    session = session_factory()
    try:
        yield session
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()


def get_db_dependency(
    session_factory: sessionmaker[Session],
) -> Generator[Session, None, None]:
    """FastAPI dependency helper yielding one session per request."""
    session = session_factory()
    try:
        yield session
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()


def get_user_scan(db: Session, user_id: int, scan_id: int) -> Scan | None:
    """Fetch a scan ONLY if it belongs to user_id (prevents IDOR)."""
    stmt = select(Scan).where(Scan.id == scan_id, Scan.user_id == user_id)
    return db.execute(stmt).scalar_one_or_none()


def list_user_scans(db: Session, user_id: int, *, limit: int = 50) -> list[Scan]:
    """List recent scans owned by user_id."""
    safe_limit = max(1, min(limit, 200))
    stmt = (
        select(Scan)
        .where(Scan.user_id == user_id)
        .order_by(Scan.started_at.desc(), Scan.id.desc())
        .limit(safe_limit)
    )
    return list(db.execute(stmt).scalars().all())


def get_user_finding(db: Session, user_id: int, finding_id: int) -> Finding | None:
    """Fetch a finding ONLY if it belongs to user_id (prevents IDOR)."""
    stmt = select(Finding).where(Finding.id == finding_id, Finding.user_id == user_id)
    return db.execute(stmt).scalar_one_or_none()
