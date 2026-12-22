"""Synchronous SQLAlchemy engine, session management, and DB initialization script."""

from __future__ import annotations

from collections.abc import Generator
from pathlib import Path

from sqlalchemy import Engine, create_engine, event, text
from sqlalchemy.engine import make_url
from sqlalchemy.orm import Session, sessionmaker

from app.config import get_database_url
from app.models import Base


def _enable_sqlite_foreign_keys(dbapi_connection, _connection_record) -> None:
    cursor = dbapi_connection.cursor()
    cursor.execute("PRAGMA foreign_keys=ON")
    cursor.close()


def create_db_engine(database_url: str | None = None) -> Engine:
    """Create a SQLAlchemy engine for the configured SQLite database."""
    url_str = database_url or get_database_url()
    url = make_url(url_str)
    connect_args: dict[str, object] = {}

    if url.drivername.startswith("sqlite"):
        connect_args["check_same_thread"] = False
        if url.database and url.database != ":memory:":
            Path(url.database).expanduser().resolve().parent.mkdir(parents=True, exist_ok=True)

    eng = create_engine(url_str, connect_args=connect_args, future=True)
    if url.drivername.startswith("sqlite"):
        event.listen(eng, "connect", _enable_sqlite_foreign_keys)
    return eng


engine = create_db_engine()
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)


def init_db(target_engine: Engine | None = None) -> None:
    """Create all database tables/indexes and upgrade pre-existing tables in place."""
    target = target_engine or engine
    Base.metadata.create_all(bind=target)
    # create_all does not add new indexes or columns to tables that already exist
    # (e.g. an older backend/data/archaeologist.db), so explicitly ensure the newer
    # schema objects exist without deleting or recreating tables.
    with target.begin() as conn:
        conn.execute(
            text(
                "CREATE UNIQUE INDEX IF NOT EXISTS uq_domains_scan_hostname "
                "ON domains (scan_id, hostname)"
            )
        )
        for table_name, column_name in (
            ("pages", "dom_markers_json"),
            ("requests", "safe_headers_json"),
        ):
            existing_columns = {
                row[1] for row in conn.execute(text(f'PRAGMA table_info("{table_name}")'))
            }
            if column_name not in existing_columns:
                conn.execute(
                    text(
                        f'ALTER TABLE "{table_name}" ADD COLUMN {column_name} '
                        "JSON NOT NULL DEFAULT '{}'"
                    )
                )


def get_db() -> Generator[Session, None, None]:
    """Yield a synchronous SQLAlchemy session per request."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


if __name__ == "__main__":
    init_db()
    print(f"Database initialized: {get_database_url()}")
