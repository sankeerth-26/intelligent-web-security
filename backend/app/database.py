"""Environment-driven SQLite engine and session factory."""

from collections.abc import Iterator
from pathlib import Path
from typing import Any

from sqlalchemy import create_engine, event, text
from sqlalchemy.engine import make_url
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker
from sqlalchemy.pool import NullPool

from app.config import BACKEND_DIR, DEFAULT_DATABASE_PATH, get_settings

settings = get_settings()
DATABASE_URL = settings.database_url

database_url = make_url(DATABASE_URL)
if database_url.get_backend_name() != "sqlite":
    raise ValueError("This milestone supports SQLite databases only.")

connect_args: dict[str, object] = {"check_same_thread": False}
# SQL errors must not print values such as target URLs into a log.
engine_options: dict[str, Any] = {"hide_parameters": True}
sqlite_path = database_url.database
if sqlite_path and sqlite_path != ":memory:":
    path = Path(sqlite_path)
    if not path.is_absolute():
        path = (BACKEND_DIR / path).resolve()
    path.parent.mkdir(parents=True, exist_ok=True)
    database_url = database_url.set(database=str(path))
    # Assessment runs use the database from the event loop. With a bounded pool,
    # a burst of starts could leave a run waiting for a connection that only the
    # blocked event loop could release, which froze the whole backend.
    engine_options["poolclass"] = NullPool

engine = create_engine(database_url, connect_args=connect_args, **engine_options)
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False)


@event.listens_for(engine, "connect")
def enable_sqlite_foreign_keys(
    dbapi_connection: Any, _connection_record: Any
) -> None:
    cursor = dbapi_connection.cursor()
    cursor.execute("PRAGMA foreign_keys=ON")
    cursor.close()


class Base(DeclarativeBase):
    pass


def get_db() -> Iterator[Session]:
    """Provide one SQLAlchemy session for the duration of a request."""
    with SessionLocal() as session:
        yield session


def database_is_available() -> bool:
    """Return whether the SQLite database is available and metadata is accessible.

    Guarantees:
    1. Read-only: executes 'SELECT count(*) FROM sqlite_master', creating no tables or rows.
    2. Zero file-creation side-effect: for file-based URLs, checks file existence on disk
       using the exact resolved engine path directly from engine.url.database before
       attempting connection, preventing SQLite from creating empty 0-byte files on
       non-existent targets.
    """
    sqlite_path = engine.url.database
    if sqlite_path and sqlite_path != ":memory:":
        db_file = Path(sqlite_path)
        if not db_file.is_absolute():
            db_file = (BACKEND_DIR / db_file).resolve()
        if not db_file.is_file():
            return False

    try:
        with engine.connect() as connection:
            connection.execute(text("SELECT count(*) FROM sqlite_master"))
    except Exception:
        return False
    return True
