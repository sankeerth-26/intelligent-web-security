"""Environment-driven SQLite engine and session factory."""

import os
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from sqlalchemy import create_engine, event, text
from sqlalchemy.engine import make_url
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

BACKEND_DIR = Path(__file__).resolve().parents[1]
DEFAULT_DATABASE_PATH = BACKEND_DIR / "data" / "intelligent_web_security.db"
DATABASE_URL = os.getenv(
    "DATABASE_URL",
    f"sqlite:///{DEFAULT_DATABASE_PATH.as_posix()}",
)

database_url = make_url(DATABASE_URL)
if database_url.get_backend_name() != "sqlite":
    raise ValueError("This milestone supports SQLite databases only.")

connect_args: dict[str, object] = {"check_same_thread": False}
sqlite_path = database_url.database
if sqlite_path and sqlite_path != ":memory:":
    path = Path(sqlite_path)
    if not path.is_absolute():
        path = (BACKEND_DIR / path).resolve()
    path.parent.mkdir(parents=True, exist_ok=True)
    database_url = database_url.set(database=str(path))

engine = create_engine(database_url, connect_args=connect_args)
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
    """Return whether a trivial query can be executed against the database."""
    try:
        with engine.connect() as connection:
            connection.execute(text("SELECT 1"))
    except SQLAlchemyError:
        return False
    return True
