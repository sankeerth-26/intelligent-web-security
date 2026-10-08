"""SQLite engine, session factory, and minimal database proof model."""

import os
from pathlib import Path

from sqlalchemy import Integer, String, create_engine, select, text
from sqlalchemy.engine import make_url
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, sessionmaker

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


class Base(DeclarativeBase):
    pass


class SystemCheck(Base):
    """Minimal table used to prove ORM creation and persistence work."""

    __tablename__ = "system_checks"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    status: Mapped[str] = mapped_column(String(32), nullable=False)


def initialize_database() -> SystemCheck:
    """Create the schema and ensure one readable proof record exists."""
    Base.metadata.create_all(bind=engine)

    with SessionLocal() as session:
        record = session.scalar(select(SystemCheck).order_by(SystemCheck.id).limit(1))
        if record is None:
            record = SystemCheck(status="ok")
            session.add(record)
            session.commit()
            session.refresh(record)
        return record


def database_is_available() -> bool:
    """Return whether a trivial query can be executed against the database."""
    try:
        with engine.connect() as connection:
            connection.execute(text("SELECT 1"))
    except SQLAlchemyError:
        return False
    return True
