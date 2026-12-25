"""SQLAlchemy engine, session factory and declarative base."""
from sqlalchemy import create_engine
from sqlalchemy.orm import DeclarativeBase, sessionmaker

from backend.app.config import get_settings

settings = get_settings()

# SQLite needs check_same_thread=False because FastAPI may use a connection
# from a different thread than the one that created it.
_connect_args = (
    {"check_same_thread": False}
    if settings.database_url.startswith("sqlite")
    else {}
)

engine = create_engine(settings.database_url, connect_args=_connect_args)
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False)


class Base(DeclarativeBase):
    """Base class for all ORM models."""


def init_db() -> None:
    """Create all tables if they do not exist yet."""
    # Imported here so the models register themselves on Base.metadata
    # without creating a circular import at module load time.
    from backend.app import models  # noqa: F401

    Base.metadata.create_all(bind=engine)