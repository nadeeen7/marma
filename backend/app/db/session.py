from collections.abc import Generator

from sqlalchemy import Engine, create_engine
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import settings


def build_engine(database_url: str | None = None) -> Engine:
    """Create a SQLAlchemy engine for the given URL (defaults to settings.database_url)."""
    url = database_url if database_url is not None else settings.database_url
    if not url:
        raise RuntimeError(
            "DATABASE_URL is not configured. Set DATABASE_URL in .env or the environment."
        )
    return create_engine(url, pool_pre_ping=True)


engine: Engine | None = build_engine() if settings.database_url else None
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)


def get_db() -> Generator[Session, None, None]:
    """FastAPI dependency yielding a database session per request."""
    if engine is None:
        raise RuntimeError(
            "DATABASE_URL is not configured. Set DATABASE_URL in .env or the environment."
        )
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
