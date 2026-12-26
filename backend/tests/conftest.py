import os
from collections.abc import Generator
from pathlib import Path

import pytest
from alembic.config import Config
from sqlalchemy import Engine, create_engine, text
from sqlalchemy.engine import URL, make_url
from sqlalchemy.orm import Session, sessionmaker

from alembic import command
from app.core.config import settings
from app.db.base import Base

BACKEND_DIR = Path(__file__).resolve().parents[1]
ALEMBIC_INI = BACKEND_DIR / "alembic.ini"
DEFAULT_TEST_DB_NAME = "marma_test"


def assert_test_database_name(url: URL) -> None:
    """Refuse to run tests unless the target database name ends with '_test'."""
    db_name = url.database or ""
    if not db_name.endswith("_test"):
        raise RuntimeError(
            f"Refusing to run tests against database '{db_name}'. "
            "Test database name must end with '_test'."
        )


def resolve_test_database_url() -> URL:
    override = os.getenv("TEST_DATABASE_URL", "").strip()
    if override:
        url = make_url(override)
    else:
        if not settings.database_url:
            raise RuntimeError(
                "DATABASE_URL is not configured. Set it in .env or provide TEST_DATABASE_URL."
            )
        url = make_url(settings.database_url).set(database=DEFAULT_TEST_DB_NAME)

    assert_test_database_name(url)
    return url


def _ensure_database_exists(target_url: URL) -> None:
    assert_test_database_name(target_url)
    admin_url = target_url.set(database="postgres")
    admin_engine = create_engine(admin_url, isolation_level="AUTOCOMMIT", pool_pre_ping=True)
    db_name = target_url.database
    assert db_name is not None
    try:
        with admin_engine.connect() as conn:
            exists = conn.execute(
                text("SELECT 1 FROM pg_database WHERE datname = :name"),
                {"name": db_name},
            ).scalar_one_or_none()
            if not exists:
                quoted = admin_engine.dialect.identifier_preparer.quote(db_name)
                conn.execute(text(f"CREATE DATABASE {quoted}"))
    finally:
        admin_engine.dispose()


def build_alembic_config(database_url: URL) -> Config:
    assert_test_database_name(database_url)
    cfg = Config(str(ALEMBIC_INI))
    cfg.attributes["database_url"] = database_url.render_as_string(hide_password=False)
    return cfg


@pytest.fixture(scope="session")
def test_database_url() -> URL:
    url = resolve_test_database_url()
    _ensure_database_exists(url)
    return url


@pytest.fixture(scope="session")
def migrated_engine(test_database_url: URL) -> Generator[Engine, None, None]:
    assert_test_database_name(test_database_url)
    cfg = build_alembic_config(test_database_url)

    # Start clean and verify migrations apply cleanly from empty schema.
    command.downgrade(cfg, "base")
    command.upgrade(cfg, "head")

    test_engine = create_engine(test_database_url, pool_pre_ping=True)
    try:
        yield test_engine
    finally:
        test_engine.dispose()
        # Drop all tables and enum types created during tests.
        command.downgrade(cfg, "base")


@pytest.fixture()
def db_session(migrated_engine: Engine) -> Generator[Session, None, None]:
    testing_session_local = sessionmaker(autocommit=False, autoflush=False, bind=migrated_engine)
    session = testing_session_local()
    try:
        yield session
    finally:
        session.close()
        # Clear all table rows between tests without dropping the migrated schema.
        with migrated_engine.begin() as conn:
            for table in reversed(Base.metadata.sorted_tables):
                conn.execute(table.delete())
