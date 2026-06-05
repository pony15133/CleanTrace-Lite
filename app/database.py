"""SQLite database setup using SQLAlchemy."""

from __future__ import annotations

import os
from pathlib import Path

from sqlalchemy import create_engine
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

DB_PATH = os.environ.get(
    "CLEANTRACE_DB_PATH",
    str(Path(__file__).resolve().parent.parent / "cleantrace.db"),
)

DATABASE_URL = f"sqlite:///{DB_PATH}"

engine = create_engine(
    DATABASE_URL,
    connect_args={"check_same_thread": False},
    future=True,
)

SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, future=True)


class Base(DeclarativeBase):
    """Base class for ORM models."""


def get_db() -> Session:
    """FastAPI dependency that yields a SQLAlchemy session."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def init_db() -> None:
    """Create tables and seed default configuration if missing."""
    # Import models so that they are registered with the metadata.
    from app import models  # noqa: F401

    Base.metadata.create_all(bind=engine)
    _seed_defaults()


def _seed_defaults() -> None:
    """Insert a default ConfigSettings row if the table is empty."""
    from app.models import ConfigSettings

    with SessionLocal() as db:
        existing = db.query(ConfigSettings).first()
        if existing is None:
            db.add(
                ConfigSettings(
                    names="",
                    emails="",
                    phones="",
                    usernames="",
                    whitelisted_domains="",
                    requester_name="Your Name",
                    requester_email="you@example.com",
                )
            )
            db.commit()
