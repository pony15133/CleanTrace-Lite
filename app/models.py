"""SQLAlchemy ORM models for CleanTrace Lite."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Optional

from sqlalchemy import DateTime, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database import Base


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class MonitoredURL(Base):
    """A URL the user has asked the app to track."""

    __tablename__ = "monitored_urls"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    url: Mapped[str] = mapped_column(String(2048), unique=True, nullable=False, index=True)
    domain: Mapped[str] = mapped_column(String(512), nullable=False, index=True)
    # OPEN_ACTIVE = scan + score normally; PROTECTED_ACTIVE = whitelisted, monitor-only.
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="OPEN_ACTIVE")
    notes: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=_utcnow, nullable=False)
    last_scanned_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    last_risk_score: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)

    scans: Mapped[list["Scan"]] = relationship(
        back_populates="url",
        cascade="all, delete-orphan",
        order_by="Scan.created_at.desc()",
    )

    def __repr__(self) -> str:  # pragma: no cover
        return f"<MonitoredURL id={self.id} url={self.url!r} status={self.status}>"


class Scan(Base):
    """The result of fetching + scanning a URL at a point in time."""

    __tablename__ = "scans"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    url_id: Mapped[int] = mapped_column(
        ForeignKey("monitored_urls.id", ondelete="CASCADE"), nullable=False, index=True
    )
    created_at: Mapped[datetime] = mapped_column(DateTime, default=_utcnow, nullable=False)
    http_status: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    fetch_error: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    risk_score: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    # Counts of each match category (cheap to render in lists).
    name_hits: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    email_hits: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    phone_hits: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    username_hits: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    protected: Mapped[bool] = mapped_column(default=False, nullable=False)
    page_title: Mapped[Optional[str]] = mapped_column(String(512), nullable=True)

    url: Mapped[MonitoredURL] = relationship(back_populates="scans")
    matches: Mapped[list["Match"]] = relationship(
        back_populates="scan",
        cascade="all, delete-orphan",
    )

    def __repr__(self) -> str:  # pragma: no cover
        return f"<Scan id={self.id} url_id={self.url_id} risk={self.risk_score}>"


class Match(Base):
    """A single PII match found inside a scan."""

    __tablename__ = "matches"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    scan_id: Mapped[int] = mapped_column(
        ForeignKey("scans.id", ondelete="CASCADE"), nullable=False, index=True
    )
    # One of: name, email, phone, username.
    category: Mapped[str] = mapped_column(String(32), nullable=False)
    value: Mapped[str] = mapped_column(String(512), nullable=False)
    snippet: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    scan: Mapped[Scan] = relationship(back_populates="matches")


class TakedownDraft(Base):
    """A generated (but never sent) takedown email draft."""

    __tablename__ = "takedown_drafts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    url_id: Mapped[int] = mapped_column(
        ForeignKey("monitored_urls.id", ondelete="CASCADE"), nullable=False, index=True
    )
    scan_id: Mapped[Optional[int]] = mapped_column(
        ForeignKey("scans.id", ondelete="SET NULL"), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(DateTime, default=_utcnow, nullable=False)
    to_address: Mapped[str] = mapped_column(String(512), nullable=False)
    subject: Mapped[str] = mapped_column(String(512), nullable=False)
    body: Mapped[str] = mapped_column(Text, nullable=False)
    sent: Mapped[bool] = mapped_column(default=False, nullable=False)

    url: Mapped[MonitoredURL] = relationship()


class ConfigSettings(Base):
    """Singleton configuration: monitored identifiers + whitelisted domains."""

    __tablename__ = "config_settings"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    # Stored as newline-separated values for simplicity.
    names: Mapped[str] = mapped_column(Text, nullable=False, default="")
    emails: Mapped[str] = mapped_column(Text, nullable=False, default="")
    phones: Mapped[str] = mapped_column(Text, nullable=False, default="")
    usernames: Mapped[str] = mapped_column(Text, nullable=False, default="")
    whitelisted_domains: Mapped[str] = mapped_column(Text, nullable=False, default="")
    requester_name: Mapped[str] = mapped_column(String(256), nullable=False, default="")
    requester_email: Mapped[str] = mapped_column(String(256), nullable=False, default="")
    updated_at: Mapped[datetime] = mapped_column(
        DateTime, default=_utcnow, onupdate=_utcnow, nullable=False
    )

    @staticmethod
    def split_lines(value: str) -> list[str]:
        return [line.strip() for line in (value or "").splitlines() if line.strip()]

    @property
    def name_list(self) -> list[str]:
        return self.split_lines(self.names)

    @property
    def email_list(self) -> list[str]:
        return self.split_lines(self.emails)

    @property
    def phone_list(self) -> list[str]:
        return self.split_lines(self.phones)

    @property
    def username_list(self) -> list[str]:
        return self.split_lines(self.usernames)

    @property
    def whitelist_list(self) -> list[str]:
        return [d.lower().lstrip(".") for d in self.split_lines(self.whitelisted_domains)]
