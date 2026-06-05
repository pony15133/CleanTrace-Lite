import enum
from datetime import datetime

from sqlalchemy import DateTime, Enum, ForeignKey, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database import Base


class UrlStatus(str, enum.Enum):
    PENDING = "PENDING"
    SCANNED = "SCANNED"
    PROTECTED_ACTIVE = "PROTECTED_ACTIVE"
    ERROR = "ERROR"


class MonitorTarget(Base):
    __tablename__ = "monitor_targets"
    __table_args__ = (UniqueConstraint("kind", "value", name="uq_monitor_kind_value"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    kind: Mapped[str] = mapped_column(String(32), nullable=False)
    value: Mapped[str] = mapped_column(String(512), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)


class WhitelistDomain(Base):
    __tablename__ = "whitelist_domains"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    domain: Mapped[str] = mapped_column(String(255), nullable=False, unique=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)


class UrlEntry(Base):
    __tablename__ = "url_entries"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    url: Mapped[str] = mapped_column(String(2048), nullable=False)
    domain: Mapped[str] = mapped_column(String(255), nullable=False)
    status: Mapped[UrlStatus] = mapped_column(Enum(UrlStatus), default=UrlStatus.PENDING)
    risk_score: Mapped[int | None] = mapped_column(Integer, nullable=True)
    monitor_only: Mapped[bool] = mapped_column(default=False)
    findings_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    fetch_error: Mapped[str | None] = mapped_column(Text, nullable=True)
    http_status: Mapped[int | None] = mapped_column(Integer, nullable=True)
    last_fetched_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)

    takedown_drafts: Mapped[list["TakedownDraft"]] = relationship(
        back_populates="url_entry", cascade="all, delete-orphan"
    )


class TakedownDraft(Base):
    __tablename__ = "takedown_drafts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    url_entry_id: Mapped[int] = mapped_column(ForeignKey("url_entries.id"), nullable=False)
    subject: Mapped[str] = mapped_column(String(512), nullable=False)
    body: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)

    url_entry: Mapped["UrlEntry"] = relationship(back_populates="takedown_drafts")
