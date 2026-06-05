import json
from datetime import datetime, timezone

from sqlalchemy import Boolean, Column, DateTime, ForeignKey, Integer, String, Text
from sqlalchemy.orm import relationship

from database import Base


def utcnow():
    return datetime.now(timezone.utc).replace(tzinfo=None)


class Profile(Base):
    """Stores the user's personal data to be monitored across the web."""

    __tablename__ = "profiles"

    id = Column(Integer, primary_key=True, index=True)
    label = Column(String(120), nullable=False, default="My Profile")
    names_json = Column(Text, default="[]")       # JSON list of full/partial names
    emails_json = Column(Text, default="[]")      # JSON list of email addresses
    phones_json = Column(Text, default="[]")      # JSON list of phone numbers
    usernames_json = Column(Text, default="[]")   # JSON list of usernames/handles
    created_at = Column(DateTime, default=utcnow)
    updated_at = Column(DateTime, default=utcnow, onupdate=utcnow)

    @property
    def names(self):
        return json.loads(self.names_json or "[]")

    @names.setter
    def names(self, value):
        self.names_json = json.dumps(value)

    @property
    def emails(self):
        return json.loads(self.emails_json or "[]")

    @emails.setter
    def emails(self, value):
        self.emails_json = json.dumps(value)

    @property
    def phones(self):
        return json.loads(self.phones_json or "[]")

    @phones.setter
    def phones(self, value):
        self.phones_json = json.dumps(value)

    @property
    def usernames(self):
        return json.loads(self.usernames_json or "[]")

    @usernames.setter
    def usernames(self, value):
        self.usernames_json = json.dumps(value)


class WhitelistedDomain(Base):
    """Domains where presence is expected/permitted — scanned but marked PROTECTED_ACTIVE."""

    __tablename__ = "whitelisted_domains"

    id = Column(Integer, primary_key=True, index=True)
    domain = Column(String(255), unique=True, nullable=False, index=True)
    notes = Column(Text, default="")
    created_at = Column(DateTime, default=utcnow)

    STATUS = "PROTECTED_ACTIVE"


class TrackedURL(Base):
    """A URL that the user wants to monitor."""

    __tablename__ = "tracked_urls"

    id = Column(Integer, primary_key=True, index=True)
    url = Column(Text, nullable=False, unique=True)
    domain = Column(String(255), index=True)
    added_at = Column(DateTime, default=utcnow)
    last_scanned_at = Column(DateTime, nullable=True)
    # pending | scanning | scanned | error | whitelisted
    status = Column(String(32), default="pending")
    error_message = Column(Text, nullable=True)

    scan_results = relationship(
        "ScanResult", back_populates="tracked_url", cascade="all, delete-orphan"
    )
    takedown_drafts = relationship(
        "TakedownDraft", back_populates="tracked_url", cascade="all, delete-orphan"
    )

    @property
    def latest_result(self):
        if self.scan_results:
            return sorted(self.scan_results, key=lambda r: r.scanned_at, reverse=True)[0]
        return None


class ScanResult(Base):
    """Result of one scan of a TrackedURL."""

    __tablename__ = "scan_results"

    id = Column(Integer, primary_key=True, index=True)
    url_id = Column(Integer, ForeignKey("tracked_urls.id"), nullable=False)
    scanned_at = Column(DateTime, default=utcnow)
    risk_score = Column(Integer, default=0)   # 1-10
    is_whitelisted = Column(Boolean, default=False)
    matches_json = Column(Text, default="{}")  # {type: [matched_value, ...]}
    page_title = Column(String(512), nullable=True)
    page_excerpt = Column(Text, nullable=True)    # first 500 chars of visible text
    http_status = Column(Integer, nullable=True)

    tracked_url = relationship("TrackedURL", back_populates="scan_results")
    takedown_drafts = relationship(
        "TakedownDraft", back_populates="scan_result", cascade="all, delete-orphan"
    )

    @property
    def matches(self):
        return json.loads(self.matches_json or "{}")

    @matches.setter
    def matches(self, value):
        self.matches_json = json.dumps(value)

    @property
    def risk_label(self):
        if self.is_whitelisted:
            return "PROTECTED_ACTIVE"
        if self.risk_score >= 8:
            return "CRITICAL"
        if self.risk_score >= 5:
            return "HIGH"
        if self.risk_score >= 3:
            return "MEDIUM"
        if self.risk_score >= 1:
            return "LOW"
        return "CLEAN"

    @property
    def total_matches(self):
        return sum(len(v) for v in self.matches.values())


class TakedownDraft(Base):
    """Auto-generated takedown email draft — never actually sent."""

    __tablename__ = "takedown_drafts"

    id = Column(Integer, primary_key=True, index=True)
    url_id = Column(Integer, ForeignKey("tracked_urls.id"), nullable=False)
    scan_result_id = Column(Integer, ForeignKey("scan_results.id"), nullable=False)
    generated_at = Column(DateTime, default=utcnow)
    recipient_hint = Column(String(255), nullable=True)   # abuse@domain / DMCA contact
    subject = Column(Text, nullable=False)
    body = Column(Text, nullable=False)
    # draft only — sending is intentionally not supported
    status = Column(String(16), default="draft")

    tracked_url = relationship("TrackedURL", back_populates="takedown_drafts")
    scan_result = relationship("ScanResult", back_populates="takedown_drafts")
