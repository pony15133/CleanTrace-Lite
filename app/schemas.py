from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field, HttpUrl

from app.models import UrlStatus


TargetKind = Literal["name", "email", "phone", "username"]


class MonitorTargetCreate(BaseModel):
    kind: TargetKind
    value: str = Field(min_length=1, max_length=512)


class MonitorTargetOut(BaseModel):
    id: int
    kind: str
    value: str
    created_at: datetime

    model_config = {"from_attributes": True}


class WhitelistCreate(BaseModel):
    domain: str = Field(min_length=1, max_length=255)


class WhitelistOut(BaseModel):
    id: int
    domain: str
    created_at: datetime

    model_config = {"from_attributes": True}


class UrlCreate(BaseModel):
    url: HttpUrl


class FindingOut(BaseModel):
    kind: str
    value: str
    count: int


class UrlEntryOut(BaseModel):
    id: int
    url: str
    domain: str
    status: UrlStatus
    risk_score: int | None
    monitor_only: bool
    findings: list[FindingOut]
    fetch_error: str | None
    http_status: int | None
    last_fetched_at: datetime | None
    created_at: datetime

    model_config = {"from_attributes": True}


class TakedownDraftOut(BaseModel):
    id: int
    url_entry_id: int
    subject: str
    body: str
    created_at: datetime

    model_config = {"from_attributes": True}
