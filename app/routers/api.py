from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import MonitorTarget, TakedownDraft, UrlEntry, WhitelistDomain
from app.schemas import (
    MonitorTargetCreate,
    MonitorTargetOut,
    TakedownDraftOut,
    UrlCreate,
    UrlEntryOut,
    WhitelistCreate,
    WhitelistOut,
)
from app.services.domain import extract_domain
from app.services.processor import process_url_entry
from app.services.scanner import findings_from_json

router = APIRouter(prefix="/api", tags=["api"])


def _url_out(entry: UrlEntry) -> UrlEntryOut:
    findings = findings_from_json(entry.findings_json)
    return UrlEntryOut(
        id=entry.id,
        url=entry.url,
        domain=entry.domain,
        status=entry.status,
        risk_score=entry.risk_score,
        monitor_only=entry.monitor_only,
        findings=[{"kind": f.kind, "value": f.value, "count": f.count} for f in findings],
        fetch_error=entry.fetch_error,
        http_status=entry.http_status,
        last_fetched_at=entry.last_fetched_at,
        created_at=entry.created_at,
    )


@router.get("/targets", response_model=list[MonitorTargetOut])
def list_targets(db: Session = Depends(get_db)):
    return db.query(MonitorTarget).order_by(MonitorTarget.id).all()


@router.post("/targets", response_model=MonitorTargetOut, status_code=201)
def add_target(payload: MonitorTargetCreate, db: Session = Depends(get_db)):
    existing = (
        db.query(MonitorTarget)
        .filter(MonitorTarget.kind == payload.kind, MonitorTarget.value == payload.value.strip())
        .first()
    )
    if existing:
        raise HTTPException(status_code=409, detail="Target already configured")
    row = MonitorTarget(kind=payload.kind, value=payload.value.strip())
    db.add(row)
    db.commit()
    db.refresh(row)
    return row


@router.delete("/targets/{target_id}", status_code=204)
def delete_target(target_id: int, db: Session = Depends(get_db)):
    row = db.get(MonitorTarget, target_id)
    if not row:
        raise HTTPException(status_code=404, detail="Target not found")
    db.delete(row)
    db.commit()


@router.get("/whitelist", response_model=list[WhitelistOut])
def list_whitelist(db: Session = Depends(get_db)):
    return db.query(WhitelistDomain).order_by(WhitelistDomain.id).all()


@router.post("/whitelist", response_model=WhitelistOut, status_code=201)
def add_whitelist(payload: WhitelistCreate, db: Session = Depends(get_db)):
    domain = payload.domain.strip().lower()
    if domain.startswith("www."):
        domain = domain[4:]
    existing = db.query(WhitelistDomain).filter(WhitelistDomain.domain == domain).first()
    if existing:
        raise HTTPException(status_code=409, detail="Domain already whitelisted")
    row = WhitelistDomain(domain=domain)
    db.add(row)
    db.commit()
    db.refresh(row)
    return row


@router.delete("/whitelist/{whitelist_id}", status_code=204)
def delete_whitelist(whitelist_id: int, db: Session = Depends(get_db)):
    row = db.get(WhitelistDomain, whitelist_id)
    if not row:
        raise HTTPException(status_code=404, detail="Whitelist entry not found")
    db.delete(row)
    db.commit()


@router.get("/urls", response_model=list[UrlEntryOut])
def list_urls(db: Session = Depends(get_db)):
    entries = db.query(UrlEntry).order_by(UrlEntry.created_at.desc()).all()
    return [_url_out(e) for e in entries]


@router.post("/urls", response_model=UrlEntryOut, status_code=201)
async def add_url(payload: UrlCreate, db: Session = Depends(get_db)):
    url_str = str(payload.url)
    entry = UrlEntry(url=url_str, domain=extract_domain(url_str))
    db.add(entry)
    db.commit()
    db.refresh(entry)
    entry = await process_url_entry(db, entry)
    db.commit()
    db.refresh(entry)
    return _url_out(entry)


@router.post("/urls/{url_id}/rescan", response_model=UrlEntryOut)
async def rescan_url(url_id: int, db: Session = Depends(get_db)):
    entry = db.get(UrlEntry, url_id)
    if not entry:
        raise HTTPException(status_code=404, detail="URL not found")
    entry = await process_url_entry(db, entry)
    db.commit()
    db.refresh(entry)
    return _url_out(entry)


@router.get("/takedowns", response_model=list[TakedownDraftOut])
def list_takedowns(db: Session = Depends(get_db)):
    return db.query(TakedownDraft).order_by(TakedownDraft.created_at.desc()).all()


@router.get("/takedowns/{draft_id}", response_model=TakedownDraftOut)
def get_takedown(draft_id: int, db: Session = Depends(get_db)):
    row = db.get(TakedownDraft, draft_id)
    if not row:
        raise HTTPException(status_code=404, detail="Draft not found")
    return row
