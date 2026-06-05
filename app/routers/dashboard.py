from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import MonitorTarget, TakedownDraft, UrlEntry, WhitelistDomain
from app.services.domain import extract_domain
from app.services.processor import process_url_entry
from app.services.scanner import findings_from_json

router = APIRouter(tags=["dashboard"])
templates = Jinja2Templates(directory="app/templates")


@router.get("/", response_class=HTMLResponse)
async def dashboard(request: Request, db: Session = Depends(get_db)):
    urls = db.query(UrlEntry).order_by(UrlEntry.created_at.desc()).all()
    targets = db.query(MonitorTarget).order_by(MonitorTarget.kind, MonitorTarget.value).all()
    whitelist = db.query(WhitelistDomain).order_by(WhitelistDomain.domain).all()
    drafts = db.query(TakedownDraft).order_by(TakedownDraft.created_at.desc()).limit(20).all()

    url_rows = []
    for entry in urls:
        findings = findings_from_json(entry.findings_json)
        url_rows.append(
            {
                "entry": entry,
                "findings": findings,
            }
        )

    return templates.TemplateResponse(
        request,
        "dashboard.html",
        {
            "app_name": "CleanTrace Lite",
            "urls": url_rows,
            "targets": targets,
            "whitelist": whitelist,
            "drafts": drafts,
        },
    )


@router.post("/urls/add")
async def add_url_form(url: str = Form(...), db: Session = Depends(get_db)):
    url = url.strip()
    if not url.startswith(("http://", "https://")):
        url = f"https://{url}"
    entry = UrlEntry(url=url, domain=extract_domain(url))
    db.add(entry)
    db.commit()
    db.refresh(entry)
    await process_url_entry(db, entry)
    db.commit()
    return RedirectResponse(url="/", status_code=303)


@router.post("/targets/add")
def add_target_form(
    kind: str = Form(...),
    value: str = Form(...),
    db: Session = Depends(get_db),
):
    value = value.strip()
    if value:
        exists = (
            db.query(MonitorTarget)
            .filter(MonitorTarget.kind == kind, MonitorTarget.value == value)
            .first()
        )
        if not exists:
            db.add(MonitorTarget(kind=kind, value=value))
            db.commit()
    return RedirectResponse(url="/", status_code=303)


@router.post("/whitelist/add")
def add_whitelist_form(domain: str = Form(...), db: Session = Depends(get_db)):
    domain = domain.strip().lower()
    if domain.startswith("www."):
        domain = domain[4:]
    if domain:
        exists = db.query(WhitelistDomain).filter(WhitelistDomain.domain == domain).first()
        if not exists:
            db.add(WhitelistDomain(domain=domain))
            db.commit()
    return RedirectResponse(url="/", status_code=303)


@router.post("/urls/{url_id}/rescan")
async def rescan_form(url_id: int, db: Session = Depends(get_db)):
    entry = db.get(UrlEntry, url_id)
    if entry:
        await process_url_entry(db, entry)
        db.commit()
    return RedirectResponse(url="/", status_code=303)
