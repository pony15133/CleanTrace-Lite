"""CleanTrace Lite - FastAPI app entrypoint."""

from __future__ import annotations

from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from fastapi import Depends, FastAPI, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from sqlalchemy.orm import Session

from app.database import get_db, init_db
from app.models import ConfigSettings, MonitoredURL, Scan, Match, TakedownDraft
from app.scanner import domain_of, is_whitelisted, scan_url
from app.scoring import compute_risk_score, severity_label
from app.takedown import build_takedown_draft

TEMPLATE_DIR = Path(__file__).resolve().parent / "templates"
templates = Jinja2Templates(directory=str(TEMPLATE_DIR))
templates.env.globals["severity_label"] = severity_label


@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db()
    yield


app = FastAPI(
    title="CleanTrace Lite",
    description="Manually track URLs and check them for exposed personal info.",
    version="0.1.0",
    lifespan=lifespan,
)


# ---------- helpers ----------


def _get_config(db: Session) -> ConfigSettings:
    config = db.query(ConfigSettings).first()
    if config is None:
        config = ConfigSettings()
        db.add(config)
        db.commit()
        db.refresh(config)
    return config


def _normalize_url(raw: str) -> str:
    url = (raw or "").strip()
    if not url:
        raise HTTPException(status_code=400, detail="URL must not be empty.")
    if not url.lower().startswith(("http://", "https://")):
        url = "http://" + url
    return url


def _run_scan(db: Session, url_row: MonitoredURL, config: ConfigSettings) -> Scan:
    """Fetch + scan a URL, persist a Scan + Match rows, update the URL row."""
    protected = url_row.status == "PROTECTED_ACTIVE" or is_whitelisted(
        url_row.url, config.whitelist_list
    )

    if protected:
        # Monitor-only: record a Scan row noting protected status but skip matching.
        url_row.status = "PROTECTED_ACTIVE"
        scan_row = Scan(
            url_id=url_row.id,
            http_status=None,
            fetch_error=None,
            risk_score=1,
            protected=True,
            page_title=None,
        )
        db.add(scan_row)
        url_row.last_scanned_at = datetime.now(timezone.utc)
        url_row.last_risk_score = 1
        db.commit()
        db.refresh(scan_row)
        return scan_row

    result = scan_url(
        url_row.url,
        names=config.name_list,
        emails=config.email_list,
        phones=config.phone_list,
        usernames=config.username_list,
    )
    score = compute_risk_score(result, protected=False)

    scan_row = Scan(
        url_id=url_row.id,
        http_status=result.fetch.status_code,
        fetch_error=result.fetch.error,
        risk_score=score,
        name_hits=result.name_hits,
        email_hits=result.email_hits,
        phone_hits=result.phone_hits,
        username_hits=result.username_hits,
        protected=False,
        page_title=result.fetch.title,
    )
    db.add(scan_row)
    db.flush()
    for hit in result.matches:
        db.add(
            Match(
                scan_id=scan_row.id,
                category=hit.category,
                value=hit.value,
                snippet=hit.snippet,
            )
        )

    url_row.last_scanned_at = datetime.now(timezone.utc)
    url_row.last_risk_score = score
    db.commit()
    db.refresh(scan_row)
    return scan_row


# ---------- HTML routes ----------


@app.get("/", response_class=HTMLResponse)
def dashboard(request: Request, db: Session = Depends(get_db)) -> HTMLResponse:
    config = _get_config(db)
    urls = (
        db.query(MonitoredURL)
        .order_by(
            MonitoredURL.last_risk_score.is_(None),
            MonitoredURL.last_risk_score.desc(),
            MonitoredURL.created_at.desc(),
        )
        .all()
    )
    return templates.TemplateResponse(
        "dashboard.html",
        {
            "request": request,
            "urls": urls,
            "config": config,
            "total": len(urls),
        },
    )


@app.post("/urls")
def add_url(
    url: str = Form(...),
    notes: str = Form(""),
    db: Session = Depends(get_db),
) -> RedirectResponse:
    normalized = _normalize_url(url)
    host = domain_of(normalized)
    if not host:
        raise HTTPException(status_code=400, detail="Could not parse host from URL.")

    existing = db.query(MonitoredURL).filter(MonitoredURL.url == normalized).first()
    if existing is not None:
        return RedirectResponse(url=f"/urls/{existing.id}", status_code=303)

    config = _get_config(db)
    status = "PROTECTED_ACTIVE" if is_whitelisted(normalized, config.whitelist_list) else "OPEN_ACTIVE"
    row = MonitoredURL(url=normalized, domain=host, status=status, notes=notes.strip() or None)
    db.add(row)
    db.commit()
    db.refresh(row)
    return RedirectResponse(url=f"/urls/{row.id}", status_code=303)


@app.post("/urls/{url_id}/scan")
def trigger_scan(url_id: int, db: Session = Depends(get_db)) -> RedirectResponse:
    url_row = db.get(MonitoredURL, url_id)
    if url_row is None:
        raise HTTPException(status_code=404, detail="URL not found.")
    config = _get_config(db)
    _run_scan(db, url_row, config)
    return RedirectResponse(url=f"/urls/{url_id}", status_code=303)


@app.post("/urls/{url_id}/delete")
def delete_url(url_id: int, db: Session = Depends(get_db)) -> RedirectResponse:
    url_row = db.get(MonitoredURL, url_id)
    if url_row is None:
        raise HTTPException(status_code=404, detail="URL not found.")
    db.delete(url_row)
    db.commit()
    return RedirectResponse(url="/", status_code=303)


@app.get("/urls/{url_id}", response_class=HTMLResponse)
def url_detail(url_id: int, request: Request, db: Session = Depends(get_db)) -> HTMLResponse:
    url_row = db.get(MonitoredURL, url_id)
    if url_row is None:
        raise HTTPException(status_code=404, detail="URL not found.")
    scans = (
        db.query(Scan)
        .filter(Scan.url_id == url_id)
        .order_by(Scan.created_at.desc())
        .all()
    )
    latest_scan = scans[0] if scans else None
    drafts = (
        db.query(TakedownDraft)
        .filter(TakedownDraft.url_id == url_id)
        .order_by(TakedownDraft.created_at.desc())
        .all()
    )
    return templates.TemplateResponse(
        "url_detail.html",
        {
            "request": request,
            "url_row": url_row,
            "scans": scans,
            "latest_scan": latest_scan,
            "drafts": drafts,
        },
    )


@app.post("/urls/{url_id}/takedown")
def create_takedown(url_id: int, db: Session = Depends(get_db)) -> RedirectResponse:
    url_row = db.get(MonitoredURL, url_id)
    if url_row is None:
        raise HTTPException(status_code=404, detail="URL not found.")
    if url_row.status == "PROTECTED_ACTIVE":
        raise HTTPException(
            status_code=400,
            detail="Whitelisted URLs are monitor-only; takedown drafts are disabled.",
        )

    config = _get_config(db)
    latest_scan = (
        db.query(Scan)
        .filter(Scan.url_id == url_id)
        .order_by(Scan.created_at.desc())
        .first()
    )
    draft = build_takedown_draft(url_row, latest_scan, config)
    row = TakedownDraft(
        url_id=url_row.id,
        scan_id=latest_scan.id if latest_scan else None,
        to_address=draft.to_address,
        subject=draft.subject,
        body=draft.body,
        sent=False,
    )
    db.add(row)
    db.commit()
    return RedirectResponse(url=f"/urls/{url_id}#drafts", status_code=303)


@app.get("/config", response_class=HTMLResponse)
def config_page(request: Request, db: Session = Depends(get_db)) -> HTMLResponse:
    config = _get_config(db)
    return templates.TemplateResponse(
        "config.html",
        {"request": request, "config": config, "saved": False},
    )


@app.post("/config", response_class=HTMLResponse)
def save_config(
    request: Request,
    names: str = Form(""),
    emails: str = Form(""),
    phones: str = Form(""),
    usernames: str = Form(""),
    whitelisted_domains: str = Form(""),
    requester_name: str = Form(""),
    requester_email: str = Form(""),
    db: Session = Depends(get_db),
) -> HTMLResponse:
    config = _get_config(db)
    config.names = names
    config.emails = emails
    config.phones = phones
    config.usernames = usernames
    config.whitelisted_domains = whitelisted_domains
    config.requester_name = requester_name.strip()
    config.requester_email = requester_email.strip()
    db.commit()
    db.refresh(config)

    # Recompute status for existing URLs: whitelist changes propagate.
    whitelist = config.whitelist_list
    for url_row in db.query(MonitoredURL).all():
        should_protect = is_whitelisted(url_row.url, whitelist)
        if should_protect and url_row.status != "PROTECTED_ACTIVE":
            url_row.status = "PROTECTED_ACTIVE"
        elif not should_protect and url_row.status == "PROTECTED_ACTIVE":
            url_row.status = "OPEN_ACTIVE"
    db.commit()

    return templates.TemplateResponse(
        "config.html",
        {"request": request, "config": config, "saved": True},
    )


# ---------- JSON helpers (handy for CLI / scripting) ----------


@app.get("/api/urls")
def api_list_urls(db: Session = Depends(get_db)) -> list[dict]:
    rows = db.query(MonitoredURL).order_by(MonitoredURL.created_at.desc()).all()
    return [
        {
            "id": r.id,
            "url": r.url,
            "domain": r.domain,
            "status": r.status,
            "last_risk_score": r.last_risk_score,
            "last_scanned_at": r.last_scanned_at.isoformat() if r.last_scanned_at else None,
        }
        for r in rows
    ]


@app.get("/api/health")
def health() -> dict:
    return {"status": "ok"}
