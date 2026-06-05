"""
CleanTrace Lite — FastAPI application entry point.
"""
import json
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from typing import Optional
from urllib.parse import urlparse

from fastapi import BackgroundTasks, Depends, FastAPI, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from sqlalchemy.orm import Session

import models
from database import Base, engine, get_db
from scanner import (
    calculate_risk_score,
    extract_domain,
    fetch_page,
    generate_takedown_draft,
    parse_visible_text,
    scan_for_matches,
)


# ---------------------------------------------------------------------------
# App lifecycle
# ---------------------------------------------------------------------------

@asynccontextmanager
async def lifespan(app: FastAPI):
    Base.metadata.create_all(bind=engine)
    db = next(get_db())
    try:
        if db.query(models.Profile).count() == 0:
            db.add(models.Profile(label="My Profile"))
            db.commit()
    finally:
        db.close()
    yield


app = FastAPI(title="CleanTrace Lite", lifespan=lifespan)
templates = Jinja2Templates(directory="templates")


# ---------------------------------------------------------------------------
# Template helpers
# ---------------------------------------------------------------------------

def _risk_color(label: str) -> str:
    return {
        "CRITICAL": "#dc2626",
        "HIGH": "#ea580c",
        "MEDIUM": "#d97706",
        "LOW": "#16a34a",
        "CLEAN": "#6b7280",
        "PROTECTED_ACTIVE": "#2563eb",
    }.get(label, "#6b7280")


templates.env.globals["risk_color"] = _risk_color
templates.env.globals["now"] = lambda: datetime.now(timezone.utc)


# ---------------------------------------------------------------------------
# Dashboard
# ---------------------------------------------------------------------------

@app.get("/", response_class=HTMLResponse)
async def dashboard(request: Request, db: Session = Depends(get_db)):
    urls = db.query(models.TrackedURL).order_by(models.TrackedURL.added_at.desc()).all()
    profile = db.query(models.Profile).first()
    whitelisted = db.query(models.WhitelistedDomain).all()
    whitelisted_domains = {w.domain for w in whitelisted}

    stats = {
        "total": len(urls),
        "pending": sum(1 for u in urls if u.status == "pending"),
        "scanned": sum(1 for u in urls if u.status == "scanned"),
        "error": sum(1 for u in urls if u.status == "error"),
        "critical": 0,
        "high": 0,
        "protected": 0,
    }

    for u in urls:
        r = u.latest_result
        if r:
            if r.is_whitelisted:
                stats["protected"] += 1
            elif r.risk_label == "CRITICAL":
                stats["critical"] += 1
            elif r.risk_label == "HIGH":
                stats["high"] += 1

    return templates.TemplateResponse(
        "dashboard.html",
        {
            "request": request,
            "urls": urls,
            "profile": profile,
            "whitelisted_domains": whitelisted_domains,
            "stats": stats,
            "page": "dashboard",
        },
    )


# ---------------------------------------------------------------------------
# URL management
# ---------------------------------------------------------------------------

@app.get("/urls", response_class=HTMLResponse)
async def urls_page(request: Request, db: Session = Depends(get_db)):
    urls = db.query(models.TrackedURL).order_by(models.TrackedURL.added_at.desc()).all()
    whitelisted = {w.domain for w in db.query(models.WhitelistedDomain).all()}
    return templates.TemplateResponse(
        "urls.html",
        {"request": request, "urls": urls, "whitelisted": whitelisted, "page": "urls"},
    )


@app.post("/urls/add")
async def add_url(
    background_tasks: BackgroundTasks,
    url: str = Form(...),
    auto_scan: bool = Form(False),
    db: Session = Depends(get_db),
):
    url = url.strip()
    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    existing = db.query(models.TrackedURL).filter(models.TrackedURL.url == url).first()
    if existing:
        return RedirectResponse("/urls?msg=duplicate", status_code=303)

    domain = extract_domain(url)
    tracked = models.TrackedURL(url=url, domain=domain, status="pending")
    db.add(tracked)
    db.commit()
    db.refresh(tracked)

    if auto_scan:
        background_tasks.add_task(_run_scan, tracked.id)

    return RedirectResponse("/urls?msg=added", status_code=303)


@app.post("/urls/{url_id}/scan")
async def scan_url(
    url_id: int,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db),
):
    tracked = db.query(models.TrackedURL).filter(models.TrackedURL.id == url_id).first()
    if not tracked:
        raise HTTPException(404, "URL not found")
    tracked.status = "scanning"
    db.commit()
    background_tasks.add_task(_run_scan, url_id)
    return RedirectResponse(f"/urls/{url_id}", status_code=303)


@app.post("/urls/scan-all")
async def scan_all(background_tasks: BackgroundTasks, db: Session = Depends(get_db)):
    urls = db.query(models.TrackedURL).filter(
        models.TrackedURL.status.in_(["pending", "scanned", "error"])
    ).all()
    for u in urls:
        u.status = "scanning"
    db.commit()
    for u in urls:
        background_tasks.add_task(_run_scan, u.id)
    return RedirectResponse("/urls?msg=scanning", status_code=303)


@app.get("/urls/{url_id}", response_class=HTMLResponse)
async def url_detail(url_id: int, request: Request, db: Session = Depends(get_db)):
    tracked = db.query(models.TrackedURL).filter(models.TrackedURL.id == url_id).first()
    if not tracked:
        raise HTTPException(404, "URL not found")
    results = (
        db.query(models.ScanResult)
        .filter(models.ScanResult.url_id == url_id)
        .order_by(models.ScanResult.scanned_at.desc())
        .all()
    )
    drafts = (
        db.query(models.TakedownDraft)
        .filter(models.TakedownDraft.url_id == url_id)
        .order_by(models.TakedownDraft.generated_at.desc())
        .all()
    )
    return templates.TemplateResponse(
        "url_detail.html",
        {
            "request": request,
            "tracked": tracked,
            "results": results,
            "drafts": drafts,
            "page": "urls",
        },
    )


@app.post("/urls/{url_id}/delete")
async def delete_url(url_id: int, db: Session = Depends(get_db)):
    tracked = db.query(models.TrackedURL).filter(models.TrackedURL.id == url_id).first()
    if not tracked:
        raise HTTPException(404, "URL not found")
    db.delete(tracked)
    db.commit()
    return RedirectResponse("/urls?msg=deleted", status_code=303)


# ---------------------------------------------------------------------------
# Profile / settings
# ---------------------------------------------------------------------------

@app.get("/settings", response_class=HTMLResponse)
async def settings_page(request: Request, db: Session = Depends(get_db)):
    profile = db.query(models.Profile).first()
    whitelisted = db.query(models.WhitelistedDomain).order_by(
        models.WhitelistedDomain.domain
    ).all()
    return templates.TemplateResponse(
        "settings.html",
        {
            "request": request,
            "profile": profile,
            "whitelisted": whitelisted,
            "page": "settings",
        },
    )


@app.post("/settings/profile")
async def update_profile(
    label: str = Form("My Profile"),
    names: str = Form(""),
    emails: str = Form(""),
    phones: str = Form(""),
    usernames: str = Form(""),
    db: Session = Depends(get_db),
):
    profile = db.query(models.Profile).first()
    profile.label = label.strip()
    profile.names = [x.strip() for x in names.splitlines() if x.strip()]
    profile.emails = [x.strip() for x in emails.splitlines() if x.strip()]
    profile.phones = [x.strip() for x in phones.splitlines() if x.strip()]
    profile.usernames = [x.strip() for x in usernames.splitlines() if x.strip()]
    db.commit()
    return RedirectResponse("/settings?msg=saved", status_code=303)


@app.post("/settings/whitelist/add")
async def add_whitelist(
    domain: str = Form(...),
    notes: str = Form(""),
    db: Session = Depends(get_db),
):
    domain = domain.strip().lower().lstrip("www.")
    existing = (
        db.query(models.WhitelistedDomain)
        .filter(models.WhitelistedDomain.domain == domain)
        .first()
    )
    if not existing:
        db.add(models.WhitelistedDomain(domain=domain, notes=notes.strip()))
        db.commit()
    return RedirectResponse("/settings?msg=whitelist_added", status_code=303)


@app.post("/settings/whitelist/{wl_id}/delete")
async def delete_whitelist(wl_id: int, db: Session = Depends(get_db)):
    wl = db.query(models.WhitelistedDomain).filter(
        models.WhitelistedDomain.id == wl_id
    ).first()
    if wl:
        db.delete(wl)
        db.commit()
    return RedirectResponse("/settings?msg=whitelist_removed", status_code=303)


# ---------------------------------------------------------------------------
# Takedown drafts
# ---------------------------------------------------------------------------

@app.get("/takedowns", response_class=HTMLResponse)
async def takedowns_page(request: Request, db: Session = Depends(get_db)):
    drafts = (
        db.query(models.TakedownDraft)
        .order_by(models.TakedownDraft.generated_at.desc())
        .all()
    )
    return templates.TemplateResponse(
        "takedowns.html",
        {"request": request, "drafts": drafts, "page": "takedowns"},
    )


@app.post("/takedowns/generate/{scan_result_id}")
async def generate_takedown(scan_result_id: int, db: Session = Depends(get_db)):
    result = db.query(models.ScanResult).filter(
        models.ScanResult.id == scan_result_id
    ).first()
    if not result:
        raise HTTPException(404)

    profile = db.query(models.Profile).first()
    recipient, subject, body = generate_takedown_draft(
        url=result.tracked_url.url,
        domain=result.tracked_url.domain,
        matches=result.matches,
        risk_label=result.risk_label,
        profile=profile,
    )
    draft = models.TakedownDraft(
        url_id=result.url_id,
        scan_result_id=result.id,
        recipient_hint=recipient,
        subject=subject,
        body=body,
    )
    db.add(draft)
    db.commit()
    return RedirectResponse(f"/urls/{result.url_id}?msg=draft_created", status_code=303)


@app.get("/takedowns/{draft_id}", response_class=HTMLResponse)
async def view_draft(draft_id: int, request: Request, db: Session = Depends(get_db)):
    draft = db.query(models.TakedownDraft).filter(
        models.TakedownDraft.id == draft_id
    ).first()
    if not draft:
        raise HTTPException(404)
    return templates.TemplateResponse(
        "draft_detail.html",
        {"request": request, "draft": draft, "page": "takedowns"},
    )


# ---------------------------------------------------------------------------
# Background scan task
# ---------------------------------------------------------------------------

async def _run_scan(url_id: int):
    """Fetch the URL, scan for PII, compute risk, and optionally draft takedown."""
    db = next(get_db())
    try:
        tracked = db.query(models.TrackedURL).filter(models.TrackedURL.id == url_id).first()
        if not tracked:
            return

        profile = db.query(models.Profile).first()

        whitelisted_domains = {
            w.domain for w in db.query(models.WhitelistedDomain).all()
        }
        is_whitelisted = tracked.domain in whitelisted_domains

        html, status, error = await fetch_page(tracked.url)

        if error or html is None:
            tracked.status = "error"
            tracked.error_message = error or "Empty response"
            tracked.last_scanned_at = datetime.now(timezone.utc).replace(tzinfo=None)
            db.commit()
            return

        title, visible_text = parse_visible_text(html)
        matches = scan_for_matches(visible_text, profile)
        risk_score = calculate_risk_score(matches, is_whitelisted)

        result = models.ScanResult(
            url_id=tracked.id,
            risk_score=risk_score,
            is_whitelisted=is_whitelisted,
            page_title=title,
            page_excerpt=visible_text[:500],
            http_status=status,
        )
        result.matches = matches
        db.add(result)
        db.flush()

        tracked.status = "whitelisted" if is_whitelisted else "scanned"
        tracked.last_scanned_at = datetime.now(timezone.utc).replace(tzinfo=None)
        tracked.error_message = None
        db.commit()

        # Auto-generate a takedown draft for high-risk, non-whitelisted pages
        if not is_whitelisted and risk_score >= 5 and any(matches.values()):
            _p = db.query(models.Profile).first()
            recipient, subject, body = generate_takedown_draft(
                url=tracked.url,
                domain=tracked.domain,
                matches=matches,
                risk_label=result.risk_label,
                profile=_p,
            )
            draft = models.TakedownDraft(
                url_id=tracked.id,
                scan_result_id=result.id,
                recipient_hint=recipient,
                subject=subject,
                body=body,
            )
            db.add(draft)
            db.commit()

    except Exception as exc:
        try:
            tracked = db.query(models.TrackedURL).filter(
                models.TrackedURL.id == url_id
            ).first()
            if tracked:
                tracked.status = "error"
                tracked.error_message = str(exc)
                db.commit()
        except Exception:
            pass
    finally:
        db.close()
