from datetime import datetime

from sqlalchemy.orm import Session

from app.models import MonitorTarget, TakedownDraft, UrlEntry, UrlStatus, WhitelistDomain
from app.services.domain import domain_matches_whitelist, extract_domain
from app.services.fetcher import fetch_url
from app.services.risk import compute_risk_score
from app.services.scanner import findings_to_json, scan_content
from app.services.takedown import build_takedown_draft


async def process_url_entry(db: Session, entry: UrlEntry) -> UrlEntry:
    whitelist = {w.domain for w in db.query(WhitelistDomain).all()}
    targets = db.query(MonitorTarget).all()
    entry.domain = extract_domain(entry.url)
    is_whitelisted = domain_matches_whitelist(entry.domain, whitelist)
    entry.monitor_only = is_whitelisted

    result = await fetch_url(entry.url)
    entry.last_fetched_at = datetime.utcnow()
    entry.http_status = result.status_code

    if not result.ok:
        entry.status = UrlStatus.ERROR
        entry.fetch_error = result.error
        entry.risk_score = None
        entry.findings_json = None
        return entry

    findings = scan_content(result.text, targets)
    entry.findings_json = findings_to_json(findings)
    entry.fetch_error = None
    entry.risk_score = compute_risk_score(findings, monitor_only=is_whitelisted)

    if is_whitelisted:
        entry.status = UrlStatus.PROTECTED_ACTIVE
    else:
        entry.status = UrlStatus.SCANNED

    if findings and not is_whitelisted:
        subject, body = build_takedown_draft(
            url=entry.url,
            domain=entry.domain,
            findings=findings,
            risk_score=entry.risk_score,
        )
        draft = TakedownDraft(url_entry_id=entry.id, subject=subject, body=body)
        db.add(draft)

    return entry
