from __future__ import annotations

import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import quote_plus, urlparse

import httpx
from fastapi import FastAPI, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates

APP_DIR = Path(__file__).resolve().parent
DB_PATH = APP_DIR.parent / "cleantrace_lite.db"

ALLOWED_INDICATOR_TYPES = ("name", "email", "phone", "username")
RISK_WEIGHTS = {"name": 1, "username": 2, "email": 3, "phone": 3}

app = FastAPI(title="CleanTrace Lite")
templates = Jinja2Templates(directory=str(APP_DIR / "templates"))


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def get_connection() -> sqlite3.Connection:
    connection = sqlite3.connect(DB_PATH)
    connection.row_factory = sqlite3.Row
    return connection


def init_db() -> None:
    with get_connection() as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS urls (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                url TEXT NOT NULL UNIQUE,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS indicators (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                type TEXT NOT NULL,
                value TEXT NOT NULL,
                created_at TEXT NOT NULL,
                UNIQUE(type, value)
            );

            CREATE TABLE IF NOT EXISTS whitelist_domains (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                domain TEXT NOT NULL UNIQUE,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                url_id INTEGER NOT NULL,
                scanned_at TEXT NOT NULL,
                http_status INTEGER,
                fetch_error TEXT,
                status TEXT NOT NULL,
                monitor_only INTEGER NOT NULL DEFAULT 0,
                risk_score INTEGER NOT NULL,
                takedown_subject TEXT NOT NULL,
                takedown_body TEXT NOT NULL,
                FOREIGN KEY(url_id) REFERENCES urls(id)
            );

            CREATE TABLE IF NOT EXISTS scan_findings (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id INTEGER NOT NULL,
                indicator_id INTEGER NOT NULL,
                match_count INTEGER NOT NULL,
                FOREIGN KEY(scan_id) REFERENCES scans(id),
                FOREIGN KEY(indicator_id) REFERENCES indicators(id)
            );
            """
        )


def normalize_url(raw_url: str) -> str:
    candidate = raw_url.strip()
    if not candidate:
        raise ValueError("URL is required.")
    if "://" not in candidate:
        candidate = f"https://{candidate}"

    parsed = urlparse(candidate)
    if not parsed.netloc:
        raise ValueError("Invalid URL.")
    return candidate


def normalize_domain(raw_domain: str) -> str:
    domain = raw_domain.strip().lower()
    if not domain:
        raise ValueError("Domain is required.")
    if "://" in domain:
        domain = (urlparse(domain).netloc or "").lower()
    domain = domain.split("/")[0].split(":")[0].strip(".")
    if "." not in domain:
        raise ValueError("Invalid domain.")
    return domain


def extract_domain(url: str) -> str:
    return (urlparse(url).netloc or "").split(":")[0].lower()


def domain_is_whitelisted(conn: sqlite3.Connection, domain: str) -> bool:
    domains = conn.execute("SELECT domain FROM whitelist_domains").fetchall()
    for row in domains:
        candidate = row["domain"].lower()
        if domain == candidate or domain.endswith(f".{candidate}"):
            return True
    return False


def fetch_page(url: str) -> tuple[int | None, str, str | None]:
    try:
        response = httpx.get(
            url,
            timeout=15.0,
            follow_redirects=True,
            headers={"User-Agent": "CleanTrace-Lite/1.0"},
        )
        return response.status_code, response.text or "", None
    except Exception as exc:  # noqa: BLE001
        return None, "", str(exc)


def detect_findings(page_content: str, indicators: list[sqlite3.Row]) -> list[dict[str, Any]]:
    lowered_content = page_content.lower()
    findings: list[dict[str, Any]] = []

    for indicator in indicators:
        value = indicator["value"].strip()
        if not value:
            continue
        count = lowered_content.count(value.lower())
        if count:
            findings.append(
                {
                    "indicator_id": indicator["id"],
                    "type": indicator["type"],
                    "value": value,
                    "match_count": count,
                }
            )
    return findings


def calculate_risk_score(
    findings: list[dict[str, Any]], fetch_error: str | None, monitor_only: bool
) -> int:
    score = 1
    total_matches = sum(item["match_count"] for item in findings)
    for item in findings:
        score += RISK_WEIGHTS.get(item["type"], 1)
    if total_matches >= 5:
        score += 1
    if fetch_error and not findings:
        score = max(score, 2)
    if monitor_only:
        score = min(score, 3)
    return max(1, min(score, 10))


def generate_takedown_draft(
    *,
    target_url: str,
    target_domain: str,
    findings: list[dict[str, Any]],
    monitor_only: bool,
) -> tuple[str, str]:
    if monitor_only:
        subject = f"[CleanTrace Lite] Monitor-only alert for {target_domain}"
        body = (
            "Hello,\n\n"
            f"CleanTrace Lite detected monitored content at {target_url}.\n"
            "This domain is on the whitelist and is marked as PROTECTED_ACTIVE.\n"
            "No takedown request should be sent for this record; keep monitoring only.\n\n"
            "This is an auto-generated draft and is never sent automatically."
        )
        return subject, body

    if findings:
        subject = f"Takedown request draft: data exposure on {target_domain}"
        finding_lines = [
            f"- {item['type']}: {item['value']} (matches: {item['match_count']})"
            for item in findings
        ]
        body = (
            "Hello,\n\n"
            "I am writing to request removal of personal information currently visible at:\n"
            f"{target_url}\n\n"
            "Detected data points:\n"
            + "\n".join(finding_lines)
            + "\n\nPlease remove or redact this content and confirm once completed.\n\n"
            "This is an auto-generated draft and is never sent automatically."
        )
        return subject, body

    subject = f"[CleanTrace Lite] Monitoring update for {target_domain}"
    body = (
        "Hello,\n\n"
        f"A monitoring scan completed for {target_url} and no configured indicators were detected.\n"
        "No action is requested at this time.\n\n"
        "This is an auto-generated draft and is never sent automatically."
    )
    return subject, body


def save_scan(
    conn: sqlite3.Connection,
    *,
    url_id: int,
    http_status: int | None,
    fetch_error: str | None,
    status: str,
    monitor_only: bool,
    risk_score: int,
    takedown_subject: str,
    takedown_body: str,
    findings: list[dict[str, Any]],
) -> int:
    cursor = conn.execute(
        """
        INSERT INTO scans (
            url_id, scanned_at, http_status, fetch_error, status, monitor_only, risk_score,
            takedown_subject, takedown_body
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            url_id,
            utc_now_iso(),
            http_status,
            fetch_error,
            status,
            int(monitor_only),
            risk_score,
            takedown_subject,
            takedown_body,
        ),
    )
    scan_id = int(cursor.lastrowid)
    for finding in findings:
        conn.execute(
            "INSERT INTO scan_findings (scan_id, indicator_id, match_count) VALUES (?, ?, ?)",
            (scan_id, finding["indicator_id"], finding["match_count"]),
        )
    return scan_id


def run_scan(conn: sqlite3.Connection, url_row: sqlite3.Row) -> int:
    url_id = int(url_row["id"])
    target_url = str(url_row["url"])
    target_domain = extract_domain(target_url)
    monitor_only = domain_is_whitelisted(conn, target_domain)

    http_status, page_content, fetch_error = fetch_page(target_url)
    indicators = conn.execute("SELECT * FROM indicators ORDER BY id").fetchall()
    findings = detect_findings(page_content, indicators)

    if monitor_only:
        status = "PROTECTED_ACTIVE"
    elif fetch_error:
        status = "FETCH_ERROR"
    elif findings:
        status = "ACTION_RECOMMENDED"
    else:
        status = "NO_MATCH"

    risk_score = calculate_risk_score(findings, fetch_error, monitor_only)
    takedown_subject, takedown_body = generate_takedown_draft(
        target_url=target_url,
        target_domain=target_domain,
        findings=findings,
        monitor_only=monitor_only,
    )
    return save_scan(
        conn,
        url_id=url_id,
        http_status=http_status,
        fetch_error=fetch_error,
        status=status,
        monitor_only=monitor_only,
        risk_score=risk_score,
        takedown_subject=takedown_subject,
        takedown_body=takedown_body,
        findings=findings,
    )


def build_dashboard_context(conn: sqlite3.Connection) -> dict[str, Any]:
    urls = conn.execute("SELECT * FROM urls ORDER BY created_at DESC").fetchall()
    indicators = conn.execute("SELECT * FROM indicators ORDER BY created_at DESC").fetchall()
    whitelist_domains = conn.execute(
        "SELECT * FROM whitelist_domains ORDER BY created_at DESC"
    ).fetchall()

    url_rows: list[dict[str, Any]] = []
    for item in urls:
        latest_scan = conn.execute(
            "SELECT * FROM scans WHERE url_id = ? ORDER BY scanned_at DESC, id DESC LIMIT 1",
            (item["id"],),
        ).fetchone()
        findings: list[sqlite3.Row] = []
        if latest_scan:
            findings = conn.execute(
                """
                SELECT i.type, i.value, sf.match_count
                FROM scan_findings sf
                JOIN indicators i ON i.id = sf.indicator_id
                WHERE sf.scan_id = ?
                ORDER BY sf.match_count DESC, i.id ASC
                """,
                (latest_scan["id"],),
            ).fetchall()
        url_rows.append(
            {
                "url": item,
                "latest_scan": latest_scan,
                "findings": findings,
            }
        )

    scan_history = conn.execute(
        """
        SELECT s.*, u.url
        FROM scans s
        JOIN urls u ON u.id = s.url_id
        ORDER BY s.scanned_at DESC, s.id DESC
        LIMIT 25
        """
    ).fetchall()

    return {
        "url_rows": url_rows,
        "indicators": indicators,
        "whitelist_domains": whitelist_domains,
        "scan_history": scan_history,
        "indicator_types": ALLOWED_INDICATOR_TYPES,
    }


def dashboard_redirect(message: str | None = None, error: bool = False) -> RedirectResponse:
    if not message:
        return RedirectResponse("/", status_code=303)
    message_param = quote_plus(message)
    level_param = "error" if error else "ok"
    return RedirectResponse(f"/?message={message_param}&level={level_param}", status_code=303)


@app.on_event("startup")
def on_startup() -> None:
    init_db()


@app.get("/", response_class=HTMLResponse)
def dashboard(request: Request) -> HTMLResponse:
    with get_connection() as conn:
        context = build_dashboard_context(conn)
    context["request"] = request
    context["flash_message"] = request.query_params.get("message", "")
    context["flash_level"] = request.query_params.get("level", "ok")
    return templates.TemplateResponse(
        request=request,
        name="dashboard.html",
        context=context,
    )


@app.post("/urls")
def add_url(url: str = Form(...)) -> RedirectResponse:
    try:
        clean_url = normalize_url(url)
    except ValueError as exc:
        return dashboard_redirect(str(exc), error=True)

    with get_connection() as conn:
        conn.execute(
            "INSERT OR IGNORE INTO urls (url, created_at) VALUES (?, ?)",
            (clean_url, utc_now_iso()),
        )
    return dashboard_redirect("URL saved.")


@app.post("/indicators")
def add_indicator(
    indicator_type: str = Form(...),
    indicator_value: str = Form(...),
) -> RedirectResponse:
    if indicator_type not in ALLOWED_INDICATOR_TYPES:
        return dashboard_redirect("Unsupported indicator type.", error=True)

    value = indicator_value.strip()
    if not value:
        return dashboard_redirect("Indicator value is required.", error=True)

    with get_connection() as conn:
        conn.execute(
            "INSERT OR IGNORE INTO indicators (type, value, created_at) VALUES (?, ?, ?)",
            (indicator_type, value, utc_now_iso()),
        )
    return dashboard_redirect("Indicator saved.")


@app.post("/whitelist")
def add_whitelist_domain(domain: str = Form(...)) -> RedirectResponse:
    try:
        clean_domain = normalize_domain(domain)
    except ValueError as exc:
        return dashboard_redirect(str(exc), error=True)

    with get_connection() as conn:
        conn.execute(
            "INSERT OR IGNORE INTO whitelist_domains (domain, created_at) VALUES (?, ?)",
            (clean_domain, utc_now_iso()),
        )
    return dashboard_redirect(f"{clean_domain} marked as PROTECTED_ACTIVE.")


@app.post("/scan/{url_id}")
def scan_single_url(url_id: int) -> RedirectResponse:
    with get_connection() as conn:
        url_row = conn.execute("SELECT * FROM urls WHERE id = ?", (url_id,)).fetchone()
        if not url_row:
            return dashboard_redirect("URL not found.", error=True)
        run_scan(conn, url_row)
    return dashboard_redirect("Scan completed.")


@app.post("/scan-all")
def scan_all_urls() -> RedirectResponse:
    with get_connection() as conn:
        urls = conn.execute("SELECT * FROM urls ORDER BY id").fetchall()
        if not urls:
            return dashboard_redirect("No URLs to scan.", error=True)
        for url_row in urls:
            run_scan(conn, url_row)
    return dashboard_redirect(f"Scanned {len(urls)} URL(s).")
