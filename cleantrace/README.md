# CleanTrace Lite

A lightweight privacy-exposure monitoring tool built with FastAPI and SQLite.

## Features

- **Manual URL tracking** — Add any URL to monitor.
- **Automated scanning** — Fetches each page and searches for configured names, emails, phone numbers, and usernames.
- **Risk scoring** — Assigns a risk level (CLEAN / LOW / MEDIUM / HIGH / CRITICAL) on a 1–10 scale.
- **Whitelist / PROTECTED_ACTIVE** — Mark trusted domains (e.g. your own website) as monitor-only.
- **Takedown email drafts** — Auto-generates a privacy/DMCA takedown notice draft for high-risk pages. Drafts are **never sent automatically**.
- **SQLite storage** — All data persisted locally in `cleantrace.db`.
- **HTML dashboard** — Clean dark-theme UI with stats, URL table, settings, and draft viewer.

## Quick Start

```bash
cd cleantrace
pip install -r requirements.txt
uvicorn main:app --reload --port 8000
# Open http://localhost:8000
```

## Usage

1. **Settings** (`/settings`) — Configure your profile (names, emails, phone numbers, usernames). Add trusted domains to the whitelist.
2. **Add URLs** (`/urls`) — Paste any URL and optionally trigger an immediate scan.
3. **Scan** — Click "⟳ Re-scan" or "Scan All Pending" to fetch and analyse pages.
4. **Review results** — The URL detail page shows matched PII, risk score, and page excerpt.
5. **Takedown drafts** (`/takedowns`) — View auto-generated drafts; copy them to clipboard. Edit the recipient address before sending manually.

## Risk Scoring

| Signal | Points |
|---|---|
| Name match | +2 |
| Email match | +4 |
| Phone match | +4 |
| Username match | +2 |
| Each extra hit in same category | +1 |

Scores are normalised to 1–10. Whitelisted domains are always capped at 1 (informational).

## Project Layout

```
cleantrace/
├── main.py          # FastAPI routes and app lifecycle
├── models.py        # SQLAlchemy ORM models
├── database.py      # DB engine / session setup
├── scanner.py       # HTTP fetch, PII matching, risk scoring, draft generation
├── requirements.txt
└── templates/       # Jinja2 HTML templates
    ├── base.html
    ├── dashboard.html
    ├── urls.html
    ├── url_detail.html
    ├── settings.html
    ├── takedowns.html
    └── draft_detail.html
```

## Notes

- Takedown drafts are **display-only**. There is no "Send" button or email API integration by design.
- The scanner respects a 15-second fetch timeout and caps page content at 512 KB.
- Phone numbers are matched across several common US formats (digits, dashes, dots, parentheses).
