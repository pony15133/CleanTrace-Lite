# CleanTrace Lite

CleanTrace Lite is a small FastAPI app that monitors manually-added URLs for configured personal indicators.

## Features

- Manually add URLs to monitor.
- Configure indicators by type: `name`, `email`, `phone`, and `username`.
- Fetch pages and check indicator matches.
- Assign a risk score from **1-10**.
- Mark whitelisted domains as **PROTECTED_ACTIVE** and monitor-only.
- Generate takedown email drafts (saved only, never sent).
- Store all records in SQLite.
- View and operate everything from a basic HTML dashboard.

## Stack

- FastAPI
- SQLite (via Python `sqlite3`)
- Jinja2 templates
- HTTPX for page fetching

## Run locally

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --reload
```

Open `http://127.0.0.1:8000`.

## Notes

- Database file: `cleantrace_lite.db` (created automatically).
- Whitelisted domains are always labeled `PROTECTED_ACTIVE` and treated as monitor-only.
- Takedown drafts are generated and stored in the DB, but this app does not send email.
