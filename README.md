# CleanTrace Lite

CleanTrace Lite is a small FastAPI app for manually monitoring URLs for configured
personal identifiers. It stores scans in SQLite, assigns a 1-10 risk score, marks
whitelisted domains as `PROTECTED_ACTIVE`, and creates takedown email drafts for
review without sending anything.

## Features

- Manually add URLs from a basic HTML dashboard.
- Fetch and scan each URL for configured names, emails, phone numbers, and usernames.
- Score scan risk from 1 to 10 based on configured identifier matches.
- Mark whitelisted domains as `PROTECTED_ACTIVE` and monitor-only.
- Generate takedown email drafts for non-protected matches without sending email.
- Store watch terms, protected domains, scan results, matches, and drafts in SQLite.

## Quick start

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
uvicorn cleantrace_lite.main:app --reload
```

Open <http://127.0.0.1:8000> and:

1. Add the names, emails, phone numbers, or usernames to monitor.
2. Add any domains that should be treated as protected active properties.
3. Submit URLs to fetch, scan, score, and store.

By default the app writes `cleantrace_lite.db` in the working directory. To use a
different SQLite path:

```bash
CLEANTRACE_DB_PATH=/path/to/cleantrace.db uvicorn cleantrace_lite.main:app --reload
```

## Tests

```bash
pytest
```

## Safety note

CleanTrace Lite never sends takedown emails. Drafts are plain text records stored
with scan results so a human can review and decide what to do next.
