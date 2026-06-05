# CleanTrace Lite

A tiny, self-hosted FastAPI app for keeping an eye on places your personal
information might be exposed on the web.

You give it a list of URLs and some identifiers to watch for (names,
emails, phone numbers, usernames). It fetches each page on demand,
scans the visible text, assigns a 1&ndash;10 risk score, and &mdash; for
the worst offenders &mdash; drafts a takedown email that you can copy,
edit, and send yourself.

CleanTrace Lite never sends email. It only ever **drafts**.

## Features

- Manually add URLs to monitor.
- On-demand fetch + scan of each URL (HTML is parsed; scripts/styles are
  stripped).
- Configurable lists of names, emails, phone numbers, and usernames to
  search for.
- Risk score from 1 to 10 with severity bucket (low / medium / high /
  critical).
- Whitelisted domains are marked `PROTECTED_ACTIVE` and treated as
  monitor-only: the page is not scraped for matches and takedown drafts
  are disabled.
- One-click takedown email draft generation, stored alongside the URL.
- Everything persisted to a single local SQLite file (`cleantrace.db`).
- Simple server-rendered HTML dashboard (no JavaScript build step).
- Small read-only JSON endpoints (`/api/urls`, `/api/health`).

## Quick start

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

uvicorn app.main:app --reload
```

Then open <http://127.0.0.1:8000/>.

1. Go to **Configuration** and fill in the identifiers you want to watch
   for, plus any domains you want whitelisted.
2. From the dashboard, add a URL and click **Scan**.
3. Open the URL's detail page to view matches, scan history, and to
   generate a takedown draft.

## Project layout

```
app/
  main.py        FastAPI routes
  database.py    SQLite + SQLAlchemy setup
  models.py      ORM models (URLs, scans, matches, drafts, config)
  scanner.py     URL fetcher + PII matching
  scoring.py     1..10 risk scoring
  takedown.py    Takedown email draft generator
  templates/     Jinja2 HTML templates
```

## Configuration

The SQLite path defaults to `./cleantrace.db`. Override with the
`CLEANTRACE_DB_PATH` environment variable:

```bash
CLEANTRACE_DB_PATH=/var/data/cleantrace.db uvicorn app.main:app
```

## Notes & caveats

- Scanning runs synchronously inside the request that triggers it. This
  is fine for a single-user, low-volume tool. For anything bigger you'd
  want a background worker (e.g. a job queue).
- The takedown email is only ever a **draft** &mdash; the app has no
  outbound SMTP code at all, by design.
- `PROTECTED_ACTIVE` is enforced both when adding a URL and when saving
  configuration changes (existing URLs are re-evaluated against the new
  whitelist).
