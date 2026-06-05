# CleanTrace Lite

A lightweight [FastAPI](https://fastapi.tiangolo.com/) app for monitoring URLs and detecting configured personal identifiers (names, emails, phone numbers, usernames).

## Features

- Manually add URLs via the HTML dashboard or REST API
- Fetches each URL and scans page content for configured targets
- Assigns a risk score from **1** (low) to **10** (high)
- Whitelisted domains are marked **PROTECTED_ACTIVE** and run in **monitor-only** mode (low risk, no takedown drafts)
- Generates **takedown email drafts** stored in SQLite — **never sent**
- SQLite persistence and a basic HTML dashboard

## Quick start

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --reload --host 0.0.0.0 --port 8000
```

Open [http://127.0.0.1:8000/](http://127.0.0.1:8000/) for the dashboard. API docs: [http://127.0.0.1:8000/docs](http://127.0.0.1:8000/docs).

## API overview

| Method | Path | Description |
|--------|------|-------------|
| `POST` | `/api/targets` | Add monitor target (`name`, `email`, `phone`, `username`) |
| `POST` | `/api/whitelist` | Whitelist a domain |
| `POST` | `/api/urls` | Add URL and scan immediately |
| `POST` | `/api/urls/{id}/rescan` | Re-fetch and re-scan |
| `GET` | `/api/takedowns` | List takedown drafts |

Environment variables (optional): `CLEANTRACE_DATABASE_URL`, `CLEANTRACE_FETCH_TIMEOUT_SECONDS`.

## License

MIT
