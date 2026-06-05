from __future__ import annotations

import os
from pathlib import Path
from urllib.parse import urlencode

from fastapi import FastAPI, Request
from fastapi.responses import RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from .database import Database
from .scanner import Fetcher, default_fetcher, scan_url


BASE_DIR = Path(__file__).resolve().parent
templates = Jinja2Templates(directory=str(BASE_DIR / "templates"))


def create_app(db_path: str | os.PathLike[str] | None = None, fetcher: Fetcher | None = None) -> FastAPI:
    app = FastAPI(title="CleanTrace Lite")
    database = Database(db_path or os.getenv("CLEANTRACE_DB_PATH", "cleantrace_lite.db"))

    app.state.db = database
    app.state.fetcher = fetcher or default_fetcher

    app.mount("/static", StaticFiles(directory=str(BASE_DIR / "static")), name="static")

    @app.get("/")
    async def dashboard(request: Request, message: str = "", error: str = ""):
        return templates.TemplateResponse(
            "dashboard.html",
            {
                "request": request,
                "message": message,
                "error": error,
                "scans": database.list_scans(),
                "watch_terms": database.list_watch_terms(),
                "whitelisted_domains": database.list_whitelisted_domains(),
                "term_types": ["name", "email", "phone", "username"],
            },
        )

    @app.post("/urls")
    async def add_url(request: Request):
        form = await request.form()
        url = str(form.get("url", ""))
        try:
            scan_id = scan_url(database, url, fetcher=app.state.fetcher)
            return redirect_with(message=f"URL scanned and stored as record #{scan_id}.")
        except ValueError as exc:
            return redirect_with(error=str(exc))

    @app.post("/watch-terms")
    async def add_watch_term(request: Request):
        form = await request.form()
        try:
            database.add_watch_term(
                str(form.get("term_type", "")),
                str(form.get("value", "")),
            )
            return redirect_with(message="Configured identifier saved.")
        except ValueError as exc:
            return redirect_with(error=str(exc))

    @app.post("/whitelist")
    async def add_whitelist(request: Request):
        form = await request.form()
        try:
            database.add_whitelisted_domain(str(form.get("domain", "")))
            return redirect_with(message="Protected domain saved.")
        except ValueError as exc:
            return redirect_with(error=str(exc))

    @app.get("/health")
    async def health():
        return {"status": "ok"}

    return app


def redirect_with(**params: str) -> RedirectResponse:
    target = "/"
    clean_params = {key: value for key, value in params.items() if value}
    if clean_params:
        target = f"/?{urlencode(clean_params)}"
    return RedirectResponse(target, status_code=303)


app = create_app()
