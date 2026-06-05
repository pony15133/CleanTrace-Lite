import httpx

from app.config import settings


class FetchResult:
    def __init__(
        self,
        *,
        ok: bool,
        status_code: int | None = None,
        text: str = "",
        error: str | None = None,
    ):
        self.ok = ok
        self.status_code = status_code
        self.text = text
        self.error = error


async def fetch_url(url: str) -> FetchResult:
    try:
        async with httpx.AsyncClient(
            follow_redirects=True,
            timeout=settings.fetch_timeout_seconds,
            headers={"User-Agent": "CleanTrace-Lite/1.0 (+monitoring)"},
        ) as client:
            response = await client.get(url)
            text = response.text[: settings.max_body_chars]
            return FetchResult(ok=True, status_code=response.status_code, text=text)
    except httpx.HTTPError as exc:
        return FetchResult(ok=False, error=str(exc))
