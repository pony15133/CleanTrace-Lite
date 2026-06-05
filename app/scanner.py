"""Fetch URLs and scan their contents for configured PII identifiers."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Iterable, Optional
from urllib.parse import urlparse

import httpx
from bs4 import BeautifulSoup

USER_AGENT = "CleanTraceLite/0.1 (+https://example.invalid/cleantrace)"
FETCH_TIMEOUT = 15.0
MAX_BYTES = 2_000_000  # Don't bother scanning more than ~2MB of text.
SNIPPET_RADIUS = 60


@dataclass
class MatchHit:
    category: str
    value: str
    snippet: str


@dataclass
class FetchResult:
    url: str
    status_code: Optional[int] = None
    error: Optional[str] = None
    text: str = ""
    title: Optional[str] = None


@dataclass
class ScanResult:
    fetch: FetchResult
    matches: list[MatchHit] = field(default_factory=list)
    name_hits: int = 0
    email_hits: int = 0
    phone_hits: int = 0
    username_hits: int = 0


def domain_of(url: str) -> str:
    """Return the lowercased hostname for a URL, or empty string."""
    try:
        host = urlparse(url).hostname or ""
    except ValueError:
        return ""
    return host.lower()


def is_whitelisted(url: str, whitelist: Iterable[str]) -> bool:
    """Return True if the URL's host equals or is a subdomain of any whitelist entry."""
    host = domain_of(url)
    if not host:
        return False
    for raw in whitelist:
        entry = (raw or "").strip().lower().lstrip(".")
        if not entry:
            continue
        if host == entry or host.endswith("." + entry):
            return True
    return False


def fetch_url(url: str, *, client: Optional[httpx.Client] = None) -> FetchResult:
    """Fetch a URL and return its visible text + page title."""
    own_client = client is None
    if own_client:
        client = httpx.Client(
            timeout=FETCH_TIMEOUT,
            follow_redirects=True,
            headers={"User-Agent": USER_AGENT},
        )

    try:
        try:
            response = client.get(url)
        except httpx.HTTPError as exc:
            return FetchResult(url=url, error=f"{type(exc).__name__}: {exc}")

        status = response.status_code
        content_type = response.headers.get("content-type", "")
        raw = response.content[:MAX_BYTES]

        if "html" in content_type.lower() or raw.lstrip().startswith(b"<"):
            soup = BeautifulSoup(raw, "html.parser")
            for tag in soup(["script", "style", "noscript"]):
                tag.decompose()
            title = soup.title.string.strip() if soup.title and soup.title.string else None
            text = soup.get_text(separator=" ", strip=True)
        else:
            try:
                text = raw.decode(response.encoding or "utf-8", errors="replace")
            except LookupError:
                text = raw.decode("utf-8", errors="replace")
            title = None

        return FetchResult(url=url, status_code=status, text=text, title=title)
    finally:
        if own_client:
            client.close()


def _snippet(text: str, start: int, end: int) -> str:
    a = max(0, start - SNIPPET_RADIUS)
    b = min(len(text), end + SNIPPET_RADIUS)
    snippet = text[a:b].replace("\n", " ").strip()
    if a > 0:
        snippet = "..." + snippet
    if b < len(text):
        snippet = snippet + "..."
    return snippet


def _find_literal(text: str, needle: str, category: str) -> list[MatchHit]:
    """Find case-insensitive literal occurrences of needle in text."""
    needle = (needle or "").strip()
    if not needle:
        return []
    hits: list[MatchHit] = []
    pattern = re.compile(re.escape(needle), re.IGNORECASE)
    for m in pattern.finditer(text):
        hits.append(
            MatchHit(
                category=category,
                value=needle,
                snippet=_snippet(text, m.start(), m.end()),
            )
        )
    return hits


def _normalize_phone(value: str) -> str:
    return re.sub(r"\D+", "", value or "")


def _find_phone(text: str, configured_phone: str) -> list[MatchHit]:
    """Look for phone numbers loosely matching the configured digits."""
    target = _normalize_phone(configured_phone)
    if len(target) < 7:
        return []
    hits: list[MatchHit] = []
    # Match runs that look like phone numbers (digits with optional separators).
    phone_re = re.compile(r"(?:\+?\d[\d\s().\-]{6,}\d)")
    for m in phone_re.finditer(text):
        digits = _normalize_phone(m.group(0))
        if not digits:
            continue
        if digits.endswith(target) or target.endswith(digits) or target in digits:
            hits.append(
                MatchHit(
                    category="phone",
                    value=configured_phone,
                    snippet=_snippet(text, m.start(), m.end()),
                )
            )
    return hits


def scan_text(
    text: str,
    *,
    names: Iterable[str],
    emails: Iterable[str],
    phones: Iterable[str],
    usernames: Iterable[str],
) -> list[MatchHit]:
    """Scan text for configured identifiers and return all matches."""
    hits: list[MatchHit] = []
    if not text:
        return hits

    for name in names:
        hits.extend(_find_literal(text, name, "name"))
    for email in emails:
        hits.extend(_find_literal(text, email, "email"))
    for username in usernames:
        hits.extend(_find_literal(text, username, "username"))
    for phone in phones:
        hits.extend(_find_phone(text, phone))

    return hits


def scan_url(
    url: str,
    *,
    names: Iterable[str],
    emails: Iterable[str],
    phones: Iterable[str],
    usernames: Iterable[str],
    client: Optional[httpx.Client] = None,
) -> ScanResult:
    """Fetch a URL and scan its contents. Always returns a ScanResult."""
    fetch = fetch_url(url, client=client)
    matches: list[MatchHit] = []
    if fetch.error is None and fetch.text:
        matches = scan_text(
            fetch.text,
            names=names,
            emails=emails,
            phones=phones,
            usernames=usernames,
        )

    result = ScanResult(fetch=fetch, matches=matches)
    for hit in matches:
        if hit.category == "name":
            result.name_hits += 1
        elif hit.category == "email":
            result.email_hits += 1
        elif hit.category == "phone":
            result.phone_hits += 1
        elif hit.category == "username":
            result.username_hits += 1
    return result
