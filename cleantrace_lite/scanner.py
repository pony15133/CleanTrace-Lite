from __future__ import annotations

import re
from dataclasses import dataclass
from html import unescape
from typing import Callable
from urllib.parse import urlparse

import httpx

from .database import Database, normalize_domain


USER_AGENT = "CleanTraceLite/1.0 (+local monitoring; draft-only)"


@dataclass(frozen=True)
class FetchResult:
    status_code: int
    text: str


Fetcher = Callable[[str], FetchResult]


def default_fetcher(url: str) -> FetchResult:
    with httpx.Client(
        follow_redirects=True,
        timeout=10.0,
        headers={"User-Agent": USER_AGENT},
    ) as client:
        response = client.get(url)
        response.raise_for_status()
        return FetchResult(status_code=response.status_code, text=response.text)


def normalize_url(raw_url: str) -> str:
    url = raw_url.strip()
    if not url:
        raise ValueError("URL cannot be empty")
    if "://" not in url:
        url = f"https://{url}"

    parsed = urlparse(url)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise ValueError("Only valid http(s) URLs are supported")
    return url


def domain_from_url(url: str) -> str:
    parsed = urlparse(url)
    return normalize_domain(parsed.netloc)


def is_whitelisted(domain: str, whitelisted_domains: list[dict[str, str]]) -> bool:
    for entry in whitelisted_domains:
        protected = entry["domain"]
        if domain == protected or domain.endswith(f".{protected}"):
            return True
    return False


def scan_url(db: Database, raw_url: str, fetcher: Fetcher = default_fetcher) -> int:
    url = normalize_url(raw_url)
    domain = domain_from_url(url)
    protected = is_whitelisted(domain, db.list_whitelisted_domains())
    scan_id = db.create_scan(url, domain, monitor_only=protected)

    try:
        result = fetcher(url)
        page_text = html_to_text(result.text)
        matches = find_matches(page_text, db.list_watch_terms())
        risk_score = score_matches(matches)
        status = "PROTECTED_ACTIVE" if protected else ("MATCH_FOUND" if matches else "NO_MATCH")
        draft = build_draft(url, domain, matches, risk_score, protected)
        db.update_scan(
            scan_id,
            status=status,
            monitor_only=protected,
            risk_score=risk_score,
            http_status=result.status_code,
            content_length=len(result.text),
            matches=matches,
            takedown_draft=draft,
        )
    except Exception as exc:  # pragma: no cover - exact httpx exception types vary.
        db.update_scan(
            scan_id,
            status="FETCH_ERROR",
            monitor_only=protected,
            risk_score=1,
            http_status=None,
            content_length=0,
            matches=[],
            takedown_draft="",
            error=str(exc),
        )

    return scan_id


def html_to_text(content: str) -> str:
    without_tags = re.sub(r"<(script|style).*?</\1>", " ", content, flags=re.IGNORECASE | re.DOTALL)
    without_tags = re.sub(r"<[^>]+>", " ", without_tags)
    return unescape(re.sub(r"\s+", " ", without_tags)).strip()


def find_matches(page_text: str, watch_terms: list[dict[str, str]]) -> list[dict[str, str]]:
    matches: list[dict[str, str]] = []
    lowered_text = page_text.lower()
    digits_text = re.sub(r"\D", "", page_text)

    for term in watch_terms:
        term_type = term["term_type"]
        value = term["value"].strip()
        if not value:
            continue

        found = False
        if term_type == "phone":
            value_digits = re.sub(r"\D", "", value)
            found = bool(value_digits and value_digits in digits_text)
        else:
            found = value.lower() in lowered_text

        if found:
            matches.append(
                {
                    "type": term_type,
                    "value": value,
                    "excerpt": excerpt_for(page_text, value),
                }
            )

    return matches


def excerpt_for(page_text: str, needle: str, radius: int = 70) -> str:
    index = page_text.lower().find(needle.lower())
    if index == -1:
        return ""
    start = max(0, index - radius)
    end = min(len(page_text), index + len(needle) + radius)
    prefix = "..." if start > 0 else ""
    suffix = "..." if end < len(page_text) else ""
    return f"{prefix}{page_text[start:end]}{suffix}"


def score_matches(matches: list[dict[str, str]]) -> int:
    if not matches:
        return 1

    weights = {"name": 2, "username": 2, "email": 3, "phone": 3}
    score = 1 + len(matches)
    score += sum(weights.get(match["type"], 1) for match in matches)
    return min(10, max(1, score))


def build_draft(
    url: str,
    domain: str,
    matches: list[dict[str, str]],
    risk_score: int,
    protected: bool,
) -> str:
    if protected:
        return (
            "PROTECTED_ACTIVE monitor-only record\n\n"
            f"URL: {url}\n"
            f"Domain: {domain}\n"
            "This domain is whitelisted. CleanTrace Lite keeps monitoring evidence "
            "but does not request removal for protected active properties."
        )

    if not matches:
        return ""

    matched_lines = "\n".join(
        f"- {match['type']}: {match['value']}" for match in matches
    )
    return (
        "Subject: Personal information removal request\n\n"
        "Hello,\n\n"
        "Please review and remove the personal information found at the URL below. "
        "This draft was generated by CleanTrace Lite and has not been sent.\n\n"
        f"URL: {url}\n"
        f"Domain: {domain}\n"
        f"Risk score: {risk_score}/10\n"
        "Matched configured identifiers:\n"
        f"{matched_lines}\n\n"
        "Thank you."
    )
