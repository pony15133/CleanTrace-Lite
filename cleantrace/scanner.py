"""
URL fetching, PII matching, risk scoring, and takedown draft generation.
"""
import re
from typing import Optional
from urllib.parse import urlparse

import httpx
from bs4 import BeautifulSoup


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

FETCH_TIMEOUT = 15  # seconds
MAX_CONTENT_BYTES = 512 * 1024  # 512 KB

HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (compatible; CleanTraceLite/1.0; privacy-scan)"
    )
}


def extract_domain(url: str) -> str:
    try:
        parsed = urlparse(url)
        host = parsed.netloc or parsed.path
        return host.lower().lstrip("www.")
    except Exception:
        return ""


async def fetch_page(url: str) -> tuple[Optional[str], Optional[int], Optional[str]]:
    """
    Returns (html_content, http_status, error_message).
    """
    try:
        async with httpx.AsyncClient(
            follow_redirects=True,
            timeout=FETCH_TIMEOUT,
            headers=HEADERS,
        ) as client:
            response = await client.get(url)
            content = response.text[:MAX_CONTENT_BYTES] if response.text else ""
            return content, response.status_code, None
    except httpx.TimeoutException:
        return None, None, "Request timed out"
    except httpx.TooManyRedirects:
        return None, None, "Too many redirects"
    except Exception as exc:
        return None, None, str(exc)


def parse_visible_text(html: str) -> tuple[str, str]:
    """
    Returns (page_title, visible_text_excerpt).
    Strips scripts/styles and returns plain text.
    """
    soup = BeautifulSoup(html, "lxml")

    title = soup.title.string.strip() if soup.title and soup.title.string else ""

    for tag in soup(["script", "style", "head", "meta", "noscript"]):
        tag.decompose()

    visible = soup.get_text(separator=" ", strip=True)
    visible = re.sub(r"\s{2,}", " ", visible)
    return title, visible[:2000]


# ---------------------------------------------------------------------------
# PII matching
# ---------------------------------------------------------------------------

def _normalize(s: str) -> str:
    return s.lower().strip()


def _build_phone_variants(phone: str) -> list[str]:
    """Strip non-digit chars and return several common formats."""
    digits = re.sub(r"\D", "", phone)
    variants = [digits]
    if len(digits) == 10:
        variants += [
            f"({digits[:3]}) {digits[3:6]}-{digits[6:]}",
            f"{digits[:3]}-{digits[3:6]}-{digits[6:]}",
            f"{digits[:3]}.{digits[3:6]}.{digits[6:]}",
        ]
    elif len(digits) == 11 and digits[0] == "1":
        short = digits[1:]
        variants += [
            f"+1 ({short[:3]}) {short[3:6]}-{short[6:]}",
            f"1-{short[:3]}-{short[3:6]}-{short[6:]}",
        ]
    return variants


def scan_for_matches(text: str, profile) -> dict[str, list[str]]:
    """
    Searches visible_text for any configured PII terms.
    Returns a dict: { "names": [...], "emails": [...], "phones": [...], "usernames": [...] }
    """
    lower_text = text.lower()
    found: dict[str, list[str]] = {
        "names": [],
        "emails": [],
        "phones": [],
        "usernames": [],
    }

    for name in profile.names:
        if name and _normalize(name) in lower_text:
            found["names"].append(name)

    for email in profile.emails:
        if email and _normalize(email) in lower_text:
            found["emails"].append(email)

    for phone in profile.phones:
        if phone:
            for variant in _build_phone_variants(phone):
                if variant.lower() in lower_text:
                    found["phones"].append(phone)
                    break

    for username in profile.usernames:
        if username and _normalize(username) in lower_text:
            found["usernames"].append(username)

    # deduplicate
    for key in found:
        found[key] = list(dict.fromkeys(found[key]))

    return found


# ---------------------------------------------------------------------------
# Risk scoring
# ---------------------------------------------------------------------------

WEIGHTS = {
    "names": 2,
    "emails": 4,
    "phones": 4,
    "usernames": 2,
}


def calculate_risk_score(matches: dict[str, list[str]], is_whitelisted: bool) -> int:
    """
    Computes a risk score from 0 to 10 based on matched PII categories.
    Whitelisted domains are capped at 1 (informational only).
    """
    if is_whitelisted:
        return 1

    raw = 0
    for category, items in matches.items():
        if items:
            # base weight per category, +1 per additional hit in same category
            raw += WEIGHTS.get(category, 2) + max(0, len(items) - 1)

    # Normalise to 1-10 scale. Max realistic raw ≈ 20
    score = min(10, max(0, round(raw * 10 / 20)))
    # If any match at all, guarantee at least 1
    if any(matches.values()) and score == 0:
        score = 1
    return score


# ---------------------------------------------------------------------------
# Takedown draft generation
# ---------------------------------------------------------------------------

ABUSE_EMAILS = {
    "google.com": "support-takedowns@google.com",
    "facebook.com": "ip@meta.com",
    "twitter.com": "copyright@twitter.com",
    "instagram.com": "ip@meta.com",
    "linkedin.com": "copyright@linkedin.com",
    "reddit.com": "copyright@reddit.com",
    "tiktok.com": "legal@tiktok.com",
    "bing.com": "msndmca@microsoft.com",
    "youtube.com": "copyright@youtube.com",
}


def guess_abuse_email(domain: str) -> str:
    for known_domain, email in ABUSE_EMAILS.items():
        if domain.endswith(known_domain):
            return email
    return f"abuse@{domain}"


def generate_takedown_draft(
    url: str,
    domain: str,
    matches: dict[str, list[str]],
    risk_label: str,
    profile,
) -> tuple[str, str, str]:
    """
    Returns (recipient_hint, subject, body) for a takedown notice draft.
    This draft is NEVER sent automatically — it is display-only.
    """
    recipient = guess_abuse_email(domain)

    exposed_items = []
    if matches.get("names"):
        exposed_items.append("full name(s): " + ", ".join(matches["names"]))
    if matches.get("emails"):
        exposed_items.append("email address(es): " + ", ".join(matches["emails"]))
    if matches.get("phones"):
        exposed_items.append("phone number(s): " + ", ".join(matches["phones"]))
    if matches.get("usernames"):
        exposed_items.append("username(s)/handle(s): " + ", ".join(matches["usernames"]))

    exposed_str = "\n  - ".join(exposed_items)

    subject = f"Privacy / Data Removal Request — Unauthorized Personal Data at {domain}"

    body = f"""To Whom It May Concern,

I am writing to formally request the removal of my personal information that is
currently published on your platform/website without my consent.

Affected URL:
  {url}

The following personal data is exposed on the above page:
  - {exposed_str}

This data was detected by an automated privacy scan on {__import__("datetime").date.today()}.
Risk classification assigned by the scan: {risk_label}.

I did not authorize the publication of this information. Its continued presence
may violate applicable privacy regulations (e.g., GDPR Article 17, CCPA, etc.).

I respectfully request that you:
  1. Remove or anonymise the data listed above within 30 days of receiving this notice.
  2. Confirm removal by replying to this email.
  3. Ensure the data is not re-published.

If you require additional verification of my identity, please contact me directly.

Thank you for your prompt attention to this matter.

Sincerely,
[YOUR NAME]
[YOUR CONTACT EMAIL]
[DATE]

---
This notice was drafted by CleanTrace Lite (privacy monitoring tool).
This is a DRAFT — it has NOT been sent.
"""

    return recipient, subject, body
