"""Generate (never send) takedown email drafts."""

from __future__ import annotations

from dataclasses import dataclass
from urllib.parse import urlparse

from app.models import ConfigSettings, MonitoredURL, Scan


@dataclass
class EmailDraft:
    to_address: str
    subject: str
    body: str


def _guess_abuse_address(url: str) -> str:
    """Return a reasonable 'abuse@<domain>' contact for the URL.

    This is intentionally conservative: drafts are never sent, so this is
    only a starting point for the user to edit.
    """
    host = (urlparse(url).hostname or "").lower()
    if not host:
        return "abuse@example.com"
    # Strip leading "www." but preserve the rest of the host.
    if host.startswith("www."):
        host = host[4:]
    return f"abuse@{host}"


def _format_matches(scan: Scan | None) -> str:
    if scan is None or not scan.matches:
        return "  (No specific matches recorded for the most recent scan.)"
    lines: list[str] = []
    for m in scan.matches[:20]:
        snippet = (m.snippet or "").strip().replace("\r", " ").replace("\n", " ")
        if len(snippet) > 160:
            snippet = snippet[:157] + "..."
        lines.append(f"  - [{m.category}] {m.value}  ::  {snippet}")
    if len(scan.matches) > 20:
        lines.append(f"  ... plus {len(scan.matches) - 20} more match(es).")
    return "\n".join(lines)


def build_takedown_draft(
    url_row: MonitoredURL,
    latest_scan: Scan | None,
    config: ConfigSettings,
) -> EmailDraft:
    """Build (but do not send) a takedown request email draft."""
    to_address = _guess_abuse_address(url_row.url)
    host = urlparse(url_row.url).hostname or url_row.url
    risk = (latest_scan.risk_score if latest_scan else None) or 0
    requester_name = (config.requester_name or "").strip() or "[Your Name]"
    requester_email = (config.requester_email or "").strip() or "[your@email]"

    subject = f"Takedown request: personal information exposed at {host}"

    body = f"""Hello {host} abuse/legal team,

I am writing to request the removal of personal information about me that
is currently published at the following URL:

  {url_row.url}

CleanTrace Lite, a personal monitoring tool I run, flagged this page with
a risk score of {risk}/10 based on the items below.

Items I am requesting to be removed:
{_format_matches(latest_scan)}

This information was published without my consent and its continued
availability puts me at risk of harassment, fraud, and/or stalking.
I am asking you to:

  1. Remove the page (or redact the listed information) within a
     reasonable time frame.
  2. De-index the URL from your internal search where applicable.
  3. Confirm in writing once the content has been removed.

If a different department handles requests of this type, please forward
this message to them and let me know who I should follow up with.

Thank you for your time and assistance.

Regards,
{requester_name}
{requester_email}

-- 
This message was drafted by CleanTrace Lite. It has NOT been sent
automatically; the person above is the only one able to send it.
"""
    return EmailDraft(to_address=to_address, subject=subject, body=body)
