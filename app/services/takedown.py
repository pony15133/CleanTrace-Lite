from datetime import datetime

from app.services.scanner import Finding


def build_takedown_draft(
    *,
    url: str,
    domain: str,
    findings: list[Finding],
    risk_score: int,
) -> tuple[str, str]:
    exposed = ", ".join(f"{f.kind}: {f.value}" for f in findings) or "suspected personal data"
    subject = f"Takedown request — unauthorized exposure on {domain}"
    body = f"""To whom it may concern,

I am writing to request the prompt removal or redaction of personal information
found at the following URL:

  {url}

Our automated monitoring (CleanTrace Lite) detected the following configured
identifiers on this page (risk score {risk_score}/10):

  {exposed}

This information was published without authorization. Please remove the content
or restrict access within your standard processing timeframe.

This message was generated as a DRAFT by CleanTrace Lite on
{datetime.utcnow().strftime("%Y-%m-%d %H:%M UTC")} and has NOT been sent automatically.

Regards,
[Your name]
[Contact email]
"""
    return subject, body
