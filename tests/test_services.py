from app.models import MonitorTarget
from app.services.domain import domain_matches_whitelist, extract_domain
from app.services.risk import compute_risk_score
from app.services.scanner import Finding, scan_content


def test_extract_domain():
    assert extract_domain("https://www.example.com/path") == "example.com"


def test_whitelist_subdomain():
    assert domain_matches_whitelist("app.example.com", {"example.com"})


def test_scan_finds_email():
    targets = [MonitorTarget(kind="email", value="alice@example.com")]
    findings = scan_content("Contact alice@example.com today", targets)
    assert len(findings) == 1
    assert findings[0].count >= 1


def test_risk_monitor_only():
    findings = [Finding(kind="email", value="a@b.com", count=3)]
    assert compute_risk_score(findings, monitor_only=True) == 1


def test_risk_scales_with_findings():
    findings = [
        Finding(kind="email", value="a@b.com", count=2),
        Finding(kind="phone", value="5551234567", count=1),
        Finding(kind="name", value="Alice", count=1),
    ]
    score = compute_risk_score(findings, monitor_only=False)
    assert 1 <= score <= 10
    assert score >= 5
