from fastapi.testclient import TestClient

from cleantrace_lite.database import Database
from cleantrace_lite.main import create_app
from cleantrace_lite.scanner import FetchResult, scan_url


def test_scan_url_scores_matches_and_stores_draft(tmp_path):
    db = Database(tmp_path / "cleantrace.db")
    db.add_watch_term("name", "Jane Doe")
    db.add_watch_term("email", "jane@example.com")
    db.add_watch_term("phone", "(555) 123-4567")
    db.add_watch_term("username", "janed")

    def fake_fetcher(url: str) -> FetchResult:
        return FetchResult(
            status_code=200,
            text="""
            <html><body>
              Jane Doe can be reached at jane@example.com,
              username janed, phone 555.123.4567.
            </body></html>
            """,
        )

    scan_id = scan_url(db, "example.org/profile", fetcher=fake_fetcher)

    scan = db.list_scans()[0]
    assert scan["id"] == scan_id
    assert scan["url"] == "https://example.org/profile"
    assert scan["status"] == "MATCH_FOUND"
    assert scan["monitor_only"] is False
    assert scan["risk_score"] == 10
    assert {match["type"] for match in scan["matches"]} == {
        "name",
        "email",
        "phone",
        "username",
    }
    assert "has not been sent" in scan["takedown_draft"]
    assert "jane@example.com" in scan["takedown_draft"]


def test_whitelisted_domain_is_protected_active_and_monitor_only(tmp_path):
    db = Database(tmp_path / "cleantrace.db")
    db.add_watch_term("email", "owner@example.com")
    db.add_whitelisted_domain("example.com")

    def fake_fetcher(url: str) -> FetchResult:
        return FetchResult(status_code=200, text="owner@example.com")

    scan_url(db, "https://docs.example.com/contact", fetcher=fake_fetcher)

    scan = db.list_scans()[0]
    assert scan["domain"] == "docs.example.com"
    assert scan["status"] == "PROTECTED_ACTIVE"
    assert scan["monitor_only"] is True
    assert scan["matches"][0]["value"] == "owner@example.com"
    assert "does not request removal" in scan["takedown_draft"]


def test_dashboard_form_flow(tmp_path):
    def fake_fetcher(url: str) -> FetchResult:
        return FetchResult(status_code=200, text="Jane Doe appears here.")

    app = create_app(db_path=tmp_path / "cleantrace.db", fetcher=fake_fetcher)
    client = TestClient(app)

    response = client.post(
        "/watch-terms",
        data={"term_type": "name", "value": "Jane Doe"},
        follow_redirects=False,
    )
    assert response.status_code == 303

    response = client.post(
        "/urls",
        data={"url": "https://example.net/page"},
        follow_redirects=False,
    )
    assert response.status_code == 303

    response = client.get("/")
    assert response.status_code == 200
    assert "MATCH_FOUND" in response.text
    assert "Jane Doe" in response.text
    assert "Personal information removal request" in response.text
