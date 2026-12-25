"""API tests for Member 1's backend. They run against the stub analyzers."""
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from backend.app import stubs
from backend.app.config import get_settings
from backend.app.database import Base
from backend.app.dependencies import get_db, limiter
from backend.app.main import app
from backend.app.models import Scan


@pytest.fixture()
def session_factory():
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    return sessionmaker(bind=engine, autoflush=False, autocommit=False)


@pytest.fixture()
def client(monkeypatch, session_factory):
    monkeypatch.setenv("USE_STUBS", "true")
    monkeypatch.setenv("RATE_LIMIT_PER_MINUTE", "1000")
    get_settings.cache_clear()

    def override_get_db():
        db = session_factory()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db
    limiter.reset()
    yield TestClient(app)
    app.dependency_overrides.clear()
    get_settings.cache_clear()


def test_health(client):
    r = client.get("/api/health")
    assert r.status_code == 200
    assert r.json() == {"status": "online", "application": "ScamShield AI"}


def test_scan_url_returns_contract_fields(client):
    r = client.post("/api/scan/url", json={"url": "http://192.168.1.5/login"})
    assert r.status_code == 200
    body = r.json()
    for key in (
        "scan_id", "scan_type", "risk_score", "risk_level", "status",
        "indicators", "reputation", "explanation", "recommendations",
        "ai_used", "input_summary", "created_at",
    ):
        assert key in body
    assert body["scan_type"] == "url"
    assert body["risk_level"] in {"LOW", "SUSPICIOUS", "HIGH", "INCONCLUSIVE"}
    assert body["reputation"]["status"] == "unavailable"


def test_scan_url_empty_is_rejected(client):
    r = client.post("/api/scan/url", json={"url": "   "})
    assert r.status_code == 422
    assert r.json()["error"]["code"] == "validation_error"


def test_scan_url_with_spaces_is_rejected(client):
    r = client.post("/api/scan/url", json={"url": "not a url"})
    assert r.status_code == 422


def test_scan_url_too_long_is_rejected(client):
    r = client.post("/api/scan/url", json={"url": "http://a.com/" + "x" * 3000})
    assert r.status_code == 422


def test_scan_url_without_domain_is_invalid_url(client):
    r = client.post("/api/scan/url", json={"url": "http://localhost"})
    assert r.status_code == 422
    assert r.json()["error"]["code"] == "invalid_url"


def test_scan_message_ok(client):
    payload = {
        "content": "Your bank account is suspended. Verify immediately!",
        "language": "en",
    }
    r = client.post("/api/scan/message", json=payload)
    assert r.status_code == 200
    assert r.json()["scan_type"] == "message"
    assert len(r.json()["indicators"]) >= 1


def test_scan_message_empty_and_too_long(client):
    assert client.post("/api/scan/message", json={"content": ""}).status_code == 422
    big = {"content": "a" * 5001}
    assert client.post("/api/scan/message", json=big).status_code == 422


def test_message_with_link_checks_embedded_url(client):
    payload = {"content": "Click http://192.168.4.4/verify now"}
    body = client.post("/api/scan/message", json=payload).json()
    names = [i["name"] for i in body["indicators"]]
    assert "IP address used as domain" in names


def test_original_message_is_not_stored(client, session_factory):
    secret = "SECRET-MARKER-12345 verify your password immediately"
    client.post("/api/scan/message", json={"content": secret})
    db = session_factory()
    scan = db.query(Scan).first()
    stored = " ".join(
        str(getattr(scan, col.name)) for col in Scan.__table__.columns
    )
    assert "SECRET-MARKER-12345" not in stored
    db.close()


def test_url_query_string_is_not_stored(client, session_factory):
    client.post(
        "/api/scan/url", json={"url": "https://user:pw@example.com/a?token=ABC123"}
    )
    db = session_factory()
    scan = db.query(Scan).first()
    assert "ABC123" not in scan.input_summary
    assert "pw@" not in scan.input_summary
    db.close()


def test_history_newest_first_and_limit_validation(client):
    for i in range(3):
        client.post("/api/scan/url", json={"url": f"https://site{i}.example.com"})
    body = client.get("/api/history?limit=2").json()
    assert body["total"] == 3
    assert len(body["items"]) == 2
    assert body["items"][0]["scan_id"] > body["items"][1]["scan_id"]
    assert client.get("/api/history?limit=0").status_code == 422


def test_dashboard_counts_add_up(client):
    client.post("/api/scan/url", json={"url": "http://192.168.1.1/login"})
    client.post("/api/scan/message", json={"content": "Hello, lunch at 1?"})
    d = client.get("/api/dashboard").json()
    assert d["total_scans"] == 2
    assert d["url_scans"] == 1 and d["message_scans"] == 1
    buckets = d["high_risk"] + d["suspicious"] + d["low_risk"] + d["inconclusive"]
    assert buckets == d["total_scans"]


def test_risk_engine_failure_gives_inconclusive_not_low(client, monkeypatch):
    def boom(*args, **kwargs):
        raise RuntimeError("risk engine crashed")

    monkeypatch.setattr(stubs, "calculate_risk", boom)
    body = client.post("/api/scan/url", json={"url": "https://example.com"}).json()
    assert body["risk_level"] == "INCONCLUSIVE"
    assert body["status"] == "partial"


def test_bad_module_output_is_normalized(client, monkeypatch):
    monkeypatch.setattr(
        stubs, "calculate_risk",
        lambda *a, **k: {"risk_score": 999, "risk_level": "HIGH",
                         "status": "weird", "indicators": [{"name": "x"}]},
    )
    body = client.post("/api/scan/url", json={"url": "https://example.com"}).json()
    assert body["risk_score"] == 100
    assert body["status"] == "partial"
    assert body["indicators"][0]["severity"] == "low"


def test_rate_limit_returns_429(client, monkeypatch):
    monkeypatch.setenv("RATE_LIMIT_PER_MINUTE", "2")
    get_settings.cache_clear()
    codes = [
        client.post("/api/scan/url", json={"url": "https://example.com"}).status_code
        for _ in range(3)
    ]
    assert codes == [200, 200, 429]


def test_unknown_api_route_returns_json_404(client):
    r = client.get("/api/does-not-exist")
    assert r.status_code == 404
    assert r.json()["error"]["code"] == "not_found"
    