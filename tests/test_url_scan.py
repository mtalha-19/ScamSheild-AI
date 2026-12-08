from __future__ import annotations

from fastapi.testclient import TestClient

from backend.app.main import app

client = TestClient(app)


def test_health_endpoint() -> None:
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


def test_scan_url_valid_request() -> None:
    response = client.post(
        "/api/url/scan",
        json={"url": "https://example.com/test", "include_llm": False},
    )
    assert response.status_code == 200
    data = response.json()
    assert {"target", "analysis", "threat_intel", "explanation"}.issubset(data.keys())


def test_scan_url_whitespace_returns_400() -> None:
    response = client.post(
        "/api/url/scan",
        json={"url": "   ", "include_llm": False},
    )
    assert response.status_code == 400
    assert response.json()["detail"] == "URL must not be empty."


def test_scan_url_empty_returns_422() -> None:
    response = client.post(
        "/api/url/scan",
        json={"url": "", "include_llm": False},
    )
    assert response.status_code == 422


def test_scan_url_cors_preflight() -> None:
    response = client.options(
        "/api/url/scan",
        headers={
            "Origin": "http://localhost:3000",
            "Access-Control-Request-Method": "POST",
        },
    )
    assert response.status_code == 200
    assert response.headers.get("access-control-allow-origin") == "http://localhost:3000"
