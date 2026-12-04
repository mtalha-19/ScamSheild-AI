"""Integration tests: run these AFTER Members 2 and 3 have merged real code.

Every test skips itself until the real function exists, so this file is safe
to keep in the repository from Day 1.
Run:  pytest tests/test_integration.py -v
"""
import asyncio

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from backend.app.config import get_settings
from backend.app.database import Base
from backend.app.dependencies import get_db, limiter
from backend.app.main import app

SEVERITIES = {"low", "medium", "high"}
LEVELS = {"LOW", "SUSPICIOUS", "HIGH", "INCONCLUSIVE"}
REP_STATUSES = {
    "malicious", "suspicious", "no_threat_found", "unavailable", "not_checked"
}


def _fn(module_name: str, func_name: str):
    module = pytest.importorskip(module_name)
    func = getattr(module, func_name, None)
    if func is None:
        pytest.skip(f"{module_name}.{func_name} is not implemented yet")
    return func


def _check_indicators(indicators):
    assert isinstance(indicators, list)
    for item in indicators:
        assert {"name", "severity", "description"} <= set(item)
        assert item["severity"] in SEVERITIES


@pytest.fixture(autouse=True)
def real_modules_without_secrets(monkeypatch):
    monkeypatch.setenv("USE_STUBS", "false")
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", "")
    monkeypatch.setenv("URLHAUS_ENABLED", "false")
    monkeypatch.setenv("LLM_PROVIDER", "none")
    monkeypatch.setenv("RATE_LIMIT_PER_MINUTE", "1000")
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


# ---------------------------- Member 2 --------------------------------
def test_url_analyzer_contract():
    analyze_url = _fn("backend.app.analyzers.url_analyzer", "analyze_url")
    result = analyze_url("https://example.com/login")
    assert {"valid", "normalized_url", "domain", "indicators", "error"} <= set(result)
    _check_indicators(result["indicators"])


@pytest.mark.parametrize(
    "bad", ["", "   ", "http://", "javascript:alert(1)", "a" * 5000, "http://[::1"]
)
def test_url_analyzer_never_raises_on_garbage(bad):
    analyze_url = _fn("backend.app.analyzers.url_analyzer", "analyze_url")
    result = analyze_url(bad)
    assert result["valid"] in (True, False)


def test_reputation_without_api_key_is_never_safe():
    check = _fn("backend.app.services.threat_intel", "check_url_reputation")
    result = asyncio.run(check("https://example.com"))
    assert result["status"] in REP_STATUSES
    assert result["status"] != "malicious"


# ---------------------------- Member 3 --------------------------------
def test_message_analyzer_contract():
    analyze = _fn("backend.app.analyzers.message_analyzer", "analyze_message")
    text = "Your account is suspended. Verify immediately at http://example.com/x"
    result = analyze(text, "en")
    assert {"indicators", "extracted_urls", "sanitized_excerpt"} <= set(result)
    _check_indicators(result["indicators"])
    assert isinstance(result["extracted_urls"], list)


def test_confirmed_malicious_reputation_is_never_low():
    calc = _fn("backend.app.analyzers.risk_engine", "calculate_risk")
    rep = {"provider": "VirusTotal", "status": "malicious", "malicious_count": 7}
    result = calc([], rep, True)
    assert result["risk_level"] == "HIGH"
    assert 0 <= result["risk_score"] <= 100


def test_incomplete_analysis_is_inconclusive():
    calc = _fn("backend.app.analyzers.risk_engine", "calculate_risk")
    result = calc([], None, False)
    assert result["risk_level"] == "INCONCLUSIVE"


def test_explainer_falls_back_without_provider():
    explain = _fn("backend.app.services.ai_explainer", "generate_explanation")
    result = asyncio.run(explain("url", 70, "HIGH", [], None, None))
    assert result["explanation"].strip()
    assert isinstance(result["recommendations"], list) and result["recommendations"]
    assert result["ai_used"] is False


# ------------------------- Whole pipeline -----------------------------
@pytest.fixture()
def client():
    engine = create_engine(
        "sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool
    )
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, autoflush=False, autocommit=False)

    def override():
        db = factory()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override
    limiter.reset()
    yield TestClient(app)
    app.dependency_overrides.clear()


def _require_all_real_modules():
    _fn("backend.app.analyzers.url_analyzer", "analyze_url")
    _fn("backend.app.services.threat_intel", "check_url_reputation")
    _fn("backend.app.analyzers.message_analyzer", "analyze_message")
    _fn("backend.app.analyzers.risk_engine", "calculate_risk")
    _fn("backend.app.services.ai_explainer", "generate_explanation")


def test_full_url_flow_with_real_modules(client):
    _require_all_real_modules()
    r = client.post("/api/scan/url", json={"url": "http://192.168.1.1/login"})
    assert r.status_code == 200
    body = r.json()
    assert body["risk_level"] in LEVELS
    assert body["reputation"]["status"] in REP_STATUSES
    assert body["explanation"].strip() and body["recommendations"]


def test_full_message_flow_with_real_modules(client):
    _require_all_real_modules()
    payload = {"content": "URGENT: your bank account is suspended. Verify now."}
    r = client.post("/api/scan/message", json=payload)
    assert r.status_code == 200
    assert r.json()["risk_level"] in LEVELS