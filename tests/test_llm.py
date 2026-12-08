import asyncio
import httpx
import pytest

from backend.app.config import get_settings
from backend.app.services import llm_explainer


class _FakeResponse:
    def __init__(self, status_code: int, payload: dict | None = None, text_data: str = ""):
        self.status_code = status_code
        self._payload = payload
        self.text = text_data

    def raise_for_status(self) -> None:
        if self.status_code >= 400:
            request = httpx.Request("POST", "https://example.test/v1/chat/completions")
            response = httpx.Response(self.status_code, request=request)
            raise httpx.HTTPStatusError("HTTP error", request=request, response=response)

    def json(self) -> dict:
        if self._payload is None:
            raise ValueError("Invalid JSON")
        return self._payload


def _reset_settings_cache() -> None:
    get_settings.cache_clear()


def test_fallback_when_provider_none_or_missing_key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("LLM_PROVIDER", "none")
    monkeypatch.setenv("LLM_API_KEY", "")
    _reset_settings_cache()

    result = asyncio.run(
        llm_explainer.generate_explanation(
            target="http://192.168.1.5/login",
            verdict="suspicious",
            signals=["ip_address_host", "sensitive_keyword"],
            threat_intel={"provider": "VirusTotal", "status": "unavailable"},
        )
    )

    assert result["provider"] == "fallback"
    assert result["grounded_only"] is True
    assert "ip_address_host" in result["summary"]
    assert "unavailable" in result["summary"]


def test_mocked_llm_success_and_no_key_leak(monkeypatch: pytest.MonkeyPatch) -> None:
    secret_key = "super-secret-llm-key-12345"
    monkeypatch.setenv("LLM_PROVIDER", "openai-compatible")
    monkeypatch.setenv("LLM_API_KEY", secret_key)
    monkeypatch.setenv("LLM_MODEL", "gpt-4o-mini")
    monkeypatch.setenv("LLM_BASE_URL", "https://llm.example.test/v1")
    monkeypatch.setenv("USE_STUBS", "false")
    _reset_settings_cache()

    captured: dict = {}

    class _FakeClient:
        def __init__(self, timeout: float = 15.0) -> None:
            captured["timeout"] = timeout

        async def __aenter__(self) -> "_FakeClient":
            return self

        async def __aexit__(self, exc_type, exc, tb) -> None:
            return None

        async def post(self, url: str, json: dict, headers: dict) -> _FakeResponse:
            captured["url"] = url
            captured["json"] = json
            captured["headers"] = headers
            return _FakeResponse(
                200,
                {
                    "choices": [
                        {
                            "message": {
                                "content": "URL uses a raw IP address and login keyword."
                            }
                        }
                    ]
                },
            )

    monkeypatch.setattr(httpx, "AsyncClient", _FakeClient)

    result = asyncio.run(
        llm_explainer.generate_explanation(
            target="http://192.168.1.5/login",
            verdict="suspicious",
            signals=["ip_address_host"],
            threat_intel={"provider": "VirusTotal", "status": "no_threat_found"},
        )
    )

    assert result["provider"] == "openai-compatible"
    assert result["summary"] == "URL uses a raw IP address and login keyword."
    assert secret_key not in str(result)
    assert captured["headers"]["Authorization"] == f"Bearer {secret_key}"


def test_timeout_and_http_errors_fall_back_gracefully(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("LLM_PROVIDER", "openai-compatible")
    monkeypatch.setenv("LLM_API_KEY", "test-key")
    monkeypatch.setenv("LLM_MODEL", "gpt-4o-mini")
    monkeypatch.setenv("LLM_BASE_URL", "https://llm.example.test/v1")
    monkeypatch.setenv("USE_STUBS", "false")
    _reset_settings_cache()

    class _TimeoutClient:
        def __init__(self, timeout: float = 15.0) -> None:
            pass

        async def __aenter__(self) -> "_TimeoutClient":
            return self

        async def __aexit__(self, exc_type, exc, tb) -> None:
            return None

        async def post(self, url: str, json: dict, headers: dict) -> _FakeResponse:
            raise httpx.ReadTimeout("Request timed out")

    monkeypatch.setattr(httpx, "AsyncClient", _TimeoutClient)

    result = asyncio.run(
        llm_explainer.generate_explanation(
            target="https://paypa1.com/signin",
            verdict="suspicious",
            signals=["lookalike_domain"],
        )
    )

    assert result["provider"] == "fallback"
    assert result["grounded_only"] is True
    assert "lookalike_domain" in result["summary"]
    _reset_settings_cache()

def test_run_url_pipeline_offline_fallback(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("LLM_PROVIDER", "none")
    monkeypatch.setenv("LLM_API_KEY", "")
    monkeypatch.setenv("VT_API_KEY", "")
    monkeypatch.setenv("USE_STUBS", "true")
    _reset_settings_cache()

    from backend.app.services import url_pipeline

    result = asyncio.run(url_pipeline.run_url_pipeline("http://192.168.1.5/login"))

    assert result["target"] == "http://192.168.1.5/login"
    assert "analysis" in result
    assert "threat_intel" in result
    assert result["explanation"]["provider"] == "fallback"
    assert result["explanation"]["grounded_only"] is True
    _reset_settings_cache()
