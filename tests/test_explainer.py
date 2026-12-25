"""Member 3 tests: AI explainer. The fallback and validation need no network."""
import asyncio
import json
 
import httpx
import pytest
 
from backend.app.config import get_settings
from backend.app.services import ai_explainer as ex
 
EVIDENCE = [{"name": "IP address used instead of a domain", "severity": "high",
             "description": "Raw IP.", "category": "url_characteristics"}]
MAL = {"provider": "VirusTotal", "status": "malicious", "malicious_count": 7}
GOOD = json.dumps({"explanation": "The link shows warning signs, including a raw IP address.",
                   "recommendations": ["Do not click the link.", "Check the sender directly."]})
 
 
def test_fallback_is_honest_for_every_level():
    for level in ("HIGH", "SUSPICIOUS", "INCONCLUSIVE", "LOW"):
        r = ex.fallback_explanation("url", 50, level, EVIDENCE, None)
        assert r["explanation"] and r["recommendations"] and r["ai_used"] is False
        assert not ex.FORBIDDEN.search(r["explanation"] + " ".join(r["recommendations"]))
 
 
def test_low_level_never_claims_safety():
    text = ex.fallback_explanation("url", 5, "LOW", [], None)["explanation"]
    assert "not a guarantee" in text
 
 
def test_validation_accepts_a_clean_answer():
    assert ex.validate_llm_output(GOOD, 70, EVIDENCE, None) is not None
 
 
def test_validation_rejects_bad_answers():
    bad = [
        "not json at all",
        json.dumps({"explanation": "This site is completely safe.", "recommendations": ["ok"]}),
        json.dumps({"explanation": "Visit http://evil.example now", "recommendations": ["x"]}),
        json.dumps({"explanation": "Risk is 99 percent.", "recommendations": ["x"]}),
        json.dumps({"explanation": "", "recommendations": ["x"]}),
        json.dumps({"explanation": "Fine.", "recommendations": []}),
    ]
    for raw in bad:
        assert ex.validate_llm_output(raw, 70, EVIDENCE, MAL) is None, raw
 
 
def test_validation_accepts_fenced_json():
    assert ex.validate_llm_output("```json\n" + GOOD + "\n```", 70, EVIDENCE, None)
 
 
def test_user_payload_marks_excerpt_as_untrusted_data():
    payload = ex.build_user_payload("message", 70, "HIGH", EVIDENCE, MAL, "pay now")
    assert "<message_excerpt>" in payload and "FACTS:" in payload
    assert "<message_excerpt>" not in ex.build_user_payload("url", 70, "HIGH", EVIDENCE, MAL, "x")
 
 
def run(**kw):
    return asyncio.run(ex.generate_explanation("url", 70, "HIGH", EVIDENCE, MAL, None))
 
 
@pytest.fixture()
def configured(monkeypatch):
    monkeypatch.setenv("LLM_PROVIDER", "openai_compatible")
    monkeypatch.setenv("LLM_API_KEY", "sk-test")
    monkeypatch.setenv("LLM_MODEL", "some-model")
    get_settings.cache_clear()
    yield monkeypatch
    get_settings.cache_clear()
 
 
def use_handler(monkeypatch, handler):
    monkeypatch.setattr(ex, "_make_client",
                        lambda: httpx.AsyncClient(transport=httpx.MockTransport(handler)))
 
 
def test_provider_none_uses_fallback(monkeypatch):
    monkeypatch.setenv("LLM_PROVIDER", "none")
    get_settings.cache_clear()
    assert run()["ai_used"] is False
 
 
def test_good_model_answer_is_used(configured):
    body = {"choices": [{"message": {"content": GOOD}}]}
    use_handler(configured, lambda req: httpx.Response(200, json=body))
    r = run()
    assert r["ai_used"] is True and "raw IP" in r["explanation"]
 
 
def test_provider_errors_fall_back(configured):
    use_handler(configured, lambda req: httpx.Response(500, json={}))
    assert run()["ai_used"] is False
 
    def boom(req):
        raise httpx.ConnectTimeout("slow")
 
    use_handler(configured, boom)
    assert run()["ai_used"] is False
 
 
def test_unsafe_model_answer_falls_back(configured):
    bad = json.dumps({"explanation": "It is completely safe.", "recommendations": ["Go"]})
    body = {"choices": [{"message": {"content": bad}}]}
    use_handler(configured, lambda req: httpx.Response(200, json=body))
    assert run()["ai_used"] is False
