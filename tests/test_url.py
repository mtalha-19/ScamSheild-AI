"""Member 2 tests: URL analyzer (pure) and threat intelligence (mocked HTTP)."""
import asyncio
import base64

import httpx
import pytest

from backend.app.analyzers.url_analyzer import analyze_url, edit_distance
from backend.app.config import get_settings
from backend.app.services import threat_intel

SEVERITIES = {"low", "medium", "high"}


def names(result):
    return [i["name"] for i in result["indicators"]]


def severities(result):
    return {i["name"]: i["severity"] for i in result["indicators"]}


# ------------------------------ analyzer: contract ------------------------
def test_contract_fields_and_types():
    r = analyze_url("https://example.com/login")
    assert {"valid", "normalized_url", "domain", "indicators", "error"} <= set(r)
    assert r["valid"] is True and r["error"] is None
    for item in r["indicators"]:
        assert {"name", "severity", "description", "category"} <= set(item)
        assert item["severity"] in SEVERITIES


def test_plain_legitimate_urls_have_no_indicators():
    for url in ("https://www.wikipedia.org/wiki/Python", "https://mail.google.com/mail",
                "https://docs.python.org/3/"):
        assert analyze_url(url)["indicators"] == [], url


def test_garbage_never_raises_and_is_invalid():
    for bad in ("", "   ", "http://", "javascript:alert(1)", "data:text/html,hi",
                "ftp://files.example.com", "http://localhost", "a b",
                "http://[::1", "a" * 5000, "http://-bad-.com", "http://x..com"):
        r = analyze_url(bad)
        assert r["valid"] is False, bad
        assert r["error"]


def test_scheme_less_input_is_accepted():
    r = analyze_url("example.com/page")
    assert r["valid"] and r["normalized_url"].startswith("http://example.com")
    assert "Connection is not encrypted (HTTP)" not in names(r)


# ------------------------------ analyzer: indicators ----------------------
def test_ip_address_and_private_range():
    r = analyze_url("http://192.168.1.5/login")
    assert severities(r)["IP address used instead of a domain"] == "high"
    assert "Private or local network address" in names(r)


def test_obfuscated_ip():
    assert "Obfuscated IP address" in names(analyze_url("http://3232235777/x"))


def test_userinfo_trick():
    r = analyze_url("https://google.com@evil.example/")
    assert r["domain"] == "evil.example"
    assert severities(r)["User info (@) in the address"] == "high"


def test_brand_in_wrong_place_and_lookalikes():
    assert "Brand name used in a misleading position" in names(
        analyze_url("https://paypal-secure-login.example.test/verify"))
    assert "Look-alike of a well-known brand" in names(analyze_url("https://paypa1.com/"))
    assert "Look-alike of a well-known brand" in names(analyze_url("https://amazom.com/"))


def test_lookalike_token_inside_hyphenated_domain():
    assert "Look-alike of a well-known brand" in names(
        analyze_url("https://facebok-login.example.test/"))
    assert "Look-alike of a well-known brand" not in names(
        analyze_url("https://finance.example.com/"))


def test_real_brand_domains_are_not_flagged():
    for url in ("https://www.paypal.com/signin", "https://accounts.google.com/",
                "https://www.amazon.com/", "https://www.microsoft.com/"):
        flagged = [n for n in names(analyze_url(url))
                   if "Brand" in n or "Look-alike" in n]
        assert flagged == [], url


def test_punycode_homograph():
    r = analyze_url("https://xn--pypal-4ve.com/")
    assert "Mixed alphabets in domain" in names(r)


def test_shortener_and_redirect_parameter():
    assert "URL shortener hides the destination" in names(analyze_url("bit.ly/abc123"))
    r = analyze_url("https://example.com/out?url=http://evil.example/x")
    assert "Embedded redirect to another address" in names(r)


def test_many_subdomains_and_encoding_and_keywords():
    r = analyze_url("https://login.verify.account.update.evil.top/x%20%41%42%43%44")
    got = names(r)
    assert "Many subdomains" in got
    assert "Heavy percent-encoding" in got
    assert severities(r)["Sensitive wording in the link"] == "medium"


def test_http_flag_and_port():
    r = analyze_url("http://example.com:8081/")
    assert "Connection is not encrypted (HTTP)" in names(r)
    assert "Unusual port number" in names(r)


def test_dangerous_extension_and_sensitive_params():
    assert "Link to a downloadable program" in names(
        analyze_url("https://files.example.com/setup.exe"))
    assert "Sensitive data in the link" in names(
        analyze_url("https://example.com/a?password=abc"))


def test_no_duplicate_indicator_names():
    r = analyze_url("http://192.168.1.5/login/verify/account")
    assert len(names(r)) == len(set(names(r)))


def test_edit_distance():
    assert edit_distance("paypal", "paypal") == 0
    assert edit_distance("paypal", "paypall") == 1
    assert edit_distance("abc", "xyz") == 3


# ------------------------------ threat intel (mocked HTTP) ----------------
def vt_response(malicious=0, suspicious=0):
    stats = {"malicious": malicious, "suspicious": suspicious,
             "harmless": 60, "undetected": 10}
    body = {"data": {"attributes": {"last_analysis_stats": stats}}}
    return httpx.Response(200, json=body)


def use_handler(monkeypatch, handler):
    monkeypatch.setattr(
        threat_intel, "_make_client",
        lambda: httpx.AsyncClient(transport=httpx.MockTransport(handler)),
    )


def check(url="http://bad.example/x"):
    return asyncio.run(threat_intel.check_url_reputation(url))


@pytest.fixture(autouse=True)
def clean_state(monkeypatch):
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", "test-key-123")
    monkeypatch.setenv("URLHAUS_ENABLED", "false")
    monkeypatch.setenv("URLHAUS_AUTH_KEY", "")
    monkeypatch.setenv("CACHE_TTL_SECONDS", "3600")
    get_settings.cache_clear()
    threat_intel._cache.clear()
    threat_intel._vt_calls.clear()
    threat_intel._vt_blocked_until = 0.0
    yield
    get_settings.cache_clear()


def test_vt_url_id_is_urlsafe_base64_without_padding():
    expected = base64.urlsafe_b64encode(b"http://a.example/").decode().rstrip("=")
    assert threat_intel.vt_url_id("http://a.example/") == expected
    assert "=" not in expected


def test_vt_malicious_needs_two_engines(monkeypatch):
    use_handler(monkeypatch, lambda req: vt_response(malicious=5))
    r = check()
    assert r["status"] == "malicious" and r["malicious_count"] == 5
    assert "test-key-123" not in str(r)


def test_vt_single_engine_is_only_suspicious(monkeypatch):
    use_handler(monkeypatch, lambda req: vt_response(malicious=1))
    assert check()["status"] == "suspicious"


def test_vt_clean_and_unknown_are_never_called_safe(monkeypatch):
    use_handler(monkeypatch, lambda req: vt_response())
    assert check()["status"] == "no_threat_found"
    threat_intel._cache.clear()
    use_handler(monkeypatch, lambda req: httpx.Response(404, json={}))
    assert check("http://other.example/")["status"] == "no_threat_found"


def test_failures_become_unavailable(monkeypatch):
    def timeout(req):
        raise httpx.ConnectTimeout("slow")

    use_handler(monkeypatch, timeout)
    assert check()["status"] == "unavailable"
    use_handler(monkeypatch, lambda req: httpx.Response(200, text="not json"))
    assert check("http://b.example/")["status"] == "unavailable"
    use_handler(monkeypatch, lambda req: httpx.Response(401, json={}))
    assert check("http://c.example/")["status"] == "unavailable"


def test_rate_limit_response_blocks_following_calls(monkeypatch):
    calls = []

    def limited(req):
        calls.append(1)
        return httpx.Response(429, headers={"Retry-After": "30"}, json={})

    use_handler(monkeypatch, limited)
    assert check("http://d.example/")["status"] == "unavailable"
    assert check("http://e.example/")["status"] == "unavailable"
    assert len(calls) == 1


def test_success_is_cached_failure_is_not(monkeypatch):
    calls = []

    def handler(req):
        calls.append(1)
        return vt_response(malicious=3)

    use_handler(monkeypatch, handler)
    check("http://same.example/")
    check("http://same.example/")
    assert len(calls) == 1


def test_no_providers_configured(monkeypatch):
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", "")
    get_settings.cache_clear()
    r = check()
    assert r["status"] == "unavailable" and r["provider"] == "none"


def test_urlhaus_and_merge(monkeypatch):
    monkeypatch.setenv("URLHAUS_ENABLED", "true")
    monkeypatch.setenv("URLHAUS_AUTH_KEY", "haus-key")
    get_settings.cache_clear()

    def handler(req):
        if req.url.host == "urlhaus-api.abuse.ch":
            body = {"query_status": "ok", "url_status": "online"}
            return httpx.Response(200, json=body)
        return vt_response()

    use_handler(monkeypatch, handler)
    r = check("http://merge.example/")
    assert r["status"] == "malicious"
    assert r["provider"] == "VirusTotal + URLhaus"


def test_never_raises_even_if_client_creation_fails(monkeypatch):
    def boom():
        raise RuntimeError("network stack exploded")

    monkeypatch.setattr(threat_intel, "_make_client", boom)
    assert check()["status"] == "unavailable"