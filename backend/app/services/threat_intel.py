"""Threat-intelligence lookups (Member 2).

    async check_url_reputation(url) -> {"provider", "status", "malicious_count", "detail"}

Providers: VirusTotal (needs VIRUSTOTAL_API_KEY) and URLhaus (optional, needs
URLHAUS_ENABLED=true and a free abuse.ch Auth-Key). The URL is only SENT to
these services; we never visit it ourselves.

Rules this module follows:
  * it never raises: every failure becomes status "unavailable";
  * "no_threat_found" means "no matching record", never "safe";
  * only successful answers are cached; failures are retried next time;
  * API keys are never logged and never returned.
"""
import asyncio
import base64
import hashlib
import logging
import time
from collections import deque
from typing import Deque, Dict, Optional, Tuple

import httpx

from backend.app.config import get_settings

logger = logging.getLogger("scamshield.threat_intel")

VT_URL = "https://www.virustotal.com/api/v3/urls/{url_id}"
URLHAUS_URL = "https://urlhaus-api.abuse.ch/v1/url/"
# Verify current limits on the VirusTotal pricing/limits page. At the time of
# writing the free public API allowed roughly 4 requests per minute.
VT_REQUESTS_PER_MINUTE = 4
# One engine flagging a URL is often a false positive, so we need two to say
# "malicious"; a single detection is reported as "suspicious".
MALICIOUS_THRESHOLD = 2
CACHE_MAX_ITEMS = 500

RANK = {"not_checked": 0, "no_threat_found": 1, "unavailable": 2,
        "suspicious": 3, "malicious": 4}

_cache: Dict[str, Tuple[float, dict]] = {}
_vt_calls: Deque[float] = deque()
_vt_blocked_until = 0.0


def _result(provider: str, status: str, count: Optional[int] = None,
            detail: Optional[str] = None) -> dict:
    return {"provider": provider, "status": status,
            "malicious_count": count, "detail": detail}


def _unavailable(provider: str, why: str) -> dict:
    return _result(provider, "unavailable", None, why)


def _make_client() -> httpx.AsyncClient:
    """Separate function so tests can swap in a mock transport."""
    return httpx.AsyncClient(timeout=get_settings().external_timeout_seconds)


# ------------------------------------------------------------------ cache
def _cache_key(url: str) -> str:
    return hashlib.sha256(url.encode("utf-8")).hexdigest()


def _cache_get(url: str) -> Optional[dict]:
    entry = _cache.get(_cache_key(url))
    if entry and entry[0] > time.monotonic():
        return dict(entry[1])
    return None


def _cache_put(url: str, result: dict) -> None:
    ttl = get_settings().cache_ttl_seconds
    if ttl <= 0 or result["status"] == "unavailable":
        return
    if len(_cache) >= CACHE_MAX_ITEMS:
        oldest = min(_cache, key=lambda k: _cache[k][0])
        _cache.pop(oldest, None)
    _cache[_cache_key(url)] = (time.monotonic() + ttl, dict(result))


# ------------------------------------------------------------- VirusTotal
def vt_url_id(url: str) -> str:
    """VirusTotal identifies a URL by its URL-safe base64, without padding."""
    return base64.urlsafe_b64encode(url.encode("utf-8")).decode("ascii").rstrip("=")


def _vt_budget_ok() -> bool:
    now = time.monotonic()
    if now < _vt_blocked_until:
        return False
    while _vt_calls and now - _vt_calls[0] > 60:
        _vt_calls.popleft()
    if len(_vt_calls) >= VT_REQUESTS_PER_MINUTE:
        return False
    _vt_calls.append(now)
    return True


def parse_vt_stats(stats: dict) -> dict:
    malicious = int(stats.get("malicious", 0) or 0)
    suspicious = int(stats.get("suspicious", 0) or 0)
    if malicious >= MALICIOUS_THRESHOLD:
        return _result("VirusTotal", "malicious", malicious,
                       f"{malicious} security engines flagged this URL.")
    if malicious == 1 or suspicious >= 1:
        return _result("VirusTotal", "suspicious", malicious,
                       "A small number of engines flagged this URL; this can be "
                       "a false positive.")
    return _result("VirusTotal", "no_threat_found", 0,
                   "No engine flagged this URL. This is not proof of safety.")


async def _virustotal(client: httpx.AsyncClient, url: str, key: str) -> dict:
    global _vt_blocked_until
    if not key:
        return _unavailable("VirusTotal", "No VirusTotal API key is configured.")
    if not _vt_budget_ok():
        return _unavailable("VirusTotal", "Local request budget reached; try later.")
    try:
        resp = await client.get(VT_URL.format(url_id=vt_url_id(url)),
                                headers={"x-apikey": key})
    except httpx.TimeoutException:
        return _unavailable("VirusTotal", "The lookup timed out.")
    except httpx.HTTPError:
        return _unavailable("VirusTotal", "The service could not be reached.")
    if resp.status_code == 200:
        try:
            stats = resp.json()["data"]["attributes"]["last_analysis_stats"]
            return parse_vt_stats(stats)
        except (ValueError, KeyError, TypeError):
            return _unavailable("VirusTotal", "Unexpected response format.")
    if resp.status_code == 404:
        return _result("VirusTotal", "no_threat_found", 0,
                       "VirusTotal has no record of this URL. Not proof of safety.")
    if resp.status_code == 429:
        try:
            wait = float(resp.headers.get("Retry-After", "60"))
        except ValueError:
            wait = 60.0
        _vt_blocked_until = time.monotonic() + max(wait, 1.0)
        return _unavailable("VirusTotal", "The service rate limit was reached.")
    if resp.status_code in (401, 403):
        return _unavailable("VirusTotal", "The API key was rejected or quota is used up.")
    return _unavailable("VirusTotal", f"Unexpected status {resp.status_code}.")


# ---------------------------------------------------------------- URLhaus
def parse_urlhaus(data: dict) -> dict:
    status = data.get("query_status")
    if status == "ok":
        online = data.get("url_status") == "online"
        detail = "URLhaus lists this URL as distributing malware"
        detail += " (currently online)." if online else " (currently offline)."
        return _result("URLhaus", "malicious", 1, detail)
    if status in ("no_results", "invalid_url"):
        return _result("URLhaus", "no_threat_found", 0,
                       "URLhaus has no record of this URL. Not proof of safety.")
    return _unavailable("URLhaus", "Unexpected response.")


async def _urlhaus(client: httpx.AsyncClient, url: str, auth_key: str) -> dict:
    if not auth_key:
        return _unavailable("URLhaus", "No URLhaus Auth-Key is configured.")
    try:
        resp = await client.post(URLHAUS_URL, data={"url": url},
                                 headers={"Auth-Key": auth_key})
    except httpx.TimeoutException:
        return _unavailable("URLhaus", "The lookup timed out.")
    except httpx.HTTPError:
        return _unavailable("URLhaus", "The service could not be reached.")
    if resp.status_code != 200:
        return _unavailable("URLhaus", f"Unexpected status {resp.status_code}.")
    try:
        return parse_urlhaus(resp.json())
    except ValueError:
        return _unavailable("URLhaus", "Unexpected response format.")


# ------------------------------------------------------------------ merge
def merge_results(results: list) -> dict:
    """Combine provider answers into the one object the API returns."""
    if not results:
        return _unavailable("none", "No threat-intelligence provider is configured.")
    answered = [r for r in results if r["status"] != "unavailable"]
    names = " + ".join(r["provider"] for r in results)
    if not answered:
        merged = _unavailable(names, "; ".join(r["detail"] or "" for r in results))
        return merged
    worst = max(answered, key=lambda r: RANK[r["status"]])
    counts = [r["malicious_count"] for r in answered if r["malicious_count"] is not None]
    detail = worst["detail"]
    skipped = [r["provider"] for r in results if r["status"] == "unavailable"]
    if skipped:
        detail = f"{detail} ({', '.join(skipped)} unavailable.)"
    return _result(names, worst["status"], max(counts) if counts else None, detail)


# ----------------------------------------------------------------- public
async def check_url_reputation(url: str) -> dict:
    try:
        settings = get_settings()
        cached = _cache_get(url)
        if cached:
            return cached
        key = settings.virustotal_api_key.strip()
        haus_key = settings.urlhaus_auth_key.strip()
        use_haus = settings.urlhaus_enabled
        if not key and not use_haus:
            return _unavailable("none", "No threat-intelligence provider is configured.")
        async with _make_client() as client:
            jobs = []
            if key:
                jobs.append(_virustotal(client, url, key))
            if use_haus:
                jobs.append(_urlhaus(client, url, haus_key))
            results = await asyncio.gather(*jobs, return_exceptions=True)
        clean = [r for r in results if isinstance(r, dict)]
        merged = merge_results(clean)
        _cache_put(url, merged)
        return merged
    except Exception as exc:  # noqa: BLE001 - contract: never raise
        logger.warning("reputation lookup failed: %s", type(exc).__name__)
        return _unavailable("none", "The reputation check could not be completed.")
    