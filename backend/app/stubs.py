"""TEMPORARY stand-ins for the modules owned by Members 2 and 3.

They follow the shared integration contract exactly, so Member 1 can build
and test the whole backend before the real analyzers exist. Used only when
USE_STUBS=true. Delete this file's usage (set USE_STUBS=false) at integration.
"""
import re
from typing import Dict, List, Optional
from urllib.parse import urlparse

URL_RE = re.compile(r"https?://[^\s<>\"']+", re.IGNORECASE)
IPV4_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
POINTS = {"low": 5, "medium": 15, "high": 30}


def _indicator(name, severity, description, category) -> dict:
    return {
        "name": name,
        "severity": severity,
        "description": description,
        "category": category,
    }


# ---- Member 2 contract: analyzers/url_analyzer.py -------------------------
def analyze_url(url: str) -> dict:
    candidate = url if "://" in url else "http://" + url
    try:
        host = urlparse(candidate).hostname
        scheme = urlparse(candidate).scheme
    except ValueError:
        host, scheme = None, ""
    if not host or "." not in host:
        return {
            "valid": False,
            "normalized_url": url,
            "domain": None,
            "indicators": [],
            "error": "The URL does not contain a valid domain name.",
        }
    indicators: List[dict] = []
    if IPV4_RE.match(host):
        indicators.append(_indicator(
            "IP address used as domain", "high",
            "The link uses a raw IP address instead of a domain name.",
            "url_characteristics"))
    if any(w in candidate.lower() for w in ("login", "verify", "secure", "update")):
        indicators.append(_indicator(
            "Sensitive keyword in URL", "medium",
            "The URL contains a word often used in phishing links.",
            "url_characteristics"))
    if scheme != "https":
        indicators.append(_indicator(
            "Connection is not HTTPS", "low",
            "The link does not use HTTPS.", "url_characteristics"))
    return {
        "valid": True,
        "normalized_url": candidate,
        "domain": host,
        "indicators": indicators,
        "error": None,
    }


# ---- Member 2 contract: services/threat_intel.py --------------------------
async def check_url_reputation(url: str) -> dict:
    return {
        "provider": "Stub",
        "status": "unavailable",
        "malicious_count": None,
        "detail": "Stub reputation service: no real lookup was performed.",
    }


# ---- Member 3 contract: analyzers/message_analyzer.py ---------------------
def analyze_message(content: str, language: str = "en") -> dict:
    text = content.lower()
    indicators: List[dict] = []
    if any(w in text for w in ("immediately", "urgent", "suspended", "24 hours")):
        indicators.append(_indicator(
            "Urgency or threat language", "medium",
            "The message pressures you to act quickly.", "urgency"))
    if any(w in text for w in ("password", "verify your", "otp", "pin code")):
        indicators.append(_indicator(
            "Credential request", "high",
            "The message asks for login or verification details.",
            "credential_payment"))
    if any(w in text for w in ("gift card", "wire transfer", "bank account")):
        indicators.append(_indicator(
            "Payment or financial request", "high",
            "The message mentions money transfers or bank details.",
            "credential_payment"))
    return {
        "indicators": indicators,
        "extracted_urls": URL_RE.findall(content),
        "sanitized_excerpt": content[:200],
    }


# ---- Member 3 contract: analyzers/risk_engine.py --------------------------
def calculate_risk(
    indicators: List[dict],
    reputation: Optional[Dict],
    analysis_complete: bool = True,
) -> dict:
    score = min(100, sum(POINTS.get(i["severity"], 5) for i in indicators))
    if reputation and reputation.get("status") == "malicious":
        score = max(score, 80)
    unavailable = not reputation or reputation.get("status") == "unavailable"
    if not analysis_complete or (not indicators and unavailable):
        level, status = "INCONCLUSIVE", "partial"
    else:
        level = "HIGH" if score >= 60 else "SUSPICIOUS" if score >= 30 else "LOW"
        status = "completed"
    return {
        "risk_score": score,
        "risk_level": level,
        "status": status,
        "indicators": indicators,
    }


# ---- Member 3 contract: services/ai_explainer.py --------------------------
async def generate_explanation(
    scan_type: str,
    risk_score: int,
    risk_level: str,
    indicators: List[dict],
    reputation: Optional[Dict],
    excerpt: Optional[str] = None,
) -> dict:
    if indicators:
        names = ", ".join(i["name"] for i in indicators)
        text = f"Risk level {risk_level} ({risk_score}/100). Findings: {names}."
    else:
        text = f"Risk level {risk_level} ({risk_score}/100). No indicators found."
    return {
        "explanation": text,
        "recommendations": [
            "Do not enter personal information.",
            "Do not click links or download files from this source.",
        ],
        "ai_used": False,
    }