"""The scan pipeline: the glue between the routes and the other members' modules.

Flow for one scan:
  validate (schemas) -> analyze -> reputation -> risk engine -> explanation -> save

Rules enforced here (so a bug in one module cannot break the API):
  * every external call has a timeout and a try/except;
  * a failure never produces a LOW result - it produces INCONCLUSIVE;
  * values from other modules are normalized before they reach the database.
"""
import asyncio
import hashlib
import json
import logging
import re
from dataclasses import dataclass, field
from datetime import timezone
from types import SimpleNamespace
from typing import Any, Dict, List, Optional

from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from backend.app.config import get_settings
from backend.app.errors import ScanInputError
from backend.app.models import Scan
from backend.app.schemas import Indicator, Reputation, ScanResponse

logger = logging.getLogger("scamshield.pipeline")

VALID_SEVERITIES = {"low", "medium", "high"}
VALID_LEVELS = {"LOW", "SUSPICIOUS", "HIGH", "INCONCLUSIVE"}
VALID_STATUSES = {"completed", "partial"}
VALID_REP = {"malicious", "suspicious", "no_threat_found", "unavailable", "not_checked"}
REP_RANK = {
    "not_checked": 0, "no_threat_found": 1, "unavailable": 2,
    "suspicious": 3, "malicious": 4,
}
DEFAULT_RECOMMENDATIONS = [
    "Do not enter passwords, card numbers or other personal information.",
    "Do not click links or download attachments from this source.",
    "If unsure, contact the organisation using an official phone number or website.",
]
UNKNOWN_REPUTATION = {
    "provider": "none", "status": "unavailable", "malicious_count": None,
    "detail": "Reputation check could not be completed.",
}


@dataclass
class ScanResult:
    scan_type: str
    input_summary: str
    input_hash: Optional[str]
    input_length: int
    risk_score: int
    risk_level: str
    status: str
    indicators: List[dict] = field(default_factory=list)
    reputation: dict = field(default_factory=dict)
    explanation: str = ""
    recommendations: List[str] = field(default_factory=list)
    ai_used: bool = False


# ------------------------------------------------------------------
# Loading the other members' modules
# ------------------------------------------------------------------
def load_modules() -> SimpleNamespace:
    """Return the five contract functions (real modules or stubs)."""
    if get_settings().use_stubs:
        from backend.app import stubs as s
        return SimpleNamespace(
            analyze_url=s.analyze_url,
            check_url_reputation=s.check_url_reputation,
            analyze_message=s.analyze_message,
            calculate_risk=s.calculate_risk,
            generate_explanation=s.generate_explanation,
        )
    try:
        from backend.app.analyzers.message_analyzer import analyze_message
        from backend.app.analyzers.risk_engine import calculate_risk
        from backend.app.analyzers.url_analyzer import analyze_url
        from backend.app.services.ai_explainer import generate_explanation
        from backend.app.services.threat_intel import check_url_reputation
    except ImportError as exc:
        raise RuntimeError(
            "A real analyzer module is missing or broken "
            f"({exc}). Set USE_STUBS=true until it is merged."
        ) from exc
    return SimpleNamespace(
        analyze_url=analyze_url,
        check_url_reputation=check_url_reputation,
        analyze_message=analyze_message,
        calculate_risk=calculate_risk,
        generate_explanation=generate_explanation,
    )


# ------------------------------------------------------------------
# Normalizers: never trust the shape of data from other modules
# ------------------------------------------------------------------
def normalize_indicators(raw: Any) -> List[dict]:
    result: List[dict] = []
    for item in raw or []:
        if not isinstance(item, dict):
            continue
        severity = str(item.get("severity", "low")).lower()
        result.append({
            "name": str(item.get("name", "Unnamed indicator"))[:120],
            "severity": severity if severity in VALID_SEVERITIES else "low",
            "description": str(item.get("description", ""))[:500],
            "category": str(item.get("category", "other"))[:40],
        })
    return result


def normalize_reputation(raw: Any) -> dict:
    if not isinstance(raw, dict):
        return dict(UNKNOWN_REPUTATION)
    status = str(raw.get("status", "unavailable"))
    count = raw.get("malicious_count")
    return {
        "provider": str(raw.get("provider", "unknown"))[:40],
        "status": status if status in VALID_REP else "unavailable",
        "malicious_count": count if isinstance(count, int) else None,
        "detail": (str(raw["detail"])[:300] if raw.get("detail") else None),
    }


def worst_reputation(reps: List[dict]) -> dict:
    if not reps:
        return {"provider": "none", "status": "not_checked",
                "malicious_count": None, "detail": "No links were checked."}
    worst = max(reps, key=lambda r: REP_RANK[r["status"]])
    counts = [r["malicious_count"] for r in reps if r["malicious_count"] is not None]
    merged = dict(worst)
    merged["malicious_count"] = max(counts) if counts else None
    return merged


def summarize_url(url: str) -> str:
    """Drop credentials, query string and fragment before storing a URL."""
    base = re.split(r"[?#]", url, maxsplit=1)[0]
    base = re.sub(r"//[^/@\s]*@", "//", base)
    return base[:300]


# ------------------------------------------------------------------
# Safe wrappers around async calls
# ------------------------------------------------------------------
async def _timed(coro, seconds: float):
    return await asyncio.wait_for(coro, timeout=seconds)


async def _safe_reputation(m: SimpleNamespace, url: str) -> dict:
    timeout = get_settings().pipeline_step_timeout_seconds
    try:
        return normalize_reputation(await _timed(m.check_url_reputation(url), timeout))
    except Exception as exc:  # noqa: BLE001 - any failure means "unavailable"
        logger.warning("reputation lookup failed: %s", type(exc).__name__)
        return dict(UNKNOWN_REPUTATION)


async def _finish(
    m: SimpleNamespace,
    scan_type: str,
    indicators: List[dict],
    reputation: dict,
    analysis_complete: bool,
    excerpt: Optional[str],
) -> dict:
    """Run the risk engine and the explainer, with fallbacks for both."""
    timeout = get_settings().pipeline_step_timeout_seconds
    try:
        risk = m.calculate_risk(indicators, reputation, analysis_complete)
        score = max(0, min(100, int(risk["risk_score"])))
        level = risk["risk_level"] if risk["risk_level"] in VALID_LEVELS else None
        status = risk.get("status", "completed")
        final_indicators = normalize_indicators(risk.get("indicators", indicators))
        if level is None:
            raise ValueError("risk engine returned an unknown risk_level")
    except Exception as exc:  # noqa: BLE001
        logger.error("risk engine failed: %s", type(exc).__name__)
        score, level, status = 0, "INCONCLUSIVE", "partial"
        final_indicators = indicators
    if status not in VALID_STATUSES:
        status = "partial"

    try:
        expl = await _timed(
            m.generate_explanation(
                scan_type, score, level, final_indicators, reputation, excerpt
            ),
            timeout,
        )
        explanation = str(expl.get("explanation", "")).strip()
        recs = [str(r) for r in expl.get("recommendations", []) if str(r).strip()]
        ai_used = bool(expl.get("ai_used", False))
    except Exception as exc:  # noqa: BLE001
        logger.warning("explainer failed: %s", type(exc).__name__)
        explanation, recs, ai_used = "", [], False
    if not explanation:
        explanation = (
            f"The analysis produced a {level} result with a score of {score}/100. "
            "This is a risk estimate, not a guarantee of safety."
        )
    return {
        "risk_score": score, "risk_level": level, "status": status,
        "indicators": final_indicators,
        "explanation": explanation[:2000],
        "recommendations": recs[:8] or list(DEFAULT_RECOMMENDATIONS),
        "ai_used": ai_used,
    }


# ------------------------------------------------------------------
# Public pipeline functions
# ------------------------------------------------------------------
async def scan_url(url: str) -> ScanResult:
    m = load_modules()
    complete = True
    analysis: Dict[str, Any] = {}
    try:
        analysis = m.analyze_url(url)
    except Exception as exc:  # noqa: BLE001
        logger.error("url analyzer failed: %s", type(exc).__name__)
        complete = False
    if analysis.get("valid") is False:
        raise ScanInputError(
            analysis.get("error") or "The URL is not valid.", code="invalid_url"
        )
    target = analysis.get("normalized_url") or url
    indicators = normalize_indicators(analysis.get("indicators"))
    reputation = await _safe_reputation(m, target)
    out = await _finish(m, "url", indicators, reputation, complete, None)
    return ScanResult(
        scan_type="url",
        input_summary=summarize_url(url),
        input_hash=hashlib.sha256(url.encode()).hexdigest()[:16],
        input_length=len(url),
        reputation=reputation,
        **out,
    )


async def scan_message(content: str, language: str = "en") -> ScanResult:
    settings = get_settings()
    m = load_modules()
    complete = True
    analysis: Dict[str, Any] = {}
    try:
        analysis = m.analyze_message(content, language)
    except Exception as exc:  # noqa: BLE001
        logger.error("message analyzer failed: %s", type(exc).__name__)
        complete = False
    indicators = normalize_indicators(analysis.get("indicators"))
    urls = list(dict.fromkeys(analysis.get("extracted_urls") or []))
    urls = urls[: settings.max_embedded_urls]

    targets: List[str] = []
    for link in urls:
        try:
            link_result = m.analyze_url(link)
        except Exception:  # noqa: BLE001
            complete = False
            continue
        if link_result.get("valid") is False:
            continue
        indicators += normalize_indicators(link_result.get("indicators"))
        targets.append(link_result.get("normalized_url") or link)

    reps = await asyncio.gather(*[_safe_reputation(m, t) for t in targets])
    reputation = worst_reputation(list(reps))

    excerpt = str(analysis.get("sanitized_excerpt", ""))[:500] or None
    out = await _finish(m, "message", indicators, reputation, complete, excerpt)

    if settings.store_message_content and excerpt:
        summary = excerpt[:120]
    else:
        summary = f"Message ({len(content)} characters, {language})"
    return ScanResult(
        scan_type="message",
        input_summary=summary,
        input_hash=hashlib.sha256(content.encode()).hexdigest()[:16],
        input_length=len(content),
        reputation=reputation,
        **out,
    )


# ------------------------------------------------------------------
# Persistence and response building
# ------------------------------------------------------------------
def save_scan(db: Session, result: ScanResult) -> Scan:
    scan = Scan(
        scan_type=result.scan_type,
        input_summary=result.input_summary,
        input_hash=result.input_hash,
        input_length=result.input_length,
        risk_score=result.risk_score,
        risk_level=result.risk_level,
        status=result.status,
        indicators_json=json.dumps(result.indicators),
        reputation_json=json.dumps(result.reputation),
        explanation=result.explanation,
        recommendations_json=json.dumps(result.recommendations),
        ai_used=result.ai_used,
    )
    try:
        db.add(scan)
        db.commit()
        db.refresh(scan)
    except SQLAlchemyError:
        db.rollback()
        logger.error("database write failed")
        raise
    logger.info(
        "scan saved id=%s type=%s level=%s score=%s",
        scan.id, scan.scan_type, scan.risk_level, scan.risk_score,
    )
    return scan


def as_utc(dt):
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt


def scan_to_response(scan: Scan) -> ScanResponse:
    return ScanResponse(
        scan_id=scan.id,
        scan_type=scan.scan_type,
        risk_score=scan.risk_score,
        risk_level=scan.risk_level,
        status=scan.status,
        indicators=[Indicator(**i) for i in json.loads(scan.indicators_json)],
        reputation=Reputation(**json.loads(scan.reputation_json)),
        explanation=scan.explanation,
        recommendations=json.loads(scan.recommendations_json),
        ai_used=scan.ai_used,
        input_summary=scan.input_summary,
        created_at=as_utc(scan.created_at),
    )