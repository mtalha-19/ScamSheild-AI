"""Risk engine (Member 3): turns evidence into a score and a level.
 
    calculate_risk(indicators, reputation, analysis_complete=True)
        -> {"risk_score", "risk_level", "status", "indicators", "score_breakdown"}
 
Design rules
  * Transparent: a weighted, capped sum per evidence category (no hidden model),
    plus documented floors (confirmed reputation, one high-severity signal,
    high-severity signals in two categories, three converging indicators).
  * No double counting: identical indicators are merged, and each category can
    contribute at most its own weight.
  * The AI never touches this score.
  * Failure is never reported as safety: missing evidence gives INCONCLUSIVE.
The score is a heuristic ranking from 0 to 100, NOT a probability.
"""
from typing import Dict, List, Optional
 
CATEGORY_WEIGHTS = {
    "url_characteristics": 20,
    "credential_payment": 15,
    "urgency": 10,
    "impersonation": 10,
    "obfuscation": 5,
}
REPUTATION_WEIGHTS = {"malicious": 40, "suspicious": 20}
REPUTATION_FLOORS = {"malicious": 70, "suspicious": 30}
SEVERITY_FACTOR = {"high": 1.0, "medium": 0.6, "low": 0.3}
SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2}
EXTRA_FACTOR = 0.25          # each additional distinct indicator in a category
SUSPICIOUS_FROM = 30
HIGH_FROM = 60
# A message without links can only earn the four text categories (max 40 of 100),
# so their sum is scaled up to the full 0-100 range. Transparent and documented.
TEXT_ONLY_MAX = 40
# Escalation floors for strong evidence that the weighted sum would understate.
HIGH_SEVERITY_FLOOR = 30      # any single high-severity indicator
MULTI_HIGH_FLOOR = 60         # high-severity indicators in two or more categories
CONVERGENT_FLOOR = 30         # 3+ distinct indicators, at least one medium or high
CONVERGENT_MIN_INDICATORS = 3
OTHER_CATEGORY_POINTS = {"high": 3, "medium": 2, "low": 1}   # "other" is minor, max 5
OTHER_CAP = 5
 
 
def _clean(indicators: Optional[List[dict]]) -> List[dict]:
    """Merge duplicates (same category and name), keep the highest severity."""
    merged: Dict[tuple, dict] = {}
    for item in indicators or []:
        if not isinstance(item, dict):
            continue
        sev = str(item.get("severity", "low")).lower()
        sev = sev if sev in SEVERITY_FACTOR else "low"
        entry = {"name": str(item.get("name", "Unnamed indicator")),
                 "severity": sev,
                 "description": str(item.get("description", "")),
                 "category": str(item.get("category", "other"))}
        key = (entry["category"], entry["name"].lower())
        old = merged.get(key)
        if old is None or SEVERITY_ORDER[sev] < SEVERITY_ORDER[old["severity"]]:
            merged[key] = entry
    return sorted(merged.values(),
                  key=lambda i: (SEVERITY_ORDER[i["severity"]], i["category"], i["name"]))
 
 
def level_for(score: int) -> str:
    if score >= HIGH_FROM:
        return "HIGH"
    if score >= SUSPICIOUS_FROM:
        return "SUSPICIOUS"
    return "LOW"
 
 
def calculate_risk(
    indicators: List[dict],
    reputation: Optional[Dict],
    analysis_complete: bool = True,
) -> dict:
    cleaned = _clean(indicators)
    breakdown: Dict[str, float] = {}
 
    for category, weight in CATEGORY_WEIGHTS.items():
        factors = sorted(
            (SEVERITY_FACTOR[i["severity"]] for i in cleaned if i["category"] == category),
            reverse=True)
        if factors:
            share = min(1.0, factors[0] + EXTRA_FACTOR * sum(factors[1:]))
            breakdown[category] = weight * share
 
    others = [OTHER_CATEGORY_POINTS[i["severity"]] for i in cleaned
              if i["category"] not in CATEGORY_WEIGHTS]
    if others:
        breakdown["other"] = float(min(OTHER_CAP, sum(others)))
 
    rep_status = (reputation or {}).get("status", "not_checked")
    if rep_status == "not_checked" and breakdown:
        # no link was checked: only wording evidence exists, so use the full scale
        factor = 100.0 / TEXT_ONLY_MAX
        breakdown = {k: v * factor for k, v in breakdown.items()}
    if rep_status in REPUTATION_WEIGHTS:
        breakdown["reputation"] = float(REPUTATION_WEIGHTS[rep_status])
 
    score = round(min(100.0, sum(breakdown.values())))
    if rep_status in REPUTATION_FLOORS:
        score = max(score, REPUTATION_FLOORS[rep_status])
    high_categories = {i["category"] for i in cleaned if i["severity"] == "high"}
    if high_categories:
        score = max(score, HIGH_SEVERITY_FLOOR)
    if len(high_categories) >= 2:
        score = max(score, MULTI_HIGH_FLOOR)
    serious = any(i["severity"] in ("medium", "high") for i in cleaned)
    if len(cleaned) >= CONVERGENT_MIN_INDICATORS and serious:
        score = max(score, CONVERGENT_FLOOR)
    score = max(0, min(100, int(score)))
 
    level = level_for(score)
    rep_unavailable = rep_status == "unavailable"
    if level != "HIGH" and (not analysis_complete or (rep_unavailable and score < SUSPICIOUS_FROM)):
        level = "INCONCLUSIVE"
    status = "partial" if (level == "INCONCLUSIVE" or not analysis_complete
                           or rep_unavailable) else "completed"
 
    return {
        "risk_score": score,
        "risk_level": level,
        "status": status,
        "indicators": cleaned,
        "score_breakdown": {k: round(v, 1) for k, v in breakdown.items()},
    }
