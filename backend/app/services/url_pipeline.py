from __future__ import annotations

from typing import Any

from backend.app.analyzers.url_analyzer import analyze_url
from backend.app.services.llm_explainer import generate_explanation
from backend.app.services.threat_intel import check_url_reputation


async def run_url_pipeline(url: str, include_llm: bool = True) -> dict[str, Any]:
    """Run deterministic URL analysis, threat intelligence lookup, and grounded explanation."""
    analysis = analyze_url(url)
    threat_intel = await check_url_reputation(url)

    signals: list[str] = []
    raw_indicators = analysis.get("indicators") if isinstance(analysis, dict) else None
    if isinstance(raw_indicators, list):
        for item in raw_indicators:
            if isinstance(item, dict) and item.get("name"):
                signals.append(str(item["name"]))
            elif isinstance(item, str) and item.strip():
                signals.append(item.strip())

    verdict = str(analysis.get("risk_level") or analysis.get("verdict") or "review")

    if include_llm:
        explanation = await generate_explanation(
            target=url,
            verdict=verdict,
            signals=signals,
            threat_intel=threat_intel,
        )
    else:
        explanation = {
            "provider": "disabled",
            "summary": f"Assessment for '{url}' ({verdict}) completed without LLM summary.",
            "signals_used": signals,
            "grounded_only": True,
        }

    return {
        "target": url,
        "analysis": analysis,
        "threat_intel": threat_intel,
        "explanation": explanation,
    }