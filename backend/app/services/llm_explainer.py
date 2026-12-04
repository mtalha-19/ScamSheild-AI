from __future__ import annotations

from typing import Any

import httpx

from backend.app.config import get_settings


def _build_deterministic_explanation(
    target: str,
    verdict: str,
    signals: list[str],
    threat_intel: dict[str, Any] | None = None,
    mode: str = "fallback",
) -> dict[str, Any]:
    cleaned_signals = [s.strip() for s in signals if isinstance(s, str) and s.strip()]
    ti_status = (threat_intel or {}).get("status", "unknown")
    ti_provider = (threat_intel or {}).get("provider", "none")

    if cleaned_signals:
        signals_text = ", ".join(cleaned_signals)
        summary = (
            f"Assessment for '{target}' ({verdict}): detected signals include {signals_text}. "
            f"Threat intelligence status is '{ti_status}' ({ti_provider})."
        )
    else:
        summary = (
            f"Assessment for '{target}' ({verdict}): no explicit risk indicators were provided. "
            f"Threat intelligence status is '{ti_status}' ({ti_provider})."
        )

    return {
        "provider": mode,
        "summary": summary,
        "signals_used": cleaned_signals,
        "grounded_only": True,
    }


async def generate_explanation(
    target: str,
    verdict: str = "review",
    signals: list[str] | None = None,
    threat_intel: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Generate a grounded explanation without leaking secrets or raising on errors."""
    signal_list = signals or []
    settings = get_settings()

    provider = (settings.llm_provider or "").strip().lower()
    api_key = (settings.llm_api_key or "").strip()
    base_url = (settings.llm_base_url or "").strip().rstrip("/")
    model = (settings.llm_model or "").strip()
    timeout = float(settings.llm_timeout_seconds or 15.0)

    if settings.use_stubs or not provider or provider == "none" or not api_key or not base_url or not model:
        return _build_deterministic_explanation(
            target=target,
            verdict=verdict,
            signals=signal_list,
            threat_intel=threat_intel,
            mode="fallback",
        )

    payload = {
        "model": model,
        "messages": [
            {
                "role": "system",
                "content": (
                    "You are a security explanation assistant. Use ONLY the provided signals "
                    "and threat intelligence status. Do not invent facts or claim safety."
                ),
            },
            {
                "role": "user",
                "content": (
                    f"Target: {target}\n"
                    f"Verdict: {verdict}\n"
                    f"Signals: {', '.join(signal_list) if signal_list else 'none'}\n"
                    f"Threat intel: {threat_intel or {'status': 'unknown'}}"
                ),
            },
        ],
        "temperature": 0.2,
    }

    headers = {
        "Authorization": f"Bearer {api_key}",
        "Content-Type": "application/json",
    }

    try:
        async with httpx.AsyncClient(timeout=timeout) as client:
            resp = await client.post(f"{base_url}/chat/completions", json=payload, headers=headers)
            resp.raise_for_status()
            data = resp.json()

        choices = data.get("choices") or []
        content = ""
        if choices and isinstance(choices[0], dict):
            msg = choices[0].get("message") or {}
            content = (msg.get("content") or "").strip()

        if not content:
            return _build_deterministic_explanation(
                target=target,
                verdict=verdict,
                signals=signal_list,
                threat_intel=threat_intel,
                mode="fallback",
            )

        return {
            "provider": provider,
            "summary": content,
            "signals_used": [s.strip() for s in signal_list if isinstance(s, str) and s.strip()],
            "grounded_only": True,
        }
    except Exception:
        return _build_deterministic_explanation(
            target=target,
            verdict=verdict,
            signals=signal_list,
            threat_intel=threat_intel,
            mode="fallback",
        )
