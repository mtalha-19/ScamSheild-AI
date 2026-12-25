# ScamShield AI - API and Module Contract (v1.0)

This file is the single source of truth. If code and this file disagree,
fix the code or open a Pull Request that changes this file and tag all members.
Owner: Member 1. Changes need approval from all four members.

## 1. Conventions
- Base URL (local): http://127.0.0.1:8000
- JSON only. All field names use snake_case.
- risk_level is one of: LOW, SUSPICIOUS, HIGH, INCONCLUSIVE
- severity is one of: low, medium, high
- status is one of: completed, partial
- Reputation status is one of: malicious, suspicious, no_threat_found,
  unavailable, not_checked  (there is deliberately NO "safe" value)
- Timestamps are ISO-8601 in UTC.

## 2. Endpoints
| Method | Path               | Purpose                         |
|--------|--------------------|---------------------------------|
| POST   | /api/scan/url      | Analyze a URL string            |
| POST   | /api/scan/message  | Analyze email/SMS/chat text     |
| GET    | /api/history       | Recent scans (?limit=1..100)    |
| GET    | /api/dashboard     | Aggregate statistics            |
| GET    | /api/health        | Liveness check                  |

### POST /api/scan/url
Request:  {"url": "https://example.com/login"}
Rules: trimmed, 1..2048 characters, no spaces or control characters.

### POST /api/scan/message
Request:  {"content": "Your bank account is suspended...", "language": "en"}
Rules: content trimmed, 1..5000 characters. language: 2 letters, default "en".

### Scan response (both scan endpoints, HTTP 200)
{
  "scan_id": 1,
  "scan_type": "url",
  "risk_score": 75,
  "risk_level": "HIGH",
  "status": "completed",
  "indicators": [
    {"name": "...", "severity": "high", "description": "...", "category": "url_characteristics"}
  ],
  "reputation": {"provider": "VirusTotal", "status": "unavailable",
                 "malicious_count": null, "detail": null},
  "explanation": "...",
  "recommendations": ["..."],
  "ai_used": false,
  "input_summary": "https://example.com/login",
  "created_at": "2026-11-30T09:15:00Z"
}
Message scans use the same structure. reputation.status is "not_checked"
when the message contains no links.

### GET /api/history
{"total": 12, "items": [{"scan_id": 12, "scan_type": "url",
  "input_summary": "...", "risk_score": 75, "risk_level": "HIGH",
  "status": "completed", "created_at": "..."}]}

### GET /api/dashboard
{"total_scans": 12, "high_risk": 3, "suspicious": 4, "low_risk": 4,
 "inconclusive": 1, "url_scans": 7, "message_scans": 5}

### GET /api/health
{"status": "online", "application": "ScamShield AI"}

## 3. Errors
Every error has this shape (the user's input is never echoed back):
{"error": {"code": "validation_error", "message": "...", "details": [{"field": "url", "message": "..."}]}}

| HTTP | code             | When                                         |
|------|------------------|----------------------------------------------|
| 422  | validation_error | Missing/empty/too long/malformed request     |
| 422  | invalid_url      | Analyzer says the URL has no usable domain   |
| 404  | not_found        | Unknown path                                 |
| 405  | method_not_allowed | Wrong HTTP method                          |
| 429  | rate_limited     | Too many scans (see Retry-After header)      |
| 500  | internal_error   | Unexpected server error (no details leaked)  |

A failed analyzer, reputation service or AI provider is NOT an HTTP error.
The scan still returns 200 with status "partial" and/or risk_level
"INCONCLUSIVE".

## 4. Indicator dictionary (used by every module)
{"name": str, "severity": "low|medium|high", "description": str, "category": str}
category values: url_characteristics, reputation, credential_payment,
urgency, impersonation, obfuscation, other

## 5. Python module contract
Member 2 - backend/app/analyzers/url_analyzer.py
    def analyze_url(url: str) -> dict
    -> {"valid": bool, "normalized_url": str, "domain": str | None,
        "indicators": [indicator, ...], "error": str | None}
    Pure string analysis. MUST NOT open the URL. MUST NOT raise for bad input
    (return valid=False with an error message instead).

Member 2 - backend/app/services/threat_intel.py
    async def check_url_reputation(url: str) -> dict
    -> {"provider": str, "status": <reputation status>,
        "malicious_count": int | None, "detail": str | None}
    MUST NOT raise. Timeouts and API failures return status "unavailable".
    "no_threat_found" means only "no matching record", never "safe".

Member 3 - backend/app/analyzers/message_analyzer.py
    def analyze_message(content: str, language: str = "en") -> dict
    -> {"indicators": [indicator, ...], "extracted_urls": [str, ...],
        "sanitized_excerpt": str}

Member 3 - backend/app/analyzers/risk_engine.py
    def calculate_risk(indicators: list[dict], reputation: dict | None,
                       analysis_complete: bool = True) -> dict
    -> {"risk_score": int 0..100, "risk_level": str,
        "status": "completed" | "partial", "indicators": [indicator, ...]}

Member 3 - backend/app/services/ai_explainer.py
    async def generate_explanation(scan_type: str, risk_score: int,
        risk_level: str, indicators: list[dict], reputation: dict | None,
        excerpt: str | None = None) -> dict
    -> {"explanation": str, "recommendations": [str, ...], "ai_used": bool}
    MUST NOT raise. Falls back to a deterministic explanation.

## 6. Settings every member may read (via get_settings())
virustotal_api_key, urlhaus_enabled, urlhaus_auth_key, cache_ttl_seconds,
external_timeout_seconds, llm_provider, llm_api_key, llm_model, llm_base_url,
llm_timeout_seconds, max_embedded_urls. Need a new setting? Ask Member 1.