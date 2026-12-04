from __future__ import annotations

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from backend.app.services.url_pipeline import run_url_pipeline

router = APIRouter(prefix="/api/url", tags=["url-scan"])


class UrlScanRequest(BaseModel):
    url: str = Field(..., min_length=1, description="Target URL to analyze")
    include_llm: bool = Field(default=True, description="Include grounded AI explanation")


@router.post("/scan")
async def scan_url(payload: UrlScanRequest) -> dict:
    cleaned_url = payload.url.strip()
    if not cleaned_url:
        raise HTTPException(status_code=400, detail="URL must not be empty.")

    try:
        return await run_url_pipeline(url=cleaned_url, include_llm=payload.include_llm)
    except Exception as exc:
        raise HTTPException(status_code=500, detail="URL scan pipeline failed.") from exc
