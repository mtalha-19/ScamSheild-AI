"""Pydantic schemas: the single source of truth for the API contract."""
from datetime import datetime
from typing import List, Literal, Optional

from pydantic import BaseModel, Field, field_validator

from backend.app.config import get_settings

Severity = Literal["low", "medium", "high"]
RiskLevel = Literal["LOW", "SUSPICIOUS", "HIGH", "INCONCLUSIVE"]
ScanStatus = Literal["completed", "partial"]
ReputationStatus = Literal[
    "malicious", "suspicious", "no_threat_found", "unavailable", "not_checked"
]
ScanType = Literal["url", "message"]


# ----------------------------- requests -----------------------------
class UrlScanRequest(BaseModel):
    url: str = Field(..., description="The suspicious URL to analyze.")

    @field_validator("url")
    @classmethod
    def validate_url(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("URL must not be empty.")
        if len(value) > get_settings().max_url_length:
            raise ValueError("URL is too long.")
        if any(ch.isspace() or ord(ch) < 32 for ch in value):
            raise ValueError("URL must not contain spaces or control characters.")
        return value


class MessageScanRequest(BaseModel):
    content: str = Field(..., description="The suspicious email/SMS/chat text.")
    language: str = Field("en", pattern=r"^[a-z]{2}(-[A-Za-z]{2})?$")

    @field_validator("content")
    @classmethod
    def validate_content(cls, value: str) -> str:
        value = value.replace("\x00", "").strip()
        if not value:
            raise ValueError("Message content must not be empty.")
        if len(value) > get_settings().max_message_length:
            raise ValueError("Message content is too long.")
        return value


# ----------------------------- responses ----------------------------
class Indicator(BaseModel):
    name: str
    severity: Severity
    description: str
    category: str = "other"


class Reputation(BaseModel):
    provider: str
    status: ReputationStatus
    malicious_count: Optional[int] = None
    detail: Optional[str] = None


class ScanResponse(BaseModel):
    scan_id: int
    scan_type: ScanType
    risk_score: int = Field(..., ge=0, le=100)
    risk_level: RiskLevel
    status: ScanStatus
    indicators: List[Indicator]
    reputation: Reputation
    explanation: str
    recommendations: List[str]
    ai_used: bool
    input_summary: str
    created_at: datetime


class HistoryItem(BaseModel):
    scan_id: int
    scan_type: ScanType
    input_summary: str
    risk_score: int
    risk_level: RiskLevel
    status: ScanStatus
    created_at: datetime


class HistoryResponse(BaseModel):
    total: int
    items: List[HistoryItem]


class DashboardResponse(BaseModel):
    total_scans: int
    high_risk: int
    suspicious: int
    low_risk: int
    inconclusive: int
    url_scans: int
    message_scans: int


class HealthResponse(BaseModel):
    status: str
    application: str


class ErrorDetail(BaseModel):
    field: Optional[str] = None
    message: str


class ErrorBody(BaseModel):
    code: str
    message: str
    details: Optional[List[ErrorDetail]] = None


class ErrorResponse(BaseModel):
    error: ErrorBody