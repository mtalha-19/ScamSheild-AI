"""Database tables.

Privacy by default: we store derived findings and a short summary, never the
original message text (unless STORE_MESSAGE_CONTENT=true is set).
"""
from datetime import datetime, timezone
from typing import Optional

from sqlalchemy import Boolean, DateTime, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from backend.app.database import Base


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Scan(Base):
    __tablename__ = "scans"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    scan_type: Mapped[str] = mapped_column(String(10), index=True)  # url | message
    input_summary: Mapped[str] = mapped_column(String(300))
    input_hash: Mapped[Optional[str]] = mapped_column(String(16), nullable=True)
    input_length: Mapped[int] = mapped_column(Integer, default=0)

    risk_score: Mapped[int] = mapped_column(Integer)
    risk_level: Mapped[str] = mapped_column(String(20), index=True)
    status: Mapped[str] = mapped_column(String(20), default="completed")

    indicators_json: Mapped[str] = mapped_column(Text, default="[]")
    reputation_json: Mapped[str] = mapped_column(Text, default="{}")
    explanation: Mapped[str] = mapped_column(Text, default="")
    recommendations_json: Mapped[str] = mapped_column(Text, default="[]")
    ai_used: Mapped[bool] = mapped_column(Boolean, default=False)

    created_at: Mapped[datetime] = mapped_column(
        DateTime, default=_utcnow, index=True
    )