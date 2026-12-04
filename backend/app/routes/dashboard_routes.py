"""GET /api/history and GET /api/dashboard"""
from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from backend.app.config import get_settings
from backend.app.dependencies import get_db
from backend.app.models import Scan
from backend.app.schemas import DashboardResponse, HistoryItem, HistoryResponse
from backend.app.services.scan_service import as_utc

router = APIRouter(prefix="/api", tags=["History and dashboard"])


@router.get("/history", response_model=HistoryResponse, summary="Recent scans")
def get_history(
    limit: int = Query(20, ge=1, le=100, description="How many scans to return"),
    db: Session = Depends(get_db),
) -> HistoryResponse:
    limit = min(limit, get_settings().history_max_limit)
    total = db.scalar(select(func.count(Scan.id))) or 0
    rows = db.scalars(select(Scan).order_by(Scan.id.desc()).limit(limit)).all()
    items = [
        HistoryItem(
            scan_id=r.id,
            scan_type=r.scan_type,
            input_summary=r.input_summary,
            risk_score=r.risk_score,
            risk_level=r.risk_level,
            status=r.status,
            created_at=as_utc(r.created_at),
        )
        for r in rows
    ]
    return HistoryResponse(total=total, items=items)


@router.get("/dashboard", response_model=DashboardResponse, summary="Statistics")
def get_dashboard(db: Session = Depends(get_db)) -> DashboardResponse:
    level_rows = db.execute(
        select(Scan.risk_level, func.count()).group_by(Scan.risk_level)
    ).all()
    type_rows = db.execute(
        select(Scan.scan_type, func.count()).group_by(Scan.scan_type)
    ).all()
    by_level = dict(level_rows)
    by_type = dict(type_rows)
    return DashboardResponse(
        total_scans=sum(by_level.values()),
        high_risk=by_level.get("HIGH", 0),
        suspicious=by_level.get("SUSPICIOUS", 0),
        low_risk=by_level.get("LOW", 0),
        inconclusive=by_level.get("INCONCLUSIVE", 0),
        url_scans=by_type.get("url", 0),
        message_scans=by_type.get("message", 0),
    )