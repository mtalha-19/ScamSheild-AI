"""POST /api/scan/message"""
from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from backend.app.dependencies import get_db, rate_limit
from backend.app.schemas import ErrorResponse, MessageScanRequest, ScanResponse
from backend.app.services import scan_service

router = APIRouter(prefix="/api/scan", tags=["Scanners"])


@router.post(
    "/message",
    response_model=ScanResponse,
    summary="Analyze a suspicious email, SMS or chat message",
    responses={422: {"model": ErrorResponse}, 429: {"model": ErrorResponse}},
)
async def scan_message_endpoint(
    payload: MessageScanRequest,
    db: Session = Depends(get_db),
    _: None = Depends(rate_limit),
) -> ScanResponse:
    result = await scan_service.scan_message(payload.content, payload.language)
    scan = scan_service.save_scan(db, result)
    return scan_service.scan_to_response(scan)