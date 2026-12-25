"""Shared FastAPI dependencies: database session and rate limiting."""
import threading
import time
from collections import defaultdict, deque
from typing import Deque, Dict, Iterator

from fastapi import HTTPException, Request
from sqlalchemy.orm import Session

from backend.app.config import get_settings
from backend.app.database import SessionLocal


def get_db() -> Iterator[Session]:
    """Give each request its own database session and always close it."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


class SlidingWindowLimiter:
    """Tiny in-memory limiter. Fine for one server process (the MVP)."""

    def __init__(self) -> None:
        self._hits: Dict[str, Deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def allow(self, key: str, limit: int, window: float = 60.0) -> float:
        """Return 0.0 if allowed, otherwise seconds until the next slot."""
        now = time.monotonic()
        with self._lock:
            hits = self._hits[key]
            while hits and now - hits[0] > window:
                hits.popleft()
            if len(hits) >= limit:
                return max(1.0, window - (now - hits[0]))
            hits.append(now)
            return 0.0

    def reset(self) -> None:
        with self._lock:
            self._hits.clear()


limiter = SlidingWindowLimiter()


def rate_limit(request: Request) -> None:
    """Dependency: reject clients that scan too often."""
    limit = get_settings().rate_limit_per_minute
    if limit <= 0:
        return
    forwarded = request.headers.get("x-forwarded-for", "")
    if forwarded:
        client = forwarded.split(",")[0].strip()
    else:
        client = request.client.host if request.client else "unknown"
    wait = limiter.allow(client, limit)
    if wait > 0:
        raise HTTPException(
            status_code=429,
            detail="Too many scans. Please wait a moment and try again.",
            headers={"Retry-After": str(int(wait) + 1)},
        )