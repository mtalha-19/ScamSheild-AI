"""ScamShield AI - application entry point.

Run from the project root:
    uvicorn backend.app.main:app --reload
"""
import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles

from backend.app.config import FRONTEND_DIR, get_settings
from backend.app.database import init_db
from backend.app.errors import register_exception_handlers
from backend.app.routes import dashboard_routes, message_routes, url_routes, url_scan
from backend.app.schemas import HealthResponse

settings = get_settings()
logging.basicConfig(
    level=getattr(logging, settings.log_level.upper(), logging.INFO),
    format="%(asctime)s %(levelname)s %(name)s: %(message)s",
)
logger = logging.getLogger("scamshield")


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    logger.info(
        "%s started (env=%s, stubs=%s)",
        settings.app_name, settings.environment, settings.use_stubs,
    )
    yield


app = FastAPI(
    title=settings.app_name,
    version="1.0.0",
    description=(
        "AI-powered scam detection. Results are risk estimates, "
        "not guarantees that a link or message is safe."
    ),
    lifespan=lifespan,
)

register_exception_handlers(app)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type"],
)


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    return response


app.include_router(url_routes.router)
app.include_router(message_routes.router)
app.include_router(dashboard_routes.router)
app.include_router(url_scan.router)  # extra: POST /api/url/scan (URL pipeline with optional LLM text)


@app.get("/api/health", response_model=HealthResponse, tags=["System"])
def health() -> HealthResponse:
    return HealthResponse(status="online", application=settings.app_name)


@app.get("/health", include_in_schema=False)
def health_alias() -> dict:
    """Short liveness alias kept from the early URL-scanner prototype."""
    return {"status": "ok"}


# The frontend is mounted LAST so that /api/* routes always win.
if FRONTEND_DIR.exists() and any(FRONTEND_DIR.glob("*.html")):
    app.mount("/", StaticFiles(directory=FRONTEND_DIR, html=True), name="frontend")
else:

    @app.get("/", include_in_schema=False)
    def root():
        return {"application": settings.app_name, "docs": "/docs"}
