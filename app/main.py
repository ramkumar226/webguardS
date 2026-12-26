"""FastAPI application factory, security headers middleware, and base routes."""

from __future__ import annotations

import logging
import time
import uuid
from collections.abc import Callable, Collection
from pathlib import Path

from fastapi import Depends, FastAPI, Request, Response
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from jinja2 import Environment, FileSystemLoader, select_autoescape

from app.audit import AuditLogger
from app.config import Settings
from app.db import create_db_engine, create_session_factory, init_db
from app.routes.auth import router as auth_router
from app.routes.deps import get_current_auth
from app.security.ratelimit import LoginRateLimiter, SlidingWindowRateLimiter

logger = logging.getLogger("webguard")

_APP_DIR = Path(__file__).resolve().parent
_TEMPLATES_DIR = _APP_DIR / "templates"
_STATIC_DIR = _APP_DIR / "static"

_CSP_POLICY = (
    "default-src 'self'; "
    "script-src 'none'; "
    "style-src 'self'; "
    "img-src 'self' data:; "
    "form-action 'self'; "
    "frame-ancestors 'none'; "
    "base-uri 'self'; "
    "object-src 'none'"
)


def create_app(
    settings: Settings,
    *,
    allowed_origins: Collection[str] | None = None,
    audit_logger: AuditLogger | None = None,
    login_limiter: LoginRateLimiter | None = None,
    register_limiter: SlidingWindowRateLimiter | None = None,
    clock: Callable[[], float] = time.monotonic,
) -> FastAPI:
    """Create and configure a hardened FastAPI instance."""
    is_prod = settings.app_env == "production"
    app = FastAPI(
        title="WebGuard",
        docs_url=None if is_prod else "/docs",
        redoc_url=None if is_prod else "/redoc",
        openapi_url=None if is_prod else "/openapi.json",
    )

    engine = create_db_engine(settings.database_url)
    init_db(engine)
    session_factory = create_session_factory(engine)

    jinja_env = Environment(
        loader=FileSystemLoader(str(_TEMPLATES_DIR)),
        autoescape=select_autoescape(enabled_extensions=("html", "htm", "xml"), default=True),
    )

    app.state.settings = settings
    app.state.engine = engine
    app.state.session_factory = session_factory
    app.state.templates = Jinja2Templates(env=jinja_env)
    app.state.allowed_origins = set(allowed_origins or ())
    app.state.audit_logger = audit_logger or AuditLogger(log_path=settings.audit_log_path)
    app.state.login_limiter = login_limiter or LoginRateLimiter(
        per_ip_limit=settings.login_rate_limit_per_minute,
        per_username_limit=settings.login_rate_limit_per_minute,
        window_seconds=60.0,
        clock=clock,
    )
    app.state.register_limiter = register_limiter or SlidingWindowRateLimiter(
        max_requests=settings.login_rate_limit_per_minute,
        window_seconds=60.0,
        clock=clock,
    )

    app.mount("/static", StaticFiles(directory=str(_STATIC_DIR)), name="static")

    @app.middleware("http")
    async def security_headers_middleware(request: Request, call_next: Callable) -> Response:
        request.state.request_id = uuid.uuid4().hex
        response = await call_next(request)
        response.headers["Content-Security-Policy"] = _CSP_POLICY
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "same-origin"
        response.headers["Permissions-Policy"] = "geolocation=(), camera=(), microphone=()"
        response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
        if settings.session_cookie_secure:
            response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        if not request.url.path.startswith("/static/"):
            response.headers["Cache-Control"] = "no-store"
        return response

    @app.exception_handler(Exception)
    async def unhandled_exception_handler(request: Request, exc: Exception) -> Response:
        logger.exception("Unhandled error for %s", request.url.path)
        return app.state.templates.TemplateResponse(
            request=request,
            name="error.html",
            context={
                "status_code": 500,
                "message": "An unexpected error occurred.",
                "user": None,
                "csrf_token": "",
            },
            status_code=500,
        )

    @app.get("/healthz")
    def healthz() -> JSONResponse:
        return JSONResponse({"status": "ok"})

    @app.get("/", response_class=HTMLResponse)
    def home(
        request: Request,
        auth: tuple = Depends(get_current_auth),
    ) -> Response:
        session_row, user = auth
        if session_row is None or user is None:
            return RedirectResponse(url="/login", status_code=303)
        return app.state.templates.TemplateResponse(
            request=request,
            name="home.html",
            context={
                "user": user,
                "csrf_token": session_row.csrf_token,
            },
        )

    app.include_router(auth_router)
    return app
