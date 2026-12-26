"""Authentication routes: registration, login, and CSRF-protected logout."""

from __future__ import annotations

import hmac
import re
from pathlib import Path

from fastapi import APIRouter, Depends, Form, Request, Response
from fastapi.responses import HTMLResponse, RedirectResponse
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.audit import AuditLogger
from app.config import Settings
from app.models import User
from app.routes.deps import get_allowed_origins, get_client_ip, get_current_auth, get_db
from app.security.csrf import generate_csrf_token, validate_csrf_request, verify_origin
from app.security.passwords import (
    PasswordPolicyError,
    dummy_verify,
    hash_password,
    needs_rehash,
    validate_password_strength,
    verify_password,
)
from app.security.ratelimit import LoginRateLimiter, SlidingWindowRateLimiter
from app.security.sessions import (
    SESSION_COOKIE_NAME,
    cookie_kwargs,
    revoke_session,
    rotate_session,
)

router = APIRouter()

PRE_AUTH_CSRF_COOKIE = "webguard_pre_csrf"
PRE_AUTH_CSRF_MAX_AGE = 1800  # 30 minutes
INVALID_CREDENTIALS_MSG = "Invalid username or password."

_USERNAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{2,31}$")
_EMAIL_RE = re.compile(r"^[^@\s]{1,64}@[^@\s.]+\.[^@\s]{2,}$")


def _set_pre_auth_csrf_cookie(response: Response, settings: Settings, token: str) -> None:
    response.set_cookie(
        key=PRE_AUTH_CSRF_COOKIE,
        value=token,
        httponly=True,
        secure=settings.session_cookie_secure,
        samesite="lax",
        path="/",
        max_age=PRE_AUTH_CSRF_MAX_AGE,
    )


def _clear_cookie(response: Response, key: str, settings: Settings) -> None:
    response.delete_cookie(
        key=key,
        path="/",
        httponly=True,
        secure=settings.session_cookie_secure,
        samesite="lax",
    )


def _verify_pre_auth_csrf(request: Request, submitted_token: str) -> bool:
    cookie_token = request.cookies.get(PRE_AUTH_CSRF_COOKIE, "")
    if not cookie_token or not submitted_token or len(cookie_token) < 32:
        return False
    if not hmac.compare_digest(cookie_token.encode("utf-8"), submitted_token.encode("utf-8")):
        return False
    return verify_origin(
        request.headers.get("origin"),
        request.headers.get("referer"),
        get_allowed_origins(request),
    )


def _render_auth_page(
    request: Request,
    template_name: str,
    *,
    status_code: int = 200,
    error: str | None = None,
    username_value: str = "",
    email_value: str = "",
) -> HTMLResponse:
    settings: Settings = request.app.state.settings
    templates = request.app.state.templates
    csrf_token = generate_csrf_token()
    response = templates.TemplateResponse(
        request=request,
        name=template_name,
        context={
            "csrf_token": csrf_token,
            "error": error,
            "username_value": username_value,
            "email_value": email_value,
            "user": None,
        },
        status_code=status_code,
    )
    _set_pre_auth_csrf_cookie(response, settings, csrf_token)
    return response


@router.get("/register", response_class=HTMLResponse)
def register_page(
    request: Request,
    auth: tuple = Depends(get_current_auth),
) -> Response:
    _, user = auth
    if user is not None:
        return RedirectResponse(url="/", status_code=303)
    return _render_auth_page(request, "register.html")


@router.post("/register", response_class=HTMLResponse)
def register_submit(
    request: Request,
    username: str = Form(""),
    email: str = Form(""),
    password: str = Form(""),
    password_confirm: str = Form(""),
    csrf_token: str = Form(""),
    db: Session = Depends(get_db),
) -> Response:
    settings: Settings = request.app.state.settings
    audit: AuditLogger = request.app.state.audit_logger
    register_limiter: SlidingWindowRateLimiter = request.app.state.register_limiter
    client_ip = get_client_ip(request)

    if not _verify_pre_auth_csrf(request, csrf_token):
        audit.record("auth.csrf_failed", "denied", client_ip=client_ip, target="register")
        return _render_auth_page(
            request,
            "register.html",
            status_code=403,
            error="Invalid or expired form token. Please try again.",
        )

    rate = register_limiter.check(f"reg:{client_ip}")
    if not rate.allowed:
        audit.record("auth.register", "denied", client_ip=client_ip, target="register")
        response = _render_auth_page(
            request,
            "register.html",
            status_code=429,
            error="Too many registration attempts. Please try again later.",
        )
        response.headers["Retry-After"] = str(max(1, int(rate.retry_after_seconds) + 1))
        return response

    norm_username = username.strip().lower()
    norm_email = email.strip().lower()

    if not _USERNAME_RE.fullmatch(norm_username):
        return _render_auth_page(
            request,
            "register.html",
            status_code=400,
            error="Username must be 3-32 characters (letters, digits, '.', '_' or '-').",
            username_value=norm_username,
            email_value=norm_email,
        )
    if len(norm_email) > 254 or not _EMAIL_RE.fullmatch(norm_email):
        return _render_auth_page(
            request,
            "register.html",
            status_code=400,
            error="Please provide a valid email address.",
            username_value=norm_username,
            email_value=norm_email,
        )
    if password != password_confirm:
        return _render_auth_page(
            request,
            "register.html",
            status_code=400,
            error="Passwords do not match.",
            username_value=norm_username,
            email_value=norm_email,
        )
    try:
        validate_password_strength(password)
    except PasswordPolicyError as exc:
        return _render_auth_page(
            request,
            "register.html",
            status_code=400,
            error=str(exc),
            username_value=norm_username,
            email_value=norm_email,
        )

    existing = db.execute(
        select(User).where((User.username == norm_username) | (User.email == norm_email))
    ).scalar_one_or_none()
    if existing is not None:
        audit.record(
            "auth.register",
            "failure",
            client_ip=client_ip,
            details={"reason": "duplicate"},
        )
        return _render_auth_page(
            request,
            "register.html",
            status_code=409,
            error="An account with that username or email already exists.",
            username_value=norm_username,
            email_value=norm_email,
        )

    user = User(
        username=norm_username,
        email=norm_email,
        password_hash=hash_password(password, enforce_policy=False),
        is_active=True,
    )
    db.add(user)
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        return _render_auth_page(
            request,
            "register.html",
            status_code=409,
            error="An account with that username or email already exists.",
            username_value=norm_username,
            email_value=norm_email,
        )
    db.refresh(user)

    old_token = request.cookies.get(SESSION_COOKIE_NAME)
    new_token, _ = rotate_session(db, user.id, old_raw_token=old_token)
    audit.record("auth.register", "success", actor_id=user.id, client_ip=client_ip)

    response = RedirectResponse(url="/", status_code=303)
    response.set_cookie(value=new_token, **cookie_kwargs(settings))
    _clear_cookie(response, PRE_AUTH_CSRF_COOKIE, settings)
    return response


@router.get("/login", response_class=HTMLResponse)
def login_page(
    request: Request,
    auth: tuple = Depends(get_current_auth),
) -> Response:
    _, user = auth
    if user is not None:
        return RedirectResponse(url="/", status_code=303)
    return _render_auth_page(request, "login.html")


@router.post("/login", response_class=HTMLResponse)
def login_submit(
    request: Request,
    username: str = Form(""),
    password: str = Form(""),
    csrf_token: str = Form(""),
    db: Session = Depends(get_db),
) -> Response:
    settings: Settings = request.app.state.settings
    audit: AuditLogger = request.app.state.audit_logger
    login_limiter: LoginRateLimiter = request.app.state.login_limiter
    client_ip = get_client_ip(request)
    norm_username = username.strip().lower()

    if not _verify_pre_auth_csrf(request, csrf_token):
        audit.record("auth.csrf_failed", "denied", client_ip=client_ip, target="login")
        return _render_auth_page(
            request,
            "login.html",
            status_code=403,
            error="Invalid or expired form token. Please try again.",
        )

    rate = login_limiter.check(client_ip, norm_username)
    if not rate.allowed:
        audit.record(
            "auth.login",
            "denied",
            client_ip=client_ip,
            details={"reason": "rate_limited", "username": norm_username},
        )
        response = _render_auth_page(
            request,
            "login.html",
            status_code=429,
            error="Too many login attempts. Please try again later.",
        )
        response.headers["Retry-After"] = str(max(1, int(rate.retry_after_seconds) + 1))
        return response

    user = db.execute(select(User).where(User.username == norm_username)).scalar_one_or_none()
    if user is None or not user.is_active:
        dummy_verify(password)
        audit.record(
            "auth.login",
            "failure",
            client_ip=client_ip,
            details={"username": norm_username, "reason": "invalid_credentials"},
        )
        return _render_auth_page(
            request,
            "login.html",
            status_code=401,
            error=INVALID_CREDENTIALS_MSG,
            username_value=norm_username,
        )

    if not verify_password(user.password_hash, password):
        audit.record(
            "auth.login",
            "failure",
            actor_id=user.id,
            client_ip=client_ip,
            details={"reason": "invalid_credentials"},
        )
        return _render_auth_page(
            request,
            "login.html",
            status_code=401,
            error=INVALID_CREDENTIALS_MSG,
            username_value=norm_username,
        )

    if needs_rehash(user.password_hash):
        user.password_hash = hash_password(password, enforce_policy=False)
        db.commit()

    login_limiter.reset_username(norm_username)

    old_token = request.cookies.get(SESSION_COOKIE_NAME)
    new_token, _ = rotate_session(db, user.id, old_raw_token=old_token)
    audit.record("auth.login", "success", actor_id=user.id, client_ip=client_ip)

    response = RedirectResponse(url="/", status_code=303)
    response.set_cookie(value=new_token, **cookie_kwargs(settings))
    _clear_cookie(response, PRE_AUTH_CSRF_COOKIE, settings)
    return response


@router.post("/logout")
def logout_submit(
    request: Request,
    csrf_token: str = Form(""),
    db: Session = Depends(get_db),
    auth: tuple = Depends(get_current_auth),
) -> Response:
    settings: Settings = request.app.state.settings
    audit: AuditLogger = request.app.state.audit_logger
    client_ip = get_client_ip(request)
    session_row, user = auth

    if session_row is None or user is None:
        return RedirectResponse(url="/login", status_code=303)

    valid_csrf = validate_csrf_request(
        expected_token=session_row.csrf_token,
        submitted_token=csrf_token,
        origin=request.headers.get("origin"),
        referer=request.headers.get("referer"),
        allowed_origins=get_allowed_origins(request),
    )
    if not valid_csrf:
        audit.record("auth.csrf_failed", "denied", actor_id=user.id, client_ip=client_ip, target="logout")
        return request.app.state.templates.TemplateResponse(
            request=request,
            name="error.html",
            context={
                "status_code": 403,
                "message": "Invalid or expired security token.",
                "user": user,
                "csrf_token": session_row.csrf_token,
            },
            status_code=403,
        )

    revoke_session(db, request.cookies.get(SESSION_COOKIE_NAME))
    audit.record("auth.logout", "success", actor_id=user.id, client_ip=client_ip)

    response = RedirectResponse(url="/login", status_code=303)
    _clear_cookie(response, SESSION_COOKIE_NAME, settings)
    return response
