from __future__ import annotations
from datetime import datetime, timezone
from fastapi import APIRouter, Depends, Request, Response
from sqlalchemy.orm import Session
from sqlalchemy import select
from backend.app.core.config import settings
from backend.app.core.db import get_db
from backend.app.core.errors import api_response, AppError
from backend.app.core.utils import sha256_text
from backend.app.models.entities import User, UserSession
from backend.app.schemas.common import AuthLoginRequest, AuthRegisterRequest
from backend.app.services.auth import (
    CSRF_COOKIE_NAME,
    SESSION_COOKIE_NAME,
    _extract_session_token,
    create_user_session,
    get_current_user_or_none,
    hash_password,
    verify_password,
)

router = APIRouter()


@router.get("/auth/me")
def auth_me(request: Request, db: Session = Depends(get_db)):
    user = get_current_user_or_none(request, db)
    return api_response({
        "authenticated": user is not None,
        "auth_enabled": settings.auth_enabled,
        "user": user,
    })


@router.post("/auth/register")
def auth_register(payload: AuthRegisterRequest, request: Request, db: Session = Depends(get_db)):
    email = payload.email.lower().strip()
    existing = db.execute(select(User).where(User.email == email)).scalar_one_or_none()
    if existing:
        raise AppError("CONFLICT", "An account with that email already exists.", status_code=409)

    caller = get_current_user_or_none(request, db)
    is_authenticated_admin = bool(
        settings.auth_enabled
        and caller is not None
        and caller.get("role") == "admin"
        and caller.get("id") != "local-analyst"
    )
    assigned_role = payload.role if is_authenticated_admin else "analyst"

    user = User(
        email=email,
        display_name=payload.display_name.strip(),
        password_hash=hash_password(payload.password),
        role=assigned_role,
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    return api_response({"id": user.id, "email": user.email, "display_name": user.display_name, "role": user.role})


@router.post("/auth/login")
def auth_login(payload: AuthLoginRequest, response: Response, db: Session = Depends(get_db)):
    user = db.execute(select(User).where(User.email == payload.email.lower().strip())).scalar_one_or_none()
    if not user or not verify_password(payload.password, user.password_hash):
        raise AppError("AUTHENTICATION_REQUIRED", "Invalid email or password.", status_code=401)
    raw_token, csrf_token, expires_at = create_user_session(db, user)
    max_age = max(60, int((expires_at - datetime.now(timezone.utc)).total_seconds()))
    is_prod = settings.app_env == "production" or settings.session_cookie_secure
    cookie_samesite = "none" if is_prod else "lax"
    cookie_secure = True if is_prod else False
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=raw_token,
        httponly=True,
        samesite=cookie_samesite,
        secure=cookie_secure,
        max_age=max_age,
    )
    response.set_cookie(
        key=CSRF_COOKIE_NAME,
        value=csrf_token,
        httponly=False,
        samesite=cookie_samesite,
        secure=cookie_secure,
        max_age=max_age,
    )
    return api_response({
        "user": {"id": user.id, "email": user.email, "display_name": user.display_name, "role": user.role},
        "csrf_token": csrf_token,
        "session_token": raw_token,
    })


@router.post("/auth/logout")
def auth_logout(request: Request, response: Response, db: Session = Depends(get_db)):
    raw_token = _extract_session_token(request)
    if raw_token:
        sess = db.execute(
            select(UserSession).where(UserSession.session_hash == sha256_text(raw_token))
        ).scalar_one_or_none()
        if sess:
            sess.revoked_at = datetime.now(timezone.utc)
            db.commit()
    response.delete_cookie(SESSION_COOKIE_NAME)
    response.delete_cookie(CSRF_COOKIE_NAME)
    return api_response({"logged_out": True})
