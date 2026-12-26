from __future__ import annotations
import hashlib
import hmac
import secrets
from datetime import datetime, timedelta, timezone
from fastapi import Depends, Request
from sqlalchemy.orm import Session
from sqlalchemy import select
from backend.app.core.config import settings
from backend.app.core.db import get_db
from backend.app.core.errors import AppError
from backend.app.core.utils import sha256_text
from backend.app.models.entities import User, UserSession

SESSION_COOKIE_NAME = "socproof_session"
CSRF_COOKIE_NAME = "socproof_csrf"
CSRF_HEADER_NAME = "X-CSRF-Token"


def hash_password(password: str) -> str:
    salt = secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 200_000)
    return f"pbkdf2_sha256$200000${salt}${dk.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    try:
        alg, iters_s, salt, expected_hex = stored_hash.split("$", 3)
        if alg != "pbkdf2_sha256":
            return False
        dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), int(iters_s))
        return hmac.compare_digest(dk.hex(), expected_hex)
    except Exception:
        return False


def create_user_session(db: Session, user: User) -> tuple[str, str, datetime]:
    raw_token = secrets.token_urlsafe(32)
    csrf_token = secrets.token_urlsafe(24)
    expires_at = datetime.now(timezone.utc) + timedelta(minutes=settings.session_ttl_minutes)
    sess = UserSession(
        user_id=user.id,
        session_hash=sha256_text(raw_token),
        csrf_token_hash=sha256_text(csrf_token),
        expires_at=expires_at,
    )
    db.add(sess)
    db.commit()
    return raw_token, csrf_token, expires_at


def _local_fallback_user() -> dict:
    return {
        "id": "local-analyst",
        "email": "local@socproof.invalid",
        "display_name": "Local Analyst",
        "role": "admin",
        "auth_enabled": False,
    }


def _extract_session_token(request: Request) -> str | None:
    cookie_tok = request.cookies.get(SESSION_COOKIE_NAME)
    if cookie_tok:
        return cookie_tok
    auth_hdr = request.headers.get("Authorization") or ""
    if auth_hdr.lower().startswith("bearer "):
        tok = auth_hdr[7:].strip()
        if tok:
            return tok
    return None


def get_current_user_or_none(request: Request, db: Session) -> dict | None:
    raw_token = _extract_session_token(request)
    if not raw_token:
        return None if settings.auth_enabled else _local_fallback_user()
    sess = db.execute(
        select(UserSession).where(UserSession.session_hash == sha256_text(raw_token))
    ).scalar_one_or_none()
    if not sess or sess.revoked_at is not None:
        return None if settings.auth_enabled else _local_fallback_user()
    exp = sess.expires_at
    if exp.tzinfo is None:
        exp = exp.replace(tzinfo=timezone.utc)
    if exp < datetime.now(timezone.utc):
        return None if settings.auth_enabled else _local_fallback_user()
    user = db.get(User, sess.user_id)
    if not user or not user.is_active:
        return None if settings.auth_enabled else _local_fallback_user()
    if settings.auth_enabled and request.method in ("POST", "PUT", "PATCH", "DELETE"):
        csrf_hdr = request.headers.get(CSRF_HEADER_NAME) or ""
        if not hmac.compare_digest(sha256_text(csrf_hdr), sess.csrf_token_hash):
            raise AppError("PERMISSION_DENIED", "Missing or invalid CSRF token.", status_code=403)
    return {
        "id": user.id,
        "email": user.email,
        "display_name": user.display_name,
        "role": user.role,
        "auth_enabled": settings.auth_enabled,
    }


def require_auth(request: Request, db: Session) -> dict:
    user = get_current_user_or_none(request, db)
    if not user:
        raise AppError("AUTHENTICATION_REQUIRED", "Authentication required.", status_code=401)
    return user


def require_user_if_enabled(request: Request, db: Session = Depends(get_db)) -> dict:
    user = get_current_user_or_none(request, db)
    if settings.auth_enabled and not user:
        raise AppError("AUTHENTICATION_REQUIRED", "Authentication required.", status_code=401)
    return user or {"id": "local-analyst", "email": "local@socproof.invalid", "display_name": "Local Analyst", "role": "admin", "auth_enabled": False}
