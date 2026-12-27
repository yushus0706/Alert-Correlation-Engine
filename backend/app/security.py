from __future__ import annotations

import hmac
import re
import secrets
from datetime import datetime, timedelta, timezone
from typing import Annotated

import bcrypt
from fastapi import Cookie, Depends, Header, HTTPException, Request, Response, status
from jose import JWTError, jwt
from slowapi import Limiter
from slowapi.util import get_remote_address
from starlette.middleware.base import BaseHTTPMiddleware

from app.config import Settings, get_settings
from app.schemas import UserProfile, UserRole

AUTH_COOKIE_NAME = "soc_access_token"
CSRF_COOKIE_NAME = "soc_csrf_token"
CSRF_HEADER_NAME = "X-CSRF-Token"

_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]")
_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def sanitize_text(value: object, max_len: int = 160) -> str:
    """Strip control characters and neutralize CSV formula injection prefixes."""
    text = str(value if value is not None else "").strip()
    text = _CONTROL_CHARS_RE.sub("", text)
    if text.startswith(_FORMULA_PREFIXES):
        text = "'" + text
    return text[:max_len]


def hash_password(plain_password: str) -> str:
    return bcrypt.hashpw(plain_password.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")


def verify_password(plain_password: str, password_hash: str) -> bool:
    try:
        return bcrypt.checkpw(plain_password.encode("utf-8"), password_hash.encode("utf-8"))
    except ValueError:
        return False


class _UserStore:
    """In-memory credential store initialized from pydantic-settings env vars."""

    def __init__(self) -> None:
        self._users: dict[str, dict[str, object]] = {}

    def reload(self, settings: Settings) -> None:
        self._users = {
            settings.demo_analyst_username: {
                "username": settings.demo_analyst_username,
                "display_name": "SOC Analyst (Read-Only)",
                "role": "analyst",
                "password_hash": hash_password(settings.demo_analyst_password),
                "permissions": ["read:alerts", "read:stories", "read:benchmarks"],
            },
            settings.demo_admin_username: {
                "username": settings.demo_admin_username,
                "display_name": "SOC Lead / Admin",
                "role": "admin",
                "password_hash": hash_password(settings.demo_admin_password),
                "permissions": [
                    "read:alerts",
                    "read:stories",
                    "read:benchmarks",
                    "write:rescore",
                    "write:triage",
                    "write:upload",
                ],
            },
        }

    def authenticate(self, username: str, password: str) -> dict[str, object] | None:
        if not self._users:
            self.reload(get_settings())
        user = self._users.get(username)
        if not user:
            return None
        if not verify_password(password, str(user["password_hash"])):
            return None
        return user

    def get_by_username(self, username: str) -> dict[str, object] | None:
        if not self._users:
            self.reload(get_settings())
        return self._users.get(username)


user_store = _UserStore()


def create_access_token(username: str, role: UserRole, settings: Settings) -> str:
    now = datetime.now(timezone.utc)
    payload = {
        "sub": username,
        "role": role,
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(minutes=settings.jwt_expire_minutes)).timestamp()),
    }
    return jwt.encode(payload, settings.jwt_secret_key, algorithm=settings.jwt_algorithm)


def issue_auth_cookies(response: Response, username: str, role: UserRole, settings: Settings) -> str:
    token = create_access_token(username, role, settings)
    csrf_token = secrets.token_urlsafe(32)
    max_age = settings.jwt_expire_minutes * 60
    secure_flag = settings.is_production or settings.cookie_secure

    response.set_cookie(
        key=AUTH_COOKIE_NAME,
        value=token,
        max_age=max_age,
        httponly=True,
        secure=secure_flag,
        samesite=settings.cookie_samesite,
        path="/",
    )
    response.set_cookie(
        key=CSRF_COOKIE_NAME,
        value=csrf_token,
        max_age=max_age,
        httponly=False,  # Readable by JS strictly for double-submit X-CSRF-Token header
        secure=secure_flag,
        samesite=settings.cookie_samesite,
        path="/",
    )
    return csrf_token


def clear_auth_cookies(response: Response, settings: Settings) -> None:
    secure_flag = settings.is_production or settings.cookie_secure
    response.delete_cookie(key=AUTH_COOKIE_NAME, path="/", samesite=settings.cookie_samesite, secure=secure_flag)
    response.delete_cookie(key=CSRF_COOKIE_NAME, path="/", samesite=settings.cookie_samesite, secure=secure_flag)


def get_current_user(
    soc_access_token: Annotated[str | None, Cookie(alias=AUTH_COOKIE_NAME)] = None,
    soc_csrf_token: Annotated[str | None, Cookie(alias=CSRF_COOKIE_NAME)] = None,
) -> UserProfile:
    if not soc_access_token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required. Sign in with a demo account or valid session.",
        )
    settings = get_settings()
    try:
        payload = jwt.decode(
            soc_access_token,
            settings.jwt_secret_key,
            algorithms=[settings.jwt_algorithm],
        )
    except JWTError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired session token.",
        ) from exc

    username = payload.get("sub")
    if not isinstance(username, str) or not username:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Malformed session token.")

    user = user_store.get_by_username(username)
    if not user:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Session user no longer exists.")

    return UserProfile(
        username=str(user["username"]),
        display_name=str(user["display_name"]),
        role=user["role"],  # type: ignore[arg-type]
        permissions=list(user["permissions"]),  # type: ignore[arg-type]
        csrf_token=soc_csrf_token,
    )


CurrentUserDep = Annotated[UserProfile, Depends(get_current_user)]


def require_csrf(
    soc_csrf_token: Annotated[str | None, Cookie(alias=CSRF_COOKIE_NAME)] = None,
    x_csrf_token: Annotated[str | None, Header(alias=CSRF_HEADER_NAME)] = None,
) -> None:
    if not soc_csrf_token or not x_csrf_token:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="CSRF verification failed: missing CSRF cookie or X-CSRF-Token header.",
        )
    if not hmac.compare_digest(soc_csrf_token, x_csrf_token):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="CSRF verification failed: token mismatch.",
        )


def require_admin(user: CurrentUserDep) -> UserProfile:
    if user.role != "admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="SOC Lead / Admin role required for this action.",
        )
    return user


AdminUserDep = Annotated[UserProfile, Depends(require_admin)]
CsrfDep = Depends(require_csrf)


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """Applies hardened HTTP security headers to every response."""

    async def dispatch(self, request: Request, call_next):
        response = await call_next(request)
        settings = get_settings()

        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = (
            "camera=(), microphone=(), geolocation=(), payment=(), usb=()"
        )
        response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "img-src 'self' data: blob:; "
            "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
            "font-src 'self' https://fonts.gstatic.com; "
            "script-src 'self'; "
            "connect-src 'self'; "
            "frame-ancestors 'none'; "
            "base-uri 'self'; "
            "form-action 'self'"
        )
        if settings.is_production:
            response.headers["Strict-Transport-Security"] = "max-age=63072000; includeSubDomains; preload"

        # Prevent caching of authenticated JSON API responses
        if request.url.path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store"
        return response


limiter = Limiter(key_func=get_remote_address)
