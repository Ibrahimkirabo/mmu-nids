from __future__ import annotations

from fastapi import Depends, HTTPException, status
from fastapi.security import OAuth2PasswordBearer
from typing import Callable, Literal

from .auth_store import AuthUser
from .jwt_auth import decode_token


# SDD base: /api/v1/ — token URL for OpenAPI "Authorize" (legacy /api/auth/login still works)
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/api/v1/auth/login")

Role = Literal["admin", "analyst", "viewer"]


def get_current_user(token: str = Depends(oauth2_scheme)) -> AuthUser:
    try:
        return decode_token(token)
    except Exception:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="invalid authentication token",
            headers={"WWW-Authenticate": "Bearer"},
        )


def require_roles(*allowed: Role) -> Callable[[AuthUser], AuthUser]:
    allowed_set = set(allowed)

    def _dep(user: AuthUser = Depends(get_current_user)) -> AuthUser:
        if user.role not in allowed_set:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="insufficient permissions",
            )
        return user

    return _dep

